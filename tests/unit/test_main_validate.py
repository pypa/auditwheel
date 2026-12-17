from __future__ import annotations

import argparse
import json
import logging
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from auditwheel.error import NonPlatformWheelError, WheelToolsError
from auditwheel.main_validate import configure_parser, execute


class _FakePolicy:
    """Minimal policy stub that supports ordering (needed by execute)."""

    def __init__(self, name: str, priority: int) -> None:
        self.name = name
        self.priority = priority

    def __lt__(self, other: Any) -> bool:
        return self.priority < other.priority

    def __gt__(self, other: Any) -> bool:
        return self.priority > other.priority

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, _FakePolicy):
            return NotImplemented
        return self.priority == other.priority

    def __hash__(self) -> int:
        return hash(self.priority)


LINUX = _FakePolicy("linux", 0)
MANYLINUX_2_17 = _FakePolicy("manylinux_2_17_x86_64", 50)
MANYLINUX_2_28 = _FakePolicy("manylinux_2_28_x86_64", 70)
MANYLINUX_2_35 = _FakePolicy("manylinux_2_35_x86_64", 90)

ALL_POLICIES = [LINUX, MANYLINUX_2_17, MANYLINUX_2_28, MANYLINUX_2_35]


class _FakePolicies:
    linux = LINUX
    lowest = MANYLINUX_2_17
    highest = MANYLINUX_2_35

    def __iter__(self) -> Iterator[_FakePolicy]:
        return iter(ALL_POLICIES)


def _make_winfo(
    *,
    overall_policy: _FakePolicy = MANYLINUX_2_17,
    sym_policy: _FakePolicy | None = None,
    pyfpe_linux: bool = False,
    ucs_linux: bool = False,
    machine_linux: bool = False,
    executable_stack_linux: bool = False,
    unknown_executable_stack: bool = False,
    versioned_symbols: dict[str, set[str]] | None = None,
    lowest_libs: dict[str, Path | None] | None = None,
    highest_libs: dict[str, Path | None] | None = None,
    upgrade_libs: dict[str, Path | None] | None = None,
    upgrade_blacklist: dict[str, list[str]] | None = None,
) -> argparse.Namespace:
    policies = _FakePolicies()

    external_refs = {
        LINUX.name: SimpleNamespace(libs={}, blacklist={}),
        MANYLINUX_2_17.name: SimpleNamespace(libs=lowest_libs or {}, blacklist={}),
        MANYLINUX_2_28.name: SimpleNamespace(
            libs=upgrade_libs or {},
            blacklist=upgrade_blacklist or {},
        ),
        MANYLINUX_2_35.name: SimpleNamespace(libs=highest_libs or {}, blacklist={}),
    }

    return argparse.Namespace(
        policies=policies,
        overall_policy=overall_policy,
        pyfpe_policy=LINUX if pyfpe_linux else MANYLINUX_2_17,
        ucs_policy=LINUX if ucs_linux else MANYLINUX_2_17,
        machine_policy=LINUX if machine_linux else MANYLINUX_2_17,
        executable_stack_policy=LINUX if executable_stack_linux else MANYLINUX_2_17,
        unknown_executable_stack=[Path("unknown.so")] if unknown_executable_stack else [],
        sym_policy=sym_policy or overall_policy,
        versioned_symbols=versioned_symbols or {},
        external_refs=external_refs,
    )


def _make_wheel(tmp_path: Path) -> Path:
    wheel = tmp_path / "foo-1.0-cp39-cp39-manylinux_2_17_x86_64.whl"
    wheel.write_text("")
    return wheel


@pytest.fixture
def patch_wheel_abi(monkeypatch):
    """Patch wheel helpers so execute() never touches real wheels.

    Returns a callable that sets the analyze_wheel_abi return value (or
    side_effect) after the fixture is installed.
    """
    monkeypatch.setattr(
        "auditwheel.main_validate.get_wheel_architecture",
        lambda _fn: None,
    )
    monkeypatch.setattr(
        "auditwheel.main_validate.get_wheel_libc",
        lambda _fn: None,
    )

    state: dict[str, Any] = {}

    def _set(*, return_value: Any = None, side_effect: BaseException | None = None) -> None:
        state["return_value"] = return_value
        state["side_effect"] = side_effect

    def _analyze(*_args: Any, **_kwargs: Any) -> Any:
        if state.get("side_effect") is not None:
            raise state["side_effect"]
        return state["return_value"]

    monkeypatch.setattr("auditwheel.main_validate.analyze_wheel_abi", _analyze)
    return _set


def _make_args(
    wheel_path: Path,
    *,
    use_json: bool = True,
    disable_isa_ext_check: bool = False,
    allow_pure_python: bool = False,
    ldpaths: str | None = None,
) -> argparse.Namespace:
    return argparse.Namespace(
        WHEEL_FILE=wheel_path,
        DISABLE_ISA_EXT_CHECK=disable_isa_ext_check,
        ALLOW_PURE_PY_WHEEL=allow_pure_python,
        LDPATHS=ldpaths,
        JSON=use_json,
        verbose=0,
    )


def test_configure_parser(tmp_path: Path) -> None:
    libs_path = str(tmp_path / "libs")
    parser = argparse.ArgumentParser()
    sub_parsers = parser.add_subparsers(dest="cmd")
    configure_parser(sub_parsers)

    args = parser.parse_args(
        [
            "validate",
            "foo-1.0-cp39-cp39-manylinux_2_17_x86_64.whl",
            "--json",
            "--disable-isa-ext-check",
            "--allow-pure-python-wheel",
            "--ldpaths",
            libs_path,
        ],
    )

    assert args.cmd == "validate"
    assert args.JSON is True
    assert args.DISABLE_ISA_EXT_CHECK is True
    assert args.ALLOW_PURE_PY_WHEEL is True
    assert libs_path == args.LDPATHS
    assert args.func is execute


def test_nonexistent_wheel(tmp_path, capsys):
    wheel = tmp_path / "nonexistent.whl"

    with pytest.raises(SystemExit) as exc_info:
        execute(_make_args(wheel), argparse.ArgumentParser())

    assert exc_info.value.code == 2
    assert "No such file" in capsys.readouterr().err


def test_invalid_wheel_filename(tmp_path, capsys):
    wheel = tmp_path / "pyapriltags_eth-dev-cp312-cp312-linux_x86_64.whl"
    wheel.write_text("")

    with pytest.raises(SystemExit) as exc_info:
        execute(_make_args(wheel), argparse.ArgumentParser())

    assert exc_info.value.code == 2
    err = capsys.readouterr().err
    assert "Invalid wheel filename" in err
    assert wheel.stem in err


def test_architecture_and_libc_deduction_fallback(tmp_path, monkeypatch, caplog):
    wheel = tmp_path / "foo-1.0-py3-none-any.whl"
    wheel.write_text("")
    seen: dict[str, object] = {}

    def _analyze(
        libc: object,
        arch: object,
        *_args: object,
        **_kwargs: object,
    ) -> argparse.Namespace:
        seen["libc"] = libc
        seen["arch"] = arch
        return _make_winfo()

    monkeypatch.setattr("auditwheel.main_validate.analyze_wheel_abi", _analyze)

    with caplog.at_level(logging.DEBUG, logger="auditwheel.main_validate"):
        retval = execute(_make_args(wheel), argparse.ArgumentParser())

    assert retval == 0
    assert seen == {"libc": None, "arch": None}
    assert "architecture could not be deduced" in caplog.text
    assert "libc could not be deduced" in caplog.text


def test_architecture_wheel_tools_error_falls_back_to_none(
    tmp_path,
    monkeypatch,
    caplog,
    patch_wheel_abi,
):
    wheel = _make_wheel(tmp_path)
    error = WheelToolsError("unknown architecture")

    def _raise(_fn: str) -> None:
        raise error

    monkeypatch.setattr("auditwheel.main_validate.get_wheel_architecture", _raise)
    patch_wheel_abi(return_value=_make_winfo())

    with caplog.at_level(logging.WARNING, logger="auditwheel.main_validate"):
        retval = execute(_make_args(wheel), argparse.ArgumentParser())

    assert retval == 0
    assert "architecture could not be deduced" in caplog.text


def test_analyze_wheel_abi_arguments(tmp_path, monkeypatch):
    wheel = _make_wheel(tmp_path)
    captured: dict[str, Any] = {}

    def _analyze(*args: Any, **kwargs: Any) -> argparse.Namespace:
        captured["args"] = args
        captured["kwargs"] = kwargs
        return _make_winfo()

    monkeypatch.setattr("auditwheel.main_validate.get_wheel_architecture", lambda _fn: None)
    monkeypatch.setattr("auditwheel.main_validate.get_wheel_libc", lambda _fn: None)
    monkeypatch.setattr("auditwheel.main_validate.analyze_wheel_abi", _analyze)

    libs_path = str(tmp_path / "libs")
    retval = execute(
        _make_args(wheel, disable_isa_ext_check=True, ldpaths=libs_path),
        argparse.ArgumentParser(),
    )

    assert retval == 0
    assert captured["args"] == (None, None, wheel, frozenset())
    assert captured["kwargs"] == {
        "disable_isa_ext_check": True,
        "allow_graft": False,
        "args_ldpaths": libs_path,
    }


def test_json_clean_wheel(tmp_path, capsys, patch_wheel_abi):
    wheel = _make_wheel(tmp_path)
    patch_wheel_abi(return_value=_make_winfo())

    retval = execute(_make_args(wheel), argparse.ArgumentParser())

    assert retval == 0
    output = json.loads(capsys.readouterr().out)
    assert output == {
        "version": 2,
        "wheel": wheel.name,
        "pure": False,
        "overall_tag": "manylinux_2_17_x86_64",
        "sym_tag": "manylinux_2_17_x86_64",
        "ucs2": False,
        "unsupported_isa": False,
        "executable_stack": False,
        "versioned_symbols": {},
        "external_libs": {},
        "policy_upgrades": {},
    }


def test_json_versioned_symbols(tmp_path, capsys, patch_wheel_abi):
    wheel = _make_wheel(tmp_path)
    patch_wheel_abi(
        return_value=_make_winfo(
            versioned_symbols={"libm.so.6": {"GLIBC_2.17", "GLIBC_2.5"}},
        ),
    )

    retval = execute(_make_args(wheel), argparse.ArgumentParser())

    assert retval == 1
    output = json.loads(capsys.readouterr().out)
    assert output["versioned_symbols"] == {
        "libm.so.6": ["GLIBC_2.17", "GLIBC_2.5"],
    }


def test_json_external_libs(tmp_path, capsys, patch_wheel_abi):
    wheel = _make_wheel(tmp_path)
    patch_wheel_abi(
        return_value=_make_winfo(
            highest_libs={
                "libfoo.so": Path("/usr/lib/libfoo.so"),
                "libbar.so": None,
            },
        ),
    )

    retval = execute(_make_args(wheel), argparse.ArgumentParser())

    assert retval == 1
    output = json.loads(capsys.readouterr().out)
    assert output["external_libs"] == {
        "libbar.so": None,
        "libfoo.so": str(Path("/usr/lib/libfoo.so")),
    }


@pytest.mark.parametrize(
    ("upgrade_libs", "upgrade_blacklist", "expected"),
    [
        (
            {"libextra.so": Path("/usr/lib/libextra.so")},
            {},
            {"libs_to_eliminate": ["libextra.so"]},
        ),
        (
            {},
            {"libsym.so": ["bad_sym"]},
            {"blacklisted_symbols": {"libsym.so": ["bad_sym"]}},
        ),
        (
            {"libextra.so": Path("/usr/lib/libextra.so")},
            {"libsym.so": ["bad_sym"]},
            {
                "libs_to_eliminate": ["libextra.so"],
                "blacklisted_symbols": {"libsym.so": ["bad_sym"]},
            },
        ),
    ],
    ids=["libs-only", "blacklist-only", "both"],
)
def test_json_policy_upgrades(
    tmp_path,
    capsys,
    patch_wheel_abi,
    upgrade_libs,
    upgrade_blacklist,
    expected,
):
    wheel = _make_wheel(tmp_path)
    patch_wheel_abi(
        return_value=_make_winfo(
            upgrade_libs=upgrade_libs,
            upgrade_blacklist=upgrade_blacklist,
        ),
    )

    retval = execute(_make_args(wheel), argparse.ArgumentParser())

    assert retval == 1
    output = json.loads(capsys.readouterr().out)
    assert output["policy_upgrades"] == {"manylinux_2_28_x86_64": expected}


@pytest.mark.parametrize(
    ("machine_linux", "ucs_linux", "output_key"),
    [(True, False, "unsupported_isa"), (False, True, "ucs2")],
    ids=["unsupported_isa", "ucs2"],
)
def test_json_unsupported_isa_and_ucs2(
    tmp_path,
    capsys,
    patch_wheel_abi,
    machine_linux,
    ucs_linux,
    output_key,
):
    wheel = _make_wheel(tmp_path)
    patch_wheel_abi(
        return_value=_make_winfo(
            machine_linux=machine_linux,
            ucs_linux=ucs_linux,
        ),
    )

    retval = execute(_make_args(wheel), argparse.ArgumentParser())

    assert retval == 1
    output = json.loads(capsys.readouterr().out)
    assert output[output_key] is True


@pytest.mark.parametrize("explicit_request", [False, True])
def test_json_executable_stack_unknown(tmp_path, capsys, patch_wheel_abi, explicit_request):
    wheel = _make_wheel(tmp_path)
    patch_wheel_abi(
        return_value=_make_winfo(
            executable_stack_linux=explicit_request,
            unknown_executable_stack=True,
        ),
    )

    retval = execute(_make_args(wheel), argparse.ArgumentParser())

    assert retval == 1
    output = json.loads(capsys.readouterr().out)
    assert output["executable_stack"] is (True if explicit_request else None)


def test_json_on_non_platform_wheel_error(tmp_path, capsys, patch_wheel_abi):
    wheel = _make_wheel(tmp_path)
    error = NonPlatformWheelError(None, None)
    patch_wheel_abi(side_effect=error)

    retval = execute(_make_args(wheel), argparse.ArgumentParser())

    assert retval == 1
    output = json.loads(capsys.readouterr().out)
    assert output == {"version": 2, "wheel": wheel.name, "error": error.message}


def test_text_on_non_platform_wheel_error(tmp_path, capsys, caplog, patch_wheel_abi):
    wheel = _make_wheel(tmp_path)
    error = NonPlatformWheelError(None, None)
    patch_wheel_abi(side_effect=error)

    with caplog.at_level(logging.INFO, logger="auditwheel.main_validate"):
        retval = execute(_make_args(wheel, use_json=False), argparse.ArgumentParser())

    assert retval == 1
    assert capsys.readouterr().out == ""
    assert error.message in caplog.text


def test_text_clean_wheel(tmp_path, capsys, patch_wheel_abi):
    wheel = _make_wheel(tmp_path)
    patch_wheel_abi(
        return_value=_make_winfo(
            overall_policy=MANYLINUX_2_35,
            sym_policy=MANYLINUX_2_35,
        ),
    )

    retval = execute(_make_args(wheel, use_json=False), argparse.ArgumentParser())

    assert retval == 0
    out = " ".join(capsys.readouterr().out.split())
    assert 'is consistent with the following platform tag: "manylinux_2_35_x86_64".' in out
    assert "The wheel references no external versioned symbols" in out
    assert "The wheel requires no external shared libraries! :)" in out
    assert "constrains the platform tag" not in out
    assert "external shared libraries are required" not in out


def test_text_issue_messages(tmp_path, capsys, patch_wheel_abi):
    wheel = _make_wheel(tmp_path)
    patch_wheel_abi(
        return_value=_make_winfo(
            pyfpe_linux=True,
            ucs_linux=True,
            machine_linux=True,
            executable_stack_linux=True,
            unknown_executable_stack=True,
        ),
    )

    retval = execute(_make_args(wheel, use_json=False), argparse.ArgumentParser())

    assert retval == 1
    out = " ".join(capsys.readouterr().out.split())
    assert "Stack executability is unknown" in out
    assert "uses the PyFPE_jbuf function" in out
    assert "narrow unicode (UCS2)" in out
    assert "depends on unsupported ISA extensions." in out
    assert "contains ELF files that require an executable stack" in out


def test_text_versioned_symbols_constraint_and_external_libs(tmp_path, capsys, patch_wheel_abi):
    wheel = _make_wheel(tmp_path)
    patch_wheel_abi(
        return_value=_make_winfo(
            overall_policy=MANYLINUX_2_17,
            sym_policy=MANYLINUX_2_17,
            versioned_symbols={"libm.so.6": {"GLIBC_2.17", "GLIBC_2.5"}},
            lowest_libs={
                "libfoo.so": Path("/usr/lib/libfoo.so"),
                "libbar.so": None,
            },
        ),
    )

    retval = execute(_make_args(wheel, use_json=False), argparse.ArgumentParser())

    assert retval == 1
    captured = capsys.readouterr().out
    out = " ".join(captured.split())
    assert "libm.so.6 with versions" in out
    assert 'constrains the platform tag to "manylinux_2_17_x86_64"' in out
    assert "The following external shared libraries are required by the wheel:" in out
    json_line = next(
        line
        for line in captured.splitlines()
        if line.strip().startswith("{") and '"libbar.so"' in line
    )
    assert json.loads(json_line) == {
        "libbar.so": None,
        "libfoo.so": str(Path("/usr/lib/libfoo.so")),
    }


@pytest.mark.parametrize(
    ("upgrade_libs", "upgrade_blacklist", "expect_libs", "expect_blacklist"),
    [
        ({"libextra.so": Path("/usr/lib/libextra.so")}, {}, True, False),
        ({}, {"libsym.so": ["bad_sym"]}, False, True),
        (
            {"libextra.so": Path("/usr/lib/libextra.so")},
            {"libsym.so": ["bad_sym"]},
            True,
            True,
        ),
    ],
    ids=["libs-only", "blacklist-only", "both"],
)
def test_text_policy_upgrades(
    tmp_path,
    capsys,
    patch_wheel_abi,
    upgrade_libs,
    upgrade_blacklist,
    expect_libs,
    expect_blacklist,
):
    wheel = _make_wheel(tmp_path)
    patch_wheel_abi(
        return_value=_make_winfo(
            upgrade_libs=upgrade_libs,
            upgrade_blacklist=upgrade_blacklist,
        ),
    )

    retval = execute(_make_args(wheel, use_json=False), argparse.ArgumentParser())

    assert retval == 1
    out = " ".join(capsys.readouterr().out.split())
    assert ("shared library dependencies will need to be eliminated" in out) is expect_libs
    assert (
        "black-listed symbol dependencies will need to be eliminated" in out
    ) is expect_blacklist
    if expect_libs:
        assert "libextra.so" in out
    if expect_blacklist:
        assert "From libsym.so: bad_sym" in out
