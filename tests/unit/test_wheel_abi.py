from __future__ import annotations

import logging
from collections import defaultdict
from pathlib import Path

import pretend
import pytest

from auditwheel import wheel_abi
from auditwheel.architecture import Architecture
from auditwheel.lddtree import DynamicExecutable, DynamicLibrary, Platform
from auditwheel.libc import Libc
from auditwheel.policy import ExternalReference, WheelPolicies


class TestGetWheelElfdata:
    def test_hardening_is_opt_in(self) -> None:
        wheel = (
            Path(__file__).parents[1]
            / "bundled-wheels/glibc/testsimple-0.0.1-cp313-cp313-linux_x86_64.whl"
        )
        args = (Libc.GLIBC, Architecture.x86_64, wheel, frozenset[str](), "")
        assert not wheel_abi.get_wheel_elfdata(*args, collect_hardening=False).hardening
        data = wheel_abi.get_wheel_elfdata(*args, collect_hardening=True)
        assert data.hardening.keys() == data.full_elftree.keys()
        assert len(data.hardening) == 1
        info = next(iter(data.hardening.values()))
        assert isinstance(info.relro, bool)
        assert isinstance(info.immediate_binding, bool)

    @pytest.mark.parametrize(
        ("filenames", "message"),
        [
            (
                # A single invalid file
                [Path("purelib") / "foo"],
                (
                    "Invalid binary wheel, found the following shared library/libraries in"
                    " purelib folder:\n\tfoo\nThe wheel has to be platlib compliant in "
                    "order to be repaired by auditwheel."
                ),
            ),
            (
                # Multiple invalid files
                [Path("purelib") / "foo", Path("purelib") / "bar"],
                (
                    "Invalid binary wheel, found the following shared library/libraries in"
                    " purelib folder:\n\tfoo\n\tbar\nThe wheel has to be platlib compliant"
                    " in order to be repaired by auditwheel."
                ),
            ),
        ],
    )
    def test_finds_shared_library_in_purelib(
        self,
        filenames: list[Path],
        message: str,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        entered_context = pretend.stub(iter_files=lambda: filenames)
        context = pretend.stub(
            __enter__=lambda: entered_context,
            __exit__=lambda *_: None,
        )

        monkeypatch.setattr(wheel_abi, "InGenericPkgCtx", pretend.stub(__call__=lambda _: context))
        monkeypatch.setattr(
            wheel_abi,
            "elf_is_python_extension",
            lambda fn, elf: (fn, elf),
        )
        monkeypatch.setattr(
            wheel_abi,
            "elf_file_filter",
            lambda fns: [(fn, pretend.stub()) for fn in fns],
        )

        with pytest.raises(RuntimeError) as exec_info:
            wheel_abi.get_wheel_elfdata(
                Libc.GLIBC,
                Architecture.x86_64,
                Path("/fakepath"),
                exclude=frozenset(),
                args_ldpaths="",
            )

        assert exec_info.value.args == (message,)


def test_get_symbol_policies() -> None:
    policies = WheelPolicies(libc=Libc.GLIBC, arch=Architecture.x86_64)
    versioned_symbols = defaultdict(set, {"libc.so.6": {"GLIBC_2.2.5"}})
    external_versioned_symbols = {
        "libmvec.so.1": {
            "libc.so.6": {"GLIBC_2.2.5"},
            "libm.so.6": {"GLIBC_2.15", "GLIBC_2.2.5"},
        },
    }
    external_refs = {}
    for policy in policies:
        if policy.name in {
            "manylinux_2_5_x86_64",
            "manylinux_2_12_x86_64",
            "manylinux_2_17_x86_64",
        }:
            libs = {"libmvec.so.1": Path("/lib64/libmvec-2.28.so")}
        else:
            libs = {}
        blacklist = {}
        external_refs[policy.name] = ExternalReference(libs, blacklist, policy)
    symbol_policies = wheel_abi.get_symbol_policies(
        policies,
        versioned_symbols,
        external_versioned_symbols,
        external_refs,
    )
    max_policy = max(symbol_policy[0] for symbol_policy in symbol_policies)
    assert max_policy.name == "manylinux_2_17_x86_64"


@pytest.mark.parametrize("libc", list(Libc))
@pytest.mark.parametrize("architecture", list(Architecture))
@pytest.mark.parametrize("stack_requirement", [False, None, True])
def test_stack_requirement_defaults(libc, architecture, stack_requirement):
    policies = pretend.stub(libc=libc, architecture=architecture)
    executable_default = architecture.baseline in {
        Architecture.armv7l,
        Architecture.i686,
        Architecture.s390x,
        Architecture.x86_64,
    }
    expected = (
        stack_requirement
        if stack_requirement is not None
        else (libc == Libc.ANDROID or (libc == Libc.GLIBC and executable_default))
    )
    assert (
        wheel_abi._stack_requires_rejection(policies, stack_requirement=stack_requirement)
        is expected
    )


def test_get_executable_stack_policy_for_grafted_libraries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policies = WheelPolicies(libc=Libc.GLIBC, arch=Architecture.x86_64)
    safe_policy = policies.get_policy_by_name("manylinux_2_17_x86_64")
    executable_stack_lib = Path("/lib/libunsafe.so")
    external_refs = {
        policy.name: ExternalReference(
            {"libunsafe.so": executable_stack_lib} if policy > safe_policy else {},
            {},
            policy,
        )
        for policy in policies
    }
    library = DynamicLibrary(
        "libunsafe.so",
        str(executable_stack_lib),
        executable_stack_lib,
        executable_stack=True,
    )
    trees = {Path("extension.so"): pretend.stub(libraries={library.soname: library})}
    monkeypatch.setattr(wheel_abi, "elf_file_filter", lambda _: pytest.fail("ELF reopened"))

    assert (
        wheel_abi._get_executable_stack_policy(
            policies,
            external_refs,
            trees,
            wheel_has_executable_stack=False,
            allow_graft=True,
        )
        == safe_policy
    )
    assert (
        wheel_abi._get_executable_stack_policy(
            policies,
            external_refs,
            trees,
            wheel_has_executable_stack=False,
            allow_graft=False,
        )
        == policies.highest
    )

    trees[Path("extension.so")] = pretend.stub(
        libraries={
            library.soname: DynamicLibrary(
                library.soname,
                library.path,
                library.realpath,
                executable_stack=False,
            ),
        },
    )
    assert (
        wheel_abi._get_executable_stack_policy(
            policies,
            external_refs,
            trees,
            wheel_has_executable_stack=False,
            allow_graft=True,
        )
        == policies.highest
    )


@pytest.mark.parametrize("allow_graft", [False, True])
@pytest.mark.parametrize("stack_requirement", [False, None, True])
def test_grafted_library_stack_requirement(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    allow_graft: bool,
    stack_requirement: bool | None,
) -> None:
    policies = WheelPolicies(libc=Libc.GLIBC, arch=Architecture.x86_64)
    safe_policy = policies.get_policy_by_name("manylinux_2_17_x86_64")
    library = Path("/lib/libexample.so")
    external_refs = {
        policy.name: ExternalReference(
            {"libexample.so": library} if policy > safe_policy else {},
            {},
            policy,
        )
        for policy in policies
    }
    trees = {
        Path("extension.so"): pretend.stub(
            libraries={
                "libexample.so": DynamicLibrary(
                    "libexample.so",
                    str(library),
                    library,
                    executable_stack=stack_requirement,
                ),
            },
        ),
    }
    monkeypatch.setattr(wheel_abi, "elf_file_filter", lambda _: pytest.fail("ELF reopened"))

    policy = wheel_abi._get_executable_stack_policy(
        policies,
        external_refs,
        trees,
        wheel_has_executable_stack=False,
        allow_graft=allow_graft,
    )
    assert policy == (
        safe_policy if allow_graft and stack_requirement is not False else policies.highest
    )
    warnings = [record for record in caplog.records if "no PT_GNU_STACK" in record.message]
    assert not warnings  # Missing-header diagnostics belong to parsing, not policy evaluation.


@pytest.mark.parametrize("allow_graft", [False, True])
def test_get_executable_stack_policy_for_wheel_files(allow_graft: bool) -> None:
    policies = WheelPolicies(libc=Libc.GLIBC, arch=Architecture.x86_64)

    assert (
        wheel_abi._get_executable_stack_policy(
            policies,
            {},
            {},
            wheel_has_executable_stack=True,
            allow_graft=allow_graft,
        )
        == policies.linux
    )


@pytest.mark.parametrize("kind", ["resolved", "unresolved", "warning"])
def test_nonpy_elf_resolution(kind: str, tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.WARNING)
    liba_path = tmp_path / "liba.so"
    libb_path = tmp_path / "libb.so"
    liba_path.touch()
    libb_path.touch()
    platform = Platform("", 64, True, "EM_X86_64", Architecture.x86_64, None, None)
    libb = DynamicExecutable(
        interpreter=None,
        libc=None,
        path="libb.so",
        realpath=libb_path,
        platform=platform,
        needed=(),
        rpath=(),
        runpath=(),
        libraries={},
    )
    liba = DynamicExecutable(
        interpreter=None,
        libc=None,
        path="liba.so",
        realpath=liba_path,
        platform=platform,
        needed=("libb.so",),
        rpath=(),
        runpath=(),
        libraries={
            "libb.so": DynamicLibrary("libb.so", None, None),
        },
    )
    libraries = {
        "liba.so": DynamicLibrary("liba.so", liba.path, liba.realpath, liba.platform, liba.needed),
    }
    if kind == "resolved":
        libraries["libb.so"] = DynamicLibrary(
            "libb.so",
            libb.path,
            libb.realpath,
            libb.platform,
            libb.needed,
        )
    elif kind == "unresolved":
        libraries["libb.so"] = DynamicLibrary("libb.so", None, None)
    extension = DynamicExecutable(
        interpreter=None,
        libc=None,
        path="extension.so",
        realpath=Path("extension.so"),
        platform=platform,
        needed=("liba.so",),
        rpath=(),
        runpath=(),
        libraries=libraries,
    )
    pyelf_trees = {extension.realpath: extension}
    nonpy_elftrees = {liba.realpath: liba, libb.realpath: libb}
    wheel_abi._fixup_elf_trees(pyelf_trees, nonpy_elftrees)
    assert pyelf_trees == {extension.realpath: extension}
    if kind == "resolved":
        assert nonpy_elftrees != {liba.realpath: liba, libb.realpath: libb}
        assert nonpy_elftrees[liba.realpath].libraries["libb.so"].realpath == libb.realpath
    else:
        assert nonpy_elftrees == {liba.realpath: liba, libb.realpath: libb}
        assert nonpy_elftrees[liba.realpath].libraries["libb.so"].realpath is None
    warnings = [
        record
        for record in caplog.records
        if "ELF tree" in record.message and record.levelno == logging.WARNING
    ]
    if kind == "warning":
        assert len(warnings) == 1
    else:
        assert len(warnings) == 0


@pytest.mark.parametrize("kind", ["resolved", "unresolved", "warning"])
def test_nonpy_elf_resolution_transitive_needed(
    kind: str,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.WARNING)
    liba_path = tmp_path / "liba.so"
    libb_path = tmp_path / "libb.so"
    libc_path = tmp_path / "libc.so"
    liba_path.touch()
    libb_path.touch()
    libc_path.touch()
    platform = Platform("", 64, True, "EM_X86_64", Architecture.x86_64, None, None)
    libc = DynamicExecutable(
        interpreter=None,
        libc=None,
        path="libc.so",
        realpath=libc_path,
        platform=platform,
        needed=(),
        rpath=(),
        runpath=(),
        libraries={},
    )
    libb = DynamicExecutable(
        interpreter=None,
        libc=None,
        path="libb.so",
        realpath=libb_path,
        platform=platform,
        needed=("libc.so",),
        rpath=(),
        runpath=(),
        libraries={
            "libc.so": DynamicLibrary("libc.so", None, None),
        },
    )
    liba = DynamicExecutable(
        interpreter=None,
        libc=None,
        path="liba.so",
        realpath=liba_path,
        platform=platform,
        needed=("libb.so",),
        rpath=(),
        runpath=(),
        libraries={
            "libb.so": DynamicLibrary("libb.so", None, None),
        },
    )
    libraries = {
        "liba.so": DynamicLibrary("liba.so", liba.path, liba.realpath, liba.platform, liba.needed),
    }
    if kind in {"resolved", "warning"}:
        libraries["libb.so"] = DynamicLibrary(
            "libb.so",
            libb.path,
            libb.realpath,
            libb.platform,
            libb.needed,
        )
        if kind == "resolved":
            libraries["libc.so"] = DynamicLibrary(
                "libc.so",
                libc.path,
                libc.realpath,
                libc.platform,
                libc.needed,
            )
    elif kind == "unresolved":
        libraries["libb.so"] = DynamicLibrary("libb.so", None, None)

    extension = DynamicExecutable(
        interpreter=None,
        libc=None,
        path="extension.so",
        realpath=Path("extension.so"),
        platform=platform,
        needed=("liba.so",),
        rpath=(),
        runpath=(),
        libraries=libraries,
    )
    pyelf_trees = {extension.realpath: extension}
    nonpy_elftrees = {liba.realpath: liba, libb.realpath: libb, libc.realpath: libc}
    wheel_abi._fixup_elf_trees(pyelf_trees, nonpy_elftrees)
    assert pyelf_trees == {extension.realpath: extension}
    if kind in {"resolved", "warning"}:
        assert nonpy_elftrees != {liba.realpath: liba, libb.realpath: libb, libc.realpath: libc}
        assert nonpy_elftrees[liba.realpath].libraries["libb.so"].realpath == libb.realpath
        if kind == "resolved":
            assert nonpy_elftrees[liba.realpath].libraries["libc.so"].realpath == libc.realpath
            assert nonpy_elftrees[libb.realpath].libraries["libc.so"].realpath == libc.realpath
        else:
            assert "libc.so" not in nonpy_elftrees[liba.realpath].libraries
            assert nonpy_elftrees[libb.realpath].libraries["libc.so"].realpath is None
    else:
        assert nonpy_elftrees == {liba.realpath: liba, libb.realpath: libb, libc.realpath: libc}
        assert nonpy_elftrees[liba.realpath].libraries["libb.so"].realpath is None
        assert "libc.so" not in nonpy_elftrees[liba.realpath].libraries
        assert nonpy_elftrees[libb.realpath].libraries["libc.so"].realpath is None

    warnings = [
        record
        for record in caplog.records
        if "ELF tree" in record.message and record.levelno == logging.WARNING
    ]
    if kind == "warning":
        assert len(warnings) == 2
    else:
        assert len(warnings) == 0
