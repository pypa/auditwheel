from __future__ import annotations

import io
import json
import os
import sys
import zipfile
from argparse import Namespace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest
from elftools.elf.elffile import ELFFile

import auditwheel.policy
import auditwheel.wheel_abi
from auditwheel import lddtree, main_repair
from auditwheel.architecture import Architecture
from auditwheel.libc import Libc
from auditwheel.main import main
from auditwheel.wheel_abi import NonPlatformWheelError, analyze_wheel_abi

HERE = Path(__file__).parent.resolve()
BUNDLED_WHEELS = HERE / ".." / "bundled-wheels"


@pytest.mark.parametrize("allow_graft", [False, True])
@pytest.mark.parametrize("stack_flags", [None, 6, 7], ids=["absent", "rw", "rwx"])
@pytest.mark.parametrize(
    ("libc", "python", "architecture", "unknown_architecture", "compatible"),
    [
        ("glibc", "cp313", "aarch64", False, False),
        ("musllinux_1_2", "cp312", "x86_64", False, False),
        ("glibc", "cp313", "x86_64", True, False),
        ("glibc", "cp313", "x86_64", False, True),
    ],
    ids=["foreign-architecture", "foreign-libc", "unknown-architecture", "compatible"],
)
def test_stack_policy_ignores_incompatible_elf(
    tmp_path,
    caplog,
    allow_graft,
    stack_flags,
    libc,
    python,
    architecture,
    unknown_architecture,
    compatible,
):
    source = BUNDLED_WHEELS / "glibc" / "testsimple-0.0.1-cp313-cp313-linux_x86_64.whl"
    extra_source = (
        BUNDLED_WHEELS / libc / f"testsimple-0.0.1-{python}-{python}-linux_{architecture}.whl"
    )
    with zipfile.ZipFile(extra_source) as archive:
        name = next(name for name in archive.namelist() if name.endswith(".so"))
        data = bytearray(archive.read(name))
    elf = ELFFile(io.BytesIO(data))
    stack_headers = 0
    for index, segment in enumerate(elf.iter_segments()):
        if segment.header.p_type != "PT_GNU_STACK":
            continue
        stack_headers += 1
        header = segment.header
        if stack_flags is None:
            header.p_type = "PT_NULL"
        else:
            header.p_flags = stack_flags
        offset = elf.header.e_phoff + index * elf.header.e_phentsize
        data[offset : offset + elf.header.e_phentsize] = elf.structs.Elf_Phdr.build(header)
    assert stack_headers == 1
    if unknown_architecture:
        header = elf.header
        header.e_machine = "EM_NONE"
        data[: elf.header.e_ehsize] = elf.structs.Elf_Ehdr.build(header)
    assert lddtree.elf_has_executable_stack(ELFFile(io.BytesIO(data))) is (
        None if stack_flags is None else bool(stack_flags & 1)
    )

    extra_name = f"extra/{name}"
    wheel = tmp_path / source.name
    with zipfile.ZipFile(source) as original, zipfile.ZipFile(wheel, "w") as modified:
        for member in original.infolist():
            content = original.read(member.filename)
            if member.filename.endswith(".dist-info/RECORD"):
                content += f"{extra_name},,\n".encode()
            modified.writestr(member, content)
        modified.writestr(extra_name, data)

    baseline = analyze_wheel_abi(
        Libc.GLIBC,
        Architecture.x86_64,
        source,
        frozenset(),
        disable_isa_ext_check=False,
        allow_graft=allow_graft,
        args_ldpaths="",
    )
    caplog.clear()
    result = analyze_wheel_abi(
        Libc.GLIBC,
        Architecture.x86_64,
        wheel,
        frozenset(),
        disable_isa_ext_check=False,
        allow_graft=allow_graft,
        args_ldpaths="",
    )
    rejects_stack = compatible and stack_flags != 6
    assert result.executable_stack_policy == (
        result.policies.linux if rejects_stack else baseline.executable_stack_policy
    )
    assert result.overall_policy == (
        result.policies.linux if rejects_stack else baseline.overall_policy
    )
    expects_unknown = compatible and stack_flags is None
    assert [path.name for path in result.unknown_executable_stack] == (
        [Path(extra_name).name] if expects_unknown else []
    )
    assert any("has no PT_GNU_STACK" in record.message for record in caplog.records) == (
        expects_unknown
    )


@pytest.mark.parametrize("remove_stack_header", [False, True])
def test_analyze_wheel_missing_stack_header(tmp_path, caplog, remove_stack_header):
    """Distinguish an absent stack declaration from an explicit non-executable one."""
    source = BUNDLED_WHEELS / "cffi-1.5.0-cp27-none-linux_x86_64.whl"
    wheel = tmp_path / source.name
    with zipfile.ZipFile(source) as original, zipfile.ZipFile(wheel, "w") as modified:
        for member in original.infolist():
            data = original.read(member.filename)
            if member.filename == "_cffi_backend.so":
                elf = ELFFile(io.BytesIO(data))
                stack_segments = [
                    i
                    for i, segment in enumerate(elf.iter_segments())
                    if segment["p_type"] == "PT_GNU_STACK"
                ]
                assert len(stack_segments) == 1
                assert elf.get_segment(stack_segments[0])["p_flags"] & 1 == 0
                if remove_stack_header:
                    offset = elf["e_phoff"] + stack_segments[0] * elf["e_phentsize"]
                    data = data[:offset] + b"\0\0\0\0" + data[offset + 4 :]
            modified.writestr(member, data)

    result = analyze_wheel_abi(
        Libc.GLIBC,
        Architecture.x86_64,
        wheel,
        frozenset(),
        disable_isa_ext_check=False,
        allow_graft=True,
    )
    assert [path.name for path in result.unknown_executable_stack] == (
        ["_cffi_backend.so"] if remove_stack_header else []
    )
    assert any("has no PT_GNU_STACK" in record.message for record in caplog.records) == (
        remove_stack_header
    )


@pytest.mark.parametrize(
    ("file", "external_libs", "exclude", "env"),
    [
        (
            "cffi-1.5.0-cp27-none-linux_x86_64.whl",
            {"libffi.so.5", "libpython2.7.so.1.0"},
            frozenset(),
            None,
        ),
        (
            "cffi-1.5.0-cp27-none-linux_x86_64.whl",
            set(),
            frozenset(["libffi.so.5", "libpython2.7.so.1.0"]),
            None,
        ),
        (
            "cffi-1.5.0-cp27-none-linux_x86_64.whl",
            {"libffi.so.5", "libpython2.7.so.1.0"},
            frozenset(["libffi.so.noexist", "libnoexist.so.*"]),
            None,
        ),
        (
            "cffi-1.5.0-cp27-none-linux_x86_64.whl",
            {"libpython2.7.so.1.0"},
            frozenset(["libffi.so.[4,5]"]),
            None,
        ),
        (
            "cffi-1.5.0-cp27-none-linux_x86_64.whl",
            {"libffi.so.5", "libpython2.7.so.1.0"},
            frozenset(["libffi.so.[6,7]"]),
            None,
        ),
        (
            "cffi-1.5.0-cp27-none-linux_x86_64.whl",
            {"libpython2.7.so.1.0"},
            frozenset([f"{HERE}/*"]),
            "LD_LIBRARY_PATH",
        ),
        (
            "cffi-1.5.0-cp27-none-linux_x86_64.whl",
            {"libpython2.7.so.1.0"},
            frozenset([f"{HERE}/*"]),
            "AUDITWHEEL_LD_LIBRARY_PATH",
        ),
        (
            "cffi-1.5.0-cp27-none-linux_x86_64.whl",
            {"libffi.so.5", "libpython2.7.so.1.0"},
            frozenset([f"{HERE}/*"]),
            None,
        ),
        (
            "cffi-1.5.0-cp27-none-linux_x86_64.whl",
            {"libpython2.7.so.1.0"},
            frozenset(["libffi.so.*"]),
            None,
        ),
        ("cffi-1.5.0-cp27-none-linux_x86_64.whl", set(), frozenset(["*"]), None),
        (
            "python_snappy-0.5.2-pp260-pypy_41-linux_x86_64.whl",
            {"libsnappy.so.1"},
            frozenset(),
            None,
        ),
    ],
)
def test_analyze_wheel_abi(file, external_libs, exclude, env):
    # If exclude libs contain path, the parametrized environment variable "env" needs to be
    # modified to find the libs

    lddtree.load_ld_paths.cache_clear()
    auditwheel.wheel_abi.get_wheel_elfdata.cache_clear()

    with pytest.MonkeyPatch.context() as cp:
        cp.delenv("AUDITWHEEL_LD_LIBRARY_PATH", raising=False)
        cp.delenv("LD_LIBRARY_PATH", raising=False)
        if env:
            cp.setenv(env, f"{HERE}")

        winfo = analyze_wheel_abi(
            Libc.GLIBC,
            Architecture.x86_64,
            BUNDLED_WHEELS / file,
            exclude,
            disable_isa_ext_check=False,
            allow_graft=True,
        )
        assert set(winfo.external_refs["manylinux_2_5_x86_64"].libs) == external_libs, (
            f"{HERE}, {exclude}, {os.environ}"
        )

    lddtree.load_ld_paths.cache_clear()
    auditwheel.wheel_abi.get_wheel_elfdata.cache_clear()


def test_analyze_wheel_abi_pyfpe():
    winfo = analyze_wheel_abi(
        Libc.GLIBC,
        Architecture.x86_64,
        BUNDLED_WHEELS / "fpewheel-0.0.0-cp35-cp35m-linux_x86_64.whl",
        frozenset(),
        disable_isa_ext_check=False,
        allow_graft=True,
    )
    # for external symbols, it could get manylinux1
    assert winfo.sym_policy.name == "manylinux_2_5_x86_64"
    # but for having the pyfpe reference, it gets just linux
    assert winfo.pyfpe_policy.name == "linux_x86_64"
    assert winfo.overall_policy.name == "linux_x86_64"


@pytest.mark.parametrize(
    ("alias", "canonical"),
    [
        ("manylinux1", "manylinux_2_5"),
        ("manylinux2010", "manylinux_2_12"),
        ("manylinux2014", "manylinux_2_17"),
    ],
)
def test_analyze_wheel_abi_graft_policy_alias(alias, canonical):
    wheel = BUNDLED_WHEELS / "cffi-1.5.0-cp27-none-linux_x86_64.whl"
    results = [
        analyze_wheel_abi(
            Libc.GLIBC,
            Architecture.x86_64,
            wheel,
            frozenset(),
            disable_isa_ext_check=False,
            allow_graft=True,
            requested_policy_base_name=policy,
        )
        for policy in (alias, canonical)
    ]
    aliased, canonical_result = results
    assert canonical_result.external_refs[f"{canonical}_x86_64"].libs
    assert canonical_result.graft_policy > canonical_result.policies.linux
    assert aliased.graft_policy == canonical_result.graft_policy


def test_show_wheel_abi_pyfpe(monkeypatch, capsys):
    wheel = str(BUNDLED_WHEELS / "fpewheel-0.0.0-cp35-cp35m-linux_x86_64.whl")
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(Architecture, "detect", lambda: Architecture.x86_64)
    monkeypatch.setattr(sys, "argv", ["auditwheel", "show", wheel])
    assert main() == 0
    captured = capsys.readouterr()
    assert "This wheel uses the PyFPE_jbuf function" in captured.out


def test_analyze_wheel_abi_bad_architecture():
    with pytest.raises(NonPlatformWheelError):
        analyze_wheel_abi(
            Libc.GLIBC,
            Architecture.aarch64,
            BUNDLED_WHEELS / "fpewheel-0.0.0-cp35-cp35m-linux_x86_64.whl",
            frozenset(),
            disable_isa_ext_check=False,
            allow_graft=True,
        )


def test_analyze_wheel_abi_static_exe(caplog):
    result = analyze_wheel_abi(
        None,
        None,
        BUNDLED_WHEELS
        / "patchelf-0.17.2.1-py2.py3-none-manylinux_2_5_x86_64.manylinux1_x86_64.musllinux_1_1_x86_64.whl",  # noqa: E501
        frozenset(),
        disable_isa_ext_check=False,
        allow_graft=False,
    )
    assert "setting architecture to x86_64" in caplog.text
    assert "couldn't detect wheel libc, defaulting to" in caplog.text
    assert result.policies.architecture == Architecture.x86_64
    if Libc.detect() == Libc.MUSL:
        assert result.policies.libc == Libc.MUSL
        assert result.overall_policy.name.startswith("musllinux_1_")
    else:
        assert result.policies.libc == Libc.GLIBC
        assert result.overall_policy.name == "manylinux_2_5_x86_64"


@pytest.mark.parametrize(
    "timestamp",
    [
        (0, 315532800),  # zip timestamp starts 1980-01-01, not 1970-01-01
        (315532799, 315532800),  # zip timestamp starts 1980-01-01, not 1970-01-01
        (315532801, 315532800),  # zip timestamp round odd seconds down to even seconds
        (315532802, 315532802),
        (650203201, 650203200),  # zip timestamp round odd seconds down to even seconds
    ],
)
def test_wheel_source_date_epoch(timestamp, tmp_path, monkeypatch):
    wheel = BUNDLED_WHEELS / "musllinux_1_2/testsimple-0.0.1-cp312-cp312-linux_x86_64.whl"
    wheel_output_path = tmp_path / "out"
    args = Namespace(
        LIB_SDIR=".libs",
        ONLY_PLAT=False,
        PLAT="auto",
        STRIP=False,
        UPDATE_TAGS=True,
        WHEEL_DIR=wheel_output_path,
        WHEEL_FILE=[wheel],
        EXCLUDE=[],
        LDPATHS=None,
        DISABLE_ISA_EXT_CHECK=False,
        ZIP_COMPRESSION_LEVEL=6,
        PATCHER="none",
        cmd="repair",
        func=Mock(),
        prog="auditwheel",
        verbose=1,
    )

    monkeypatch.setenv("SOURCE_DATE_EPOCH", str(timestamp[0]))
    main_repair.execute(args, Mock())
    output_wheel, *_ = list(wheel_output_path.glob("*.whl"))
    with zipfile.ZipFile(output_wheel) as wheel_file:
        for file in wheel_file.infolist():
            file_date_time = datetime(*file.date_time, tzinfo=UTC)
            assert file_date_time.timestamp() == timestamp[1]


def test_libpython(tmp_path, caplog):
    wheel = BUNDLED_WHEELS / "python_mscl-67.0.1.0-cp313-cp313-manylinux2014_aarch64.whl"
    args = Namespace(
        LIB_SDIR=".libs",
        ONLY_PLAT=False,
        PLAT="auto",
        STRIP=False,
        UPDATE_TAGS=True,
        WHEEL_DIR=tmp_path,
        WHEEL_FILE=[wheel],
        EXCLUDE=[],
        LDPATHS=None,
        DISABLE_ISA_EXT_CHECK=False,
        ZIP_COMPRESSION_LEVEL=6,
        PATCHER="patchelf",
        cmd="repair",
        func=Mock(),
        prog="auditwheel",
        verbose=0,
    )
    main_repair.execute(args, Mock())
    assert "Removing libpython3.13.so.1.0 dependency from python_mscl/_mscl.so" in caplog.text
    assert tuple(path.name for path in tmp_path.glob("*.whl")) == (
        "python_mscl-67.0.1.0-cp313-cp313-manylinux2014_aarch64.manylinux_2_31_aarch64.whl",
    )


def test_repair_rejects_executable_stack(monkeypatch, tmp_path):
    wheel = tmp_path / "demo-0.1-cp312-cp312-linux_armv7l.whl"
    wheel.touch()
    policies = auditwheel.policy.WheelPolicies(libc=Libc.GLIBC, arch=Architecture.armv7l)
    winfo = Mock(
        policies=policies,
        overall_policy=policies.linux,
        sym_policy=policies.highest,
        ucs_policy=policies.highest,
        blacklist_policy=policies.highest,
        machine_policy=policies.highest,
        executable_stack_policy=policies.linux,
    )
    monkeypatch.setattr(auditwheel.wheel_abi, "analyze_wheel_abi", lambda *_args, **_kwargs: winfo)
    args = Namespace(
        LIB_SDIR=".libs",
        ONLY_PLAT=False,
        PLAT=policies.lowest.name,
        STRIP=False,
        UPDATE_TAGS=True,
        WHEEL_DIR=tmp_path / "out",
        WHEEL_FILE=[wheel],
        EXCLUDE=[],
        LDPATHS=None,
        DISABLE_ISA_EXT_CHECK=False,
        ZIP_COMPRESSION_LEVEL=6,
        PATCHER="none",
        cmd="repair",
        func=Mock(),
        prog="auditwheel",
        verbose=0,
    )
    parser = Mock()
    parser.error.side_effect = RuntimeError

    with pytest.raises(RuntimeError):
        main_repair.execute(args, parser)

    parser.error.assert_called_once_with(
        f'cannot repair "{wheel}" to "{policies.lowest.name}" ABI because it '
        "contains ELF files that require an executable stack or lack a required "
        "non-executable stack declaration.",
    )


def test_main_lddtree(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    wheel_path = (
        BUNDLED_WHEELS
        / "patchelf-0.17.2.1-py2.py3-none-manylinux_2_5_x86_64.manylinux1_x86_64.musllinux_1_1_x86_64.whl"  # noqa: E501
    )
    patchelf_path = tmp_path / "patchelf-0.17.2.1.data/scripts/patchelf"
    with zipfile.ZipFile(wheel_path) as f:
        f.extract(patchelf_path.relative_to(tmp_path).as_posix(), tmp_path)
    patchelf_path = patchelf_path.resolve(strict=True)

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(Architecture, "detect", lambda: Architecture.x86_64)
    monkeypatch.setattr(sys, "argv", ["auditwheel", "lddtree", str(patchelf_path)])
    assert main() == 0
    assert len(caplog.messages) == 1
    actual_json = json.loads(caplog.messages[0])
    expected_json: Any = {
        "interpreter": None,
        "libc": None,
        "path": str(patchelf_path),
        "realpath": str(patchelf_path),
        "platform": {
            "_elf_osabi": "ELFOSABI_SYSV",
            "_elf_class": 64,
            "_elf_little_endian": True,
            "_elf_machine": "EM_X86_64",
            "_base_arch": "<Architecture.x86_64: 'x86_64'>",
            "_ext_arch": None,
            "_error_msg": None,
        },
        "needed": [],
        "rpath": [],
        "runpath": [],
        "libraries": {},
        "executable_stack": False,
    }
    assert expected_json == actual_json


def test_weak_symbols_not_blacklisted() -> None:
    # https://github.com/pypa/auditwheel/issues/663
    # the cryptography wheel overall policy was misclassified as manylinux_2_24_x86_64
    # in auditwheel 6.5.1 because it uses the undefined weak symbol '__cxa_thread_atexit_impl'
    result = analyze_wheel_abi(
        None,
        None,
        BUNDLED_WHEELS
        / "cryptography-46.0.3-cp38-abi3-manylinux2014_x86_64.manylinux_2_17_x86_64.whl",
        frozenset(),
        disable_isa_ext_check=False,
        allow_graft=False,
    )
    assert result.policies.libc == Libc.GLIBC
    assert result.policies.architecture == Architecture.x86_64
    assert result.overall_policy.name == "manylinux_2_17_x86_64"


def test_symbol_blacklist(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # wheel built using main@dda40c214e3db607b6ab31cd4cf9e3e5e1347937
    # AUDITWHEEL_ARCH=x86_64 nox -s tests-3.10 -- \
    #   'tests/integration/test_manylinux.py::TestManylinux::test_zlib_blacklist[manylinux_2_12]'
    wheel = BUNDLED_WHEELS / "testzlib-0.0.1-cp310-cp310-linux_x86_64.whl"
    result = analyze_wheel_abi(
        None,
        None,
        wheel,
        frozenset(),
        disable_isa_ext_check=False,
        allow_graft=False,
    )
    assert result.policies.libc == Libc.GLIBC
    assert result.policies.architecture == Architecture.x86_64
    assert result.overall_policy.name == "linux_x86_64"
    assert result.blacklist_policy.name == "linux_x86_64"
    assert result.sym_policy.name == "manylinux_2_12_x86_64"
    assert result.graft_policy.name == "manylinux_2_5_x86_64"
    assert result.machine_policy.name == "manylinux_2_5_x86_64"
    assert result.pyfpe_policy.name == "manylinux_2_5_x86_64"
    assert result.ref_policy.name == "manylinux_2_5_x86_64"
    assert result.ucs_policy.name == "manylinux_2_5_x86_64"

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(Architecture, "detect", lambda: Architecture.x86_64)
    monkeypatch.setattr(sys, "argv", ["auditwheel", "repair", str(wheel)])
    with pytest.raises(SystemExit):
        main()
    captured = capsys.readouterr()
    assert " because it depends on black-listed symbols" in captured.err.replace("\n", " ")

    monkeypatch.setattr(sys, "argv", ["auditwheel", "show", str(wheel)])
    assert main() == 0
    output = " ".join(capsys.readouterr().out.split())
    assert 'This constrains the platform tag to "manylinux_2_12_x86_64".' in output
    assert "auditwheel -v show" in output

    monkeypatch.setattr(sys, "argv", ["auditwheel", "-v", "show", str(wheel)])
    assert main() == 0
    captured = capsys.readouterr()
    assert "black-listed symbol dependencies" in captured.out.replace("\n", " ")
