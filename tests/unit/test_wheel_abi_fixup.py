from __future__ import annotations

import logging
from contextlib import nullcontext
from pathlib import Path

import pytest

from auditwheel import wheel_abi
from auditwheel.architecture import Architecture
from auditwheel.lddtree import DynamicExecutable, DynamicLibrary, Platform
from auditwheel.libc import Libc


def test_fixup_elf_trees_resolves_sibling_dependency_from_resolved_tree(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.WARNING)
    libcore_path = tmp_path / "libcore.so.1"
    libdep_path = tmp_path / "libdep.so.1"
    libaux_path = tmp_path / "libaux.so.1"
    ext_path = tmp_path / "ext.so"
    for path in (libcore_path, libdep_path, libaux_path, ext_path):
        path.touch()

    platform = Platform("ELFOSABI_SYSV", 64, True, "EM_X86_64", Architecture.x86_64, None, None)

    libcore = DynamicExecutable(
        interpreter=None,
        libc=Libc.GLIBC,
        path=str(libcore_path),
        realpath=libcore_path,
        platform=platform,
        needed=("libdep.so.1",),
        rpath=(),
        runpath=(),
        libraries={
            "libdep.so.1": DynamicLibrary(
                "libdep.so.1",
                str(libdep_path),
                libdep_path,
                platform,
                (),
            ),
        },
    )
    libaux = DynamicExecutable(
        interpreter=None,
        libc=Libc.GLIBC,
        path=str(libaux_path),
        realpath=libaux_path,
        platform=platform,
        needed=("libcore.so.1",),
        rpath=(),
        runpath=(),
        libraries={
            "libcore.so.1": DynamicLibrary("libcore.so.1", None, None),
        },
    )
    extension = DynamicExecutable(
        interpreter=None,
        libc=Libc.GLIBC,
        path=str(ext_path),
        realpath=ext_path,
        platform=platform,
        needed=("libcore.so.1",),
        rpath=(str(tmp_path),),
        runpath=(),
        libraries={
            "libcore.so.1": DynamicLibrary(
                "libcore.so.1",
                str(libcore_path),
                libcore_path,
                platform,
                ("libdep.so.1",),
            ),
            "libdep.so.1": DynamicLibrary(
                "libdep.so.1",
                str(libdep_path),
                libdep_path,
                platform,
                (),
            ),
        },
    )

    py_elf_trees = {ext_path: extension}
    nonpy_elftrees = {libcore_path: libcore, libaux_path: libaux}
    wheel_abi._fixup_elf_trees(py_elf_trees, nonpy_elftrees)

    assert nonpy_elftrees[libaux_path].libraries["libcore.so.1"].realpath == libcore_path
    assert nonpy_elftrees[libaux_path].libraries["libdep.so.1"].realpath == libdep_path
    assert not caplog.records


def test_fixup_elf_trees_keeps_truly_missing_sibling_dependency_unresolved(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.WARNING)
    libcore_path = tmp_path / "libcore.so.1"
    libaux_path = tmp_path / "libaux.so.1"
    ext_path = tmp_path / "ext.so"
    for path in (libcore_path, libaux_path, ext_path):
        path.touch()

    platform = Platform("ELFOSABI_SYSV", 64, True, "EM_X86_64", Architecture.x86_64, None, None)

    libaux = DynamicExecutable(
        interpreter=None,
        libc=Libc.GLIBC,
        path=str(libaux_path),
        realpath=libaux_path,
        platform=platform,
        needed=("libmissing.so.1",),
        rpath=(),
        runpath=(),
        libraries={
            "libmissing.so.1": DynamicLibrary("libmissing.so.1", None, None),
        },
    )
    extension = DynamicExecutable(
        interpreter=None,
        libc=Libc.GLIBC,
        path=str(ext_path),
        realpath=ext_path,
        platform=platform,
        needed=("libcore.so.1",),
        rpath=(str(tmp_path),),
        runpath=(),
        libraries={
            "libcore.so.1": DynamicLibrary(
                "libcore.so.1",
                str(libcore_path),
                libcore_path,
                platform,
                (),
            ),
        },
    )

    py_elf_trees = {ext_path: extension}
    nonpy_elftrees = {libaux_path: libaux}
    wheel_abi._fixup_elf_trees(py_elf_trees, nonpy_elftrees)

    assert nonpy_elftrees[libaux_path].libraries["libmissing.so.1"].realpath is None


def test_get_wheel_elfdata_resolves_sibling_dependency(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    wheel_abi.get_wheel_elfdata.cache_clear()
    pkg_dir = tmp_path / "pkg"
    pkg_dir.mkdir()
    ext_path = pkg_dir / "ext.cpython-312-x86_64-linux-gnu.so"
    libcore_path = pkg_dir / "libcore.so.1"
    libaux_path = pkg_dir / "libaux.so.1"
    for path in (ext_path, libcore_path, libaux_path):
        path.touch()

    platform = Platform("ELFOSABI_SYSV", 64, True, "EM_X86_64", Architecture.x86_64, None, None)

    elftrees = {
        ext_path: DynamicExecutable(
            interpreter=None,
            libc=Libc.GLIBC,
            path=str(ext_path),
            realpath=ext_path,
            platform=platform,
            needed=("libcore.so.1",),
            rpath=(str(pkg_dir),),
            runpath=(),
            libraries={
                "libcore.so.1": DynamicLibrary(
                    "libcore.so.1",
                    str(libcore_path),
                    libcore_path,
                    platform,
                    (),
                ),
            },
        ),
        libcore_path: DynamicExecutable(
            interpreter=None,
            libc=Libc.GLIBC,
            path=str(libcore_path),
            realpath=libcore_path,
            platform=platform,
            needed=(),
            rpath=(),
            runpath=(),
            libraries={},
        ),
        libaux_path: DynamicExecutable(
            interpreter=None,
            libc=Libc.GLIBC,
            path=str(libaux_path),
            realpath=libaux_path,
            platform=platform,
            needed=("libcore.so.1",),
            rpath=(),
            runpath=(),
            libraries={
                "libcore.so.1": DynamicLibrary("libcore.so.1", None, None),
            },
        ),
    }

    class _FakeCtx:
        path = tmp_path

        @staticmethod
        def iter_files() -> list[Path]:
            return [ext_path, libcore_path, libaux_path]

    monkeypatch.setattr(wheel_abi, "InGenericPkgCtx", lambda _fn: nullcontext(_FakeCtx()))
    monkeypatch.setattr(
        wheel_abi,
        "elf_file_filter",
        lambda fns: [(fn, object()) for fn in fns],
    )
    monkeypatch.setattr(wheel_abi, "elf_find_versioned_symbols", lambda _elf: ())
    monkeypatch.setattr(
        wheel_abi,
        "elf_is_python_extension",
        lambda fn, _elf: (fn == ext_path, 3),
    )
    monkeypatch.setattr(wheel_abi, "elf_references_pyfpe_jbuf", lambda _elf: False)
    monkeypatch.setattr(wheel_abi, "ldd", lambda fn, **_kwargs: elftrees[fn])

    try:
        elfdata = wheel_abi.get_wheel_elfdata(
            Libc.GLIBC,
            Architecture.x86_64,
            tmp_path / "pkg-1.0-cp312-cp312-linux_x86_64.whl",
            exclude=frozenset(),
            args_ldpaths="",
        )
    finally:
        wheel_abi.get_wheel_elfdata.cache_clear()

    aux_refs = elfdata.full_external_refs[libaux_path]["manylinux_2_5_x86_64"].libs
    assert aux_refs == {}
