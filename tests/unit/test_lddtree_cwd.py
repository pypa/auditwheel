from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from auditwheel import lddtree, wheel_abi
from auditwheel.architecture import Architecture
from auditwheel.libc import Libc

if TYPE_CHECKING:
    from auditwheel.lddtree import Platform

BUNDLED_WHEELS = Path(__file__).resolve().parent.parent / "bundled-wheels"


def test_parse_ld_paths_resolves_relative_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    libs_dir = tmp_path / "libs"
    libs_dir.mkdir()
    monkeypatch.chdir(tmp_path)

    assert lddtree.parse_ld_paths(".") == [str(tmp_path)]
    assert lddtree.parse_ld_paths("libs") == [str(libs_dir)]
    assert lddtree.parse_ld_paths(".:libs") == [str(tmp_path), str(libs_dir)]


def test_load_ld_paths_with_cwd_after_chdir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    work_dir = tmp_path / "work"
    libs_dir = work_dir / "libs"
    other_dir = tmp_path / "other"
    libs_dir.mkdir(parents=True)
    other_dir.mkdir()

    lddtree.load_ld_paths.cache_clear()
    monkeypatch.delenv("AUDITWHEEL_LD_LIBRARY_PATH", raising=False)
    monkeypatch.setenv("LD_LIBRARY_PATH", ".:libs")
    monkeypatch.chdir(other_dir)

    try:
        ldpaths = lddtree.load_ld_paths(Libc.GLIBC, cwd=str(work_dir))
    finally:
        lddtree.load_ld_paths.cache_clear()

    assert ldpaths["env"] == [str(work_dir), str(libs_dir)]


@pytest.mark.parametrize("env_var", ["LD_LIBRARY_PATH", "AUDITWHEEL_LD_LIBRARY_PATH"])
def test_get_wheel_elfdata_preserves_cwd_for_env_ld_paths(
    env_var: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    work_dir = tmp_path / "work"
    libs_dir = work_dir / "libs"
    libs_dir.mkdir(parents=True)

    lddtree.load_ld_paths.cache_clear()
    wheel_abi.get_wheel_elfdata.cache_clear()
    monkeypatch.delenv("LD_LIBRARY_PATH", raising=False)
    monkeypatch.delenv("AUDITWHEEL_LD_LIBRARY_PATH", raising=False)
    monkeypatch.setenv(env_var, ".:libs:")
    monkeypatch.chdir(work_dir)

    observed_ldpaths: list[list[str]] = []
    orig_find_lib = lddtree.find_lib

    def spy_find_lib(
        platform: Platform,
        lib: str,
        ldpaths: list[str],
        root: str = "/",
    ) -> tuple[Path | None, str | None]:
        observed_ldpaths.append(list(ldpaths))
        return orig_find_lib(platform, lib, ldpaths, root)

    monkeypatch.setattr(lddtree, "find_lib", spy_find_lib)

    try:
        wheel_abi.get_wheel_elfdata(
            Libc.GLIBC,
            Architecture.x86_64,
            BUNDLED_WHEELS / "cffi-1.5.0-cp27-none-linux_x86_64.whl",
            exclude=frozenset(),
            args_ldpaths=None,
        )
    finally:
        lddtree.load_ld_paths.cache_clear()
        wheel_abi.get_wheel_elfdata.cache_clear()

    assert Path.cwd() == work_dir
    assert observed_ldpaths
    assert str(work_dir) in observed_ldpaths[0]
    assert str(libs_dir) in observed_ldpaths[0]


def test_get_wheel_elfdata_preserves_cwd_for_args_ldpaths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    work_dir = tmp_path / "work"
    libs_dir = work_dir / "libs"
    libs_dir.mkdir(parents=True)

    lddtree.load_ld_paths.cache_clear()
    wheel_abi.get_wheel_elfdata.cache_clear()
    monkeypatch.delenv("LD_LIBRARY_PATH", raising=False)
    monkeypatch.setenv("AUDITWHEEL_LD_LIBRARY_PATH", "libs")
    monkeypatch.chdir(work_dir)

    observed_ldpaths: list[list[str]] = []
    orig_find_lib = lddtree.find_lib

    def spy_find_lib(
        platform: Platform,
        lib: str,
        ldpaths: list[str],
        root: str = "/",
    ) -> tuple[Path | None, str | None]:
        observed_ldpaths.append(list(ldpaths))
        return orig_find_lib(platform, lib, ldpaths, root)

    monkeypatch.setattr(lddtree, "find_lib", spy_find_lib)

    try:
        wheel_abi.get_wheel_elfdata(
            Libc.GLIBC,
            Architecture.x86_64,
            BUNDLED_WHEELS / "cffi-1.5.0-cp27-none-linux_x86_64.whl",
            exclude=frozenset(),
            args_ldpaths=".",
        )
    finally:
        lddtree.load_ld_paths.cache_clear()
        wheel_abi.get_wheel_elfdata.cache_clear()

    assert Path.cwd() == work_dir
    assert observed_ldpaths
    assert str(work_dir) in observed_ldpaths[0]
    assert str(libs_dir) in observed_ldpaths[0]
