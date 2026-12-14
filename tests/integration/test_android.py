import os
import shutil
import subprocess
from pathlib import Path
from zipfile import ZipFile

import pytest
from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile

from auditwheel.architecture import Architecture
from auditwheel.elfutils import elf_read_dt_needed
from auditwheel.libc import Libc
from auditwheel.policy import ExternalReference
from auditwheel.wheel_abi import analyze_wheel_abi
from auditwheel.wheeltools import InWheelCtx

HERE = Path(__file__).parent.resolve()
BUNDLED_WHEELS = HERE / ".." / "bundled-wheels"
android_dir = BUNDLED_WHEELS / "android"

# This wheel was generated from cibuildwheel's test_android.py::test_libcxx. It contains an
# external reference to libc++_shared.so.
libcxx_wheel = android_dir / "spam-0.1.0-cp313-cp313-android_24_arm64_v8a.whl"
libcxx_module = "spam.cpython-313-aarch64-linux-android.so"


def elf_read_tag(fn: Path, tag: str) -> str | None:
    with fn.open("rb") as f:
        elf = ELFFile(f)
        section = elf.get_section_by_name(".dynamic")
        if section:
            assert isinstance(section, DynamicSection)
            for t in section.iter_tags():
                if t.entry.d_tag == f"DT_{tag.upper()}":
                    return str(getattr(t, tag))
        return None


@pytest.mark.parametrize("ldpaths_methods", [["env"], ["arg"], ["env", "arg"]])
def test_libcxx(ldpaths_methods, tmp_path):
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()

    # The dummy libc++_shared.so files were generated using this command, where SUBDIR is either
    # "env" or "arg":
    #     echo "void SUBDIR() {}"
    #     | aarch64-linux-android24-clang -x c - -shared -o SUBDIR/libc++_shared.so
    ldpaths_args: list[str | Path] = []
    if "arg" in ldpaths_methods:
        libcxx_hash = "1be9716c"
        ldpaths_args = ["--ldpaths", android_dir / "ldpaths/arg"]

    env = os.environ.copy()
    if "env" in ldpaths_methods:
        # AUDITWHEEL_LD_LIBRARY_PATH is searched before --ldpaths, so we overwrite the hash.
        libcxx_hash = "18b6a03d"
        env["AUDITWHEEL_LD_LIBRARY_PATH"] = str(android_dir / "ldpaths/env")

    subprocess.run(
        ["auditwheel", "repair", "-w", wheelhouse, *ldpaths_args, libcxx_wheel],
        env=env,
        text=True,
        check=True,
    )
    output_wheels = list(wheelhouse.iterdir())
    assert len(output_wheels) == 1
    assert output_wheels[0].name == libcxx_wheel.name

    output_dir = tmp_path / "output"
    output_dir.mkdir()
    with ZipFile(output_wheels[0]) as zf:
        zf.extractall(output_dir)

    libs_dir = output_dir / "spam.libs"
    libcxx_path = libs_dir / f"libc++_shared-{libcxx_hash}.so"
    assert elf_read_tag(libcxx_path, "soname") == libcxx_path.name
    assert elf_read_tag(libcxx_path, "rpath") is None
    assert elf_read_tag(libcxx_path, "runpath") is None

    spam_path = output_dir / libcxx_module
    assert set(elf_read_dt_needed(spam_path)) == {
        # Included in the policy
        "libc.so",
        "libdl.so",
        "libm.so",
        # libpython dependency is normal on Android, so it should be left alone
        "libpython3.13.so",
        # Grafted library
        libcxx_path.name,
    }
    assert elf_read_tag(spam_path, "rpath") is None
    assert elf_read_tag(spam_path, "runpath") == f"$ORIGIN/{libs_dir.name}"


def test_analyze_wheel_abi():
    winfo = analyze_wheel_abi(
        Libc.ANDROID,
        Architecture.aarch64,
        libcxx_wheel,
        exclude=frozenset(),
        disable_isa_ext_check=False,
        allow_graft=True,
    )
    policy_name = "android_24_arm64_v8a"
    assert winfo.overall_policy.name == policy_name
    external_ref = ExternalReference(
        libs={"libc++_shared.so": None},
        blacklist={},
        policy=winfo.overall_policy,
    )
    assert winfo.external_refs[policy_name] == external_ref
    assert winfo.full_external_refs[Path(libcxx_module)] == winfo.external_refs


def patchelf_path_args(path_tag, path):
    if path_tag == "rpath":
        return ["--force-rpath", "--set-rpath", path]
    return ["--set-rpath", path]


@pytest.fixture
def path_wheel(tmp_path, api_level, path_tag):
    """Bundle a dependency in a directory named by DT_RPATH or DT_RUNPATH."""
    wheel = tmp_path / libcxx_wheel.name.replace("android_24_", f"android_{api_level}_")
    with InWheelCtx(libcxx_wheel, wheel):
        Path("libs").mkdir()
        shutil.copy2(android_dir / "ldpaths/arg/libc++_shared.so", "libs")
        subprocess.run(
            ["patchelf", *patchelf_path_args(path_tag, "$ORIGIN/libs"), libcxx_module],
            check=True,
        )
        assert elf_read_tag(Path(libcxx_module), path_tag) == "$ORIGIN/libs"
        metadata = next(Path().glob("*.dist-info/WHEEL"))
        metadata.write_text(
            metadata.read_text().replace("android_24_", f"android_{api_level}_"),
        )
    return wheel


@pytest.mark.parametrize("api_level", [21, 22, 23, 24, 35])
@pytest.mark.parametrize("path_tag", ["rpath", "runpath"])
@pytest.mark.parametrize("search_path", [None, "arg", "env"])
def test_search_path_api_level(api_level, path_tag, search_path, path_wheel, monkeypatch):
    monkeypatch.delenv("AUDITWHEEL_LD_LIBRARY_PATH", raising=False)
    if search_path == "env":
        monkeypatch.setenv("AUDITWHEEL_LD_LIBRARY_PATH", "libs")
    winfo = analyze_wheel_abi(
        Libc.ANDROID,
        Architecture.aarch64,
        path_wheel,
        exclude=frozenset(),
        disable_isa_ext_check=False,
        allow_graft=False,
        args_ldpaths="libs" if search_path == "arg" else None,
    )
    policy_name = f"android_{api_level}_arm64_v8a"
    if search_path is None and (path_tag == "rpath" or api_level < 24):
        assert winfo.external_refs[policy_name].libs == {"libc++_shared.so": None}
        assert winfo.overall_policy.name == "linux_aarch64"
    else:
        assert winfo.external_refs[policy_name].libs == {}
        assert winfo.overall_policy.name == policy_name


@pytest.mark.parametrize("api_level", [21, 23, 24])
@pytest.mark.parametrize("path_tag", ["rpath", "runpath"])
def test_transitive_search_path_api_level(api_level, path_tag, path_wheel, monkeypatch):
    monkeypatch.delenv("AUDITWHEEL_LD_LIBRARY_PATH", raising=False)
    with InWheelCtx(path_wheel, path_wheel):
        library = Path("libs/libc++_shared.so")
        leaf = Path("libs/leaf/libleaf.so")
        leaf.parent.mkdir()
        shutil.copy2(android_dir / "ldpaths/arg/libc++_shared.so", leaf)
        subprocess.run(["patchelf", "--set-soname", leaf.name, leaf], check=True)
        path_args = patchelf_path_args(path_tag, "$ORIGIN/leaf")
        subprocess.run(
            ["patchelf", "--add-needed", leaf.name, *path_args, library],
            check=True,
        )

    # The explicit path finds the direct dependency. Only the library's own
    # search path can locate the transitive dependency.
    winfo = analyze_wheel_abi(
        Libc.ANDROID,
        Architecture.aarch64,
        path_wheel,
        exclude=frozenset(),
        disable_isa_ext_check=False,
        allow_graft=False,
        args_ldpaths="libs",
    )
    policy_name = f"android_{api_level}_arm64_v8a"
    if path_tag == "rpath" or api_level < 24:
        assert winfo.external_refs[policy_name].libs == {"libleaf.so": None}
        assert winfo.overall_policy.name == "linux_aarch64"
    else:
        assert winfo.external_refs[policy_name].libs == {}
        assert winfo.overall_policy.name == policy_name
