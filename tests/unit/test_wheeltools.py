from __future__ import annotations

import csv
import hashlib
import re
import shutil
import tempfile
import zipfile
import zlib
from base64 import urlsafe_b64encode
from pathlib import Path

import pytest

from auditwheel._vendor.wheel.pkginfo import read_pkg_info
from auditwheel.architecture import Architecture
from auditwheel.error import NonPlatformWheelError
from auditwheel.libc import Libc
from auditwheel.wheeltools import (
    InWheelCtx,
    WheelToolsError,
    add_platforms,
    android_api_level,
    get_wheel_architecture,
    get_wheel_libc,
    get_wheel_platforms,
)

HERE = Path(__file__).parent.resolve()


@pytest.mark.parametrize(
    ("filename", "expected"),
    [(f"foo-1.0-py3-none-linux_{arch}.whl", arch) for arch in Architecture]
    + [
        ("foo-1.0-py3-none-linux_x86_64.manylinux1_x86_64.whl", Architecture.x86_64),
        ("foo-1.0-py3-none-android_21_x86_64.whl", Architecture.x86_64),
        ("foo-1.0-py3-none-android_21_arm64_v8a.whl", Architecture.aarch64),
    ],
)
def test_get_wheel_architecture(filename: str, expected: Architecture) -> None:
    arch = get_wheel_architecture(filename)
    assert arch == expected.baseline


def test_get_wheel_architecture_unknown() -> None:
    with pytest.raises(WheelToolsError, match=re.escape("unknown architecture")):
        get_wheel_architecture("foo-1.0-py3-none-linux_mipsel.whl")


def test_get_wheel_architecture_pure() -> None:
    with pytest.raises(NonPlatformWheelError):
        get_wheel_architecture("foo-1.0-py3-none-any.whl")


@pytest.mark.parametrize(
    "filename",
    [
        "foo-1.0-py3-none-linux_x86_64.linux_aarch64.whl",
        "foo-1.0-py3-none-linux_x86_64.linux_mipsel.whl",
        "foo-1.0-py3-none-linux_x86_64.any.whl",
    ],
)
def test_get_wheel_architecture_multiple(filename: str) -> None:
    match = re.escape("multiple architectures are not supported")
    with pytest.raises(WheelToolsError, match=match):
        get_wheel_architecture(filename)


@pytest.mark.parametrize(
    ("filename", "expected"),
    [
        ("foo-1.0-py3-none-manylinux1_x86_64.whl", Libc.GLIBC),
        ("foo-1.0-py3-none-manylinux1_x86_64.manylinux2010_x86_64.whl", Libc.GLIBC),
        ("foo-1.0-py3-none-musllinux_1_1_x86_64.whl", Libc.MUSL),
        ("foo-1.0-py3-none-android_24_arm64_v8a.whl", Libc.ANDROID),
    ],
)
def test_get_wheel_libc(filename: str, expected: Libc) -> None:
    libc = get_wheel_libc(filename)
    assert libc == expected


@pytest.mark.parametrize(
    "filename",
    ["foo-1.0-py3-none-any.whl", "foo-1.0-py3-none-something.whl"],
)
def test_get_wheel_libc_unknown(filename: str) -> None:
    with pytest.raises(WheelToolsError, match=re.escape("unknown libc used")):
        get_wheel_libc(filename)


@pytest.mark.parametrize(
    "filename",
    ["foo-1.0-py3-none-manylinux1_x86_64.musllinux_1_1_x86_64.whl"],
)
def test_get_wheel_libc_multiple(filename: str) -> None:
    match = re.escape("multiple libc are not supported")
    with pytest.raises(WheelToolsError, match=match):
        get_wheel_libc(filename)


@pytest.mark.parametrize(
    ("filename", "expected"),
    [
        ("foo-1.0-py3-none-manylinux1_x86_64.whl", ["manylinux1_x86_64"]),
        ("foo-1.0-py3-none-any.any.whl", ["any"]),
        ("foo-1.0-py3-none-linux_x86_64.any.whl", ["any", "linux_x86_64"]),
        ("foo-1.0-py3-none-any.linux_x86_64.whl", ["any", "linux_x86_64"]),
        ("foo-1.0-py2.py3-none-linux_x86_64.any.whl", ["any", "linux_x86_64"]),
    ],
)
def test_get_wheel_platforms(filename: str, expected: list[str]) -> None:
    assert get_wheel_platforms(filename) == expected


@pytest.mark.parametrize(
    ("tag", "expected"),
    [
        ("android_21_arm64_v8a", 21),
        ("android_21_x86_64", 21),
        ("android_9_whatever", 9),
        ("linux_x86_64", None),
    ],
)
def test_android_api_level(tag, expected):
    if expected is None:
        with pytest.raises(ValueError, match=f"invalid tag: {tag}"):
            android_api_level(tag)
    else:
        assert android_api_level(tag) == expected


def test_inwheel_tmpdir(tmp_path, monkeypatch):
    wheel_path = HERE / "../bundled-wheels/glibc/testsimple-0.0.1-cp313-cp313-linux_x86_64.whl"
    tmp_path = tmp_path.resolve(strict=True)
    tmpdir = tmp_path / "tmpdir"
    tmpdir.mkdir()
    tmpdir_symlink = tmp_path / "symlink"
    tmpdir_symlink.symlink_to(str(tmpdir), target_is_directory=True)
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmpdir_symlink))
    with InWheelCtx(wheel_path, tmp_path / wheel_path.name) as context:
        Path(context._tmpdir.name).relative_to(tmpdir_symlink)
        context.name.relative_to(tmpdir)


@pytest.mark.parametrize("level", [zlib.Z_NO_COMPRESSION, zlib.Z_BEST_COMPRESSION])
def test_inwheel_repack_records_large_and_empty_members(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    level: int,
) -> None:
    wheel_name = "testpkg-0.0.1-py3-none-any.whl"
    source = tmp_path / wheel_name
    destination = tmp_path / "out" / wheel_name
    destination.parent.mkdir()
    record = "testpkg-0.0.1.dist-info/RECORD"
    files = {"testpkg/weights.bin": b"test payload" * 20000 + b"tail", "testpkg/empty": b""}
    with zipfile.ZipFile(source, "w") as wheel:
        for name, data in files.items():
            wheel.writestr(name, data)
        wheel.writestr(record, "")

    monkeypatch.setenv("SOURCE_DATE_EPOCH", "315532800")
    with InWheelCtx(source, destination) as ctx:
        ctx.zip_compression_level = level

    with zipfile.ZipFile(destination) as wheel:
        rows = {
            name: (digest, size)
            for name, digest, size in csv.reader(wheel.read(record).decode().splitlines())
        }
        assert rows[record] == ("", "")
        for name, data in files.items():
            digest = urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
            assert rows[name] == (f"sha256={digest}", str(len(data)))
            assert wheel.read(name) == data
            info = wheel.getinfo(name)
            assert info.date_time == (1980, 1, 1, 0, 0, 0)
            if level == zlib.Z_NO_COMPRESSION:
                assert info.compress_size >= len(data)
            elif data:
                assert info.compress_size < len(data)


@pytest.mark.parametrize("existing", [False, True])
def test_inwheel_failure_preserves_output(tmp_path, existing):
    wheel = HERE / "../bundled-wheels/glibc/testsimple-0.0.1-cp313-cp313-linux_x86_64.whl"
    output = tmp_path / wheel.name
    if existing:
        output.write_bytes(b"original")
    cwd = Path.cwd()
    msg = "incomplete repair"
    with pytest.raises(ValueError, match=msg), InWheelCtx(wheel, output):
        raise ValueError(msg)
    assert Path.cwd() == cwd
    if existing:
        assert output.read_bytes() == b"original"
    else:
        assert not output.exists()


def test_inwheel_no_manager(tmp_path):
    wheel_path = HERE / "../bundled-wheels/glibc/testsimple-0.0.1-cp313-cp313-linux_x86_64.whl"
    context = InWheelCtx(wheel_path, tmp_path / wheel_path.name)
    with pytest.raises(
        ValueError,
        match=re.escape("This function should be called from context manager"),
    ):
        next(context.iter_files())
    with pytest.raises(
        ValueError,
        match=re.escape("This function should be called from wheel_ctx context manager"),
    ):
        add_platforms(context, [], [])


def test_add_platforms_no_duplicate_root_is_purelib(tmp_path):
    """Regression test for #642: add_platforms should not duplicate Root-Is-Purelib."""
    wheel_name = "testpkg-0.0.1-py3-none-any.whl"
    wheel_path = tmp_path / wheel_name
    dist_info = "testpkg-0.0.1.dist-info"

    # Create a minimal wheel with Root-Is-Purelib already set to false
    with zipfile.ZipFile(wheel_path, "w") as zf:
        zf.writestr(
            f"{dist_info}/WHEEL",
            "Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: false\nTag: py3-none-any\n",
        )
        zf.writestr(
            f"{dist_info}/METADATA",
            "Metadata-Version: 2.1\nName: testpkg\nVersion: 0.0.1\n",
        )
        zf.writestr(f"{dist_info}/RECORD", "")

    out_wheel_path = tmp_path / "out" / wheel_name
    out_wheel_path.parent.mkdir()

    with InWheelCtx(wheel_path, out_wheel_path) as ctx:
        add_platforms(ctx, ["manylinux_2_35_x86_64"])

    # Find the output wheel (name will have changed)
    out_wheels = list((tmp_path / "out").glob("*.whl"))
    assert len(out_wheels) == 1

    with zipfile.ZipFile(out_wheels[0]) as zf:
        wheel_info = next(n for n in zf.namelist() if n.endswith("/WHEEL"))
        info = read_pkg_info(zf.extract(wheel_info, tmp_path / "extracted"))

    purelib_values = info.get_all("Root-Is-Purelib")
    assert purelib_values is not None
    assert len(purelib_values) == 1, (
        f"Expected exactly one Root-Is-Purelib entry, got {len(purelib_values)}"
    )


@pytest.mark.parametrize(
    ("wheel_tag_headers", "expect_warning"),
    [
        ("Tag: py2.py3-none-linux_x86_64\n", True),
        ("Tag: definitely-not-a-valid-wheel-tag\n", True),
        ("", True),
        ("Tag: py2-none-linux_x86_64\nTag: py3-none-linux_x86_64\n", False),
    ],
    ids=["compressed", "invalid", "missing", "valid"],
)
def test_add_platforms_normalizes_wheel_tags(
    tmp_path: Path,
    wheel_tag_headers: str,
    expect_warning: bool,
    caplog: pytest.LogCaptureFixture,
) -> None:
    wheel_name = "testpkg-0.0.1-py2.py3-none-linux_x86_64.whl"
    wheel_path = tmp_path / wheel_name
    dist_info = "testpkg-0.0.1.dist-info"

    with zipfile.ZipFile(wheel_path, "w") as zf:
        zf.writestr(
            f"{dist_info}/WHEEL",
            f"Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: false\n{wheel_tag_headers}",
        )
        zf.writestr(
            f"{dist_info}/METADATA",
            "Metadata-Version: 2.1\nName: testpkg\nVersion: 0.0.1\n",
        )
        zf.writestr(f"{dist_info}/RECORD", "")

    out_dir = tmp_path / "out"
    out_dir.mkdir()
    with InWheelCtx(wheel_path, out_dir / wheel_name) as ctx:
        add_platforms(ctx, [], [])

    with zipfile.ZipFile(out_dir / wheel_name) as zf:
        wheel_info = next(name for name in zf.namelist() if name.endswith("/WHEEL"))
        info = read_pkg_info(zf.extract(wheel_info, tmp_path / "extracted"))

    assert info.get_all("Tag") == [
        "py2-none-linux_x86_64",
        "py3-none-linux_x86_64",
    ]
    assert ("WHEEL Tag headers do not match wheel filename" in caplog.text) is expect_warning


def test_inwheel_no_distinfo():
    wheel_path = HERE / "../bundled-wheels/glibc/testsimple-0.0.1-cp313-cp313-linux_x86_64.whl"
    with InWheelCtx(wheel_path, None) as context:
        dist_info = list(context.path.glob("*.dist-info"))
        assert len(dist_info) == 1
        shutil.rmtree(dist_info[0])
        with pytest.raises(
            WheelToolsError,
            match=re.escape("Should be exactly one `*.dist_info` directory"),
        ):
            next(context.iter_files())
