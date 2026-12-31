import subprocess
from pathlib import Path

import pytest

from auditwheel._vendor import whichprovides as whichprovides_module


@pytest.mark.parametrize("owned_path", ["original", "resolved"])
def test_dpkg_lookup_tries_original_path_before_resolved_path(
    tmp_path,
    monkeypatch,
    owned_path,
):
    original_path = tmp_path / "lib" / "liblzma.so.5.4.1"
    resolved_path = tmp_path / "usr" / "lib" / "x86_64-linux-gnu" / "liblzma.so.5.4.1"
    real_resolve = Path.resolve

    def resolve(path, *args, **kwargs):
        if path == original_path:
            return resolved_path
        return real_resolve(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", resolve)
    monkeypatch.setattr(
        whichprovides_module.PackageProvider,
        "which",
        classmethod(lambda *_args, **_kwargs: "/usr/bin/dpkg"),
    )
    monkeypatch.setattr(
        whichprovides_module.PackageProvider,
        "distro",
        staticmethod(lambda: "debian"),
    )
    monkeypatch.setattr(
        whichprovides_module,
        "_package_providers",
        lambda: [whichprovides_module.DpkgPackageProvider],
    )

    owner_path = original_path if owned_path == "original" else resolved_path
    queried_paths = []

    def check_output(command, **_kwargs):
        if command[1] == "-S":
            queried_paths.append(command[2])
            if command[2] == str(owner_path):
                return f"liblzma5:amd64: {owner_path}\n".encode()
            raise subprocess.CalledProcessError(1, command)
        return b"Package: liblzma5\nVersion: 5.2.5-2.1\n"

    monkeypatch.setattr(whichprovides_module.subprocess, "check_output", check_output)

    result = whichprovides_module.whichprovides(str(original_path))

    assert result == {
        str(original_path): whichprovides_module.ProvidedBy(
            package_type="deb",
            package_name="liblzma5",
            package_version="5.2.5-2.1",
            distro="debian",
        ),
    }
    expected_queries = [str(original_path)]
    if owned_path == "resolved":
        expected_queries.append(str(resolved_path))
    assert queried_paths == expected_queries
