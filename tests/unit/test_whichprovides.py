import pytest

from auditwheel._vendor import whichprovides


@pytest.mark.parametrize(
    ("who_owns", "expected_purl"),
    [
        ("bash-5.2.26-r0", "pkg:apk/alpine/bash@5.2.26-r0"),
        ("krb5-libs-1.21.3-r0", "pkg:apk/alpine/krb5-libs@1.21.3-r0"),
        ("keyutils-libs-1.6.3-r4", "pkg:apk/alpine/keyutils-libs@1.6.3-r4"),
        ("py3-setuptools-80.9.0-r0", "pkg:apk/alpine/py3-setuptools@80.9.0-r0"),
        ("libstdc++-14.2.0-r6", "pkg:apk/alpine/libstdc%2B%2B@14.2.0-r6"),
    ],
)
def test_apk_hyphenated_package_names(monkeypatch, who_owns, expected_purl):
    provider = whichprovides.ApkPackageProvider
    monkeypatch.setattr(provider, "which", classmethod(lambda _cls, _bin: "/sbin/apk"))
    monkeypatch.setattr(provider, "distro", staticmethod(lambda: "alpine"))

    def check_output(argv, **_kwargs):
        assert argv == ["/sbin/apk", "info", "--who-owns", "/usr/lib/libfoo.so"]
        return f"/usr/lib/libfoo.so is owned by {who_owns}\n".encode()

    monkeypatch.setattr(whichprovides.subprocess, "check_output", check_output)

    provided_by = provider.whichprovides1("/usr/lib/libfoo.so")
    assert provided_by is not None
    assert provided_by.purl == expected_purl
