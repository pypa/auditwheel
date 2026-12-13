from __future__ import annotations

import json
import sys
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

import pytest

from auditwheel._vendor.whichprovides import ProvidedBy
from auditwheel.architecture import Architecture
from auditwheel.libc import Libc
from auditwheel.main import main
from auditwheel.sboms import create_sbom_for_wheel
from auditwheel.wheeltools import InWheelCtx

BUNDLED_WHEELS = Path(__file__).parent / ".." / "bundled-wheels"


@pytest.mark.parametrize("sbom_format", ["absent", "current", "legacy"])
@pytest.mark.parametrize("update_tags", [False, True])
def test_repair_preserves_sbom_provenance(sbom_format, update_tags, tmp_path, monkeypatch):
    monkeypatch.setattr(Architecture, "detect", lambda: Architecture.x86_64)
    monkeypatch.setattr(Libc, "detect", lambda: Libc.GLIBC)
    source = BUNDLED_WHEELS / "glibc/testsimple-0.0.1-cp313-cp313-linux_x86_64.whl"
    wheel = tmp_path / source.name
    dist_info = "testsimple-0.0.1.dist-info"
    sbom_path = f"{dist_info}/sboms/auditwheel.cdx.json"

    # Seed provenance from a previous repair. Re-repair cannot rediscover it
    # from the current host's package manager because no libraries are grafted.
    with patch("auditwheel.sboms.whichprovides") as whichprovides:
        whichprovides.return_value = {
            "/original-build/libexample.so": ProvidedBy(
                package_type="deb",
                package_name="libexample",
                package_version="1.2.3",
                distro="debian",
            ),
        }
        sbom = create_sbom_for_wheel(wheel.name, [Path("/original-build/libexample.so")])
    assert sbom is not None
    old_ref = sbom["metadata"]["component"]["bom-ref"]
    provider = sbom["components"][0]
    provider["hashes"] = [{"alg": "SHA-256", "content": "a" * 64}]
    provider["licenses"] = [{"license": {"id": "MIT"}}]
    provider["properties"] = [{"name": "build-origin", "value": "original-builder"}]
    if sbom_format == "legacy":
        sbom["components"].insert(0, deepcopy(sbom["metadata"]["component"]))

    with InWheelCtx(source, wheel) as ctx:
        (ctx.path / sbom_path).parent.mkdir()
        if sbom_format != "absent":
            (ctx.path / sbom_path).write_text(json.dumps(sbom))

    out_dir = tmp_path / "output"
    args = [
        "auditwheel",
        "repair",
        "--plat",
        "manylinux_2_34_x86_64",
        "--only-plat",
        "-w",
        str(out_dir),
        str(wheel),
    ]
    if not update_tags:
        args.append("--no-update-tags")
    monkeypatch.setattr(sys, "argv", args)
    with patch("auditwheel.sboms.whichprovides") as whichprovides:
        assert main() == 0
        whichprovides.assert_not_called()

    [output] = out_dir.glob("*.whl")
    assert (output.name != wheel.name) is update_tags
    with ZipFile(output) as after:
        if sbom_format == "absent":
            assert sbom_path not in after.namelist()
            return

        updated = json.loads(after.read(sbom_path))
        new_ref = f"pkg:pypi/testsimple@0.0.1?file_name={output.name}"
        assert updated["metadata"]["component"]["purl"] == new_ref
        assert updated["metadata"]["component"]["bom-ref"] == new_ref
        assert updated["dependencies"][0] == {
            "ref": new_ref,
            "dependsOn": [provider["bom-ref"]],
        }
        if sbom_format == "legacy":
            assert updated["components"][0] == updated["metadata"]["component"]

        # Apart from the subject identity, the entire document is preserved,
        # including library hashes, licenses, properties and dependency edges.
        restored = json.loads(json.dumps(updated).replace(new_ref, old_ref))
        assert restored == sbom
