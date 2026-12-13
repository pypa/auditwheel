from __future__ import annotations

import hashlib
import typing
from importlib import metadata
from typing import TYPE_CHECKING
from urllib.parse import parse_qsl, quote, urlencode

from auditwheel._vendor.whichprovides import whichprovides
from auditwheel.wheeltools import WHEEL_INFO_RE

if TYPE_CHECKING:
    from pathlib import Path


def create_sbom_for_wheel(
    wheel_fname: str,
    sbom_filepaths: list[Path],
) -> dict[str, typing.Any] | None:
    # If there aren't any files then we bail.
    if not sbom_filepaths:
        return None

    # Pull the top-level package name and version
    # from the wheel filename. This segment doesn't
    # change even after "repairing", so we don't have
    # to worry about it changing.
    match = WHEEL_INFO_RE(wheel_fname)
    if not match:
        msg = f"Failed to parse wheel file name: {wheel_fname}"
        raise ValueError(msg)
    wheel_name = match.group("name")
    wheel_version = match.group("ver")
    wheel_purl = (
        f"pkg:pypi/{quote(wheel_name, safe='')}@{quote(wheel_version, safe='')}"
        f"?file_name={quote(wheel_fname, safe='')}"
    )

    # Lookup which packages provided libraries.
    # If there aren't any then we don't generate an SBOM.
    sbom_packages = whichprovides([str(f) for f in sbom_filepaths])
    if not sbom_packages:
        return None

    sbom_components: list[dict[str, typing.Any]] = []
    sbom_dependencies = [{"ref": wheel_purl, "dependsOn": []}]
    sbom_data = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "version": 1,
        "metadata": {
            "component": {
                "type": "library",
                "bom-ref": wheel_purl,
                "name": wheel_name,
                "version": wheel_version,
                "purl": wheel_purl,
            },
            "tools": [
                {"name": "auditwheel", "version": metadata.version("auditwheel")},
            ],
        },
        # These are mutated below through the variables.
        "components": sbom_components,
        "dependencies": sbom_dependencies,
    }

    for filepath, provided_by in sorted(sbom_packages.items(), key=lambda kv: (kv[1].purl, kv[0])):
        bom_ref = (
            provided_by.purl + f"#{hashlib.sha256(filepath.encode(errors='ignore')).hexdigest()}"
        )
        sbom_components.append(
            {
                "type": "library",
                "bom-ref": bom_ref,
                "name": provided_by.package_name,
                "version": provided_by.package_version,
                "purl": provided_by.purl,
            },
        )
        sbom_dependencies[0]["dependsOn"].append(bom_ref)  # type: ignore[attr-defined]
        sbom_dependencies.append({"ref": bom_ref})

    return sbom_data


def update_sbom_for_wheel(sbom: dict[str, typing.Any], wheel_fname: str) -> None:
    """Retag an auditwheel SBOM without changing its library provenance."""
    component = sbom["metadata"]["component"]
    old_ref = component["bom-ref"]
    purl, _, query = component["purl"].partition("?")
    qualifiers = dict(parse_qsl(query))
    qualifiers["file_name"] = wheel_fname
    new_ref = f"{purl}?{urlencode(qualifiers, quote_via=quote)}"

    # Older auditwheel versions also put the wheel in the component list.
    for entry in [component, *sbom.get("components", [])]:
        if entry.get("bom-ref") == old_ref:
            entry.update({"bom-ref": new_ref, "purl": new_ref})
    for dependency in sbom.get("dependencies", []):
        if dependency["ref"] == old_ref:
            dependency["ref"] = new_ref
        if "dependsOn" in dependency:
            dependency["dependsOn"] = [
                new_ref if ref == old_ref else ref for ref in dependency["dependsOn"]
            ]
