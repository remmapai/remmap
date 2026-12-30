#!/usr/bin/env python3
"""Normalize the Syft CycloneDX SBOM attached to a RemMap release.

Syft run over an unpacked wheel describes the temporary directory it scanned:
``metadata.component`` is that directory (type ``file``), every installed file is
listed as a ``file`` component, the package component carries no hash, the CPE
vendor is derived from the author field (which holds an email address), and no
``dependencies`` graph is written.

This script rewrites that output into a package SBOM for the release:

* ``metadata.component`` becomes the released package (name, version, purl,
  license, supplier) with the SHA-256 of the built wheel;
* ``file`` components are dropped (their SHA-256 digests are recorded in the
  wheel's own RECORD file);
* malformed CPE identifiers are replaced with ``cpe:2.3:a:<name>:<name>:<version>:*...``;
* a ``dependencies`` graph links the primary component to every package component.

Usage: normalize_release_sbom.py SBOM --wheel WHEEL [--check]
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import sys
from pathlib import Path

SUPPLIER_NAME = "RemMap"
_CPE_SAFE = re.compile(r"^[A-Za-z0-9._\-]+$")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _cpe(name: str, version: str) -> str:
    safe = name if _CPE_SAFE.match(name) else re.sub(r"[^A-Za-z0-9._\-]", "_", name)
    return f"cpe:2.3:a:{safe}:{safe}:{version}:*:*:*:*:*:*:*"


def _cpe_is_clean(cpe: object) -> bool:
    if not isinstance(cpe, str):
        return False
    parts = cpe.split(":")
    return len(parts) == 13 and parts[:2] == ["cpe", "2.3"] and all(_CPE_SAFE.match(p) or p == "*" for p in parts[2:])


def _fix_cpe(comp: dict) -> None:
    name = str(comp.get("name", "")).strip()
    version = str(comp.get("version", "")).strip()
    if "cpe" in comp and not _cpe_is_clean(comp.get("cpe")) and name and version:
        comp["cpe"] = _cpe(name, version)
    props = comp.get("properties")
    if isinstance(props, list):
        kept = []
        for prop in props:
            if isinstance(prop, dict) and prop.get("name") == "syft:cpe23" and not _cpe_is_clean(prop.get("value")):
                continue
            kept.append(prop)
        comp["properties"] = kept


def _is_file(comp: object) -> bool:
    return isinstance(comp, dict) and str(comp.get("type", "")).strip().lower() == "file"


def normalize(bom: dict, wheel: Path, package_name: str = "remmap") -> dict:
    bom = copy.deepcopy(bom)
    components = [c for c in bom.get("components", []) if isinstance(c, dict)]
    packages = [c for c in components if not _is_file(c)]
    subject = next((c for c in packages if str(c.get("name", "")).lower() == package_name.lower()), None)
    if subject is None:
        raise SystemExit(f"package component {package_name!r} not found in SBOM")

    wheel_hash = {"alg": "SHA-256", "content": _sha256(wheel)}
    for comp in packages:
        _fix_cpe(comp)
    hashes = subject.get("hashes") if isinstance(subject.get("hashes"), list) else []
    if not any(isinstance(h, dict) and h.get("alg") == "SHA-256" for h in hashes):
        hashes = [*hashes, wheel_hash]
    subject["hashes"] = hashes
    subject.setdefault("supplier", {"name": SUPPLIER_NAME})

    version = str(subject.get("version", "")).strip()
    root_ref = f"pkg:pypi/{package_name}@{version}"
    primary = {
        "bom-ref": root_ref,
        "type": "application",
        "name": subject["name"],
        "version": version,
        "purl": f"pkg:pypi/{package_name}@{version}",
        "cpe": subject.get("cpe") if _cpe_is_clean(subject.get("cpe")) else _cpe(package_name, version),
        "supplier": {"name": SUPPLIER_NAME},
        "hashes": [wheel_hash],
    }
    if subject.get("licenses"):
        primary["licenses"] = copy.deepcopy(subject["licenses"])
    if subject.get("author"):
        primary["author"] = subject["author"]

    metadata = bom.setdefault("metadata", {})
    metadata["component"] = primary
    metadata.setdefault("supplier", {"name": SUPPLIER_NAME})
    bom["components"] = packages

    package_refs = [str(c.get("bom-ref", "")).strip() for c in packages if str(c.get("bom-ref", "")).strip()]
    subject_ref = str(subject.get("bom-ref", "")).strip()
    deps = [{"ref": root_ref, "dependsOn": [r for r in package_refs if r != subject_ref] + ([subject_ref] if subject_ref else [])}]
    for ref in package_refs:
        deps.append({"ref": ref, "dependsOn": []})
    bom["dependencies"] = deps
    return bom


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("sbom", type=Path)
    ap.add_argument("--wheel", type=Path, required=True, help="built wheel whose SHA-256 identifies the release")
    ap.add_argument("--package-name", default="remmap")
    ap.add_argument("--check", action="store_true", help="exit 1 if the SBOM is not already normalized")
    args = ap.parse_args(argv)

    if any(ch in str(args.wheel) for ch in "*?"):
        wheels = sorted(Path().glob(str(args.wheel)))
    else:
        wheels = [args.wheel]
    if len(wheels) != 1 or not wheels[0].is_file():
        print(f"expected exactly one wheel, found {len(wheels)} for {args.wheel}", file=sys.stderr)
        return 2
    original = json.loads(args.sbom.read_text(encoding="utf-8"))
    normalized = normalize(original, wheels[0], args.package_name)
    if args.check:
        return 0 if normalized == original else 1
    args.sbom.write_text(json.dumps(normalized, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"normalized {args.sbom}: {len(normalized['components'])} package component(s), wheel sha256 {normalized['metadata']['component']['hashes'][0]['content']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
