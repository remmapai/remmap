"""Release SBOM normalization and CycloneDX 1.7 / file-component handling."""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path

from remmap.scanners.sbom import scan_sbom

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("normalize_release_sbom", ROOT / "scripts" / "normalize_release_sbom.py")
assert _spec and _spec.loader
normalize_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(normalize_mod)


def _syft_like_bom(spec: str = "1.7") -> dict:
    """Shape produced by Syft when it scans an unpacked wheel directory."""
    return {
        "$schema": f"http://cyclonedx.org/schema/bom-{spec}.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": spec,
        "serialNumber": "urn:uuid:9f4cee5e-06e9-4bcd-be57-2b7a39c39096",
        "version": 1,
        "metadata": {
            "timestamp": "2026-12-29T22:11:14Z",
            "tools": {"components": [{"type": "application", "author": "anchore", "name": "syft", "version": "1.57.2"}]},
            "component": {"bom-ref": "8c2a0ffd6dfb7d1e", "type": "file", "name": "sbom-root/"},
        },
        "components": [
            {
                "bom-ref": "pkg:pypi/remmap@0.21.0?package-id=e4566258faf03a24",
                "type": "library",
                "author": "RemMap <contact@remmap.com>",
                "name": "remmap",
                "version": "0.21.0",
                "licenses": [{"license": {"id": "MIT"}}],
                "cpe": "cpe:2.3:a:remmap_\\<contact_project:python-remmap:0.21.0:*:*:*:*:*:*:*",
                "purl": "pkg:pypi/remmap@0.21.0",
                "properties": [
                    {"name": "syft:cpe23", "value": "cpe:2.3:a:remmap_\\<contact:remmap:0.21.0:*:*:*:*:*:*:*"},
                    {"name": "syft:cpe23", "value": "cpe:2.3:a:remmap:remmap:0.21.0:*:*:*:*:*:*:*"},
                    {"name": "syft:package:type", "value": "python"},
                ],
            },
            {
                "bom-ref": "d8670685416babc9",
                "type": "file",
                "name": "/remmap/__init__.py",
                "hashes": [{"alg": "SHA-256", "content": "f" * 64}],
            },
            {
                "bom-ref": "3a06ae2f467a79a1",
                "type": "file",
                "name": "/remmap-0.21.0.dist-info/RECORD",
                "hashes": [{"alg": "SHA-256", "content": "e" * 64}],
            },
        ],
    }


def _ids(path: Path) -> set[str]:
    return {f.rule_id for f in scan_sbom(path).findings}


def test_cyclonedx_17_is_supported(tmp_path: Path) -> None:
    bom = _syft_like_bom("1.7")
    (tmp_path / "bom.cdx.json").write_text(json.dumps(bom), encoding="utf-8")
    assert "SBOM001" not in _ids(tmp_path)
    bom["specVersion"] = "1.9"
    (tmp_path / "bom.cdx.json").write_text(json.dumps(bom), encoding="utf-8")
    assert "SBOM001" in _ids(tmp_path)


def test_file_components_do_not_need_package_identity(tmp_path: Path) -> None:
    bom = _syft_like_bom()
    (tmp_path / "bom.cdx.json").write_text(json.dumps(bom), encoding="utf-8")
    ids = _ids(tmp_path)
    assert not ids & {"SBOM009", "SBOM011", "SBOM017", "SBOM021", "SBM002", "SBM005"}
    # Real gaps in the raw Syft output are still reported.
    assert {"SBOM014", "SBOM018", "SBM003"} <= ids


def test_file_component_without_hash_is_still_reported(tmp_path: Path) -> None:
    bom = _syft_like_bom()
    del bom["components"][1]["hashes"]
    (tmp_path / "bom.cdx.json").write_text(json.dumps(bom), encoding="utf-8")
    findings = scan_sbom(tmp_path).findings
    assert any(f.rule_id == "SBOM014" and "__init__.py" in (f.evidence or "") for f in findings)


def test_library_without_version_is_still_reported(tmp_path: Path) -> None:
    bom = _syft_like_bom()
    bom["components"].append({"bom-ref": "lib-x", "type": "library", "name": "mystery"})
    (tmp_path / "bom.cdx.json").write_text(json.dumps(bom), encoding="utf-8")
    findings = scan_sbom(tmp_path).findings
    assert any(f.rule_id == "SBOM009" and "mystery" in f.message for f in findings)


def test_normalize_release_sbom_produces_clean_package_sbom(tmp_path: Path) -> None:
    wheel = tmp_path / "remmap-0.21.0-py3-none-any.whl"
    wheel.write_bytes(b"wheel-bytes")
    bom = _syft_like_bom()
    before = copy.deepcopy(bom)
    out = normalize_mod.normalize(bom, wheel)
    assert bom == before, "normalize must not mutate its input"

    primary = out["metadata"]["component"]
    assert primary["type"] == "application"
    assert primary["name"] == "remmap" and primary["version"] == "0.21.0"
    assert primary["purl"] == "pkg:pypi/remmap@0.21.0"
    assert primary["hashes"] == [{"alg": "SHA-256", "content": hashlib.sha256(b"wheel-bytes").hexdigest()}]
    assert [c["type"] for c in out["components"]] == ["library"]
    lib = out["components"][0]
    assert lib["cpe"] == "cpe:2.3:a:remmap:remmap:0.21.0:*:*:*:*:*:*:*"
    assert all("\\" not in p["value"] and "<" not in p["value"] for p in lib["properties"])
    assert any(p["name"] == "syft:package:type" for p in lib["properties"])
    refs = {d["ref"] for d in out["dependencies"]}
    assert primary["bom-ref"] in refs and lib["bom-ref"] in refs

    path = tmp_path / "release.cdx.json"
    path.write_text(json.dumps(out), encoding="utf-8")
    assert _ids(path) == set()
    assert normalize_mod.normalize(out, wheel) == out, "normalization is idempotent"


def test_publish_workflow_normalizes_and_checks_sbom() -> None:
    text = (ROOT / ".github" / "workflows" / "publish.yml").read_text(encoding="utf-8")
    gen = text.index("Generate CycloneDX SBOM")
    norm = text.index("scripts/normalize_release_sbom.py")
    upload = text.index("Upload SBOM artifact")
    assert gen < norm < upload
    assert "--fail-on medium" in text[norm:upload]
