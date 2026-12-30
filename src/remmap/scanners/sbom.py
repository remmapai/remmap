"""SBOM & License Compliance scanner (CycloneDX, SPDX, and package manifests)."""

from __future__ import annotations

import json
import re
from pathlib import Path

from remmap.models import ScanResult
from remmap.rules import make_finding
from remmap.scanners.common import (
    deduplicate_findings,
    iter_files,
    line_number_for_offset,
    line_snippet,
    rel_target,
    safe_read_text,
)

_SBOM_FILENAMES = {
    "bom.json",
    "sbom.json",
    "cyclonedx.json",
    "spdx.json",
    "sbom.cdx.json",
    "bom.cdx.json",
    "sbom.spdx.json",
}

_MANIFEST_FILENAMES = {
    "package.json",
    "pyproject.toml",
    "cargo.toml",
}

_STRONG_COPYLEFT_RE = re.compile(
    r"\b(AGPL(?:-[0-9.]+)?(?:-(?:only|or-later))?|SSPL(?:-[0-9.]+)?|BUSL(?:-[0-9.]+)?|GPL-3\.0(?:-only|-or-later)?|GPL-2\.0(?:-only|-or-later)?|Commons-Clause)\b",
    re.IGNORECASE,
)

_WEAK_COPYLEFT_RE = re.compile(
    r"\b(LGPL(?:-[0-9.]+)?(?:-(?:only|or-later))?|MPL-2\.0|EPL-[0-9.]+|CPL-[0-9.]+)\b",
    re.IGNORECASE,
)

_FLOATING_VER_RE = re.compile(r"^\s*(\*|latest|next|canary|>=\s*[0-9][0-9.]*\s*)$", re.IGNORECASE)


def is_sbom_file(path: Path, text: str | None = None) -> bool:
    """Return True if path is a CycloneDX/SPDX SBOM or a package manifest with license/deps."""
    name = path.name.lower()
    if name in _SBOM_FILENAMES or name.endswith(".cdx.json") or name.endswith(".spdx.json"):
        return True
    if name in _MANIFEST_FILENAMES:
        return True
    if path.suffix.lower() == ".json" and text:
        head = text[:2048]
        if '"bomFormat"' in head and '"CycloneDX"' in head:
            return True
        if '"spdxVersion"' in head and '"SPDX-' in head:
            return True
    return False


def _extract_cdx_licenses(comp: dict) -> list[str]:
    out: list[str] = []
    for entry in comp.get("licenses") or []:
        if not isinstance(entry, dict):
            continue
        if "expression" in entry and isinstance(entry["expression"], str):
            out.append(entry["expression"].strip())
        lic = entry.get("license")
        if isinstance(lic, dict):
            val = lic.get("id") or lic.get("name") or ""
            if isinstance(val, str) and val.strip():
                out.append(val.strip())
    return out


def _scan_cyclonedx(data: dict, target: str, result: ScanResult) -> None:
    meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    missing_meta = []
    if not data.get("specVersion"):
        missing_meta.append("specVersion")
    if not meta.get("timestamp"):
        missing_meta.append("metadata.timestamp")
    has_author = bool(meta.get("supplier") or meta.get("authors") or meta.get("tools") or meta.get("component"))
    if not has_author:
        missing_meta.append("metadata.supplier/tools")
    if missing_meta:
        result.findings.append(
            make_finding(
                "SBM001",
                target=target,
                line=1,
                evidence=f"Missing CycloneDX metadata: {', '.join(missing_meta)}",
                message=f"CycloneDX SBOM is missing required provenance metadata: {', '.join(missing_meta)}.",
            )
        )

    components = data.get("components")
    if not isinstance(components, list):
        return

    missing_id_comps: list[str] = []
    missing_hash_comps: list[str] = []
    missing_lic_comps: list[str] = []
    strong_lic_hits: list[str] = []
    weak_lic_hits: list[str] = []
    floating_hits: list[str] = []

    for idx, comp in enumerate(components):
        if not isinstance(comp, dict):
            continue
        cname = str(comp.get("name") or f"component[{idx}]")
        cver = str(comp.get("version") or "").strip()
        purl = str(comp.get("purl") or "").strip()
        # "file" components are files inside the subject, not packages: version, purl
        # and license do not apply to them (their hashes are still checked below).
        is_file_component = str(comp.get("type") or "").strip().lower() == "file"
        if not is_file_component and (not cver or not purl):
            missing_id_comps.append(cname)
        if cver and _FLOATING_VER_RE.match(cver):
            floating_hits.append(f"{cname}@{cver}")

        hashes = comp.get("hashes")
        if not isinstance(hashes, list) or len(hashes) == 0:
            missing_hash_comps.append(cname)

        lics = _extract_cdx_licenses(comp)
        if is_file_component and not lics:
            pass
        elif not lics or all(l.upper() in ("NOASSERTION", "NONE", "UNKNOWN") for l in lics):
            missing_lic_comps.append(cname)
        else:
            joined = " ".join(lics)
            m_strong = _STRONG_COPYLEFT_RE.search(joined)
            if m_strong:
                strong_lic_hits.append(f"{cname} ({m_strong.group(1)})")
            else:
                m_weak = _WEAK_COPYLEFT_RE.search(joined)
                if m_weak:
                    weak_lic_hits.append(f"{cname} ({m_weak.group(1)})")

    if missing_id_comps:
        sample = ", ".join(missing_id_comps[:5])
        result.findings.append(
            make_finding(
                "SBM002",
                target=target,
                line=1,
                evidence=f"{len(missing_id_comps)} component(s) missing version or purl: {sample}",
            )
        )
    if missing_hash_comps:
        sample = ", ".join(missing_hash_comps[:5])
        result.findings.append(
            make_finding(
                "SBM003",
                target=target,
                line=1,
                evidence=f"{len(missing_hash_comps)} component(s) missing cryptographic hashes: {sample}",
            )
        )
    if strong_lic_hits:
        sample = ", ".join(strong_lic_hits[:5])
        result.findings.append(
            make_finding(
                "SBM004",
                target=target,
                line=1,
                evidence=f"Strong copyleft/restricted license(s): {sample}",
                message=f"Strong copyleft or source-available restricted license detected in SBOM: {sample}.",
            )
        )
    if missing_lic_comps:
        sample = ", ".join(missing_lic_comps[:5])
        result.findings.append(
            make_finding(
                "SBM005",
                target=target,
                line=1,
                evidence=f"{len(missing_lic_comps)} component(s) missing/unknown license: {sample}",
            )
        )
    if weak_lic_hits:
        sample = ", ".join(weak_lic_hits[:5])
        result.findings.append(
            make_finding(
                "SBM006",
                target=target,
                line=1,
                evidence=f"Weak copyleft license(s): {sample}",
            )
        )
    if floating_hits:
        sample = ", ".join(floating_hits[:5])
        result.findings.append(
            make_finding(
                "SBM007",
                target=target,
                line=1,
                evidence=f"Unpinned/floating SBOM versions: {sample}",
            )
        )


def _scan_spdx(data: dict, target: str, result: ScanResult) -> None:
    ci = data.get("creationInfo") if isinstance(data.get("creationInfo"), dict) else {}
    missing_meta = []
    if not data.get("spdxVersion"):
        missing_meta.append("spdxVersion")
    if not ci.get("created"):
        missing_meta.append("creationInfo.created")
    if not ci.get("creators"):
        missing_meta.append("creationInfo.creators")
    if missing_meta:
        result.findings.append(
            make_finding(
                "SBM001",
                target=target,
                line=1,
                evidence=f"Missing SPDX metadata: {', '.join(missing_meta)}",
                message=f"SPDX SBOM is missing required provenance metadata: {', '.join(missing_meta)}.",
            )
        )

    packages = data.get("packages")
    if not isinstance(packages, list):
        return

    missing_id: list[str] = []
    missing_hash: list[str] = []
    missing_lic: list[str] = []
    strong_lic: list[str] = []
    weak_lic: list[str] = []

    for idx, pkg in enumerate(packages):
        if not isinstance(pkg, dict):
            continue
        pname = str(pkg.get("name") or f"package[{idx}]")
        pver = str(pkg.get("versionInfo") or "").strip()
        ext_refs = pkg.get("externalRefs") or []
        has_purl = any(
            isinstance(r, dict) and str(r.get("referenceType") or "").lower() == "purl"
            for r in ext_refs
        )
        if not pver or not has_purl:
            missing_id.append(pname)
        if not pkg.get("checksums"):
            missing_hash.append(pname)
        lic = str(pkg.get("licenseConcluded") or pkg.get("licenseDeclared") or "").strip()
        if not lic or lic.upper() in ("NOASSERTION", "NONE", "UNKNOWN"):
            missing_lic.append(pname)
        else:
            m_strong = _STRONG_COPYLEFT_RE.search(lic)
            if m_strong:
                strong_lic.append(f"{pname} ({m_strong.group(1)})")
            else:
                m_weak = _WEAK_COPYLEFT_RE.search(lic)
                if m_weak:
                    weak_lic.append(f"{pname} ({m_weak.group(1)})")

    if missing_id:
        result.findings.append(
            make_finding("SBM002", target=target, line=1, evidence=f"{len(missing_id)} SPDX package(s) missing versionInfo or purl: {', '.join(missing_id[:5])}")
        )
    if missing_hash:
        result.findings.append(
            make_finding("SBM003", target=target, line=1, evidence=f"{len(missing_hash)} SPDX package(s) missing checksums: {', '.join(missing_hash[:5])}")
        )
    if strong_lic:
        result.findings.append(
            make_finding("SBM004", target=target, line=1, evidence=f"Strong copyleft/restricted license(s): {', '.join(strong_lic[:5])}")
        )
    if missing_lic:
        result.findings.append(
            make_finding("SBM005", target=target, line=1, evidence=f"{len(missing_lic)} SPDX package(s) missing/NOASSERTION license: {', '.join(missing_lic[:5])}")
        )
    if weak_lic:
        result.findings.append(
            make_finding("SBM006", target=target, line=1, evidence=f"Weak copyleft license(s): {', '.join(weak_lic[:5])}")
        )


def _scan_manifest(path: Path, text: str, target: str, result: ScanResult) -> None:
    name = path.name.lower()
    if name == "package.json":
        try:
            data = json.loads(text)
        except Exception:
            return
        if not isinstance(data, dict):
            return
        lic = str(data.get("license") or "").strip()
        if not lic and not data.get("private"):
            from remmap.models import Severity
            t_norm = target.replace("\\", "/").lstrip("./")
            _helper_dirs = ("scripts/", "tools/", "examples/", "fixtures/", "test/", "tests/")
            root_dir = Path(result.target)
            has_root_lic = root_dir.is_dir() and any(
                (root_dir / n).is_file()
                for n in ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING", "COPYING.md")
            )
            sev_override = Severity.INFO if (has_root_lic and any(t_norm.startswith(hd) for hd in _helper_dirs)) else None
            result.findings.append(
                make_finding(
                    "SBM005",
                    target=target,
                    line=1,
                    evidence="package.json has no license field and is not marked private.",
                    severity=sev_override,
                )
            )
        elif lic:
            m_s = _STRONG_COPYLEFT_RE.search(lic)
            if m_s:
                result.findings.append(
                    make_finding("SBM004", target=target, line=1, evidence=f"package.json license: {lic}")
                )
        floating: list[str] = []
        for sec in ("dependencies", "devDependencies", "optionalDependencies"):
            deps = data.get(sec)
            if isinstance(deps, dict):
                for pkg, ver in deps.items():
                    if isinstance(ver, str) and _FLOATING_VER_RE.match(ver):
                        floating.append(f"{pkg}@{ver}")
        if floating:
            result.findings.append(
                make_finding("SBM007", target=target, line=1, evidence=f"Floating dependency version(s): {', '.join(floating[:5])}")
            )
    elif name in ("pyproject.toml", "cargo.toml"):
        m_lic = re.search(r"""(?m)^\s*license\s*=\s*(?:\{[^}]*text\s*=\s*)?["']([^"']+)["']""", text)
        if m_lic:
            lic_val = m_lic.group(1)
            line_no = line_number_for_offset(text, m_lic.start())
            if _STRONG_COPYLEFT_RE.search(lic_val):
                result.findings.append(
                    make_finding("SBM004", target=target, line=line_no, evidence=line_snippet(text, line_no))
                )
        m_star = re.search(r"""(?m)^\s*[A-Za-z0-9_.-]+\s*=\s*["']\*["']""", text)
        if m_star:
            line_no = line_number_for_offset(text, m_star.start())
            result.findings.append(
                make_finding("SBM007", target=target, line=line_no, evidence=line_snippet(text, line_no))
            )


def scan_sbom(target: str | Path) -> ScanResult:
    """Scan SBOMs (CycloneDX/SPDX) and package manifests for compliance & integrity issues."""
    root = Path(target)
    result = ScanResult(subcommand="sbom", target=str(target), scanners_run=["sbom"])
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    for path in iter_files(root):
        text = safe_read_text(path)
        if text is None or not is_sbom_file(path, text):
            continue
        result.files_scanned += 1
        rel = rel_target(path, root)
        lname = path.name.lower()

        if lname in _MANIFEST_FILENAMES:
            _scan_manifest(path, text, rel, result)
            continue

        try:
            data = json.loads(text)
        except Exception:
            continue
        if not isinstance(data, dict):
            continue

        if data.get("bomFormat") == "CycloneDX" or ("components" in data and "specVersion" in data):
            _scan_cyclonedx(data, rel, result)
        elif "spdxVersion" in data or ("packages" in data and "creationInfo" in data):
            _scan_spdx(data, rel, result)

        # Deep NTIA/CISA/CRA SBOM validator parity checks (SBOM001-SBOM024)
        try:
            from remmap.rules import RULES
            from remmap.scanners._sbom_validator.engine import validate_sbom_text

            vrep = validate_sbom_text(text, rel)
            for vf in vrep.findings:
                if vf.rule_id not in RULES:
                    continue
                result.findings.append(
                    make_finding(
                        vf.rule_id,
                        target=rel,
                        message=vf.message,
                        line=int(getattr(vf, "line", 1) or 1),
                        evidence=str(getattr(vf, "component", "") or "")[:200],
                    )
                )
        except Exception:
            pass

    result.findings = deduplicate_findings(result.findings)
    return result
