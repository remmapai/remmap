"""JSON-LD / Schema.org / AI-Agent Structured Metadata Auditor (SCH001 - SCH029)."""

from __future__ import annotations

from pathlib import Path

from remmap.models import Finding, ScanResult, Severity
from remmap.rules import RULES, make_finding
from remmap.scanners._schema_audit import engine as _sch_engine
from remmap.scanners.common import deduplicate_findings, iter_files, rel_target, safe_read_text


def is_schema_file(path: Path, text: str | None = None) -> bool:
    suf = path.suffix.lower()
    if suf == ".jsonld":
        return True
    if suf in (".html", ".htm") and text is not None:
        return "application/ld+json" in text.lower()
    return False


def _convert_sch_findings(target_res, target_label: str) -> list[Finding]:
    out: list[Finding] = []
    for f in target_res.findings:
        rid = getattr(f, "rule_id", "")
        if rid not in RULES:
            continue
        raw_sev = str(getattr(f, "severity", "medium")).lower()
        sev = Severity.HIGH if raw_sev == "error" else (Severity.MEDIUM if raw_sev == "warning" else Severity.INFO)
        out.append(
            make_finding(
                rid,
                target=target_label,
                line=getattr(f, "line", 1) or 1,
                message=getattr(f, "message", ""),
                severity=sev,
                evidence=str(getattr(f, "snippet", "") or getattr(f, "message", ""))[:200],
            )
        )
    return out


def scan_schema(target: str | Path) -> ScanResult:
    root = Path(target)
    result = ScanResult(subcommand="schema-audit", target=str(target))
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    if root.is_file():
        files = [root]
    else:
        files = []
        for p in iter_files(root):
            if p.suffix.lower() == ".jsonld":
                files.append(p)
            elif p.suffix.lower() in (".html", ".htm"):
                txt = safe_read_text(p)
                if txt and "application/ld+json" in txt.lower():
                    files.append(p)

    for path in files:
        if path.suffix.lower() == ".json":
            import json as _json
            from remmap.scanners.common import safe_read_text as _read
            from remmap.scanners.mcp_schema_refs import is_tools_list_json, scan_schema_refs_json
            text = _read(path) or ""
            if is_tools_list_json(text):
                result.files_scanned += 1
                result.findings.extend(scan_schema_refs_json(_json.loads(text), rel_target(path, root), text))
                continue
        try:
            tr = _sch_engine.audit_file(path)
        except Exception as exc:
            result.errors.append(f"{rel_target(path, root)}: {exc}")
            continue
        result.files_scanned += 1
        result.findings.extend(_convert_sch_findings(tr, rel_target(path, root)))

    result.findings = deduplicate_findings(result.findings)
    return result


def scan_schema_url(url: str, *, timeout: float = 10.0) -> ScanResult:
    """SSRF-safe live JSON-LD / Schema.org audit (blocks private IPs & Tailscale CGNAT)."""
    result = ScanResult(subcommand="schema-audit", target=url)
    try:
        tr = _sch_engine.audit_url(url, timeout=timeout)
    except Exception as exc:
        result.errors.append(f"Live schema audit blocked or failed: {exc}")
        return result
    if getattr(tr, "error", None):
        result.errors.append(str(tr.error))
        return result
    result.files_scanned = 1
    result.findings = deduplicate_findings(_convert_sch_findings(tr, url))
    return result
