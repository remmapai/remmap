"""Deep MCP & A2A OAuth 2.1 / PKCE / JWKS / JWT authentication scanner (AUTH001-AUTH018)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from remmap.models import ScanResult
from remmap.rules import RULES, make_finding
from remmap.scanners._mcp_auth_audit.engine import audit_live_url, audit_paths
from remmap.scanners.common import (
    deduplicate_findings,
    iter_files,
    rel_target,
    safe_read_text,
    validate_public_url,
)

_AUTH_MARKERS = (
    "authorization_servers",
    "code_challenge_methods_supported",
    "token_endpoint",
    "jwks_uri",
    "keys",
    "bearer_methods_supported",
    "oauth-protected-resource",
    "oauth-authorization-server",
)


def is_mcp_auth_file(path: Path, text: str | None = None) -> bool:
    name = path.name.lower()
    if name in {
        "oauth-protected-resource.json",
        "oauth-authorization-server.json",
        "openid-configuration.json",
        "jwks.json",
    }:
        return True
    if path.suffix.lower() in {".jwt", ".jwk", ".jwks"}:
        return True
    if path.suffix.lower() != ".json":
        return False
    if text is None:
        text = safe_read_text(path)
    if not text:
        return False
    return any(m in text for m in _AUTH_MARKERS)


def _ingest_auth_report(report: dict[str, Any], result: ScanResult, root: Path | None = None) -> None:
    for item in report.get("findings", []):
        rid = str(item.get("rule_id") or "")
        if rid == "AUTH000":
            message = str(item.get("message") or "Malformed auth input")
            raw_path = str(item.get("path") or result.target)
            target = Path(raw_path).name or raw_path
            if root is not None:
                try:
                    p = Path(raw_path)
                    target = rel_target(p, root)
                except Exception:
                    pass
            suffix = Path(raw_path).suffix.lower()
            parser = {
                ".json": "JSON", ".yaml": "YAML", ".yml": "YAML", ".toml": "TOML",
                ".env": "ENV", ".jwt": "JWT", ".token": "JWT",
            }.get(suffix, "configuration")
            # The auditor skips malformed JWKS entries and continues with valid keys.
            if (
                root is not None
                and root.is_dir()
                and message.startswith("JWKS keys[")
                and message.endswith(" must be a JSON object")
            ):
                continue
            result.errors.append(f"{target}: MCP auth {parser} parser: {message}")
            continue
        if rid not in RULES:
            continue
        raw_path = str(item.get("path") or result.target)
        target = raw_path
        if root is not None:
            try:
                p = Path(raw_path)
                if p.exists():
                    target = rel_target(p, root)
            except Exception:
                pass
        result.findings.append(
            make_finding(
                rid,
                target=target,
                line=int(item.get("line") or 1),
                message=str(item.get("message") or ""),
                evidence=str(item.get("evidence") or "")[:300],
            )
        )


def scan_mcp_auth(target: str | Path, *, check_expiry: bool = False) -> ScanResult:
    """Scan MCP/A2A OAuth 2.1 metadata, JWKS, JWT, and auth configs offline."""
    root = Path(target)
    result = ScanResult(subcommand="mcp-auth", target=str(target), scanners_run=["mcp_auth"])
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    candidates: list[Path] = []
    if root.is_file():
        candidates = [root]
    else:
        for p in iter_files(root):
            txt = safe_read_text(p)
            if is_mcp_auth_file(p, txt):
                candidates.append(p)

    if not candidates:
        return result

    try:
        report = audit_paths([str(p) for p in candidates], check_expiry=check_expiry)
    except Exception as exc:
        result.errors.append(f"MCP auth audit failed: {exc}")
        return result

    result.files_scanned = len(candidates)
    _ingest_auth_report(report, result, root=root)
    result.findings = deduplicate_findings(result.findings)
    return result


def scan_mcp_auth_live(url: str, *, resolve_dns: bool = True) -> ScanResult:
    """Audit a live MCP OAuth Protected Resource / AS metadata URL with strict SSRF/Tailscale blocking."""
    result = ScanResult(subcommand="mcp-auth", target=url, scanners_run=["mcp_auth"])
    ok, reason = validate_public_url(url, resolve_dns=resolve_dns)
    if not ok:
        result.errors.append(f"Blocked unsafe target (SSRF protection): {reason}")
        return result

    try:
        report = audit_live_url(url)
    except Exception as exc:
        result.errors.append(f"Live MCP auth audit failed: {exc}")
        return result

    result.files_scanned = 1
    _ingest_auth_report(report, result)
    result.findings = deduplicate_findings(result.findings)
    return result
