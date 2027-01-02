"""High-level audit orchestration for files, text, tokens, metadata, JWKS, and optional live URLs."""

from __future__ import annotations

import os
import re
from dataclasses import replace
from typing import Any, Callable

from .auditors import (
    audit_jwks,
    audit_jwt_token,
    audit_oauth_as_metadata,
    audit_protected_resource,
    audit_server_config,
)
from .live import FetchError, TargetRejected, fetch_json
from .parsers import ParseError, detect_document_kind, parse_document, parse_json_collection
from .report import build_report
from .rules import Finding

_CONFIG_EXTS = (".json", ".yaml", ".yml", ".toml", ".env", ".jwt", ".token")


def _audit_parsed(
    fmt: str,
    doc: Any,
    path: str,
    line_map: dict[str, int],
    *,
    force_kind: str | None = None,
    check_expiry: bool = False,
) -> tuple[str, list[Finding]]:
    kind = force_kind or detect_document_kind(doc, fmt)
    if kind == "jwt":
        if not isinstance(doc, str):
            return kind, [Finding("AUTH000", "error", path, "Expected JWT string input")]
        return kind, audit_jwt_token(doc, path, check_expiry=check_expiry)
    if not isinstance(doc, dict):
        return kind, [Finding("AUTH000", "error", path, "Expected object document")]
    if kind == "jwks":
        return kind, audit_jwks(doc, path)
    if kind == "protected-resource":
        return kind, audit_protected_resource(doc, path)
    if kind == "oauth-as":
        return kind, audit_oauth_as_metadata(doc, path)
    if kind == "metadata":
        detected = detect_document_kind(doc, fmt)
        if detected == "oauth-as":
            return detected, audit_oauth_as_metadata(doc, path)
        return "protected-resource", audit_protected_resource(doc, path)
    return "server-config", audit_server_config(doc, path, line_map)


def audit_text(
    text: str,
    path: str = "<input>",
    *,
    force_kind: str | None = None,
    check_expiry: bool = False,
) -> dict[str, Any]:
    if force_kind == "jwt":
        findings = audit_jwt_token(text, path, check_expiry=check_expiry)
        files = [{"path": path, "kind": "jwt", "findings": len(findings)}]
        return build_report(files, findings, offline=True)
    try:
        fmt, doc, line_map = parse_document(text, path)
    except ParseError as exc:
        findings = [Finding("AUTH000", "error", path, str(exc))]
        files = [{"path": path, "kind": "error", "findings": 1}]
        return build_report(files, findings, offline=True)
    kind, findings = _audit_parsed(fmt, doc, path, line_map, force_kind=force_kind, check_expiry=check_expiry)
    files = [{"path": path, "kind": kind, "findings": len(findings)}]
    return build_report(files, findings, offline=True)


def _expand_paths(paths: list[str]) -> list[str]:
    expanded: list[str] = []
    for p in paths:
        if os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d not in ("__pycache__", "node_modules"))
                for name in sorted(files):
                    low = name.lower()
                    if low.endswith(_CONFIG_EXTS) or low == ".env" or low.startswith(".env."):
                        expanded.append(os.path.join(root, name))
        else:
            expanded.append(p)
    return expanded


def _locate_auth_findings(content: str, findings: list[Finding]) -> list[Finding]:
    """Attach the authentication setting's line to JSON token-validation findings."""
    if not any(
        f.rule_id == "AUTH018"
        and f.line is None
        and f.message.startswith("Auth is enabled but missing token validation configuration for:")
        for f in findings
    ):
        return findings
    pattern = re.compile(
        r'"(auth|require_auth|auth_required|authentication|enable_auth|auth_enabled|'
        r'mcp_require_auth|a2a_require_auth|auth_mode|authentication_mode|'
        r'mcp_auth_mode|a2a_auth_mode)"\s*:',
        re.IGNORECASE,
    )
    line = next((i for i, text in enumerate(content.splitlines(), 1) if pattern.search(text)), 1)
    return [
        replace(f, line=line)
        if (
            f.rule_id == "AUTH018"
            and f.line is None
            and f.message.startswith("Auth is enabled but missing token validation configuration for:")
        )
        else f
        for f in findings
    ]


def audit_paths(
    paths: list[str],
    *,
    force_kind: str | None = None,
    check_expiry: bool = False,
) -> dict[str, Any]:
    targets = _expand_paths(paths)
    file_entries: list[dict[str, Any]] = []
    all_findings: list[Finding] = []
    if not targets:
        f = Finding("AUTH000", "error", paths[0] if paths else ".", "No supported configuration or metadata files found")
        return build_report([{"path": f.path, "kind": "error", "findings": 1}], [f], offline=True)

    for p in targets:
        if not os.path.isfile(p):
            f = Finding("AUTH000", "error", p, f"File not found or unreadable: {p}")
            file_entries.append({"path": p, "kind": "error", "findings": 1})
            all_findings.append(f)
            continue
        try:
            with open(p, "r", encoding="utf-8") as fh:
                content = fh.read()
        except OSError as exc:
            f = Finding("AUTH000", "error", p, f"Could not read file: {exc}")
            file_entries.append({"path": p, "kind": "error", "findings": 1})
            all_findings.append(f)
            continue
        if force_kind == "jwt":
            findings = audit_jwt_token(content, p, check_expiry=check_expiry)
            kind = "jwt"
        else:
            try:
                if p.lower().endswith(".json"):
                    collection = parse_json_collection(content, p)
                    if isinstance(collection, list):
                        kind = "json-array"
                        findings = []
                        for entry in collection:
                            if isinstance(entry, dict):
                                entry_kind = force_kind or detect_document_kind(entry, "json")
                                # Arrays commonly contain tokens metadata, JWKs, or server configs.
                                if force_kind or any(k in entry for k in (
                                    "kty", "authorization_servers", "jwks_uri", "token_endpoint",
                                    "mcp", "mcpServers", "auth", "authentication", "bearer_methods_supported",
                                )):
                                    _, child_findings = _audit_parsed(
                                        "json", entry, p, {}, force_kind=entry_kind, check_expiry=check_expiry
                                    )
                                    findings.extend(child_findings)
                    else:
                        kind, findings = _audit_parsed(
                            "json", collection, p, {}, force_kind=force_kind, check_expiry=check_expiry
                        )
                else:
                    fmt, doc, line_map = parse_document(content, p)
                    kind, findings = _audit_parsed(fmt, doc, p, line_map, force_kind=force_kind, check_expiry=check_expiry)
                findings = _locate_auth_findings(content, findings)
            except ParseError as exc:
                kind = "error"
                findings = [Finding("AUTH000", "error", p, str(exc))]
        file_entries.append({"path": p, "kind": kind, "findings": len(findings)})
        all_findings.extend(findings)
    return build_report(file_entries, all_findings, offline=True)


def audit_live_url(
    url: str,
    *,
    force_kind: str | None = None,
    resolver: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    try:
        doc = fetch_json(url, resolver=resolver)
    except (TargetRejected, FetchError) as exc:
        f = Finding("AUTH000", "error", url, str(exc))
        return build_report([{"path": url, "kind": "error", "findings": 1}], [f], offline=False)
    kind, findings = _audit_parsed("json", doc, url, {}, force_kind=force_kind)
    return build_report([{"path": url, "kind": kind, "findings": len(findings)}], findings, offline=False)
