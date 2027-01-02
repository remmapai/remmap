"""LLM gateway / AI router configuration auditor (GWY001 - GWY006).

Audits LiteLLM proxy-style and generic LLM gateway configs (YAML/JSON) for
hardcoded provider keys, disabled TLS verification, missing proxy auth,
cleartext upstreams, wildcard CORS, and prompt logging without redaction.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from remmap.models import Finding, ScanResult
from remmap.rules import make_finding
from remmap.scanners.common import (
    deduplicate_findings,
    iter_files,
    line_number_for_offset,
    line_snippet,
    rel_target,
    safe_read_text,
)

_GATEWAY_MARKERS = ("litellm_params", "litellm_settings", "router_settings", "general_settings")
_GATEWAY_NAME_RE = re.compile(r"(?:litellm|llm[-_]?gateway|ai[-_]?gateway|llm[-_]?router|portkey)", re.IGNORECASE)
_EXTS = {".yaml", ".yml", ".json"}

_ENV_REF_RE = re.compile(r"^(?:os\.environ/|\$\{?[A-Za-z_]|env:|\$\{\{|<|\$[A-Z_]+$)")
_PLACEHOLDER_RE = re.compile(
    r"^(?:your[-_]|replace|changeme|change[-_]me|example|placeholder|dummy|fake|mock|sample|test[-_]|testing|xxx+|\*+|<|none|null|~|$"
    r"|sk-(?:fake|test|example|dummy|1234|x+$)|(?:fake|dummy|test|example)[-_])",
    re.IGNORECASE,
)
_NON_CONFIG_PARTS = {"test", "tests", "testing", "fixture", "fixtures", "generated", "__tests__", "testdata"}
_SECRET_KEY_RE = re.compile(
    r"""(?ix)
    ^\s*(?:-\s+)?["']?
    (master_key|api_key|openai_api_key|anthropic_api_key|azure_api_key|gemini_api_key|aws_secret_access_key|
     litellm_master_key|database_url|slack_webhook_url|[a-z0-9_]*_api_key|[a-z0-9_]*secret[a-z0-9_]*|[a-z0-9_]*password)
    ["']?\s*[:=]\s*["']?([^"'\s,#}]+)
    """
)
_DB_CRED_RE = re.compile(r"^[a-z+]+://[^:/@\s]+:([^@\s]+)@", re.IGNORECASE)

_TLS_OFF_RE = re.compile(
    r"""(?ix)
    (?:^|[\s,{])["']?(ssl_verify|verify_ssl|ssl_verification|tls_verify)["']?\s*[:=]\s*["']?(false|0|no|off)\b
    | NODE_TLS_REJECT_UNAUTHORIZED["']?\s*[:=]\s*["']?0
    """
)
_MASTER_KEY_RE = re.compile(r"""(?m)^\s*["']?(master_key|litellm_master_key)["']?\s*[:=]\s*["']?([^"'\s,#}]*)""")
_CUSTOM_AUTH_RE = re.compile(r"(?:custom_auth|custom_auth_settings|enable_jwt_auth|jwt_auth|auth_required)\s*[:=]\s*(?!false|null|none)\S", re.IGNORECASE)
_HTTP_UPSTREAM_RE = re.compile(r"""(?i)["']?(api_base|base_url|endpoint|upstream_url)["']?\s*[:=]\s*["']?(http://[^\s"'#]+)""")
_LOCAL_HTTP_RE = re.compile(
    r"(?i)^http://(?:localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0|host\.docker\.internal|ollama|vllm|localai"
    r"|[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"  # single-label compose/service DNS names
    r"|[^/\s]+\.(?:internal|local|localhost|svc|cluster\.local)"
    r")(?::\d+)?(?:/|$)"
)
_CORS_RE = re.compile(
    r"""(?ix)
    (?:cors_allow_origins|allow_origins|allowed_origins|cors_origins)["']?\s*[:=]\s*
    (?:\[\s*["']\*["']\s*\]|["']\*["'])
    """
)
_LOG_PROMPTS_RE = re.compile(
    r"""(?ix)
    (?:log_prompts|store_prompts|log_raw_request_response|log_request_response|capture_content|record_content)
    ["']?\s*[:=]\s*["']?(?:true|1|yes|on)\b
    """
)
_REDACT_RE = re.compile(
    r"""(?ix)
    (?:redact|mask|scrub|pii_redaction|redact_messages|turn_off_message_logging|no_content|hide_inputs|hide_outputs)
    [a-z_]*["']?\s*[:=]\s*["']?(?:true|1|yes|on)\b
    """
)


def is_gateway_file(path: Path, text: str | None = None) -> bool:
    if path.suffix.lower() not in _EXTS:
        return False
    if text is None:
        text = safe_read_text(path)
    if not text:
        return False
    markers = sum(1 for m in _GATEWAY_MARKERS if m in text)
    if "model_list" in text and markers >= 1:
        return True
    if _GATEWAY_NAME_RE.search(path.name) and (markers >= 1 or "providers" in text or "virtual_key" in text):
        return True
    return False


_DEMO_TOKEN_RE = re.compile(r"(?i)(?:fake|dummy|placeholder|example|sample|changeme|mock)")
_SHORT_SK_RE = re.compile(r"^sk-[A-Za-z0-9_-]{1,8}$")
_DEMO_DB_PASSWORDS = {"password", "pass", "secret", "postgres", "admin", "changeme"}


def _is_placeholder(value: str) -> bool:
    v = value.strip()
    if _ENV_REF_RE.match(v) or _PLACEHOLDER_RE.match(v):
        return True
    if _DEMO_TOKEN_RE.search(v) or _SHORT_SK_RE.match(v):
        return True
    return False


def audit_gateway_text(text: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = text.splitlines()

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("#") or stripped.startswith("//"):
            continue
        m = _SECRET_KEY_RE.match(line)
        if m:
            key, value = m.group(1), m.group(2)
            cred = value
            db = _DB_CRED_RE.match(value)
            if key.lower() == "database_url":
                if not db:
                    cred = ""
                else:
                    cred = db.group(1)
                    if cred.lower() in _DEMO_DB_PASSWORDS:
                        cred = ""
            if cred and not _is_placeholder(cred) and len(cred) >= 6:
                findings.append(
                    make_finding("GWY001", rel, f"LLM gateway config hardcodes a credential in '{key}'.", line=idx, evidence=f"{key}=***")
                )
        t = _TLS_OFF_RE.search(line)
        if t:
            findings.append(
                make_finding("GWY002", rel, "LLM gateway disables TLS certificate verification for upstream providers.", line=idx, evidence=stripped)
            )
        h = _HTTP_UPSTREAM_RE.search(line)
        if h and not _LOCAL_HTTP_RE.match(h.group(2)):
            findings.append(
                make_finding("GWY004", rel, f"LLM gateway upstream '{h.group(1)}' uses cleartext HTTP to a non-local host.", line=idx, evidence=h.group(2))
            )
        c = _CORS_RE.search(line)
        if c:
            findings.append(
                make_finding("GWY005", rel, "LLM gateway allows cross-origin requests from any origin ('*').", line=idx, evidence=stripped)
            )

    # GWY003: proxy without authentication
    is_proxy = "general_settings" in text or "litellm_settings" in text or "router_settings" in text
    if is_proxy:
        mk = _MASTER_KEY_RE.search(text)
        # LiteLLM reads LITELLM_MASTER_KEY from the environment, so an absent key is not evidence of missing auth.
        # Only flag an explicitly empty or null master_key.
        explicit_empty = bool(mk and (not mk.group(2) or mk.group(2).lower() in ("null", "none", "~", '""', "''")))
        if explicit_empty and not _CUSTOM_AUTH_RE.search(text):
            ln = line_number_for_offset(text, text.find("general_settings")) if "general_settings" in text else 1
            findings.append(
                make_finding("GWY003", rel, "LLM gateway proxy config sets master_key to an empty or null value and configures no custom authentication.", line=ln, evidence="master_key missing")
            )

    # GWY006: prompt logging enabled without redaction
    lm = _LOG_PROMPTS_RE.search(text)
    if lm and not _REDACT_RE.search(text):
        ln = line_number_for_offset(text, lm.start())
        findings.append(
            make_finding("GWY006", rel, "LLM gateway logs raw prompts/responses without a redaction or masking setting.", line=ln, evidence=line_snippet(text, ln))
        )
    return findings


def scan_gateway(target: str | Path) -> ScanResult:
    """Audit LLM gateway / router configuration files."""
    result = ScanResult(subcommand="gateway", target=str(target), scanners_run=["gateway"])
    root = Path(target)
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result
    from remmap.scanners.gateway_router_env import (
        audit_router_env_text,
        deployment_exposure,
        is_router_env_file,
    )

    router_files: list[tuple[Path, str]] = []
    deploy_texts: list[str] = []
    for path in iter_files(root):
        name_l = path.name.lower()
        deploy_like = (
            name_l == ".env" or name_l.startswith(".env.") or ".env." in name_l or name_l.endswith(".env")
            or (name_l.startswith(("docker-compose", "compose")) and path.suffix.lower() in {".yml", ".yaml"})
        )
        if path.suffix.lower() not in _EXTS and not deploy_like:
            continue
        text = safe_read_text(path)
        if not text:
            continue
        parts_l = {part.lower() for part in path.parts}
        skipped = root.is_dir() and (parts_l & _NON_CONFIG_PARTS or (".github" in parts_l and "workflows" in parts_l))
        if deploy_like and not skipped and (root.is_file() or is_router_env_file(path, text) or name_l.startswith(("docker-compose", "compose"))):
            deploy_texts.append(text)
        if deploy_like and path.suffix.lower() not in _EXTS | {".yml", ".yaml"} or (deploy_like and not is_gateway_file(path, text)):
            if not skipped and (root.is_file() or is_router_env_file(path, text)):
                router_files.append((path, text))
            if path.suffix.lower() not in _EXTS:
                continue
            if not is_gateway_file(path, text) and root.is_dir():
                continue
        elif root.is_dir() and not is_gateway_file(path, text):
            continue
        if skipped:
            continue
        if root.is_file() and path.suffix.lower() == ".json":
            try:
                json.loads(text)
            except json.JSONDecodeError:
                pass
        result.files_scanned += 1
        result.findings.extend(audit_gateway_text(text, rel_target(path, root)))
    exposure = deployment_exposure(deploy_texts) if router_files else None
    for path, text in router_files:
        result.files_scanned += 1
        result.findings.extend(audit_router_env_text(text, rel_target(path, root), exposure=exposure))
    from remmap.scanners.harness_router import append_harness_router_findings
    append_harness_router_findings(result, root)
    from remmap.scanners.agent_runtime_checks import append_agent_runtime_checks
    append_agent_runtime_checks(result, root, "gateway")
    from remmap.scanners.oauth2_proxy import append_oauth2_proxy_findings
    append_oauth2_proxy_findings(result, root)
    result.findings = deduplicate_findings(result.findings)
    return result
