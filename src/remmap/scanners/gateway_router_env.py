"""Environment and Compose detection for multi-provider LLM gateways (GWY003, GWY005, GWY009).

Many self-hosted LLM gateways and routers are configured through dotenv files
and Docker Compose rather than a LiteLLM-style YAML file. This module
recognizes those deployments when a file combines a gateway client
authentication switch (for example REQUIRE_API_KEY) with gateway markers such
as provider keys, OpenAI-compatible endpoints, or model routing. It reports:

- GWY003 the gateway does not require an API key and is published beyond loopback
- GWY005 wildcard cross-origin access is enabled
- GWY009 stored provider API keys can be revealed in plaintext
"""

from __future__ import annotations

import re
from pathlib import Path

from remmap.models import Finding
from remmap.rules import make_finding

_AUTH_SWITCH_RE = re.compile(
    r"(?im)^\s*(?:export\s+)?[A-Z0-9_]*(?:REQUIRE_API_KEY|REQUIRE_AUTH|AUTH_REQUIRED|API_KEY_REQUIRED)\s*="
)
_GATEWAY_MARKER_RE = re.compile(
    r"(?i)(openai[_-]?compatible|llm[_-]?(?:gateway|router|proxy)|ai[_-]?gateway|api_key_secret|"
    r"provider[_-]?(?:keys?|limits|routing)|model[_-]?rout(?:er|ing)|fallback[_-]?(?:chain|models?)|"
    r"/v1/chat/completions|upstream[_-]?provider)"
)
_AUTH_OFF_RE = re.compile(
    r"(?im)^\s*(?:export\s+)?([A-Z0-9_]*(?:REQUIRE_API_KEY|REQUIRE_AUTH|AUTH_REQUIRED|API_KEY_REQUIRED))\s*=\s*['\"]?(false|0|no|off)['\"]?\s*(?:#.*)?$"
)
_CORS_ALL_RE = re.compile(
    r"(?im)^\s*(?:export\s+)?([A-Z0-9_]*CORS_(?:ALLOW_ALL|ALLOW_ORIGINS?|ORIGINS?))\s*[:=]\s*['\"]?(\*|true|1|yes)['\"]?\s*(?:#.*)?$"
)
_REVEAL_RE = re.compile(
    r"(?im)^\s*(?:export\s+)?([A-Z0-9_]*ALLOW_(?:API_KEY|KEY|SECRET)S?_REVEAL|[A-Z0-9_]*REVEAL_(?:API_KEYS?|SECRETS?))\s*[:=]\s*['\"]?(true|1|yes|on)['\"]?\s*(?:#.*)?$"
)
_BIND_RE = re.compile(
    r"(?im)^\s*(?:export\s+)?(?:-\s+)?[A-Z0-9_]*(?:BIND_HOST|BIND_ADDRESS|LISTEN_HOST|APP_HOST|API_HOST|HOST)\s*[:=]\s*['\"]?(0\.0\.0\.0|::)['\"]?\s*(?:#.*)?$"
)
_PORT_LINE_RE = re.compile(r"^\s*-\s*['\"]?([^'\"\s]+)['\"]?\s*$")


def is_router_env_file(path: Path, text: str | None) -> bool:
    if not text:
        return False
    name = path.name.lower()
    env_like = name == ".env" or name.startswith(".env.") or name.endswith(".env") or ".env." in name
    compose_like = name.startswith(("docker-compose", "compose")) and path.suffix.lower() in {".yml", ".yaml"}
    if not (env_like or compose_like):
        return False
    return bool(_AUTH_SWITCH_RE.search(text) and _GATEWAY_MARKER_RE.search(text))


def _public_mapping(value: str) -> bool:
    v = value.split("/")[0]
    m = re.match(r"^\$\{[A-Z0-9_]+:-([^}]*)\}:.+$", v)
    if m:
        return m.group(1).strip() in ("0.0.0.0", "::", "")
    if "$" in v:
        return False
    parts = v.split(":")
    if len(parts) >= 3:
        return parts[0] in ("0.0.0.0", "::")
    return len(parts) in (1, 2) and all(re.fullmatch(r"\d+(-\d+)?", p) for p in parts)


def _compose_public_port(text: str) -> tuple[int, str] | None:
    in_ports = False
    ports_indent = 0
    for idx, raw in enumerate(text.splitlines(), start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip())
        if s.startswith("ports:"):
            in_ports = True
            ports_indent = indent
            continue
        if in_ports:
            m = _PORT_LINE_RE.match(raw)
            if m and indent > ports_indent:
                if _public_mapping(m.group(1)):
                    return idx, s
                continue
            if indent <= ports_indent:
                in_ports = False
    return None


def _active_match(pattern: re.Pattern[str], text: str) -> tuple[int, re.Match[str]] | None:
    for idx, line in enumerate(text.splitlines(), start=1):
        if line.strip().startswith("#"):
            continue
        m = pattern.search(line)
        if m:
            return idx, m
    return None


def deployment_exposure(texts: list[str]) -> str | None:
    """Return a description of a non-loopback bind found in any deployment file."""
    for text in texts:
        b = _active_match(_BIND_RE, text)
        if b:
            return b[1].group(0).strip()
        port = _compose_public_port(text)
        if port:
            return port[1]
    return None


def audit_router_env_text(text: str, rel: str, *, exposure: str | None = None) -> list[Finding]:
    findings: list[Finding] = []
    lines = text.splitlines()

    cors = _active_match(_CORS_ALL_RE, text)
    if cors:
        findings.append(make_finding(
            "GWY005", rel, "LLM gateway allows cross-origin requests from any origin.",
            line=cors[0], evidence=lines[cors[0] - 1].strip()[:200],
        ))
    reveal = _active_match(_REVEAL_RE, text)
    if reveal:
        findings.append(make_finding(
            "GWY009", rel, "LLM gateway allows stored provider API keys to be revealed in plaintext.",
            line=reveal[0], evidence=lines[reveal[0] - 1].strip()[:200],
        ))

    off = _active_match(_AUTH_OFF_RE, text)
    if off:
        spot = deployment_exposure([text]) or exposure
        if spot:
            findings.append(make_finding(
                "GWY003", rel,
                f"LLM gateway sets {off[1].group(1)} to {off[1].group(2)} and is published on a non-loopback bind ({spot[:80]}).",
                line=off[0], evidence=lines[off[0] - 1].strip()[:200],
            ))
    return findings
