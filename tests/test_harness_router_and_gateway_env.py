"""Tests for harness router checks, env-based gateway detection, AUTH018 precision, and API bound grouping."""

from __future__ import annotations

import json
from pathlib import Path

from remmap.modules import MODULES, PROFILES
from remmap.rules import RULES
from remmap.scanners._mcp_auth_audit.auditors import audit_server_config
from remmap.scanners.api import scan_api
from remmap.scanners.auto import scan_auto
from remmap.scanners.gateway import scan_gateway
from remmap.scanners.harness_router import scan_harness_router
from remmap.scanners.mcp_auth import scan_mcp_auth


def _write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _ids(findings) -> set[str]:
    return {f.rule_id for f in findings}


def test_rules_registered():
    for rid in ("HRS001", "HRS002", "HRS003", "HRS004", "HRS005", "GWY009"):
        assert rid in RULES
    assert "harness-router" in MODULES
    assert "harness-router" not in PROFILES["full"]


def test_harness_router_detects_each_risk(tmp_path: Path):
    _write(tmp_path, "docker-compose.yml", """# Agent harness router for coding agents
services:
  router:
    image: example/harness-router:1
    ports:
      - "3000:3000"
    environment:
      HARNESS_AUTH_DISABLED: "true"
      HARNESS_ALLOW_PATH_TRAVERSAL: "true"
      HARNESS_SESSION_ISOLATION: "false"
      HARNESS_FORWARD_CLIENT_API_KEYS: "true"
""")
    result = scan_harness_router(tmp_path)
    assert {"HRS001", "HRS002", "HRS003", "HRS004", "HRS005"} <= _ids(result.findings)
    assert all(f.line and f.line >= 1 for f in result.findings)
    assert all(f.target == "docker-compose.yml" for f in result.findings)


def test_harness_router_safe_deployment_is_clean(tmp_path: Path):
    _write(tmp_path, "docker-compose.yml", """# Agent harness router
services:
  router:
    image: example/harness-router:1
    ports:
      - "127.0.0.1:3000:3000"
    env_file:
      - .env
""")
    _write(tmp_path, ".env", "HARNESS_ROUTER=1\nHARNESS_AUTH_TOKEN=${ROUTER_TOKEN}\nHARNESS_SESSION_ISOLATION=true\n")
    result = scan_harness_router(tmp_path)
    assert result.findings == []


def test_harness_openapi_without_security(tmp_path: Path):
    _write(tmp_path, "harness.openapi.yaml", """openapi: 3.1.0
info:
  title: Unified harness protocol
  version: 1.0.0
paths:
  /v1/harnesses:
    get:
      responses:
        '200':
          description: ok
  /v1/sessions/{session_id}/files/{path}:
    put:
      responses:
        '200':
          description: ok
""")
    ids = _ids(scan_harness_router(tmp_path).findings)
    assert "HRS001" in ids


def test_harness_openapi_with_security_is_clean(tmp_path: Path):
    _write(tmp_path, "harness.openapi.yaml", """openapi: 3.1.0
info:
  title: Unified harness protocol
  version: 1.0.0
security:
  - bearerAuth: []
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
paths:
  /v1/harnesses:
    get:
      responses:
        '200':
          description: ok
  /v1/sessions/{session_id}:
    delete:
      responses:
        '200':
          description: ok
""")
    assert scan_harness_router(tmp_path).findings == []


def test_unrelated_harness_word_is_not_a_router(tmp_path: Path):
    _write(tmp_path, ".env.example", "# Enable the test harness hooks for Codex fixtures\nREQUIRE_API_KEY=false\n")
    _write(tmp_path, "locales/en.json", json.dumps({"harness": "codex test harness"}))
    assert scan_harness_router(tmp_path).files_scanned == 0


def test_gateway_recognizes_env_configured_router(tmp_path: Path):
    _write(tmp_path, ".env", """# Multi-provider LLM gateway, OpenAI-compatible endpoint
API_KEY_SECRET=
REQUIRE_API_KEY=false
CORS_ALLOW_ALL=true
ALLOW_API_KEY_REVEAL=true
""")
    _write(tmp_path, "docker-compose.yml", """services:
  gateway:
    image: example/llm-router:1
    ports:
      - "${APP_BIND_HOST:-0.0.0.0}:8080:8080"
""")
    result = scan_gateway(tmp_path)
    ids = _ids(result.findings)
    assert {"GWY003", "GWY005", "GWY009"} <= ids
    assert result.files_scanned >= 1
    full = scan_auto(tmp_path)
    assert {"GWY003", "GWY005", "GWY009"} <= _ids(full.findings)


def test_gateway_env_loopback_default_not_flagged_for_auth(tmp_path: Path):
    _write(tmp_path, ".env", "API_KEY_SECRET=\nREQUIRE_API_KEY=false\nAPP_BIND_HOST=127.0.0.1\nPROVIDER_LIMITS=1\n")
    _write(tmp_path, "docker-compose.yml", """services:
  gateway:
    ports:
      - "${APP_BIND_HOST:-127.0.0.1}:8080:8080"
""")
    ids = _ids(scan_gateway(tmp_path).findings)
    assert "GWY003" not in ids


def test_gateway_env_requiring_key_is_clean(tmp_path: Path):
    _write(tmp_path, ".env", "API_KEY_SECRET=\nREQUIRE_API_KEY=true\nCORS_ALLOW_ALL=false\nALLOW_API_KEY_REVEAL=false\n")
    assert scan_gateway(tmp_path).findings == []


def test_auth018_ignores_translation_groups_and_reports_line(tmp_path: Path):
    locale = {"keys": {"title": "Keys"}, "commands": {"agent": {"auth": {"description": "Authorize"}}}}
    _write(tmp_path, "locales/en.json", json.dumps(locale, indent=2))
    assert [f for f in scan_mcp_auth(tmp_path).findings if f.rule_id == "AUTH018"] == []

    assert [f for f in audit_server_config({"auth": {"enabled": True}}, "config.json") if f.rule_id == "AUTH018"]

    _write(tmp_path, "config.json", '{\n  "jwks_uri": "https://example.com/jwks",\n  "server": {\n    "auth": {\n      "enabled": true\n    }\n  }\n}\n')
    found = [f for f in scan_mcp_auth(tmp_path).findings if f.rule_id == "AUTH018" and "missing token validation" in f.message]
    assert len(found) == 1
    assert found[0].target == "config.json"
    assert found[0].line == 4


def _spec(fields: list[str]) -> str:
    props = "\n".join(f"                {name}:\n                  type: string" for name in fields)
    return f"""openapi: 3.0.3
info:
  title: Example
  version: 1.0.0
paths:
  /v1/items:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
{props}
      responses:
        '200':
          description: ok
"""


def test_api_groups_repeated_maxlength_findings(tmp_path: Path):
    _write(tmp_path, "openapi.yaml", _spec(["alpha", "beta", "gamma", "delta"]))
    found = [f for f in scan_api(tmp_path).findings if f.rule_id == "API016"]
    assert len(found) == 1
    meta = found[0].metadata or {}
    assert meta.get("occurrence_count") == 4
    assert {name for name in ("alpha", "beta", "gamma", "delta") if any(name in o["message"] for o in meta["merged_findings"])} == {"alpha", "beta", "gamma", "delta"}
    assert "missing 'maxLength'" in found[0].message


def test_api_single_maxlength_finding_is_unchanged(tmp_path: Path):
    _write(tmp_path, "openapi.yaml", _spec(["alpha"]))
    found = [f for f in scan_api(tmp_path).findings if f.rule_id == "API016"]
    assert len(found) == 1
    assert found[0].message == "POST /v1/items: string input 'alpha' is missing 'maxLength'"
