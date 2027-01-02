"""Tests for opt-in meta-harness deployment and custom agent checks."""

from __future__ import annotations

from pathlib import Path

import pytest

from remmap.models import Severity
from remmap.rules import RULES
from remmap.scanners.auto import scan_auto
from remmap.scanners.gateway import scan_gateway
from remmap.scanners.harness_router import scan_harness_router
from remmap.scanners.meta_harness import scan_meta_harness

NEW = {"HRS006", "HRS007", "HRS008", "HRS009"}


def write(root: Path, name: str, text: str) -> Path:
    p = root / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


def meta(root: Path, rule: str | None = None):
    findings = scan_harness_router(root, include_meta_harness=True).findings
    return [f for f in findings if f.rule_id in NEW and (rule is None or f.rule_id == rule)]


SAFE_AGENT = """# Custom agent for a meta-harness
name: reader
executor:
  type: managed
  config:
    harness: codex
    permission_mode: ask
tools:
  builtins:
    - read_file
    - search_files
os_env:
  type: container
  sandbox:
    type: linux
guardrails:
  policies:
    risky_actions:
      default_action: ask
    budget:
      max_cost_usd: 5
"""

SAFE_DEPLOY = """# Meta-harness deployment
services:
  meta-harness:
    image: example/meta-harness:1
    ports:
      - "127.0.0.1:8080:8080"
    environment:
      META_HARNESS_AUTH_ENABLED: "true"
      META_HARNESS_SESSION_SHARING: "true"
      META_HARNESS_POLICY_FILE: /etc/meta-harness/policy.yaml
      META_HARNESS_SANDBOX: container
"""


def test_new_rules_registered():
    for rule in NEW:
        assert RULES[rule].scanner == "harness_router"


def test_safe_agent_and_deployment_are_clean(tmp_path: Path):
    write(tmp_path, "agents/reader.yaml", SAFE_AGENT)
    write(tmp_path, "deploy/docker-compose.yaml", SAFE_DEPLOY)
    assert meta(tmp_path) == []


@pytest.mark.parametrize(
    "change,old,severity",
    [
        ('META_HARNESS_AUTH_ENABLED: "false"', 'META_HARNESS_AUTH_ENABLED: "true"', Severity.HIGH),
        ('META_HARNESS_AUTH_DISABLED: "true"', 'META_HARNESS_AUTH_ENABLED: "true"', Severity.HIGH),
    ],
)
def test_sharing_without_authentication(tmp_path: Path, change: str, old: str, severity: Severity):
    write(tmp_path, "docker-compose.yaml", SAFE_DEPLOY.replace(old, change))
    found = meta(tmp_path, "HRS006")
    assert len(found) == 1
    assert found[0].severity == severity
    assert found[0].target == "docker-compose.yaml"
    assert found[0].line > 1


def test_remote_codrive_published_beyond_localhost(tmp_path: Path):
    text = SAFE_DEPLOY.replace("META_HARNESS_SESSION_SHARING", "META_HARNESS_REMOTE_CODRIVE")
    write(tmp_path, "docker-compose.yaml", text.replace("127.0.0.1:8080:8080", "8080:8080"))
    found = meta(tmp_path, "HRS006")
    assert len(found) == 1
    assert found[0].severity == Severity.MEDIUM


def test_disabled_sharing_is_clean(tmp_path: Path):
    text = SAFE_DEPLOY.replace('META_HARNESS_SESSION_SHARING: "true"', 'META_HARNESS_SESSION_SHARING: "false"')
    text = text.replace('META_HARNESS_AUTH_ENABLED: "true"', 'META_HARNESS_AUTH_ENABLED: "false"')
    write(tmp_path, "docker-compose.yaml", text.replace("127.0.0.1:8080:8080", "8080:8080"))
    assert meta(tmp_path, "HRS006") == []


def test_missing_policy_and_missing_policy_file(tmp_path: Path):
    agent = SAFE_AGENT.split("guardrails:")[0]
    write(tmp_path, "missing.yaml", agent)
    assert len(meta(tmp_path, "HRS007")) == 1

    write(tmp_path, "missing.yaml", agent + "policy_file: absent-policy.yaml\n")
    assert len(meta(tmp_path, "HRS007")) == 1

    write(tmp_path, "absent-policy.yaml", "approval_mode: ask\nspend_limit: 10\nallowed_tools: [read_file]\n")
    assert meta(tmp_path, "HRS007") == []


def test_deployment_without_policy(tmp_path: Path):
    text = SAFE_DEPLOY.replace("      META_HARNESS_POLICY_FILE: /etc/meta-harness/policy.yaml\n", "")
    write(tmp_path, "docker-compose.yaml", text)
    assert len(meta(tmp_path, "HRS007")) == 1
    write(tmp_path, "policy.yaml", "approval_mode: ask\n")
    assert meta(tmp_path, "HRS007") == []


@pytest.mark.parametrize(
    "policy,reason",
    [
        ("approval_mode: never", "approval"),
        ("spend_limit: unlimited", "spending"),
        ("allowed_tools: ['*']", "all tools"),
    ],
)
def test_permissive_policy(tmp_path: Path, policy: str, reason: str):
    write(
        tmp_path,
        "meta-harness.yaml",
        "meta_harness: enabled\nauth:\n  enabled: true\npolicy:\n  " + policy + "\n",
    )
    found = meta(tmp_path, "HRS007")
    assert len(found) == 1
    assert reason in found[0].message


@pytest.mark.parametrize(
    "grant",
    [
        "tools:\n  - '*'\n",
        "allowed_tools: [read_file, Bash]\n",
        "tools:\n  shell: true\n",
        "terminals:\n  main:\n    command: /bin/bash\n",
    ],
)
def test_custom_yaml_agent_broad_tools(tmp_path: Path, grant: str):
    text = SAFE_AGENT.replace(
        "tools:\n  builtins:\n    - read_file\n    - search_files\n", grant
    )
    write(tmp_path, "agent.yaml", text)
    found = meta(tmp_path, "HRS008")
    assert len(found) == 1
    assert found[0].line > 1


def test_denied_shell_and_disabled_shell_are_clean(tmp_path: Path):
    text = SAFE_AGENT.replace(
        "tools:\n  builtins:\n    - read_file\n    - search_files\n",
        "tools:\n  allow: [read_file]\n  deny: [bash]\n  shell: false\n",
    )
    write(tmp_path, "agent.yaml", text)
    assert meta(tmp_path, "HRS008") == []


@pytest.mark.parametrize(
    "environment",
    [
        "os_env:\n  type: container\n  sandbox:\n    type: none\n",
        "sandbox: false\n",
        "sandbox: host\n",
        "run_on_host: true\n",
        "os_env:\n  type: host\n",
    ],
)
def test_disabled_or_host_sandbox(tmp_path: Path, environment: str):
    text = SAFE_AGENT.replace("os_env:\n  type: container\n  sandbox:\n    type: linux\n", environment)
    write(tmp_path, "agent.yaml", text)
    found = meta(tmp_path, "HRS009")
    assert len(found) == 1


def test_unrelated_and_test_files_are_ignored(tmp_path: Path):
    write(tmp_path, "web.yaml", "name: website\ntools: ['*']\nsandbox: false\nremote_access: true\n")
    write(tmp_path, "tests/agent.yaml", SAFE_AGENT.replace("type: linux", "type: none"))
    files, findings = scan_meta_harness(tmp_path)
    assert files == 0
    assert findings == []


def test_meta_harness_checks_require_opt_in(tmp_path: Path):
    text = SAFE_AGENT.replace("type: linux", "type: none") + ""
    write(tmp_path, "agent.yaml", text)
    assert not [f for f in scan_auto(tmp_path).findings if f.rule_id in NEW]
    assert not [f for f in scan_gateway(tmp_path).findings if f.rule_id in NEW]
    assert not [f for f in scan_harness_router(tmp_path).findings if f.rule_id in NEW]
    selected = scan_auto(tmp_path, allowed_scanners={"harness_router"})
    assert [f.rule_id for f in selected.findings if f.rule_id in NEW] == ["HRS009"]


def test_combined_gateway_and_harness_selection_runs_new_checks_once(tmp_path: Path):
    write(tmp_path, "agent.yaml", SAFE_AGENT.replace("type: linux", "type: none"))
    write(
        tmp_path,
        "router.env",
        "# harness router\nHARNESS_AUTH_DISABLED=true\n",
    )
    result = scan_auto(tmp_path, allowed_scanners={"gateway", "harness_router"})
    assert [f.rule_id for f in result.findings if f.rule_id in NEW] == ["HRS009"]


def test_saved_safe_and_unsafe_fixtures(tmp_path: Path):
    import shutil

    fixtures = Path(__file__).parent / "fixtures" / "meta-harness"
    for kind in ("safe", "unsafe"):
        shutil.copytree(fixtures / kind, tmp_path / kind)
    assert meta(tmp_path / "safe") == []
    unsafe = meta(tmp_path / "unsafe")
    assert {f.rule_id for f in unsafe} == NEW
    assert all(f.line >= 1 and f.target for f in unsafe)


def test_inherited_defaults_and_unrelated_tool_groups_are_clean(tmp_path: Path):
    text = SAFE_AGENT.replace(
        "os_env:\n  type: container\n  sandbox:\n    type: linux\n",
        "os_env:\n  type: caller_process\n",
    )
    text += "tool_groups:\n  policies: false\n"
    write(tmp_path, "deploy/agent.yaml", text)
    write(tmp_path, "deploy/docker-compose.yaml", SAFE_DEPLOY.split("      META_HARNESS_POLICY_FILE:")[0])
    write(
        tmp_path,
        "deploy/docker-compose.override.yaml",
        "services:\n  meta-harness:\n    image: example/meta-harness:1\n",
    )
    found = meta(tmp_path)
    assert [(f.rule_id, f.target) for f in found] == [("HRS007", "deploy/docker-compose.yaml")]


def test_agent_public_sharing_defers_authentication_to_server(tmp_path: Path):
    write(tmp_path, "agent.yaml", SAFE_AGENT + "agent_session_sharing: public\n")
    found = meta(tmp_path, "HRS006")
    assert len(found) == 1
    assert found[0].severity == Severity.MEDIUM

    write(tmp_path, "agent.yaml", SAFE_AGENT + "agent_session_sharing: public\nauth:\n  enabled: false\n")
    found = meta(tmp_path, "HRS006")
    assert len(found) == 1
    assert found[0].severity == Severity.HIGH


def test_generated_reports_are_not_treated_as_deployments(tmp_path: Path):
    write(tmp_path, "reports/meta-harness.json", '{"target": "meta-harness", "summary": {"pass": 1}}')
    assert meta(tmp_path) == []
