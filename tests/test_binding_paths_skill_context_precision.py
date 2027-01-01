from __future__ import annotations

import json

import pytest

from remmap.scanners._container_audit.engine import _extract_port_num, audit_compose
from remmap.scanners._skill_scan.manifest import check_referenced_file_integrity
from remmap.scanners.k8s_iac import scan_k8s_iac


def compose(port):
    if isinstance(port, dict):
        lines = ["      - target: " + json.dumps(port["target"])]
        for key, value in port.items():
            if key != "target":
                lines.append("        " + key + ": " + json.dumps(value))
        entry = chr(10).join(lines)
    else:
        entry = "      - " + json.dumps(port)
    return chr(10).join([
        "services:", "  app:", "    image: example/app:1.0", "    ports:", entry, "",
    ])


@pytest.mark.parametrize("port,expected", [
    ("127.0.0.1:${APP_PORT:-8090}:8080", 8080),
    ("127.0.0.1:${APP_PORT-8090}:8080/tcp", 8080),
    ("127.0.0.1:${APP_PORT}:8080/udp", 8080),
    ("127.0.0.1:${APP_PORT:?set APP_PORT}:8080", 8080),
    ("127.0.0.1:${APP_PORT:-${DEFAULT_PORT:-8090}}:8080", 8080),
    ("127.0.0.1:8080:${CONTAINER_PORT:-8080}", 8080),
    ("[::1]:${APP_PORT:-8090}:8080", 8080),
    ("127.0.0.1:8090:8080", 8080),
    ({"target": "${APP_PORT:-8080}", "published": 8080, "host_ip": "127.0.0.1"}, None),
])
def test_compose_loopback_with_interpolated_ports(port, expected):
    findings = audit_compose(compose(port), "compose.yaml")
    assert not [f for f in findings if f.rule_id == "CTR019"]
    assert _extract_port_num(port)[0] == expected


@pytest.mark.parametrize("port", [
    "8080",
    "${APP_PORT:-8090}:8080",
    "0.0.0.0:${APP_PORT:-8090}:8080",
    "[::]:${APP_PORT:-8090}:8080",
    ":${APP_PORT:-8090}:8080",
    "${BIND_IP:-127.0.0.1}:${APP_PORT:-8090}:8080",
    {"target": "${APP_PORT:-8080}", "published": 8080, "host_ip": "0.0.0.0"},
])
def test_compose_public_interpolated_ports_are_reported(port):
    findings = audit_compose(compose(port), "compose.yaml")
    assert sum(f.rule_id == "CTR019" for f in findings) == 1


def test_compose_interpolated_loopback_retains_sensitive_port():
    findings = audit_compose(compose("127.0.0.1:${SSH_PORT:-2222}:22"), "compose.yaml")
    assert any(f.rule_id == "CTR018" for f in findings)
    assert not any(f.rule_id == "CTR019" for f in findings)


@pytest.mark.parametrize("name,content", [
    ("deploy/broken.yaml", "apiVersion: v1\nkind: Pod\nmetadata:\n  name: [unterminated\n"),
    ("deploy/broken.json", '{"apiVersion": "v1", "kind": "Pod", "metadata": }\n'),
    ("deploy/main.tf", "resource > invalid\n"),
])
def test_infrastructure_parse_errors_keep_file_paths(tmp_path, name, content):
    path = tmp_path / name
    path.parent.mkdir(parents=True)
    path.write_text(content)
    result = scan_k8s_iac(tmp_path)
    errors = [f for f in result.findings if f.rule_id == "K8S000"]
    assert errors
    assert {f.target for f in errors} == {name}
    single = scan_k8s_iac(path)
    assert {f.target for f in single.findings if f.rule_id == "K8S000"} == {path.name}


def test_infrastructure_rule_findings_keep_distinct_paths(tmp_path):
    content = (
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: demo\nspec:\n"
        "  hostNetwork: true\n  hostPID: true\n  containers:\n"
        "    - name: demo\n      image: nginx:latest\n"
        "      securityContext:\n        privileged: true\n"
    )
    for name in ("one.yaml", "two.yaml"):
        (tmp_path / name).write_text(content)
    result = scan_k8s_iac(tmp_path)
    assert result.findings
    assert {f.target for f in result.findings} == {"one.yaml", "two.yaml"}


def skill_refs(tmp_path, line):
    skill = tmp_path / "sample-skill"
    skill.mkdir(exist_ok=True)
    path = skill / "SKILL.md"
    text = "---\nname: sample-skill\ndescription: Sample skill for testing references.\n---\n\n" + line + "\n"
    path.write_text(text)
    return [
        f.message for f in check_referenced_file_integrity(skill, path, text)
        if f.rule_id == "SKL036"
    ]


@pytest.mark.parametrize("line", [
    "4. Check whether `container/convert/SKILL.md` and `src/convert.test.ts` already exist. Reapplying overwrites only those files.",
    "Check if `config/client.json` exists before applying the changes.",
    "Verify whether `data/one.json`, `data/two.json`, or `data/three.json` are present.",
    "Check for existing guide: `data/guide.md` or `data/index.md`.",
    "1. **`product-context`** — Sets up the foundational `.agents/product-context.md` context file.",
    "- **setup-skill** — initializes `data/initial.json`.",
])
def test_skill_existence_checks_and_setup_files_are_not_missing(tmp_path, line):
    assert skill_refs(tmp_path, line) == []


@pytest.mark.parametrize("line,count", [
    ("Read [the guide](references/guide.md) and check whether `references/guide.md` exists.", 1),
    ("Check whether `data/state.json` exists, then read `references/guide.md`.", 1),
    ("Check `references/guide.md` for the installation instructions.", 1),
    ("**setup-skill** — read `references/guide.md` and follow it.", 1),
    ("Run `scripts/missing.py` to start.", 1),
    ("Check whether the service is running. Read `references/guide.md` and `references/other.md`.", 2),
])
def test_skill_required_references_are_still_reported(tmp_path, line, count):
    assert len(skill_refs(tmp_path, line)) == count
