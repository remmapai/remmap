import copy
import json

import pytest

from remmap.baseline import (
    apply_baseline_to_result,
    diff_findings,
    load_baseline_file,
    save_baseline,
)
from remmap.cli import main
from remmap.middleware.grant_extraction import extract_definition, extract_grants
from remmap.models import ScanResult, Severity
from remmap.policy import RemMapPolicy, apply_policy, finding_fingerprint
from remmap.rules import make_finding
from remmap.scanners import behavior_baseline as bb
from remmap.scanners._mcp_auth_audit.auditors import audit_server_config
from remmap.scanners.api import scan_api
from remmap.scanners.api_context import (
    SPECIFICATION_GROUP_RULES,
    expand_api_specification_findings,
    group_api_specification_findings,
)
from remmap.scanners.mcp_auth import scan_mcp_auth


def put(root, name, content):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
    return path


def specification(fields=("first", "second", "third")):
    return {
        "openapi": "3.0.3",
        "info": {"title": "Demo", "version": "1.0.0"},
        "paths": {
            "/items": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        **{name: {"type": "string"} for name in fields},
                                        "callback_url": {"type": "string", "format": "uri"},
                                    },
                                }
                            }
                        }
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }


def select(items, rule):
    return [f for f in items if f.rule_id == rule]


@pytest.mark.parametrize("rule", sorted(SPECIFICATION_GROUP_RULES))
def test_repeated_api_advisories_group_without_losing_occurrences(rule):
    findings = [
        make_finding(rule, "openapi.json", f"POST /items: field {i}", line=i + 2, evidence=f"/field/{i}")
        for i in range(3)
    ]
    original = copy.deepcopy(findings)
    grouped = group_api_specification_findings(findings)
    assert len(grouped) == 1
    assert grouped[0].severity == findings[0].severity
    assert grouped[0].metadata["occurrence_count"] == 3
    assert [m["line"] for m in grouped[0].metadata["merged_findings"]] == [2, 3, 4]
    assert expand_api_specification_findings(grouped) == original
    assert group_api_specification_findings(grouped) == grouped
    assert findings == original


@pytest.mark.parametrize("rule", ["API002", "API003", "API005", "API007", "API014"])
def test_distinct_api_security_findings_remain_separate(rule):
    findings = [
        make_finding(rule, "openapi.json", f"Issue {i}", line=i + 1)
        for i in range(2)
    ]
    assert group_api_specification_findings(findings) == findings


def test_api_groups_keep_files_severities_and_singletons_separate():
    a = make_finding("API011", "a.json", "one", line=2)
    b = make_finding("API011", "b.json", "two", line=2)
    c = make_finding("API011", "a.json", "three", line=3, severity=Severity.INFO)
    assert group_api_specification_findings([a, b, c]) == [a, b, c]


def test_scanned_api_specification_groups_fields(tmp_path):
    put(tmp_path, "openapi.json", specification())
    put(tmp_path, "other/openapi.json", specification(("only",)))
    result = scan_api(tmp_path)
    found = select(result.findings, "API016")
    assert len(found) == 2
    grouped = next(f for f in found if f.target == "openapi.json")
    assert grouped.metadata["occurrence_count"] == 4
    assert len(grouped.metadata["merged_findings"]) == 4


def test_inline_suppression_applies_to_each_api_occurrence(tmp_path):
    path = put(
        tmp_path,
        "openapi.yaml",
        "# remmap-ignore: API016\nfirst: x\n\nsecond: x\n\nthird: x\n",
    )
    findings = [
        make_finding("API016", path.name, f"field {line}", line=line, evidence=f"/{line}")
        for line in (2, 4, 6)
    ]
    result = ScanResult(subcommand="api", target=str(tmp_path), scanners_run=["api"])
    result.findings = group_api_specification_findings(findings)
    apply_policy(result, RemMapPolicy(), target_root=tmp_path)
    assert len(result.findings) == 1
    assert [m["line"] for m in result.findings[0].metadata["merged_findings"]] == [4, 6]

    legacy = finding_fingerprint(findings[1])
    result = ScanResult(subcommand="api", target=str(tmp_path), scanners_run=["api"])
    result.findings = group_api_specification_findings(findings)
    apply_policy(result, RemMapPolicy(inline_ignore=False), baseline_fps={legacy}, target_root=tmp_path)
    assert [m["line"] for m in result.findings[0].metadata["merged_findings"]] == [2, 6]


@pytest.mark.parametrize("include", [False, True])
def test_grouped_api_findings_respect_existing_baselines(tmp_path, include):
    put(tmp_path, "openapi.json", specification(("first", "second")))
    result = scan_api(tmp_path)
    baseline_path = tmp_path / "baseline.json"
    save_baseline(expand_api_specification_findings(result.findings), baseline_path, root=tmp_path)
    baseline = load_baseline_file(baseline_path)
    assert not diff_findings(scan_api(tmp_path).findings, baseline, root=tmp_path).new

    put(tmp_path, "openapi.json", specification(("first", "second", "new_field")))
    result = scan_api(tmp_path)
    returned = apply_baseline_to_result(result, baseline, root=tmp_path, include_baselined=include)
    new = select(returned.new, "API016")
    assert len(new) == 1
    assert "new_field" in new[0].message
    visible = [f for f in select(result.findings, "API016") if not f.metadata.get("baselined")]
    assert len(visible) == 1 and "new_field" in visible[0].message


@pytest.mark.parametrize(
    "name",
    ["locales/en.json", "src/i18n/messages/pt-BR.json", "translations/fr.yaml"],
)
def test_translation_catalog_does_not_enable_token_validation(name):
    doc = {
        "auth": {"description": "Sign in with your account"},
        "authentication": "Authentication",
        "auth_required": "Authentication is required",
    }
    assert not select(audit_server_config(doc, name), "AUTH018")


@pytest.mark.parametrize(
    "name,doc",
    [
        ("config/server.json", {"auth": {"type": "jwt"}}),
        ("locales/auth-config.json", {"auth": {"description": "Server"}}),
        ("locales/en.json", {"auth": True}),
        ("locales/en.json", {"auth": "true"}),
        ("locales/en.json", {"auth": {"issuer": "https://issuer.example.com"}}),
        ("locales/en.json", {"auth": {"description": "Server"}, "port": 8080}),
        ("messages/en.json", {"auth_mode": "oauth2"}),
    ],
)
def test_real_authentication_configuration_still_requires_validation(name, doc):
    found = select(audit_server_config(doc, name), "AUTH018")
    assert any("missing token validation configuration" in f.message for f in found)


def test_translation_catalog_keeps_other_authentication_findings(tmp_path):
    doc = {
        "auth": {"description": "Sign in"},
        "allow_unauthenticated": True,
        "jwks_label": "Signing keys",
        "keys_description": "keys",
    }
    found = audit_server_config(doc, "locales/en.json")
    assert select(found, "AUTH016")
    assert not select(found, "AUTH018")


@pytest.mark.parametrize("array", [False, True])
def test_authentication_finding_identifies_file_and_line(tmp_path, array):
    doc = {
        "mcp": True,
        "jwks_hint": "jwks_uri",
        "server": {
            "auth_enabled": True,
        },
    }
    path = put(tmp_path, "server.json", "")
    path.write_text(json.dumps([doc] if array else doc, indent=2))
    result = scan_mcp_auth(tmp_path)
    found = select(result.findings, "AUTH018")
    assert len(found) == 1
    assert found[0].target == "server.json"
    assert "auth_enabled" in path.read_text().splitlines()[found[0].line - 1]


@pytest.mark.parametrize(
    "name,content,expected",
    [
        (
            "agents/reviewer.md",
            "---\nname: reviewer\ntools: Read, Grep, Write\ndisallowedTools: Write\n---\nReview.\n",
            ("reviewer", ["Grep", "Read"], 0),
        ),
        (
            "skills/docs/SKILL.md",
            "---\nname: docs\nallowed-tools: Read Bash(git status *) *\n---\n",
            ("docs", ["Read"], 2),
        ),
        (
            "agents/list.md",
            "---\ntools:\n  - Read\n  - Grep\n---\n",
            ("list", ["Grep", "Read"], 0),
        ),
        (
            "agents/permissions.md",
            "---\nname: permissions\npermission:\n  Read: allow\n  Write: deny\n  Edit: ask\n---\n",
            ("permissions", ["Read"], 0),
        ),
        ("agents/data.json", {"name": "data", "tools": ["Read", "mcp__*"]}, ("data", ["Read"], 1)),
        ("agents/config.toml", 'name = "config"\ntools = ["Read"]\n', ("config", ["Read"], 0)),
        ("agents/empty.json", {"name": "empty", "tools": []}, ("empty", [], 0)),
    ],
)
def test_extract_explicit_grants(tmp_path, name, content, expected):
    assert extract_definition(put(tmp_path, name, content)) == expected


def test_grant_extraction_rejects_conflicts_and_malformed_definitions(tmp_path):
    put(tmp_path, "agents/a.json", {"name": "same", "tools": ["Read"]})
    put(tmp_path, "agents/b.json", {"name": "same", "tools": ["Write"]})
    with pytest.raises(ValueError, match="conflicting"):
        extract_grants([str(tmp_path)])
    duplicate = put(tmp_path, "bad.md", "---\nname: bad\ntools: Read\ntools: Write\n---\n")
    with pytest.raises(ValueError, match="duplicate"):
        extract_definition(duplicate)
    invalid = put(tmp_path, "invalid.json", {"name": "bad", "tools": [1]})
    with pytest.raises(ValueError):
        extract_definition(invalid)


def trace(root, name, agent, tool, session):
    return put(
        root,
        name,
        json.dumps({"type": "tool_call", "session_id": session, "agent_id": agent, "tool": tool, "arguments": {}}) + "\n",
    )


def test_extracted_grants_limit_behavior_findings_to_matching_agent(tmp_path, capsys):
    definitions = tmp_path / "project"
    put(definitions, ".agents/agents/reader.md", "---\nname: reader\ntools: [Read, Archive]\n---\n")
    put(definitions, ".agents/agents/writer.json", {"name": "writer", "tools": ["Read"]})
    grants_file = tmp_path / "grants.json"
    assert main(["middleware", "grants", str(definitions), "--output", str(grants_file)]) == 0
    assert json.loads(grants_file.read_text()) == {"reader": ["Archive", "Read"], "writer": ["Read"]}
    assert main(["middleware", "grants", str(definitions), "--output", str(grants_file)]) != 0

    reference = tmp_path / "reference"
    for agent in ("reader", "writer"):
        for i in range(2):
            trace(reference, f"{agent}-{i}.jsonl", agent, "Read", f"{agent}-{i}")
    observed = tmp_path / "observed"
    trace(observed, "reader.jsonl", "reader", "Archive", "r")
    trace(observed, "writer.jsonl", "writer", "Archive", "w")
    trace(observed, "other.jsonl", "reader", "Delete", "o")

    baseline_file = tmp_path / "behavior.json"
    assert main([
        "behavior-baseline", "learn", str(reference), "--min-sessions", "2",
        "--grants", str(grants_file), "--learn-transitions", "--output", str(baseline_file),
    ]) == 0
    result, _ = bb.analyze(observed, baseline_file)
    assert {(f.rule_id, f.target) for f in result.findings} == {
        ("BHV001", "writer.jsonl"),
        ("BHV001", "other.jsonl"),
    }

    legacy, _ = bb.learn_baseline(reference, min_sessions=2)
    legacy_file = tmp_path / "legacy.json"
    bb.save_baseline(legacy, legacy_file)
    legacy_result, _ = bb.analyze(observed, legacy_file)
    assert len(select(legacy_result.findings, "BHV001")) == 3


@pytest.mark.parametrize(
    "content",
    ['[]', '{"reader": "Read"}', '{"reader": ["*"]}', '{"reader": [1]}', '{"reader": [], "reader": []}'],
)
def test_behavior_learning_rejects_invalid_grants(tmp_path, content):
    grants = put(tmp_path, "grants.json", content)
    reference = tmp_path / "reference"
    for i in range(2):
        trace(reference, f"{i}.jsonl", "reader", "Read", str(i))
    output = tmp_path / "baseline.json"
    assert main([
        "behavior-baseline", "learn", str(reference), "--min-sessions", "2",
        "--grants", str(grants), "--output", str(output),
    ]) == 2
    assert not output.exists()


def test_extracted_grants_narrow_middleware_policy(tmp_path):
    definitions = put(tmp_path, "agents/reader.md", "---\nname: reader\ntools: Read\n---\n")
    grants = tmp_path / "grants.json"
    assert main(["middleware", "grants", str(definitions), "-o", str(grants)]) == 0
    recorded = put(
        tmp_path,
        "trace.jsonl",
        "".join(
            json.dumps({"type": "tool_call", "agent": "reader", "tool": tool}) + "\n"
            for tool in ("Read", "Write")
        ),
    )
    output = tmp_path / "policy.json"
    assert main([
        "middleware", "policy", str(recorded), "--agent", "reader",
        "--grants", str(grants), "-o", str(output),
    ]) == 0
    policy = json.loads(output.read_text())
    assert policy["allow_tools"] == ["read"]

