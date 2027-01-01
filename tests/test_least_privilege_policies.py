import json
from pathlib import Path

import pytest

from remmap.cli import main
from remmap.middleware import GuardPolicy, ToolGuard
from remmap.rules import RULES
from remmap.scanners.trace import scan_trace

FIXTURE = Path(__file__).parent / "fixtures" / "least_privilege" / "agent_trace.jsonl"


def save(tmp_path, events, name="agent_trace.jsonl"):
    path = tmp_path / name
    if path.suffix == ".json":
        path.write_text(json.dumps(events), encoding="utf-8")
    else:
        path.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
    return path


def run(capsys, *args):
    code = main(["middleware", "policy", *map(str, args)])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def call(agent, tool, **extra):
    return {"type": "tool_call", "agent": agent, "tool": tool, **extra}


def findings(path):
    return [f for f in scan_trace(path).findings if f.rule_id == "TRC031"]


def test_generates_separate_deterministic_policies(capsys):
    code, out, err = run(capsys, FIXTURE)
    assert code == 0
    agents = json.loads(out)["agents"]
    assert list(agents) == ["idle", "reader", "writer"]
    assert agents["reader"]["allow_tools"] == ["read_file", "search_docs"]
    assert agents["writer"]["allow_tools"] == ["read_file", "write_file"]
    assert all(p["mode"] == "enforce" for p in agents.values())
    assert "TRC031" in err
    assert "private-example-value" not in out + err
    assert run(capsys, FIXTURE)[1] == out


def test_generated_policies_enforce_tool_access(capsys):
    code, out, _ = run(capsys, FIXTURE)
    assert code == 0
    agents = json.loads(out)["agents"]
    reader = ToolGuard(GuardPolicy.from_dict(agents["reader"]))
    assert reader.evaluate_input("read_file", {}).verdict == "allow"
    assert reader.evaluate_input("write_file", {}).verdict == "deny"
    idle = agents["idle"]
    assert idle["allow_tools"] == []
    assert idle["deny_tools"] == ["*"]
    assert (
        ToolGuard(GuardPolicy.from_dict(idle)).evaluate_input("read_file", {}).verdict
        == "deny"
    )


@pytest.mark.parametrize(
    "status",
    [
        "blocked",
        "denied",
        "rejected",
        "cancelled",
        "canceled",
        "skipped",
        "not_executed",
    ],
)
def test_unexecuted_calls_do_not_grant_access(tmp_path, capsys, status):
    path = save(tmp_path, [call("a", "read"), call("a", "delete", status=status)])
    code, out, _ = run(capsys, path, "--agent", "a")
    assert code == 0
    assert json.loads(out)["allow_tools"] == ["read"]


def test_results_and_dry_runs_are_ignored(tmp_path, capsys):
    path = save(
        tmp_path,
        [
            call("a", "read"),
            call("a", "delete", dry_run=True),
            {"type": "tool_result", "agent": "a", "tool": "delete"},
            {"role": "tool", "agent": "a", "tool": "delete"},
        ],
    )
    code, out, _ = run(capsys, path, "--agent", "a")
    assert code == 0
    assert json.loads(out)["allow_tools"] == ["read"]


def test_openai_and_nested_otlp_calls(tmp_path, capsys):
    def attr(key, value):
        return {"key": key, "value": {"stringValue": value}}

    path = save(
        tmp_path,
        {
            "resourceSpans": [
                {
                    "scopeSpans": [
                        {
                            "spans": [
                                {
                                    "traceId": "t",
                                    "spanId": "1",
                                    "name": "invoke_agent",
                                    "attributes": [attr("gen_ai.agent.name", "reader")],
                                },
                                {
                                    "traceId": "t",
                                    "spanId": "2",
                                    "parentSpanId": "1",
                                    "name": "wrapper",
                                },
                                {
                                    "traceId": "t",
                                    "spanId": "3",
                                    "parentSpanId": "2",
                                    "name": "tool",
                                    "attributes": [attr("gen_ai.tool.name", "read")],
                                },
                                {
                                    "agent": "writer",
                                    "role": "assistant",
                                    "tool_calls": [
                                        {
                                            "function": {
                                                "name": "write",
                                                "arguments": "{}",
                                            }
                                        }
                                    ],
                                },
                            ]
                        }
                    ]
                }
            ]
        },
        "recorded.json",
    )
    code, out, _ = run(capsys, path)
    assert code == 0
    agents = json.loads(out)["agents"]
    assert agents["reader"]["allow_tools"] == ["read"]
    assert agents["writer"]["allow_tools"] == ["write"]


def test_middleware_audit_logs(tmp_path, capsys):
    def record(tool, verdict="allow", phase="input", **extra):
        return {
            "schema": "remmap.middleware.audit.v1",
            "tool_name": tool,
            "phase": phase,
            "verdict": verdict,
            "metadata": {"agent": "a"},
            **extra,
        }

    save(
        tmp_path,
        [
            record("read"),
            record("read", phase="output"),
            record("delete", "deny"),
            record("shell", "warn", policy_rule="allow_tools"),
        ],
        "watch.ndjson",
    )
    code, out, _ = run(capsys, tmp_path, "--agent", "a")
    assert code == 0
    assert json.loads(out)["allow_tools"] == ["read"]


def test_thresholds_exclusions_and_case_normalization(tmp_path, capsys):
    path = save(
        tmp_path,
        [
            call("a", "Read"),
            call("a", "read"),
            call("a", "write"),
            call("a", "shell"),
            call("a", "shell"),
        ],
    )
    code, out, _ = run(
        capsys,
        path,
        "--agent",
        "a",
        "--min-calls",
        "2",
        "--exclude-tools",
        "shell*",
        "--mode",
        "audit",
    )
    assert code == 0
    data = json.loads(out)
    assert data["allow_tools"] == ["read"]
    assert data["mode"] == "audit"


def test_external_grants_only_narrow_access(tmp_path, capsys):
    grants = tmp_path / "grants.json"
    grants.write_text(
        json.dumps(
            {
                "reader": ["read*", "write_file"],
                "absent": ["read_file"],
            }
        )
    )
    code, out, err = run(capsys, FIXTURE, "--grants", grants)
    assert code == 0
    agents = json.loads(out)["agents"]
    assert agents["reader"]["allow_tools"] == ["read_file"]
    assert agents["writer"]["deny_tools"] == ["*"]
    assert agents["absent"]["deny_tools"] == ["*"]
    assert "write_file" in err


def test_empty_recorded_grants_deny_everything(tmp_path, capsys):
    path = save(
        tmp_path,
        [
            {"type": "tool_grants", "agent": "a", "tools": []},
            call("a", "read"),
        ],
    )
    code, out, _ = run(capsys, path, "--agent", "a")
    assert code == 0
    assert json.loads(out)["deny_tools"] == ["*"]


def test_toml_round_trip(tmp_path, capsys):
    outpath = tmp_path / "policy.toml"
    code, out, _ = run(
        capsys, FIXTURE, "--agent", "idle", "--format", "toml", "-o", outpath
    )
    assert code == 0 and out == ""
    policy = GuardPolicy.load(config_path=outpath)
    assert policy.mode == "enforce"
    assert policy.deny_tools == ["*"]
    assert policy.on_error == "deny"
    code, out, _ = run(capsys, FIXTURE, "--agent", "reader", "--format", "toml")
    assert code == 0
    other = tmp_path / "reader.toml"
    other.write_text(out)
    assert GuardPolicy.load(config_path=other).allow_tools == [
        "read_file",
        "search_docs",
    ]


def test_output_does_not_overwrite(tmp_path, capsys):
    path = save(tmp_path, [call("a", "read")])
    original = path.read_bytes()
    code, out, err = run(capsys, path, "-o", path)
    assert code == 2 and not out and err
    assert path.read_bytes() == original
    new = tmp_path / "new.json"
    assert run(capsys, path, "-o", new)[0] == 0
    assert json.loads(new.read_text())["agents"]["a"]["allow_tools"] == ["read"]


@pytest.mark.parametrize(
    "tool", ["*", "read*", "read?", "read[ab]", "read:value", " read", "read\n"]
)
def test_nonliteral_tool_names_fail(tmp_path, capsys, tool):
    path = save(tmp_path, [call("a", "read"), call("a", "read"), call("a", tool)])
    output = tmp_path / "policy.json"
    code, out, err = run(capsys, path, "-o", output)
    assert code == 2 and not out and err
    assert not output.exists()


@pytest.mark.parametrize(
    "content",
    [
        "",
        '{"type":"tool_call","agent":"a","tool":"read"}\nnot-json\n',
        '{"agent":"a","agent":"b","tool":"read"}\n',
        "[1,2]\n",
        '{"agent":"a","agent_name":"b","tool":"read"}\n',
        '{"type":"tool_grants","agent":"a","tools":"read"}\n',
        '{"type":"tool_call","agent":"a"}\n',
        '{"agent":"a","tool_calls":[{"function":{}}]}\n',
    ],
)
def test_invalid_input_fails_without_output(tmp_path, capsys, content):
    path = tmp_path / "trace.jsonl"
    path.write_text(content)
    output = tmp_path / "policy.json"
    code, out, err = run(capsys, path, "-o", output)
    assert code == 2 and not out and err
    assert not output.exists()


def test_unattributed_calls_require_explicit_default(tmp_path, capsys):
    path = save(
        tmp_path,
        [
            {"type": "tool_call", "tool": "read", "arguments": {"agent": "injected"}},
            call("other", "write"),
        ],
    )
    assert run(capsys, path)[0] == 2
    code, out, _ = run(capsys, path, "--default-agent", "single")
    assert code == 0
    agents = json.loads(out)["agents"]
    assert set(agents) == {"single", "other"}
    assert agents["single"]["allow_tools"] == ["read"]


@pytest.mark.parametrize(
    "args",
    [
        ["--agent", "missing"],
        ["--format", "toml"],
        ["--min-calls", "0"],
    ],
)
def test_invalid_options(capsys, args):
    assert run(capsys, FIXTURE, *args)[0] == 2


def test_directory_aggregation_and_duplicate_inputs(tmp_path, capsys):
    one = save(tmp_path, [call("a", "read")])
    save(tmp_path, [call("a", "write")], "second.ndjson")
    (tmp_path / "package.json").write_text('{"name":"example"}')
    code, out, _ = run(capsys, tmp_path, one, "--agent", "a")
    assert code == 0
    assert json.loads(out)["allow_tools"] == ["read", "write"]


def test_explicit_symlink_is_rejected(tmp_path, capsys):
    path = save(tmp_path, [call("a", "read")])
    link = tmp_path / "link.jsonl"
    try:
        link.symlink_to(path)
    except OSError:
        pytest.skip("symbolic links unavailable")
    assert run(capsys, link)[0] == 2


def test_trace_rule_is_per_agent(tmp_path):
    path = save(
        tmp_path,
        [
            {
                "type": "tool_grants",
                "agent": "reader",
                "tools": ["read*", "delete", "write"],
            },
            call("reader", "read_file", arguments={"content": "private-example-value"}),
            call("writer", "write"),
            call("reader", "delete", status="blocked"),
        ],
        "recording.jsonl",
    )
    found = findings(tmp_path)
    assert len(found) == 1
    assert found[0].metadata["unused_tools"] == ["delete", "write"]
    assert found[0].line == 1
    assert "private-example-value" not in json.dumps(found[0].to_dict())
    assert findings(path)[0].rule_id == "TRC031"
    assert RULES["TRC031"].scanner == "trace"


@pytest.mark.parametrize(
    "document",
    [
        {
            "agent": "a",
            "granted_tools": ["read", "delete"],
            "events": [{"tool": "read"}],
        },
        [
            {
                "type": "session_intent",
                "agent": "a",
                "intent": {"allowed_tools": ["read", "delete"]},
            },
            call("a", "read"),
        ],
        {
            "events": [
                {"type": "tool_grants", "agent": "a", "tools": ["read", "delete"]},
                call("a", "read"),
            ]
        },
    ],
)
def test_json_grant_declarations(tmp_path, document):
    save(tmp_path, document, "recording.json")
    found = findings(tmp_path)
    assert len(found) == 1
    assert found[0].metadata["unused_tools"] == ["delete"]


def test_no_findings_without_grants_or_when_all_tools_used(tmp_path):
    path = save(tmp_path, [call("a", "read")])
    assert findings(path) == []
    path = save(
        tmp_path,
        [
            {"type": "tool_grants", "agent": "a", "tools": ["read"]},
            call("a", "read", arguments={"granted_tools": ["delete"]}),
            {
                "type": "tool_grants",
                "role": "assistant",
                "agent": "a",
                "tools": ["delete"],
            },
            {"type": "tool_grants", "agent": "a", "tools": [1]},
        ],
    )
    assert findings(path) == []
