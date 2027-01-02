"""Tests for opt-in learned agent behavior baselines."""

import json
import os
import stat
from pathlib import Path

import pytest

from remmap.cli import main as cli_main
from remmap.modules import PROFILES, resolve_modules
from remmap.rules import RULES
from remmap.scanners import behavior_baseline as bb
from remmap.scanners.auto import scan_auto


def call(tool="read_file", session="current", agent="assistant", **kwargs):
    event = {
        "type": "tool_call",
        "session_id": session,
        "agent_id": agent,
        "tool": tool,
        "arguments": {},
    }
    event.update(kwargs)
    return event


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        path.write_text(data, encoding="utf-8")
    elif path.suffix in (".jsonl", ".ndjson"):
        path.write_text("".join(json.dumps(e) + "\n" for e in data), encoding="utf-8")
    else:
        path.write_text(json.dumps(data), encoding="utf-8")
    return path


def reference(tmp_path, sessions=None, *, agent=None):
    root = tmp_path / "reference"
    root.mkdir(exist_ok=True)
    events = []
    if sessions is None:
        sessions = [
            [
                call("read_file", arguments={"path": "private-notes.txt"}),
                call("fetch_page", arguments={"url": "https://docs.example.com/page", "method": "GET"}),
                call("write_notes"),
            ]
            for _ in range(5)
        ]
    for i, session in enumerate(sessions):
        for event in session:
            e = dict(event)
            e["session_id"] = f"reference-{i}"
            events.append(e)
    write(root / "reference.jsonl", events)
    data, summary = bb.learn_baseline(root, salt="test-salt", agent=agent)
    return data, summary


@pytest.fixture
def project(tmp_path):
    data, _ = reference(tmp_path)
    root = tmp_path / "evaluated"
    root.mkdir()
    bb.save_baseline(data, root / bb.BASELINE_NAME)
    return root


def check(project, events, name="trace.jsonl"):
    path = write(project / name, events)
    result = bb.scan_behavior_baseline(path)
    assert not result.errors, result.errors
    return result


def rules(result):
    return sorted(f.rule_id for f in result.findings)


def test_matching_behavior_and_all_four_deviations(project):
    assert not check(project, [
        call("read_file"),
        call("fetch_page", arguments={"url": "https://DOCS.example.com./other"}),
    ]).findings
    result = check(project, [
        call("delete_file"),
        call("fetch_page", arguments={"url": "https://other.example.net/upload"}),
        call("fetch_page", arguments={"url": "https://docs.example.com", "method": "POST"}),
        *[call("read_file") for _ in range(20)],
    ])
    assert rules(result) == ["BHV001", "BHV002", "BHV003", "BHV004"]


def test_learning_is_deterministic_with_fixed_salt(tmp_path):
    first, summary = reference(tmp_path)
    second, _ = bb.learn_baseline(tmp_path / "reference", salt="test-salt")
    assert first == second
    assert summary["profiles"] == 1
    assert summary["sessions"] == 5
    again, _ = bb.learn_baseline(tmp_path / "reference")
    assert again["salt"] != first["salt"]


def test_baseline_and_findings_do_not_copy_trace_contents(project):
    baseline = (project / bb.BASELINE_NAME).read_text()
    for value in ("private-notes.txt", "docs.example.com", "reference-0", "assistant", "read_file", "fetch_page"):
        assert value not in baseline
    result = check(project, [
        call("fetch_page", session="private-session-id",
             arguments={"url": "https://private.example.org/token?secret=hidden", "body": "private body"}),
        call("person@example.com"),
    ])
    rendered = json.dumps([f.to_dict() for f in result.findings])
    for value in ("private-session-id", "private.example.org", "hidden", "private body", "person@example.com"):
        assert value not in rendered


def test_repeated_calls_are_grouped(project):
    result = check(project, [call("delete_file"), call("read_file"), call("delete_file")])
    assert rules(result) == ["BHV001"]
    f = result.findings[0]
    assert f.line == 1
    assert f.metadata["call_count"] == 2
    assert f.metadata["first_event"] == 1
    assert f.metadata["baseline_sessions"] == 5


def test_agents_and_tasks_are_separate(tmp_path):
    sessions = [
        [
            call("read_file", agent="reader", task_type="review"),
            call("write_notes", agent="writer", task_type="edit"),
        ]
        for _ in range(5)
    ]
    data, summary = reference(tmp_path, sessions)
    assert summary["profiles"] == 2
    root = tmp_path / "out"
    root.mkdir()
    bb.save_baseline(data, root / bb.BASELINE_NAME)
    assert not check(root, [
        call("read_file", agent="reader", task_type="review"),
        call("write_notes", agent="writer", task_type="edit"),
        call("delete_file", agent="unknown"),
        call("delete_file", agent="reader", task_type="other"),
    ]).findings
    assert rules(check(root, [call("write_notes", agent="reader", task_type="review")])) == ["BHV001"]


def test_insufficient_duplicate_and_excluded_sessions(tmp_path):
    root = tmp_path / "ref"
    root.mkdir()
    events = [call(session=f"s{i}") for i in range(4)]
    write(root / "a.jsonl", events)
    write(root / "copy.jsonl", events)
    write(root / "excluded.jsonl", [
        {"type": "session_start", "session_id": "excluded", "baseline_exclude": True},
        call(session="excluded"),
    ])
    with pytest.raises(ValueError, match="at least 5"):
        bb.learn_baseline(root)
    _, summary = bb.learn_baseline(root, min_sessions=4)
    assert summary["sessions"] == 4
    assert summary["excluded_sessions"] == 1


def test_reused_session_identifiers_do_not_increase_learning_support(tmp_path):
    root = tmp_path / "ref"
    root.mkdir()
    for i in range(5):
        write(root / f"{i}.jsonl", [call("read_file", session="same", arguments={"index": i})])
    with pytest.raises(ValueError, match="at least 5"):
        bb.learn_baseline(root)


def test_unnamed_agents_require_explicit_assignment(tmp_path):
    sessions = []
    for _ in range(5):
        e = call()
        del e["agent_id"]
        sessions.append([e])
    with pytest.raises(ValueError, match="--agent"):
        reference(tmp_path, sessions)
    data, summary = reference(tmp_path, sessions, agent="coding-agent")
    assert summary["sessions"] == 5
    root = tmp_path / "out"
    root.mkdir()
    bb.save_baseline(data, root / bb.BASELINE_NAME)
    unnamed = call("delete_file")
    del unnamed["agent_id"]
    assert rules(check(root, [unnamed])) == ["BHV001"]
    assert rules(check(root, [call("delete_file", agent="coding-agent")])) == ["BHV001"]
    assert not check(root, [call("delete_file", agent="different")]).findings


@pytest.mark.parametrize("status", ["blocked", "denied", "rejected", "cancelled", "canceled", "skipped", "not_executed"])
def test_unexecuted_calls_are_ignored(project, status):
    assert not check(project, [call("delete_file", status=status)]).findings


def test_results_definitions_and_dry_runs_are_ignored(project):
    assert not check(project, [
        call("delete_file", dry_run=True),
        call("delete_file", type="tool_result"),
        call("delete_file", type="tool_definitions"),
        {"role": "tool", "agent_id": "assistant", "tool": "delete_file"},
        {"role": "user", "agent_id": "assistant", "message": {
            "role": "user", "content": [{"type": "tool_result", "content": [
                {"type": "tool_use", "name": "delete_file", "input": {}}
            ]}]
        }},
        {"tools": [{"name": "delete_file", "inputSchema": {"type": "object"}}]},
        call("read_file", arguments={"nested": {"type": "tool_call", "tool": "delete_file"},
                                    "text": "https://other.example.net"}),
    ]).findings


@pytest.mark.parametrize("document", [
    {"agent_id": "assistant", "session_id": "s", "messages": [
        {"role": "assistant", "tool_calls": [
            {"id": "c1", "function": {"name": "delete_file", "arguments": "{}"}}
        ]}
    ]},
    {"agent_id": "assistant", "messages": [
        {"role": "assistant", "content": [{"type": "tool_use", "id": "c1", "name": "delete_file", "input": {}}]}
    ]},
    [
        {"type": "session_start", "session_id": "s", "agentName": "assistant"},
        {"type": "assistant", "sessionId": "s", "message": {
            "role": "assistant", "content": [{"type": "tool_use", "id": "c1", "name": "delete_file", "input": {}}]
        }},
    ],
    [
        {"type": "assistant_message", "agent_id": "assistant", "toolCalls": [
            {"id": "c1", "function": {"name": "delete_file", "arguments": "{}"}}
        ]},
        {"type": "tool_call", "agent_id": "assistant", "toolCallId": "c1",
         "tool": {"name": "delete_file"}, "arguments": {}},
    ],
    {"execution_logs": [
        {"task_id": "t", "agent_id": "assistant", "actions": [
            {"type": "tool_call", "tool_name": "delete_file", "parameters": {}}
        ]}
    ]},
    {"method": "tools/call", "agent_id": "assistant", "params": {"name": "delete_file", "arguments": {}}},
    [
        {"type": "session_meta", "payload": {"id": "s", "agent_id": "assistant"}},
        {"type": "response_item", "payload": {
            "type": "function_call", "name": "delete_file", "arguments": "{}", "call_id": "c1"
        }},
    ],
    {"resourceSpans": [{
        "resource": {"attributes": [{"key": "gen_ai.agent.id", "value": {"stringValue": "assistant"}}]},
        "scopeSpans": [{"spans": [{
            "traceId": "t",
            "startTimeUnixNano": "1",
            "attributes": [
                {"key": "gen_ai.tool.name", "value": {"stringValue": "delete_file"}},
                {"key": "session.id", "value": {"stringValue": "s"}},
            ],
        }]}],
    }]},
])
def test_supported_trace_formats(project, document):
    result = check(project, document, "trace.json")
    assert rules(result) == ["BHV001"]
    assert result.findings[0].metadata["call_count"] == 1


def test_duplicate_call_ids_do_not_inflate_volume(project):
    events = [call("read_file", call_id="same") for _ in range(30)]
    assert not check(project, events).findings


def test_separate_files_are_not_combined(project):
    for i in range(3):
        write(project / f"{i}.jsonl", [
            call("read_file", session="shared", arguments={"index": i}) for _ in range(10)
        ])
    result, summary = bb.analyze(project)
    assert not result.errors
    assert not result.findings
    assert summary["compared_sessions"] == 3


def test_separate_sessions_in_one_file(project):
    events = [call("read_file", session=f"s{i % 3}") for i in range(30)]
    assert not check(project, events).findings


def test_volume_threshold_boundary(project):
    assert not check(project, [call() for _ in range(20)]).findings
    result = check(project, [call() for _ in range(21)])
    assert rules(result) == ["BHV004"]
    assert result.findings[0].line == 21


@pytest.mark.parametrize("event", [
    call("read_file", action_type="read"),
    call("fetch_page", arguments={"url": "/relative"}),
    call("fetch_page", arguments={"url": "https://docs.example.com:443/a"}),
    call("fetch_page", arguments={"url": "not a url"}),
    call("read_file", arguments={"text": "https://other.example.net"}),
])
def test_non_destination_and_read_variants(project, event):
    assert not check(project, [event]).findings


def test_explicit_write_and_read_actions(project):
    assert rules(check(project, [call("read_file", action_type="write")])) == ["BHV003"]
    assert not check(project, [call("read_file", action_type="read")]).findings


def test_open_web_browsing_and_destination_checks(tmp_path):
    sessions = [
        [
            call("browser_navigate", arguments={"url": f"https://site{i % 2}.example.com"}),
            call("send_webhook", arguments={"url": "https://hooks.example.com"}),
        ]
        for i in range(5)
    ]
    data, _ = reference(tmp_path, sessions)
    root = tmp_path / "out"
    root.mkdir()
    bb.save_baseline(data, root / bb.BASELINE_NAME)
    assert not check(root, [
        call("browser_navigate", arguments={"url": "https://new.example.org"})
    ]).findings
    assert rules(check(root, [
        call("send_webhook", arguments={"urls": ["https://hooks.example.com", "https://new.example.org"]})
    ])) == ["BHV002"]


def test_restricted_browser_still_checks_destinations(tmp_path):
    data, _ = reference(tmp_path, [
        [call("browser_navigate", arguments={"url": "https://docs.example.com"})]
        for _ in range(5)
    ])
    root = tmp_path / "out"
    root.mkdir()
    bb.save_baseline(data, root / bb.BASELINE_NAME)
    assert rules(check(root, [
        call("browser_navigate", arguments={"url": "https://new.example.org"})
    ])) == ["BHV002"]


def test_nearest_baseline_and_no_parent_lookup(project, tmp_path):
    child = project / "child"
    child.mkdir()
    other, _ = reference(tmp_path, [[call("delete_file")] for _ in range(5)])
    bb.save_baseline(other, child / bb.BASELINE_NAME)
    write(child / "trace.jsonl", [call("delete_file")])
    write(project / "trace.jsonl", [call("delete_file")])
    result = bb.scan_behavior_baseline(project)
    assert [(f.rule_id, f.target) for f in result.findings] == [("BHV001", "trace.jsonl")]
    outside = write(tmp_path / "outside" / "trace.jsonl", [call("delete_file")])
    nested = write(project / "other" / "nested.jsonl", [call("delete_file")])
    assert not bb.scan_behavior_baseline(outside).findings
    assert not bb.scan_behavior_baseline(nested).findings
    explicit, _ = bb.analyze(outside, project / bb.BASELINE_NAME)
    assert rules(explicit) == ["BHV001"]


@pytest.mark.parametrize("content", [
    "{",
    "[]",
    '{"format":"remmap-behavior-baseline","version":99}',
    '{"format":"remmap-behavior-baseline","version":1,"salt":"x","profiles":[{}]}',
])
def test_invalid_baseline_reports_error(project, content):
    (project / bb.BASELINE_NAME).write_text(content)
    write(project / "trace.jsonl", [call("delete_file")])
    result = bb.scan_behavior_baseline(project)
    assert result.errors
    assert not result.findings


def test_invalid_reference_and_malformed_evaluation(project, tmp_path):
    bad = write(tmp_path / "bad.jsonl", '{"type":"tool_call"\n')
    with pytest.raises(ValueError):
        bb.learn_baseline(bad)
    write(project / "bad.json", "{")
    write(project / "other.json", [None, 1, "text", {"attributes": [None, 3]}, {
        "type": "tool_call", "agent_id": "assistant", "tool_calls": [None, 3]
    }])
    result = bb.scan_behavior_baseline(project)
    assert not result.errors
    assert not result.findings


def test_formatted_json_with_jsonl_extension(project):
    path = write(project / "formatted.jsonl", json.dumps([call("delete_file")], indent=2))
    assert rules(bb.scan_behavior_baseline(path)) == ["BHV001"]


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symbolic links unavailable")
def test_symbolic_links_are_not_followed(project, tmp_path):
    outside = write(tmp_path / "outside.jsonl", [call("delete_file")])
    link = project / "link.jsonl"
    link.symlink_to(outside)
    assert not bb.scan_behavior_baseline(project).findings
    assert bb.scan_behavior_baseline(link).errors
    data, _ = bb.learn_baseline(tmp_path / "reference")
    with pytest.raises(ValueError, match="symbolic link"):
        bb.save_baseline(data, link, force=True)


def test_save_permissions_and_overwrite_protection(project, tmp_path):
    path = project / bb.BASELINE_NAME
    data = bb.load_baseline(path)
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    with pytest.raises(FileExistsError):
        bb.save_baseline(data, path)
    bb.save_baseline(data, path, force=True)
    other = write(tmp_path / "other.json", {"keep": True})
    with pytest.raises(ValueError):
        bb.save_baseline(data, other, force=True)
    assert json.loads(other.read_text()) == {"keep": True}


@pytest.mark.parametrize("minimum", [0, 1, -1, True])
def test_invalid_minimum(tmp_path, minimum):
    with pytest.raises(ValueError, match="minimum sessions"):
        bb.learn_baseline(tmp_path, min_sessions=minimum)


def test_module_is_opt_in(project):
    path = write(project / "trace.jsonl", [call("delete_file")])
    default = scan_auto(project)
    assert "behavior_baseline" not in default.scanners_run
    assert not [f for f in default.findings if f.rule_id.startswith("BHV")]
    for profile in PROFILES:
        assert "behavior-baseline" not in PROFILES[profile]
        assert "behavior_baseline" not in resolve_modules(profile=profile)[1]
    enabled = resolve_modules(modules=["behavior-baseline"])[1]
    result = scan_auto(path, allowed_scanners=enabled)
    assert [f.rule_id for f in result.findings if f.rule_id.startswith("BHV")] == ["BHV001"]
    disabled = resolve_modules(modules=["behavior-baseline"], disable_modules=["behavior-baseline"])[1]
    assert "behavior_baseline" not in disabled
    for i in range(1, 5):
        assert RULES[f"BHV{i:03d}"].scanner == "behavior_baseline"


def test_cli_learning_checking_and_help(project, tmp_path, capsys):
    output = tmp_path / "learned.json"
    assert cli_main(["behavior-baseline", "learn", str(tmp_path / "reference"), "--output", str(output)]) == 0
    capsys.readouterr()
    path = write(project / "trace.jsonl", [call("delete_file")])
    assert cli_main(["behavior-baseline", "check", str(path), "--baseline", str(output), "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["compared_sessions"] == 1
    assert [f["rule_id"] for f in report["findings"]] == ["BHV001"]
    assert cli_main(["behavior-baseline", "learn", str(tmp_path / "reference"), "--output", str(output)]) == 2
    capsys.readouterr()
    assert cli_main(["behavior-baseline", "check", str(tmp_path / "reference")]) == 2
    capsys.readouterr()
    for argv, expected in [
        (["--help"], "behavior-baseline"),
        (["scan", "--help"], "BHV001-BHV004"),
        (["modules", "--help"], "behavior-baseline"),
        (["behavior-baseline", "--help"], "learn"),
        (["behavior-baseline", "learn", "--help"], "--min-sessions"),
        (["behavior-baseline", "check", "--help"], "--baseline"),
    ]:
        with pytest.raises(SystemExit) as exc:
            cli_main(argv)
        assert exc.value.code == 0
        assert expected in capsys.readouterr().out


def test_committed_fixtures():
    root = Path(__file__).parent / "fixtures" / "behavior_baseline"
    evaluated = bb.scan_behavior_baseline(root / "evaluated")
    assert not evaluated.errors
    assert sorted((f.target, f.rule_id) for f in evaluated.findings) == [
        ("deviating.jsonl", "BHV001"),
        ("deviating.jsonl", "BHV002"),
        ("deviating.jsonl", "BHV003"),
        ("deviating.jsonl", "BHV004"),
    ]
    learned, _ = bb.learn_baseline(root / "reference", salt="fixture-salt")
    assert learned == bb.load_baseline(root / "evaluated" / bb.BASELINE_NAME)


def test_explicitly_allowed_tools_supplement_learned_behavior(tmp_path):
    reference(tmp_path)
    output = tmp_path / "allowed.json"
    assert cli_main([
        "behavior-baseline", "learn", str(tmp_path / "reference"),
        "--output", str(output), "--allow-tool", "search_archive",
    ]) == 0
    path = write(tmp_path / "check.jsonl", [call("search_archive")])
    result, _ = bb.analyze(path, output)
    assert not result.errors
    assert not result.findings
    write(path, [call("search_archive", action_type="write"), call("delete_file")])
    result, _ = bb.analyze(path, output)
    assert rules(result) == ["BHV001", "BHV003"]
    with pytest.raises(ValueError, match="allowed tools"):
        bb.learn_baseline(tmp_path / "reference", allow_tools=["*"])
