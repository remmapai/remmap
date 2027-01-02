"""Tests for opt-in offline coding-agent context delivery analysis."""

import json
from pathlib import Path

import pytest

from remmap.cli import main as cli_main
from remmap.modules import PROFILES, resolve_modules
from remmap.rules import RULES
from remmap.scanners.auto import scan_auto
from remmap.scanners.context_delivery import analyze, scan_context_delivery

FIXTURES = Path(__file__).parent / "fixtures" / "context_delivery"


def body(count=240, prefix="entry"):
    return "".join(
        f"{prefix}_{i:04d} = calculate_value({i}, option='standard configuration for this item')\n"
        for i in range(count)
    )


LARGE = body()
SMALL = body(40, "small")
CHANGED = LARGE.replace("entry_0100 = calculate_value(100", "entry_0100 = calculate_value(999")


def read(content=LARGE, path="src/app.py", **kw):
    return {"type": "read", "path": path, "mode": "full", "content": content, **kw}


def save(tmp_path, data, name="trace.json"):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    if name.endswith((".jsonl", ".ndjson")):
        path.write_text("".join(json.dumps(row) + "\n" for row in data))
    else:
        path.write_text(json.dumps(data))
    return path


def run(tmp_path, events, **kw):
    return analyze(save(tmp_path, {"context_delivery": {"events": events, **kw}}))[0]


def ids(result):
    assert not result.errors
    return [f.rule_id for f in result.findings]


def test_fixtures_cover_all_rules():
    assert sorted(ids(scan_context_delivery(FIXTURES / "unsafe" / "session.json"))) == [
        "CTD001", "CTD002", "CTD003", "CTD004",
    ]
    assert ids(scan_context_delivery(FIXTURES / "safe" / "session.json")) == []
    for i in range(1, 5):
        rule = RULES[f"CTD00{i}"]
        assert rule.scanner == "context_delivery"
        assert rule.severity.value == "low"


def test_module_is_opt_in(tmp_path):
    path = save(tmp_path, {"context_delivery": {"events": [read(SMALL), read(SMALL)]}})
    assert not [f for f in scan_auto(path).findings if f.rule_id.startswith("CTD")]
    for profile in PROFILES:
        assert "context-delivery" not in PROFILES[profile]
    enabled = resolve_modules(modules=["context-delivery"])[1]
    assert [f.rule_id for f in scan_auto(path, allowed_scanners=enabled).findings if f.rule_id.startswith("CTD")] == ["CTD002"]
    disabled = resolve_modules(modules=["context-delivery"], disable_modules=["context-delivery"])[1]
    assert "context_delivery" not in disabled
    assert "context_delivery" not in resolve_modules()[1]


def test_changed_file_reports_diff_savings(tmp_path):
    result = run(tmp_path, [read(), {"type": "edit", "path": "src/app.py"}, read(CHANGED)])
    assert ids(result) == ["CTD001"]
    finding = result.findings[0]
    assert 0 < finding.metadata["estimated_saved_chars"] < len(CHANGED)
    assert "calculate_value" not in json.dumps(finding.to_dict())


def test_external_change_detected_from_content(tmp_path):
    assert ids(run(tmp_path, [read(), read(CHANGED)])) == ["CTD001"]


@pytest.mark.parametrize("boundary", [
    {"type": "reset"},
    {"type": "context_reset"},
    {"type": "compaction"},
    {"type": "invalidate", "path": "src/app.py"},
    {"type": "invalidate"},
    {"type": "delete", "path": "src/app.py"},
    {"type": "write", "path": "src/app.py"},
])
def test_context_boundaries_reset_state(tmp_path, boundary):
    assert ids(run(tmp_path, [read(SMALL), boundary, read(SMALL)])) == []


def test_sessions_agents_and_paths_are_separate(tmp_path):
    events = [
        read(SMALL, session_id="one", agent_id="a"),
        read(SMALL, session_id="two", agent_id="a"),
        read(SMALL, session_id="one", agent_id="b"),
        read(SMALL, path="src/other.py", session_id="one", agent_id="a"),
    ]
    assert ids(run(tmp_path, events)) == []
    assert ids(run(tmp_path, [read(SMALL, path="./src/app.py"), read(SMALL)])) == ["CTD002"]


@pytest.mark.parametrize("extra", [
    {"error": "read failed"},
    {"success": False},
    {"status": "failed"},
    {"truncated": True},
    {"delivered": False},
])
def test_failed_or_undelivered_reads_are_ignored(tmp_path, extra):
    assert ids(run(tmp_path, [read(SMALL), read(SMALL, **extra)])) == []
    assert ids(run(tmp_path, [read(SMALL, **extra), read(SMALL)])) == []


def test_partial_small_large_changes_and_required_full_context(tmp_path):
    assert ids(run(tmp_path, [
        read(LARGE, mode="range"),
        read(LARGE, mode="range"),
        {"type": "read", "path": "src/app.py", "content": LARGE, "offset": 10, "limit": 20},
        read("tiny = 1\n", path="tiny.py"),
        read("tiny = 1\n", path="tiny.py"),
        read(LARGE),
        read(body(prefix="different")),
    ])) == []
    assert ids(run(tmp_path, [read(SMALL), read(SMALL, requires_full_context=True)])) == []
    assert ids(run(tmp_path, [read(SMALL), read(SMALL)], requires_full_context=True)) == []
    assert ids(run(tmp_path, [read(LARGE), read(LARGE, mode="diff"), read(CHANGED)])) == []


def test_unknown_content_does_not_create_repeat_findings(tmp_path):
    assert ids(run(tmp_path, [
        read(SMALL), read(None), read(SMALL),
        read(SMALL, path="redacted.py"),
        read("[REDACTED]", path="redacted.py"),
        read(SMALL, path="redacted.py"),
    ])) == []


def test_repeated_deliveries_are_aggregated(tmp_path):
    result, summary = analyze(save(tmp_path, {"context_delivery": {"events": [read(SMALL)] * 4}}))
    assert ids(result) == ["CTD002"]
    assert result.findings[0].metadata["deliveries"] == 3
    assert summary["estimated_saved_chars"] == 3 * (len(SMALL) - 80)


def test_localized_edits_and_explicit_selection(tmp_path):
    line = LARGE.splitlines()[50]
    edit = {"type": "edit", "path": "src/app.py", "old_text": line, "new_text": "changed"}
    assert ids(run(tmp_path, [read(), edit])) == ["CTD003"]
    assert ids(run(tmp_path, [read(selection={"start_line": 10, "end_line": 20})])) == ["CTD003"]
    assert ids(run(tmp_path, [read()])) == []
    assert ids(run(tmp_path, [read(SMALL), dict(edit, old_text=SMALL.splitlines()[5])])) == []
    assert ids(run(tmp_path, [read(selection={"start_line": 1, "end_line": 220})])) == []
    assert ids(run(tmp_path, [read(selection={"start_line": 0, "end_line": 20})])) == []


@pytest.mark.parametrize("tail", [
    [{"type": "edit", "path": "src/app.py", "old_text": LARGE[:12000], "new_text": "changed"}],
    [{"type": "edit", "path": "src/app.py", "old_text": "calculate_value", "new_text": "changed"}],
    [{"type": "edit", "path": "src/app.py", "old_text": LARGE.splitlines()[5], "replace_all": True}],
    [{"type": "edit", "path": "src/app.py", "old_text": LARGE.splitlines()[5]}, {"type": "write", "path": "src/app.py"}],
    [{"type": "reset"}, {"type": "edit", "path": "src/app.py", "old_text": LARGE.splitlines()[5]}],
])
def test_broad_ambiguous_or_interrupted_edits_are_not_localized(tmp_path, tail):
    assert ids(run(tmp_path, [read(), *tail])) == []


def claude_call(i, name, args, **kw):
    return {"type": "assistant", "sessionId": "session-a", "message": {
        "role": "assistant", "content": [{"type": "tool_use", "id": str(i), "name": name, "input": args}],
    }, **kw}


def claude_result(i, content, **kw):
    return {"type": "user", "sessionId": "session-a", "message": {
        "role": "user", "content": [{"type": "tool_result", "tool_use_id": str(i), "content": content, **kw}],
    }}


def numbered(text):
    return "".join(f"{i:6d}→{line}" for i, line in enumerate(text.splitlines(keepends=True), 1))


def test_claude_code_transcript(tmp_path):
    rows = [
        claude_call(1, "Read", {"file_path": "src/app.py"}),
        claude_result(1, numbered(LARGE)),
        claude_call(2, "Edit", {"file_path": "src/app.py", "old_string": LARGE.splitlines()[10] + "\n" + LARGE.splitlines()[11], "new_string": "new"}),
        claude_result(2, "updated"),
        claude_call(3, "Read", {"file_path": "src/app.py"}),
        claude_result(3, [{"type": "text", "text": numbered(CHANGED)}]),
        claude_call(4, "Read", {"file_path": "src/app.py"}),
        claude_result(4, numbered(CHANGED), is_error=True),
        claude_call(5, "Read", {"file_path": "src/app.py", "offset": 1, "limit": 240}),
        claude_result(5, numbered(CHANGED)),
        {"type": "system", "subtype": "compact_boundary", "sessionId": "session-a"},
        claude_call(6, "Read", {"file_path": "src/app.py"}),
        claude_result(6, numbered(CHANGED)),
    ]
    result = scan_context_delivery(save(tmp_path, rows, "session.jsonl"))
    assert ids(result) == ["CTD003", "CTD001"]
    assert [f.line for f in result.findings] == [2, 6]


def test_parallel_calls_are_not_reported_as_redundant(tmp_path):
    rows = [
        claude_call(1, "Read", {"file_path": "a.py"}),
        claude_call(2, "Read", {"file_path": "a.py"}),
        claude_result(1, SMALL),
        claude_result(2, SMALL),
    ]
    assert ids(scan_context_delivery(save(tmp_path, rows, "parallel.ndjson"))) == []


def test_subagents_are_separate(tmp_path):
    sub1 = claude_call(2, "Read", {"file_path": "a.py"}, isSidechain=True)
    sub2 = dict(claude_result(2, SMALL), isSidechain=True)
    rows = [claude_call(1, "Read", {"file_path": "a.py"}), claude_result(1, SMALL), sub1, sub2]
    assert ids(scan_context_delivery(save(tmp_path, rows, "sub.jsonl"))) == []


def test_user_request_for_whole_file(tmp_path):
    rows = [
        claude_call(1, "Read", {"file_path": "a.py"}), claude_result(1, SMALL),
        {"type": "user", "sessionId": "session-a", "message": {"role": "user", "content": "Please review the entire file again."}},
        claude_call(2, "Read", {"file_path": "a.py"}), claude_result(2, SMALL),
        {"type": "user", "sessionId": "session-a", "message": {"role": "user", "content": "Now check the helper."}},
        claude_call(3, "Read", {"file_path": "a.py"}), claude_result(3, SMALL),
    ]
    result = scan_context_delivery(save(tmp_path, rows, "user.jsonl"))
    assert ids(result) == ["CTD002"]
    assert result.findings[0].line == 8


def codex_pair(i, name, args, output):
    return [
        {"type": "response_item", "payload": {"type": "function_call", "call_id": str(i), "name": name, "arguments": json.dumps(args)}},
        {"type": "response_item", "payload": {"type": "function_call_output", "call_id": str(i), "output": json.dumps({"output": output, "metadata": {"exit_code": 0}})}},
    ]


def test_codex_transcript_and_patch(tmp_path):
    old = LARGE.splitlines()[100]
    new = CHANGED.splitlines()[100]
    patch = f"*** Begin Patch\n*** Update File: src/app.py\n@@\n-{old}\n+{new}\n*** End Patch\n"
    rows = [
        {"type": "session_meta", "payload": {"id": "codex-session"}},
        *codex_pair(1, "shell", {"command": ["bash", "-lc", "cat src/app.py"]}, LARGE),
        {"type": "response_item", "payload": {"type": "custom_tool_call", "call_id": "patch", "name": "apply_patch", "input": patch}},
        {"type": "response_item", "payload": {"type": "custom_tool_call_output", "call_id": "patch", "output": "Done"}},
        *codex_pair(2, "exec_command", {"cmd": "cat -- src/app.py"}, CHANGED),
        {"type": "compacted", "payload": {}},
        *codex_pair(3, "exec_command", {"cmd": "cat src/app.py"}, CHANGED),
    ]
    assert ids(scan_context_delivery(save(tmp_path, rows, "codex.jsonl"))) == ["CTD003", "CTD001"]


@pytest.mark.parametrize("command", [
    "cat a.py b.py",
    "cat a.py | head -n 5",
    "cat *.py",
    "cat a.py > b.py",
    "head -n 20 a.py",
    "cat -n a.py",
])
def test_shell_commands_other_than_single_file_reads_are_ignored(tmp_path, command):
    rows = [
        *codex_pair(1, "shell", {"command": command}, SMALL),
        *codex_pair(2, "shell", {"command": command}, SMALL),
    ]
    assert ids(scan_context_delivery(save(tmp_path, rows, "shell.jsonl"))) == []


def chat_pair(i, name, args, content):
    return [
        {"role": "assistant", "tool_calls": [{"id": str(i), "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}]},
        {"role": "tool", "tool_call_id": str(i), "content": content},
    ]


def test_chat_messages_and_mcp_read_tools(tmp_path):
    messages = [
        *chat_pair(1, "mcp__filesystem__read_text_file", {"path": "a.py"}, SMALL),
        *chat_pair(2, "mcp__filesystem__read_text_file", {"path": "a.py", "head": 40}, SMALL),
        *chat_pair(3, "read_file", {"path": "a.py"}, SMALL),
    ]
    assert ids(scan_context_delivery(save(tmp_path, {"conversation_id": "c1", "messages": messages}))) == ["CTD002"]


def test_truncated_native_output_is_ignored(tmp_path):
    rows = [
        claude_call(1, "Read", {"file_path": "a.py"}), claude_result(1, SMALL),
        claude_call(2, "Read", {"file_path": "a.py"}), claude_result(2, SMALL + "[truncated]"),
        claude_call(3, "Read", {"file_path": "a.py"}), claude_result(3, [{"type": "image", "source": {}}]),
    ]
    assert ids(scan_context_delivery(save(tmp_path, rows, "truncated.jsonl"))) == []


@pytest.mark.parametrize("config, expected", [
    ({"after_edit": "full"}, ["CTD004"]),
    ({"repeat_reads": "full"}, ["CTD004"]),
    ({"default_read": "full"}, ["CTD004"]),
    ({"default_read": "full", "max_file_chars": 0}, ["CTD004"]),
    ({"default_read": "full", "max_file_chars": True}, ["CTD004"]),
    ({"default_read": "full", "max_file_chars": 8000}, []),
    ({"after_edit": "diff", "repeat_reads": "reuse", "default_read": "range"}, []),
    ({"after_edit": "full", "requires_full_context": True}, []),
    ({}, []),
])
def test_configuration(tmp_path, config, expected):
    path = save(tmp_path, {"context_delivery": {"config": config}})
    assert ids(scan_context_delivery(path)) == expected


def test_normalized_jsonl(tmp_path):
    rows = [{"format": "remmap-context-delivery", "session_id": "s", **read(SMALL)} for _ in range(2)]
    result = scan_context_delivery(save(tmp_path, rows, "normalized.jsonl"))
    assert ids(result) == ["CTD002"]
    assert result.findings[0].line == 2


def test_discovery_and_invalid_inputs(tmp_path):
    data = {"context_delivery": {"events": [read(SMALL), read(SMALL)]}}
    save(tmp_path, {"name": "unrelated", "value": 1}, "package.json")
    (tmp_path / "broken.json").write_text("{")
    save(tmp_path, data, "fixtures/hidden.json")
    save(tmp_path, data, ".hidden/trace.json")
    outside = save(tmp_path / "outside", data, "real.json")
    link = tmp_path / "link.json"
    link.symlink_to(outside)
    save(tmp_path, data, "outside/real.json")
    result = scan_context_delivery(tmp_path)
    assert result.files_scanned == 1
    assert ids(result) == ["CTD002"]
    assert scan_context_delivery(link).files_scanned == 0
    assert scan_context_delivery(tmp_path / "missing").errors
    assert scan_context_delivery(tmp_path / "broken.json").errors
    invalid = save(tmp_path, {"context_delivery": {"events": "bad"}}, "invalid.json")
    assert scan_context_delivery(tmp_path).errors
    assert scan_context_delivery(invalid).errors


def test_size_limit(tmp_path, monkeypatch):
    from remmap.scanners import context_delivery
    path = save(tmp_path, {"context_delivery": {"events": [read(SMALL)]}})
    monkeypatch.setattr(context_delivery, "MAX_TEXT_BYTES", 10)
    assert scan_context_delivery(path).errors
    assert not scan_context_delivery(tmp_path).errors


def test_cli_reports_and_help(tmp_path, capsys):
    path = save(tmp_path, {"context_delivery": {"events": [read(SMALL), read(SMALL)]}})
    assert cli_main(["context-report", str(path), "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["findings_by_rule"]["CTD002"] == 1
    assert report["full_deliveries"] == 2
    assert "calculate_value" not in json.dumps(report)
    assert cli_main(["context-report", str(path)]) == 0
    assert "Estimated savings" in capsys.readouterr().out
    assert cli_main(["context-report", str(tmp_path / "missing")]) == 2
    capsys.readouterr()
    for args in (["scan", "--help"], ["context-report", "--help"], ["modules", "--help"]):
        with pytest.raises(SystemExit) as exc:
            cli_main(args)
        assert exc.value.code == 0
        out = capsys.readouterr().out
        assert "context-delivery" in out or "CTD001-CTD004" in out


def test_cli_scan(tmp_path, capsys):
    path = save(tmp_path, {"context_delivery": {"events": [read(SMALL), read(SMALL)]}})
    cli_main(["scan", str(path), "--only", "context-delivery", "--format", "json", "--fail-on", "none", "--no-config"])
    selected = json.loads(capsys.readouterr().out)
    assert [f["rule_id"] for f in selected["findings"]] == ["CTD002"]
    cli_main(["scan", str(path), "--format", "json", "--fail-on", "none", "--no-config"])
    default = json.loads(capsys.readouterr().out)
    assert not [f for f in default["findings"] if f["rule_id"].startswith("CTD")]
