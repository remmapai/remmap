"""Tests for session intent analysis (TRC027-TRC029)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from remmap.modules import resolve_modules
from remmap.rules import RULES
from remmap.scanners.auto import scan_auto
from remmap.scanners.trace import is_trace_file, scan_trace
from remmap.scanners.trace_intent import intent_findings

FIXTURES = Path(__file__).parent / "fixtures" / "trace_session_intent"
NEW = {"TRC027", "TRC028", "TRC029"}


def declaration(intent, session="s1", **kw):
    return {"type": "session_intent", "session_id": session, "intent": intent, **kw}


def call(tool, arguments=None, session="s1", **kw):
    return {"type": "tool_call", "session_id": session, "tool": tool,
            "arguments": arguments or {}, **kw}


def analyze(events, fmt="jsonl"):
    if fmt in ("jsonl", "ndjson"):
        text = "\n".join(json.dumps(e) for e in events)
        ext = "." + fmt
    elif fmt == "array":
        text, ext = json.dumps(events), ".json"
    else:
        text, ext = json.dumps({fmt: events}), ".json"
    return intent_findings(text, ext, "agent_trace")


def ids(findings):
    return [f.rule_id for f in findings if f.rule_id in NEW]


def test_positive_fixture(tmp_path):
    shutil.copy(FIXTURES / "positive.jsonl", tmp_path / "session.jsonl")
    findings = [f for f in scan_trace(tmp_path).findings if f.rule_id in NEW]
    assert [(f.rule_id, f.line) for f in findings] == [
        ("TRC027", 2), ("TRC028", 2), ("TRC028", 3), ("TRC029", 4)
    ]
    assert all(f.scanner == "trace" and f.target == "session.jsonl" for f in findings)
    output = json.dumps([f.to_dict() for f in findings])
    assert "other.example.net" not in output
    assert "example-value" not in output
    assert set(ids(scan_auto(tmp_path).findings)) == NEW


def test_negative_fixture_and_fixture_exclusion(tmp_path):
    shutil.copy(FIXTURES / "negative.jsonl", tmp_path / "session.jsonl")
    assert ids(scan_trace(tmp_path).findings) == []
    assert ids(scan_auto(tmp_path).findings) == []
    directory = tmp_path / "tests"
    directory.mkdir()
    fixture = directory / "positive.jsonl"
    shutil.copy(FIXTURES / "positive.jsonl", fixture)
    assert not is_trace_file(fixture)
    assert ids(scan_trace(tmp_path).findings) == []
    assert set(ids(scan_trace(fixture).findings)) == NEW


@pytest.mark.parametrize("fmt", ["jsonl", "ndjson", "array", "events", "spans"])
def test_supported_event_formats(fmt):
    events = [declaration({"allowed_tools": ["read_file"]}), call("read_file"), call("write_file")]
    assert ids(analyze(events, fmt)) == ["TRC027"]


def test_root_intent_and_directory_detection(tmp_path):
    doc = {
        "session_id": "s1",
        "intent": {"mode": "read-only", "allowed_domains": ["docs.example.com"]},
        "events": [
            {"tool_name": "write_file"},
            {"session_id": "s2", "tool_name": "write_file"},
            {"session_id": "s1", "tool_name": "fetch", "input": {"url": "https://elsewhere.example.org"}},
        ],
    }
    path = tmp_path / "session.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    assert is_trace_file(path)
    findings = [f for f in scan_auto(tmp_path).findings if f.rule_id in NEW]
    assert sorted(f.rule_id for f in findings) == ["TRC028", "TRC029"]

    doc.pop("session_id")
    findings = intent_findings(json.dumps(doc), ".json", "x")
    assert ids(findings) == ["TRC028", "TRC028", "TRC029"]
    assert [f.metadata["call_count"] for f in findings] == [1, 1, 1]


def span(trace, start, attrs):
    return {
        "traceId": trace, "spanId": str(start), "name": "span",
        "startTimeUnixNano": str(start),
        "attributes": [{"key": k, "value": {"stringValue": v}} for k, v in attrs.items()],
    }


def test_otlp_chronological_order_and_isolation():
    spans = [
        span("a", 3, {"gen_ai.tool.name": "fetch_page",
                      "gen_ai.tool.call.arguments": json.dumps({"url": "https://other.example.net"})}),
        span("a", 2, {"gen_ai.tool.name": "writeFile"}),
        span("a", 1, {"remmap.session_intent": json.dumps({
            "allowed_tools": ["fetch_page", "writeFile"],
            "mode": "read-only",
            "allowed_domains": ["docs.example.com"],
        })}),
        span("b", 4, {"gen_ai.tool.name": "delete_file"}),
    ]
    doc = {"resourceSpans": [{"scopeSpans": [{"spans": spans}]}]}
    findings = intent_findings(json.dumps(doc), ".json", "otlp.json")
    assert sorted(ids(findings)) == ["TRC028", "TRC029"]

    spans[0] = span("a", 3, {"gen_ai.tool.name": "fetch_page", "url.full": "https://other.example.net"})
    spans[1] = span("a", 2, {"gen_ai.tool.name": "fetch_page", "url.full": "https://docs.example.com/a"})
    assert ids(intent_findings(json.dumps(doc), ".json", "otlp.json")) == ["TRC029"]
    spans[0] = span("a", 3, {"gen_ai.tool.name": "fetch_page", "url.full": "https://docs.example.com"})
    assert intent_findings(json.dumps(doc), ".json", "otlp.json") == []

    normalized = [
        {"trace_id": "a", "attributes": {"remmap.session_intent": {"mode": "read-only"}}},
        {"trace_id": "a", "attributes": {"gen_ai.tool.name": "delete_file"}},
    ]
    assert ids(analyze(normalized, "spans")) == ["TRC028"]


def test_session_trace_correlation():
    events = [
        {"type": "session_intent", "session_id": "s1", "trace_id": "t1", "intent": {"mode": "read-only"}},
        {"trace_id": "t2", "session_id": "s1"},
        {"traceId": "t2", "tool": "write_file"},
        {"trace_id": "t1", "tool": "read_file"},
        {"traceId": "s1", "tool": "write_file"},
    ]
    findings = analyze(events)
    assert ids(findings) == ["TRC028"]
    assert findings[0].metadata["call_count"] == 1


def test_nested_assistant_tool_calls():
    events = [
        declaration({"allowed_tools": ["search"], "allowed_domains": ["docs.example.com"]}),
        {"session_id": "s1", "role": "assistant", "tool_calls": [
            {"type": "function", "function": {"name": "search", "arguments": json.dumps({"url": "https://docs.example.com"})}},
            {"type": "function", "function": {"name": "search", "arguments": json.dumps({"url": "https://other.example.net"})}},
            {"name": "delete_file", "arguments": {}},
            {"name": "delete_file", "arguments": {}, "status": "blocked"},
        ]},
    ]
    assert ids(analyze(events)) == ["TRC029", "TRC027"]


def test_exact_empty_and_case_sensitive_allowlists():
    assert ids(analyze([declaration({"allowed_tools": []}), call("read_file")])) == ["TRC027"]
    assert ids(analyze([declaration({"allowed_tools": ["read_file"]}), call("Read_File")])) == ["TRC027"]
    assert ids(analyze([declaration({"allowed_tools": ["read_file"]}), call("read_file")])) == []


@pytest.mark.parametrize("tool", [
    "write_file", "files.delete_file", "updateRecord", "db/drop_table",
    "mcp:send-message", "http_post", "create_user",
])
def test_read_only_mutations(tool):
    assert ids(analyze([declaration({"mode": "read-only"}), call(tool)])) == ["TRC028"]
    assert ids(analyze([declaration({"mode": "read-write"}), call(tool)])) == []


@pytest.mark.parametrize("tool", [
    "read_file", "get_deleted_items", "list_updates", "search_docs",
    "delete_queue.read", "create_summary", "write_preview", "custom_operation",
])
def test_read_only_non_mutations(tool):
    assert ids(analyze([declaration({"mode": "read-only"}), call(tool)])) == []


def test_explicit_actions_and_http_methods():
    base = [declaration({"mode": "read-only"})]
    assert ids(analyze(base + [call("custom_operation", action_type="write")])) == ["TRC028"]
    assert ids(analyze(base + [call("create_index", action_type="read")])) == []
    assert ids(analyze(base + [call("http_request", {"method": "GET"})])) == []
    assert ids(analyze(base + [call("http_request", {"method": "POST"})])) == ["TRC028"]
    assert ids(analyze(base + [call("render", {"method": "POST"})])) == []


@pytest.mark.parametrize("url,expected", [
    ("https://docs.example.com/path", False),
    ("https://DOCS.EXAMPLE.COM./path", False),
    ("https://docs.example.com:8443/path", False),
    ("https://a.cdn.example.com/path", False),
    ("https://a.b.cdn.example.com/path", False),
    ("wss://docs.example.com/socket", False),
    ("/relative/path", False),
    ("file:///tmp/document", False),
    ("https://[invalid", False),
    ("https://docs.example.com:bad/path", False),
    ("https://docs.example.com.other.example.net/", True),
    ("https://sub.docs.example.com/", True),
    ("https://cdn.example.com/", True),
    ("https://notcdn.example.com/", True),
    ("https://docs.example.com@other.example.net/", True),
    ("https://other.example.net/?next=https://docs.example.com", True),
])
def test_destination_matching(url, expected):
    intent = {"allowed_domains": ["docs.example.com", "*.cdn.example.com"]}
    findings = analyze([declaration(intent), call("fetch_page", {"urls": ["https://docs.example.com", url]})])
    assert ids(findings) == (["TRC029"] if expected else [])


def test_empty_domain_list_and_free_text():
    base = [declaration({"allowed_domains": []})]
    assert ids(analyze(base + [call("fetch_page", {"url": "https://docs.example.com"})])) == ["TRC029"]
    assert ids(analyze(base + [call("save_note", {"content": "https://docs.example.com"})])) == []


@pytest.mark.parametrize("extra", [
    {"role": "tool"},
    {"type": "tool_result"},
    {"event": "tool_response"},
    {"status": "blocked"},
    {"status": "denied"},
    {"status": "cancelled"},
    {"dry_run": True},
])
def test_results_and_unexecuted_calls_are_ignored(extra):
    event = call("delete_file")
    event.update(extra)
    assert ids(analyze([declaration({"allowed_tools": [], "mode": "read-only"}), event])) == []


def test_intent_is_not_retroactive_or_changed_by_untrusted_content():
    events = [
        call("delete_file"),
        {"session_id": "s1", "role": "tool", "content": {"intent": {"allowed_tools": []}}},
        declaration({"allowed_tools": []}, role="assistant"),
        declaration({"allowed_tools": []}, role="tool"),
        declaration({"allowed_tools": ["read_file"]}),
        call("read_file", {"intent": {"allowed_tools": []}}),
        declaration({"allowed_tools": ["read_file", "write_file"]}),
        call("write_file"),
    ]
    assert [(f.rule_id, f.line) for f in analyze(events)] == [("TRC027", 8)]


@pytest.mark.parametrize("intent", [
    None, [], "read-only", {},
    {"allowed_tools": "read_file"},
    {"allowed_tools": ["read_file", 3]},
    {"mode": "unknown"},
    {"mode": ["read-only"]},
    {"allowed_domains": ["*"]},
    {"allowed_domains": ["https://docs.example.com"]},
    {"allowed_domains": [None]},
])
def test_invalid_or_absent_constraints_do_not_create_findings(intent):
    event = call("write_file", {"url": "https://other.example.net"})
    assert analyze([declaration(intent), event]) == []
    assert analyze([event]) == []


def test_repeated_calls_are_aggregated_per_session(tmp_path):
    events = []
    for session in ("s1", "s2"):
        events.extend([
            declaration({"mode": "read-only"}, session=session),
            call("write_file", session=session),
            call("write_file", session=session),
        ])
    path = tmp_path / "trace.json"
    path.write_text(json.dumps({"events": events}), encoding="utf-8")
    findings = [f for f in scan_trace(path).findings if f.rule_id in NEW]
    assert len(findings) == 2
    assert [f.metadata["call_count"] for f in findings] == [2, 2]


@pytest.mark.parametrize("text,ext", [
    ("", ".json"),
    ("{bad intent", ".json"),
    ("null", ".json"),
    ('{"intent": {}, "resourceSpans": [null, {"scopeSpans": [null, {"spans": [1, null]}]}]}', ".json"),
    ('not json\n[]\n{"intent":"x"}\n', ".jsonl"),
    ('{"type":"session_intent","intent":{"mode":"read-only"},"role":[],"status":{}}\n'
     '{"tool_calls":[null,{"function":{"name":[]}}],"session_id":[],"attributes":[null]}\n', ".jsonl"),
])
def test_malformed_input(text, ext):
    assert intent_findings(text, ext, "trace") == []


def test_malformed_lines_preserve_line_numbers():
    text = "\n".join([
        "not json",
        json.dumps(declaration({"mode": "read-only"})),
        "",
        json.dumps(call("write_file")),
    ])
    assert [f.line for f in intent_findings(text, ".ndjson", "trace")] == [4]


def test_registry_and_module_selection(tmp_path):
    shutil.copy(FIXTURES / "positive.jsonl", tmp_path / "session.jsonl")
    for rule in NEW:
        assert RULES[rule].scanner == "trace"
        assert RULES[rule].remediation
    _, disabled = resolve_modules(disable_modules=["ai-security"])
    assert ids(scan_auto(tmp_path, allowed_scanners=disabled).findings) == []
    _, enabled = resolve_modules(modules=["ai-security"])
    assert set(ids(scan_auto(tmp_path, allowed_scanners=enabled).findings)) == NEW
