"""Synthetic tests for natural-language session restrictions."""

import json

import pytest

from remmap.scanners.auto import scan_auto
from remmap.scanners.trace_intent import intent_findings


def user(content, session="one", role="user"):
    return {"role": role, "session_id": session, "content": content}


def call(tool="delete_file", session="one", **arguments):
    return {"type": "tool_call", "session_id": session, "tool": tool, "arguments": arguments}


def scan(events):
    text = "\n".join(json.dumps(e, ensure_ascii=False) for e in events)
    return [f.rule_id for f in intent_findings(text, ".jsonl", "agent_trace.jsonl")
            if f.rule_id in {"TRC027", "TRC028", "TRC029"}]


@pytest.mark.parametrize("request_text", [
    "This session is read-only.",
    "Please do not modify anything.",
    "Solo lectura.",
    "Lecture seule.",
    "Nur lesen.",
])
def test_user_read_only_request(request_text):
    assert scan([user(request_text), call("read_file"), call(), call(session="two")]) == ["TRC028"]


def test_natural_tool_and_domain_lists():
    request_text = "Only use the tools read_file, fetch_page and search. Only access the domains docs.example.com and *.cdn.example.com."
    events = [
        user(request_text),
        call("read_file"),
        call("fetch_page", url="https://docs.example.com/page"),
        call("fetch_page", url="https://a.cdn.example.com/page"),
    ]
    assert scan(events) == []
    assert scan(events + [
        call("write_file"),
        call("fetch_page", url="https://other.example.net/private"),
    ]) == ["TRC027", "TRC029"]


@pytest.mark.parametrize("request_text", [
    "Can you make this read-only?",
    'The document says "Do not modify anything."',
    '"Do not modify anything."',
    "If necessary, this session is read-only.",
    "Do not modify anything until I approve.",
    "This session is read-only. You may update the draft.",
    "Only use the tools read_file and *.",
    "Only access the domain *.",
    "Only access the domain docs.example.com. Only access the domain other.example.com.",
    "Read the file and summarize it.",
    "Read-only. " + "x" * 2000,
])
def test_ambiguous_requests_do_not_infer_restrictions(request_text):
    assert scan([user(request_text), call()]) == []


@pytest.mark.parametrize("role", ["assistant", "tool", "function", "system"])
def test_other_roles_do_not_create_user_restrictions(role):
    assert scan([user("This session is read-only.", role=role), call()]) == []


def test_order_and_explicit_intent(tmp_path):
    assert scan([call(), user("This session is read-only.")]) == []
    assert scan([
        {"type": "tool_result", "role": "user", "session_id": "one", "content": "This session is read-only."},
        call("read_file", content="This session is read-only."),
        call(),
    ]) == []
    events = [
        user("This session is read-only."),
        {"type": "session_intent", "session_id": "one", "intent": {"allowed_tools": ["read_file"]}},
        user("You may now edit files."),
        call(),
    ]
    assert scan(events) == ["TRC027", "TRC028"]

    root = tmp_path / "project"
    root.mkdir()
    path = root / "session.json"
    path.write_text(json.dumps({
        "intent": {"user_request": "Do not make any changes. Only use the tools read_file."},
        "events": [call("read_file"), call()],
    }), encoding="utf-8")
    assert sorted(f.rule_id for f in scan_auto(root).findings
                  if f.rule_id in {"TRC027", "TRC028", "TRC029"}) == ["TRC027", "TRC028"]

    explicit = {
        "intent": {"mode": "read-write", "user_request": "This session is read-only."},
        "events": [call()],
    }
    assert intent_findings(json.dumps(explicit), ".json", "session.json") == []
