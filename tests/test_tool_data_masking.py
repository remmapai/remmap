"""Opt-in masking of sensitive tool inputs, outputs, and recorded tool data."""

from __future__ import annotations

import asyncio
import json
from collections import namedtuple
from dataclasses import asdict, dataclass
from typing import ClassVar

import pytest

from remmap.middleware import (
    CrewAIToolGuard,
    GuardPolicy,
    GuardViolation,
    LangChainToolGuard,
    MaskingError,
    MemoryAuditSink,
    ToolGuard,
    guard_tool,
    mask_sensitive_data,
)
from remmap.modules import resolve_modules
from remmap.rules import RULES
from remmap.scanners.auto import scan_auto
from remmap.scanners.trace import scan_trace
from remmap.scanners.trace_masking import masking_findings

EMAIL = "synthetic.user" + "@" + "example.invalid"
TOKEN = "ghp_" + "Ab3dE6" * 5
SSN = "000-12" + "-3456"
CARD = "4111" + "1111" + "1111" + "1111"
PHONE = "202-555" + "-0143"
R = "[REDACTED]"


def policy(**kwargs):
    return GuardPolicy(sensitive_data_action="mask", **kwargs)


@pytest.mark.parametrize(
    "value,category",
    [
        (EMAIL, "email"),
        (TOKEN, "secret"),
        (SSN, "ssn"),
        (CARD, "payment_card"),
        (" ".join(CARD[i : i + 4] for i in range(0, 16, 4)), "payment_card"),
        (PHONE, "phone"),
        ("+44 20 7946" + " 0958", "phone"),
        (
            "-----BEGIN "
            + "PRIVATE KEY-----\nsynthetic\n-----END "
            + "PRIVATE KEY-----",
            "secret",
        ),
    ],
)
def test_categories(value, category):
    guard = ToolGuard(policy(mode="enforce", block_ssrf=False))
    received = []
    function = guard.wrap(
        lambda payload: (
            received.append(payload) or {"echo": "before " + payload + " after"}
        )
    )
    # The lambda receives already masked input; return a separate sensitive output below.
    output = function(payload="before " + value + " after")
    assert received == ["before " + R + " after"]
    assert output == {"echo": "before " + received[0] + " after"}
    assert guard.last_input_decision.metadata["sensitive_data"]["counts"] == {
        category: 1
    }
    assert guard.call("produce", lambda: "output " + value) == "output " + R
    assert guard.last_output_decision.metadata["sensitive_data"]["counts"] == {
        category: 1
    }


def test_disabled_by_default():
    data = {"contact": EMAIL}
    guard = ToolGuard(GuardPolicy())
    assert guard.call("echo", lambda payload: payload, data) is data
    assert "sensitive_data" not in guard.last_input_decision.metadata


def test_nested_copy_and_named_parameters():
    Pair = namedtuple("Pair", "left right")
    original = {
        "rows": [{"userEmail": EMAIL}, ("clean", 3, None, True)],
        "customer-ref": ["synthetic-a", {"nested": 7}],
        "pair": Pair(EMAIL, "ok"),
        "encoded": json.dumps({"password": "synthetic value"}),
        "bytes": ("text " + EMAIL).encode(),
    }
    snapshot = json.dumps(original, default=str)
    seen = []

    def tool(payload, password="default", *rest, **extra):
        seen.append((payload, password, rest, extra))
        return payload

    guard = ToolGuard(policy(sensitive_fields=("customer_ref",)))
    result = guard.call("tool", tool, original, "synthetic", EMAIL, extra_value=EMAIL)
    assert result["rows"][0]["userEmail"] == R
    assert result["customer-ref"] == [R, {"nested": R}]
    assert result["pair"] == Pair(R, "ok")
    assert isinstance(result["pair"], Pair)
    assert json.loads(result["encoded"]) == {"password": R}
    assert result["bytes"] == ("text " + R).encode()
    assert seen[0][1:] == (R, (R,), {"extra_value": R})
    assert json.dumps(original, default=str) == snapshot
    assert mask_sensitive_data(result, sensitive_fields=("customer_ref",)) == result


@dataclass
class Record:
    email: str
    text: str


class Model:
    model_fields: ClassVar[dict[str, None]] = {"content": None, "count": None}

    def __init__(self, content, count=1):
        self.content = content
        self.count = count

    def model_copy(self, update):
        return Model(
            update.get("content", self.content), update.get("count", self.count)
        )


def test_structured_objects_and_sets():
    record = Record(EMAIL, "hello " + EMAIL)
    model = Model([record])
    masked = mask_sensitive_data(model)
    assert masked.content == [Record(R, "hello " + R)]
    assert model.content[0].email == EMAIL
    assert mask_sensitive_data({EMAIL, "clean"}) == {R, "clean"}
    shared = [EMAIL]
    assert mask_sensitive_data([shared, shared]) == [[R], [R]]


def test_async_decorator_and_direction_selection():
    @guard_tool(sensitive_data_action="mask", sensitive_data_directions=("output",))
    async def send(recipient):
        return {"sent_to": recipient}

    result = asyncio.run(send(EMAIL))
    assert result == {"sent_to": R}

    guard = ToolGuard(policy(mode="enforce", sensitive_data_directions=("input",)))

    async def echo(value):
        return {"value": value, "extra": EMAIL}

    assert asyncio.run(guard.acall("echo", echo, EMAIL)) == {"value": R, "extra": EMAIL}


def test_selected_categories():
    data = f"{EMAIL} {PHONE}"
    assert mask_sensitive_data(data, categories=("email",)) == f"{R} {PHONE}"
    guard = ToolGuard(policy(mode="enforce", sensitive_data_categories=("email",)))
    with pytest.raises(GuardViolation):
        guard.call("send", lambda value: value, TOKEN)


def test_secrets_masked_instead_of_blocked():
    with pytest.raises(GuardViolation):
        ToolGuard(GuardPolicy(mode="enforce")).call("send", lambda value: value, TOKEN)
    assert (
        ToolGuard(policy(mode="enforce")).call("send", lambda value: value, TOKEN) == R
    )


def test_other_policies_still_block_and_audit_is_masked():
    sink = MemoryAuditSink()
    guard = ToolGuard(
        policy(mode="enforce", deny_tools=["blocked"]),
        sinks=[sink],
        server_name=None,
    )
    called = []
    with pytest.raises(GuardViolation) as exc:
        guard.call("blocked", lambda value: called.append(value), EMAIL)
    assert not called
    audit = json.dumps(
        [asdict(e) for e in sink.events] + [exc.value.to_dict()],
        default=str,
    )
    assert EMAIL not in audit
    assert R in audit

    with pytest.raises(GuardViolation):
        guard.call("fetch", lambda url: url, "http://127.0.0.1/private")


def test_audit_masks_custom_fields_and_truncation():
    sink = MemoryAuditSink()
    guard = ToolGuard(
        policy(sensitive_fields=("customer_ref",), max_arg_chars=30),
        sinks=[sink],
    )
    result = guard.call(
        "store", lambda customer_ref: "ok", customer_ref="synthetic-private-value-long"
    )
    assert result == "ok"
    audit = json.dumps([asdict(e) for e in sink.events], default=str)
    assert "synthetic-private" not in audit
    assert "synthetic-private" not in guard.last_input_decision.redacted_excerpt


def test_unsafe_structures_fail_closed():
    cyclic = []
    cyclic.append(cyclic)
    guard = ToolGuard(policy())
    called = []
    with pytest.raises(GuardViolation):
        guard.call("tool", lambda payload: called.append(payload), cyclic)
    assert not called
    with pytest.raises(GuardViolation):
        guard.call("binary", lambda: b"\xff\xfe\xfd")
    with pytest.raises(GuardViolation):
        guard.call("stream", lambda: (item for item in [EMAIL]))
    with pytest.raises(MaskingError):
        mask_sensitive_data({EMAIL: 1, TOKEN: 2})


def test_non_sensitive_values_preserved():
    data = {
        "count": 42,
        "date": "2027-01-01",
        "identifier": "1234 5678 9012 3456",
        "text": "Basic information about the report.",
        "empty": "",
        "password": None,
    }
    assert mask_sensitive_data(data) is data
    context = object()
    assert mask_sensitive_data(context) is context


@pytest.mark.parametrize(
    "settings",
    [
        {"sensitive_data_action": "invalid"},
        {"sensitive_data_directions": ()},
        {"sensitive_data_directions": ("sideways",)},
        {"sensitive_data_categories": ("unknown",)},
        {"sensitive_data_categories": ()},
        {"sensitive_fields": "email"},
        {"sensitive_fields": ("",)},
    ],
)
def test_invalid_policy(settings):
    with pytest.raises(ValueError):
        GuardPolicy(**settings)


def test_from_dict():
    loaded = GuardPolicy.from_dict(
        {
            "sensitive_data_action": "mask",
            "sensitive_data_directions": ["output"],
            "sensitive_data_categories": ["email"],
            "sensitive_fields": ["customer_ref"],
        }
    )
    assert loaded == GuardPolicy(
        sensitive_data_action="mask",
        sensitive_data_directions=("output",),
        sensitive_data_categories=("email",),
        sensitive_fields=("customer_ref",),
    )


def test_langchain_and_crew_adapters():
    @dataclass
    class Request:
        tool_call: dict

        def override(self, **changes):
            return Request(changes.get("tool_call", self.tool_call))

    request = Request({"name": "lookup", "args": {"email": EMAIL}})
    adapter = LangChainToolGuard(policy())
    result = adapter.wrap_tool_call(
        request, lambda req: {"got": req.tool_call["args"], "extra": EMAIL}
    )
    assert result == {"got": {"email": R}, "extra": R}
    assert request.tool_call["args"]["email"] == EMAIL

    async def handler(req):
        return req.tool_call["args"]

    assert asyncio.run(adapter.awrap_tool_call(request, handler)) == {"email": R}
    assert adapter.wrap_tool_call(
        {"name": "lookup", "args": {"value": EMAIL}}, lambda req: req["args"]
    ) == {"value": R}

    crew = CrewAIToolGuard(policy())
    assert crew.after_tool_call({"tool_name": "lookup", "tool_result": EMAIL}) == R


def declaration(**settings):
    return {
        "type": "data_masking",
        "data_masking": {"require_masking": True, **settings},
    }


def findings(events, fmt="jsonl"):
    if fmt == "jsonl":
        text = "\n".join(json.dumps(e) for e in events)
        ext = ".jsonl"
    else:
        text = json.dumps(events)
        ext = ".json"
    return masking_findings(text, ext, "agent_trace")


def test_trace_inputs_outputs_and_configurations():
    events = [
        {"tool": "before", "arguments": {"contact": EMAIL}},
        declaration(sensitive_fields=["customer_ref"]),
        {
            "type": "tool_config",
            "tool": "report",
            "defaults": {"customer_ref": "synthetic-42"},
        },
        {"tool": "report", "arguments": {"contact": EMAIL}, "output": {"phone": PHONE}},
        {"tool": "report", "arguments": {"contact": R}, "output": {"status": "ok"}},
        {
            "tool_calls": [
                {
                    "function": {
                        "name": "nested",
                        "arguments": json.dumps({"email": EMAIL}),
                    }
                }
            ]
        },
        {"role": "tool", "name": "report", "content": EMAIL},
    ]
    got = findings(events)
    assert [(f.line, f.metadata["direction"]) for f in got] == [
        (3, "input"),
        (4, "input"),
        (4, "output"),
        (6, "input"),
        (7, "output"),
    ]
    assert all(f.rule_id == "TRC030" for f in got)
    rendered = json.dumps([f.to_dict() for f in got])
    for value in (EMAIL, PHONE, "synthetic-42"):
        assert value not in rendered


@pytest.mark.parametrize("container", ["events", "spans"])
def test_trace_root_declaration_and_filters(container):
    doc = {
        "data_masking": {
            "require_masking": True,
            "tools": ["export_*"],
            "directions": ["output"],
            "categories": ["email"],
        },
        container: [
            {"tool": "export_a", "input": EMAIL, "output": EMAIL},
            {"tool": "other", "output": EMAIL},
            {"tool": "export_b", "output": PHONE},
            {
                "attributes": [
                    {"key": "gen_ai.tool.name", "value": {"stringValue": "export_c"}},
                    {"key": "gen_ai.tool.call.result", "value": {"stringValue": EMAIL}},
                ]
            },
        ],
    }
    got = findings(doc, "json")
    assert len(got) == 2
    assert all(f.metadata["direction"] == "output" for f in got)


def test_trace_is_opt_in_and_ignores_nested_declarations():
    event = {
        "tool": "lookup",
        "arguments": {"contact": EMAIL, "data_masking": {"require_masking": True}},
    }
    assert findings([event]) == []
    untrusted = {
        "role": "assistant",
        "type": "data_masking",
        "data_masking": {"require_masking": True},
    }
    assert findings([untrusted, event]) == []
    own = dict(event, data_masking={"require_masking": True})
    assert len(findings(own, "json")) == 1
    assert findings([declaration(), declaration(categories=["phone"]), event])[
        0
    ].metadata["categories"] == ["email"]
    assert len(findings([declaration(categories=["invalid"]), event])) == 1
    assert masking_findings("bad json\n[]\n", ".jsonl", "trace") == []


def test_trace_module_selection(tmp_path):
    path = tmp_path / "configuration.jsonl"
    path.write_text(
        "\n".join(
            json.dumps(e)
            for e in [
                declaration(sensitive_fields=["customer_ref"]),
            ]
        )
    )
    # A configuration-only recording is discovered through its declaration.
    path.write_text(
        path.read_text()
        + "\n"
        + json.dumps(
            {
                "type": "tool_config",
                "tool": "report",
                "defaults": {"customer_ref": "synthetic"},
            }
        )
    )
    assert RULES["TRC030"].scanner == "trace"
    assert [
        f.rule_id for f in scan_trace(tmp_path).findings if f.rule_id == "TRC030"
    ] == ["TRC030"]
    _, enabled = resolve_modules(modules=["ai-security"])
    _, disabled = resolve_modules(disable_modules=["ai-security"])
    assert "TRC030" in [
        f.rule_id for f in scan_auto(tmp_path, allowed_scanners=enabled).findings
    ]
    assert "TRC030" not in [
        f.rule_id for f in scan_auto(tmp_path, allowed_scanners=disabled).findings
    ]
