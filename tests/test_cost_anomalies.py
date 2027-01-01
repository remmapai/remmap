"""Tests for opt-in AI cost anomaly and denial-of-wallet detection."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from remmap.cli import main
from remmap.modules import PROFILES, resolve_modules
from remmap.rules import RULES
from remmap.scanners.auto import scan_auto
from remmap.scanners.cost_anomalies import scan_cost_anomalies

FIXTURES = Path(__file__).parent / "fixtures" / "cost_anomalies"
IDS = [f"TRC{i:03d}" for i in range(32, 38)]


def scan(root: Path, name: str, content: object) -> list[str]:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    text = content if isinstance(content, str) else json.dumps(content)
    path.write_text(text, encoding="utf-8")
    result = scan_cost_anomalies(path)
    assert not result.errors
    return sorted(f.rule_id for f in result.findings)


def call(cost: object = 0.1, **kwargs: object) -> dict:
    data = {"session_id": "s1", "model": "example-model", "cost_usd": cost}
    data.update(kwargs)
    return data


def baseline(last: dict, count: int = 5) -> list[dict]:
    return [call(0.1) for _ in range(count)] + [last]


def test_positive_fixtures() -> None:
    result = scan_cost_anomalies(FIXTURES / "unsafe")
    assert not result.errors
    assert sorted({f.rule_id for f in result.findings}) == IDS
    assert sorted(
        {f.rule_id for f in result.findings if f.target.endswith(".jsonl")}
    ) == ["TRC032", "TRC033", "TRC034", "TRC035", "TRC037"]


def test_negative_fixtures() -> None:
    result = scan_cost_anomalies(FIXTURES / "safe")
    assert result.files_scanned == 3
    assert not result.errors
    assert not result.findings


@pytest.mark.parametrize(
    ("events", "expected"),
    [
        (baseline(call(2.0)), ["TRC032"]),
        (baseline(call(2.0), count=4), []),
        (baseline(call(0.9)), []),
        ([call(1.0) for _ in range(5)] + [call(4.9)], []),
        ([call(0.001) for _ in range(5)] + [call(0.5)], []),
        (baseline(call(2.0, session_id="other")), []),
        (baseline(call(2.0, model="other-model")), []),
        (baseline(call(2.0, cached=True)), []),
        (baseline(call(True)), []),
        (baseline(call("NaN")), []),
        (baseline(call(-10)), []),
        ([call(2.0, baseline_cost_usd=0.2)], ["TRC032"]),
        ([call(2.0, baseline_cost_usd=1.0)], []),
        (
            [
                {"session_id": "s", "model": "m", "total_tokens": n}
                for n in [1000, 1100, 1200, 1000, 900, 30000]
            ],
            ["TRC032"],
        ),
        (
            [
                {"session_id": "s", "currency": "EUR", "model": "m", "cost": n}
                for n in [0.1, 0.1, 0.1, 0.1, 0.1, 5]
            ],
            [],
        ),
        (
            [
                {"session_id": "s", "currency": "USD", "model": "m", "cost": n}
                for n in [0.1, 0.1, 0.1, 0.1, 0.1, 5]
            ],
            ["TRC032"],
        ),
    ],
)
def test_spending_spikes(tmp_path: Path, events: list, expected: list[str]) -> None:
    assert scan(tmp_path, "trace.json", events) == expected


def test_timestamps_order_calls(tmp_path: Path) -> None:
    events = [call(0.1, timestamp=1700000000 + i) for i in range(5)]
    events.append(call(2, timestamp=1700000010))
    assert scan(tmp_path, "trace.json", list(reversed(events))) == ["TRC032"]


def test_duplicate_exported_spans_do_not_create_loops(tmp_path: Path) -> None:
    event = call(0.2, span_id="same", progress=False)
    assert scan(tmp_path, "trace.json", [event, event, event]) == []


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({"progress": False}, ["TRC033"]),
        ({"input": "same", "output": "same"}, ["TRC033"]),
        ({"progress": True, "input": "same", "output": "same"}, []),
        ({"progress": False, "polling": True}, []),
        ({"progress": False, "cost_usd": 0.001}, []),
        ({"progress": False, "cost_usd": 0.08}, []),
        ({"input": "same", "output": "same", "cached": True}, []),
        ({}, []),
    ],
)
def test_expensive_repeated_calls(
    tmp_path: Path, changes: dict, expected: list[str]
) -> None:
    assert (
        scan(
            tmp_path,
            "trace.json",
            [call(c, **changes) for c in [changes.get("cost_usd", 0.2)] * 3],
        )
        == expected
    )


def test_loop_interruptions_and_token_only_calls(tmp_path: Path) -> None:
    stuck = call(0.2, progress=False)
    events = [stuck, stuck, call(0.2, progress=True), stuck, stuck]
    assert scan(tmp_path, "trace.json", events) == []
    events = [call(0.2, input="same", output=str(i)) for i in range(4)]
    assert scan(tmp_path, "trace.json", events) == []
    events = [
        {"session_id": "s", "model": "m", "total_tokens": 4000, "progress_made": False}
        for _ in range(3)
    ]
    assert scan(tmp_path, "trace.json", events) == ["TRC033"]


def fanout(count: int = 20, parent: dict | None = None, cost: float = 0.3) -> dict:
    spans = [{"traceId": "t", "spanId": "p", "name": "root", **(parent or {})}]
    spans.extend(
        {
            "traceId": "t",
            "spanId": f"c{i}",
            "parentSpanId": "p",
            "model": "m",
            "cost_usd": cost,
        }
        for i in range(count)
    )
    return {"spans": spans}


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (fanout(), ["TRC034"]),
        (fanout(19), []),
        (fanout(parent={"max_fanout": 20}), []),
        (fanout(parent={"budget_enforced": True}), []),
        (fanout(cost=0.01), []),
        (fanout(parent={"max_fanout": -1}), ["TRC034"]),
    ],
)
def test_recorded_fanout(tmp_path: Path, data: dict, expected: list[str]) -> None:
    assert scan(tmp_path, "trace.json", data) == expected


def test_otlp_trace(tmp_path: Path) -> None:
    spans = []
    for i, value in enumerate([0.1, 0.1, 0.1, 0.1, 0.1, 3.0]):
        spans.append(
            {
                "traceId": "trace",
                "spanId": str(i),
                "startTimeUnixNano": str((1700000000 + i) * 1000000000),
                "attributes": [
                    {"key": "gen_ai.request.model", "value": {"stringValue": "m"}},
                    {"key": "gen_ai.usage.cost", "value": {"doubleValue": value}},
                ],
            }
        )
    data = {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {"key": "session.id", "value": {"stringValue": "session"}}
                    ]
                },
                "scopeSpans": [{"spans": spans}],
            }
        ]
    }
    assert scan(tmp_path, "export.json", data) == ["TRC032"]
    assert scan(tmp_path, "export.ndjson", json.dumps(data)) == ["TRC032"]


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({}, ["TRC035"]),
        ({"server_limits_enforced": True}, []),
        ({"input_source": "internal"}, []),
        ({"user_controlled_parameters": ["messages"]}, []),
        ({"user_controlled_parameters": "max_tokens"}, []),
    ],
)
def test_recorded_untrusted_parameters(
    tmp_path: Path, changes: dict, expected: list[str]
) -> None:
    event = call(
        input_source="untrusted",
        user_controlled_parameters=["max_tokens"],
    )
    event.update(changes)
    assert scan(tmp_path, "trace.json", [event]) == [event and x for x in expected]


def handler(body: str, signature: str = "items: list[str], value: int") -> str:
    lines = ["@app.post('/run')", f"def run({signature}):"]
    lines.extend("    " + line for line in body.splitlines())
    return "\n".join(lines) + "\n"


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (
            "for x in items:\n    client.responses.create(model='m', input=x)",
            ["TRC034"],
        ),
        (
            "return [client.responses.create(model='m', input=x) for x in items]",
            ["TRC034"],
        ),
        ("return [client.responses.create(model='m', input=x) for x in items[:5]]", []),
        ("return executor.map(client.chat.completions.create, items)", ["TRC034"]),
        ("limited = items[:3]\nfor x in limited:\n    llm.invoke(x)", []),
        ("items = ['fixed']\nfor x in items:\n    llm.invoke(x)", []),
        ("for x in items:\n    database.execute(x)", []),
        (
            "if len(items) > 4:\n    raise ValueError()\nfor x in items:\n    llm.invoke(x)",
            [],
        ),
        (
            "if len(items) < 1:\n    raise ValueError()\nfor x in items:\n    llm.invoke(x)",
            ["TRC034"],
        ),
        (
            (
                "for count, x in enumerate(items):\n"
                "    if count >= 5:\n"
                "        break\n"
                "    llm.invoke(x)"
            ),
            [],
        ),
        ("client.responses.create(model='m', max_output_tokens=value)", ["TRC035"]),
        (
            "n = int(value)\nclient.responses.create(model='m', max_output_tokens=n)",
            ["TRC035"],
        ),
        ("client.responses.create(model='m', max_output_tokens=min(value, 300))", []),
        ("client.responses.create(model=value, input='hello')", ["TRC035"]),
        (
            "if value not in ALLOWED:\n    return None\nclient.responses.create(model=value)",
            [],
        ),
        (
            "if value > 500:\n    return None\nclient.responses.create(model='m', max_output_tokens=value)",
            [],
        ),
        ("client.responses.create(model='m', input=value, max_output_tokens=300)", []),
        ("client.responses.create(model='m', extra_body={'n': value})", ["TRC035"]),
        (
            (
                "data = request.get_json()\n"
                "client.messages.create(model='m', messages=[], max_tokens=data['limit'])"
            ),
            ["TRC035"],
        ),
    ],
)
def test_python_request_handlers(
    tmp_path: Path, body: str, expected: list[str]
) -> None:
    assert scan(tmp_path, "app.py", handler(body)) == expected


def test_python_declaration_constraints_and_internal_functions(tmp_path: Path) -> None:
    body = "client.responses.create(model='m', max_output_tokens=value)"
    assert (
        scan(tmp_path, "app.py", handler(body, "value: int = Query(100, le=500)")) == []
    )
    assert (
        scan(
            tmp_path,
            "app.py",
            "def internal(value):\n    " + body + "\n",
        )
        == []
    )


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        ({"llm_gateway": {"public": True}}, ["TRC036"]),
        ({"llm_gateway": {"multi_tenant": True, "max_budget": 50}}, ["TRC036"]),
        ({"agentMiddleware": {"perSessionBudget": None}}, ["TRC036"]),
        ({"llm_gateway": {"public": True, "per_user_budget": 5}}, []),
        ({"llm_gateway": {"public": True, "per_session": {"max_tokens": 1000}}}, []),
        ({"llm_gateway": {"public": True, "per_user_budget": "env:USER_BUDGET"}}, []),
        ({"llm_gateway": {"public": True, "external_budget_enforcement": True}}, []),
        ({"llm_gateway": {"public": False}}, []),
        ({"llm_gateway": {"max_budget": 50}}, []),
        ({"web_service": {"public": True}}, []),
        ({"llm_gateway": {"enabled": False, "public": True}}, []),
        (
            {
                "model_list": [],
                "general_settings": {"allow_anonymous": True},
                "litellm_settings": {"max_end_user_budget": 3},
            },
            [],
        ),
        (
            {
                "model_list": [],
                "general_settings": {"allow_anonymous": True},
            },
            ["TRC036"],
        ),
    ],
)
def test_gateway_configuration(tmp_path: Path, data: dict, expected: list[str]) -> None:
    assert scan(tmp_path, "config.json", data) == expected


def test_gateway_yaml_and_python(tmp_path: Path) -> None:
    assert scan(
        tmp_path,
        "settings.yml",
        "agent_middleware:\n  public: true\n  per_user_budget: unlimited\n",
    ) == ["TRC036"]
    assert scan(tmp_path, "app.py", "LLMGateway(public=True)\n") == ["TRC036"]
    assert scan(tmp_path, "app.py", "LLMGateway(per_user_budget=None)\n") == ["TRC036"]
    assert (
        scan(tmp_path, "app.py", "LLMGateway(public=True, per_user_budget=5)\n") == []
    )
    assert scan(tmp_path, "app.py", "LLMGateway(public=True, **options)\n") == []


def amplification(**changes: object) -> list[dict]:
    events = [
        {"session_id": "s", "span_id": "a", "model": "m", "output_tokens": 1000},
        {
            "session_id": "s",
            "span_id": "b",
            "input_from": "a",
            "model": "m",
            "input_tokens": 60000,
        },
    ]
    events[1].update(changes)
    return events


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({}, ["TRC037"]),
        ({"input_tokens": 9000}, []),
        ({"input_truncated": True}, []),
        ({"context_truncated": True}, []),
        ({"cached": True}, []),
        ({"input_from": "missing"}, []),
        ({"session_id": "other"}, []),
    ],
)
def test_linked_token_amplification(
    tmp_path: Path, changes: dict, expected: list[str]
) -> None:
    assert scan(tmp_path, "trace.json", amplification(**changes)) == expected


def test_sequential_chain_amplification(tmp_path: Path) -> None:
    events = [
        {
            "session_id": "s",
            "model": "m",
            "chain_id": "c",
            "input_tokens": 500,
            "output_tokens": 1000,
        },
        {
            "session_id": "s",
            "model": "m",
            "chain_id": "c",
            "input_tokens": 5000,
            "output_tokens": 8000,
        },
        {
            "session_id": "s",
            "model": "m",
            "chain_id": "c",
            "input_tokens": 70000,
            "output_tokens": 100,
        },
    ]
    assert scan(tmp_path, "trace.json", events) == ["TRC037"]
    events[1]["context_truncated"] = True
    assert scan(tmp_path, "trace.json", events) == []


def test_malformed_missing_and_skipped_files(tmp_path: Path) -> None:
    assert scan_cost_anomalies(tmp_path / "missing").errors
    for name, content in [
        ("bad.json", "{"),
        ("bad.py", "def broken(:\n # completion"),
        ("bad.yaml", "llm_gateway: ["),
        ("resource.json", {"resourceSpans": [None, {"scopeSpans": None}]}),
        ("odd.json", [None, 1, {"model": "m", "attributes": 3, "cost_usd": []}]),
    ]:
        assert scan(tmp_path, name, content) == []
    nested = tmp_path / "tests"
    nested.mkdir()
    (nested / "ai-gateway.json").write_text(
        json.dumps({"llm_gateway": {"public": True}})
    )
    outside = tmp_path / "outside.txt"
    outside.write_text("LLMGateway(public=True)")
    (tmp_path / "linked.py").symlink_to(outside)
    assert not scan_cost_anomalies(tmp_path).findings


def test_findings_do_not_include_trace_content(tmp_path: Path) -> None:
    marker = "private-content-marker"
    events = [call(0.2, input=marker, output=marker) for _ in range(3)]
    path = tmp_path / "trace.json"
    path.write_text(json.dumps(events))
    result = scan_cost_anomalies(path)
    assert [f.rule_id for f in result.findings] == ["TRC033"]
    assert marker not in json.dumps([f.to_dict() for f in result.findings])


def test_opt_in_module_and_sarif(capsys) -> None:
    assert resolve_modules(modules=["cost-anomalies"])[1] == {"cost_anomalies"}
    assert "cost_anomalies" not in resolve_modules()[1]
    assert all("cost-anomalies" not in modules for modules in PROFILES.values())
    combined = resolve_modules(modules=["finops", "cost-anomalies"])[1]
    assert {"optimization", "optimize", "cost_anomalies"} <= combined
    target = FIXTURES / "unsafe"
    code = main(
        [
            "scan",
            str(target),
            "--modules",
            "cost-anomalies",
            "--format",
            "sarif",
            "--fail-on",
            "high",
        ]
    )
    assert code == 1
    run = json.loads(capsys.readouterr().out)["runs"][0]
    catalog = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert sorted(catalog) == IDS
    assert {r["ruleId"] for r in run["results"]} == set(IDS)
    for rule_id in IDS:
        assert RULES[rule_id].scanner == "cost_anomalies"
        assert catalog[rule_id]["help"]["text"]
        assert "CWE" in " ".join(catalog[rule_id]["properties"]["tags"])
    default = scan_auto(target)
    assert not any(f.rule_id in IDS for f in default.findings)
