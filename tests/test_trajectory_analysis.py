"""Tests for opt-in offline trajectory latency and failure-mode analysis."""

import json
from pathlib import Path

import pytest

from remmap.cli import main as cli_main
from remmap.modules import PROFILES, resolve_modules
from remmap.rules import RULES
from remmap.scanners.auto import scan_auto
from remmap.scanners.trace import scan_trace
from remmap.scanners.trajectory_analysis import analyze, scan_trajectory_analysis


def value(v):
    if isinstance(v, bool):
        return {"boolValue": v}
    if isinstance(v, int):
        return {"intValue": str(v)}
    if isinstance(v, float):
        return {"doubleValue": v}
    if isinstance(v, list):
        return {"arrayValue": {"values": [value(x) for x in v]}}
    return {"stringValue": str(v)}

class Builder:
    def __init__(self, trace):
        self.trace = trace
        self.t = 0
        self.spans = []
        self.root = {
            "traceId": trace, "spanId": trace+"-root", "name": "agent",
            "attributes": [{"key":"gen_ai.operation.name","value":value("invoke_agent")}],
        }

    def add(self, name, duration=100, kind="tool", error=None, attrs=None, start=None):
        st = self.t if start is None else start
        a = {"gen_ai.operation.name": "execute_tool" if kind == "tool" else "chat"}
        if kind == "tool":
            a["gen_ai.tool.name"] = name
        else:
            a["gen_ai.request.model"] = name
        a.update(attrs or {})
        sp = {
            "traceId": self.trace,
            "spanId": f"{self.trace}-{len(self.spans)+1}",
            "parentSpanId": self.trace+"-root",
            "name": name,
            "startTimeUnixNano": str(int((1767225600000+st)*1000000)),
            "endTimeUnixNano": str(int((1767225600000+st+duration)*1000000)),
            "attributes": [{"key":k,"value":value(v)} for k,v in a.items()],
            "status": {"code": 2, "message": error} if error else {"code": 1},
        }
        self.spans.append(sp)
        self.t = max(self.t, st+duration)
        return sp

    def finish(self):
        end = max([self.t, 1])+10
        self.root["startTimeUnixNano"] = str(1767225600000*1000000)
        self.root["endTimeUnixNano"] = str(int((1767225600000+end)*1000000))
        self.root["status"] = {"code":1}
        return self.spans+[self.root]


FIXTURES = Path(__file__).parent / "fixtures" / "trajectory_analysis"


def spans_of(data):
    return data["resourceSpans"][0]["scopeSpans"][0]["spans"]


def save(tmp_path, builders, name="agent_trace.json"):
    spans = []
    for b in builders:
        spans.extend(b.spans if any(s["spanId"].endswith("-root") for s in b.spans) else b.finish())
    path = tmp_path / name
    path.write_text(json.dumps({"resourceSpans": [{"scopeSpans": [{"spans": spans}]}]}))
    return path


def save_without_root(tmp_path, b):
    path = tmp_path / "agent_trace.json"
    path.write_text(json.dumps({"resourceSpans": [{"scopeSpans": [{"spans": b.spans}]}]}))
    return path


def scan(tmp_path, *builders):
    result = scan_trajectory_analysis(save(tmp_path, builders))
    assert not result.errors
    return [f.rule_id for f in result.findings]


def test_positive_and_negative_fixtures():
    unsafe = scan_trajectory_analysis(FIXTURES / "unsafe" / "agent_trace.json")
    safe = scan_trajectory_analysis(FIXTURES / "safe" / "agent_trace.json")
    assert not unsafe.errors and not safe.errors
    assert sorted(f.rule_id for f in unsafe.findings) == [f"TRJ{i:03d}" for i in range(1, 7)]
    assert safe.findings == []
    assert unsafe.files_scanned == safe.files_scanned == 1


def test_read_only_heuristic_and_model_barrier(tmp_path):
    b = Builder("t")
    b.add("get_weather", 1200)
    b.add("list_events", 1200)
    assert "TRJ001" in scan(tmp_path, b)

    b = Builder("barrier")
    b.add("get_weather", 1200)
    b.add("planner", 10, kind="llm")
    b.add("list_events", 1200)
    assert "TRJ001" not in scan(tmp_path, b)


@pytest.mark.parametrize("attrs", [
    {"tool.parallelizable": False},
    {"tool.sequential": True},
    {"tool.side_effects": True},
    {"depends_on": "t-1"},
    {"agent.parallel_group": "other", "tool.sequential": True},
])
def test_parallel_exclusions(tmp_path, attrs):
    b = Builder("t")
    b.add("get_weather", 1200)
    b.add("list_events", 1200, attrs=attrs)
    assert "TRJ001" not in scan(tmp_path, b)


@pytest.mark.parametrize("name", ["write_record", "delete_record", "get_and_update_record"])
def test_mutating_tools_are_not_inferred_parallel(tmp_path, name):
    b = Builder("t")
    b.add("get_weather", 1200)
    b.add(name, 1200)
    assert "TRJ001" not in scan(tmp_path, b)


def test_output_dependency_prevents_parallel_recommendation(tmp_path):
    b = Builder("t")
    b.add("get_user", 1200, attrs={"gen_ai.tool.call.result": "customer-identifier"})
    b.add("get_orders", 1200, attrs={"gen_ai.tool.call.arguments": "customer-identifier"})
    assert "TRJ001" not in scan(tmp_path, b)


def test_small_serial_calls_and_distributed_time(tmp_path):
    b = Builder("t")
    b.add("get_weather", 100)
    b.add("list_events", 100)
    assert scan(tmp_path, b) == []

    b = Builder("distributed")
    for name in ["alpha", "beta", "gamma"]:
        for _ in range(3):
            b.add(name, 2000)
    assert "TRJ002" not in scan(tmp_path, b)


def test_nested_time_is_exclusive(tmp_path):
    b = Builder("t")
    parent = b.add("outer_service", 3000)
    child = b.add("inner_service", 2000, start=100)
    child["parentSpanId"] = parent["spanId"]
    _, summary = analyze(save(tmp_path, [b]))
    rows = {r["operation"]: r for r in summary["operations"]}
    assert rows["tool:outer_service"]["exclusive_ms"] == 1000
    assert rows["tool:inner_service"]["exclusive_ms"] == 2000


@pytest.mark.parametrize("message,category", [
    ("request timed out after 30 seconds", "timeout"),
    ("HTTP 429 too many requests", "rate_limit"),
    ("ValidationError: invalid field", "schema_error"),
    ("authentication failed", "authentication"),
    ("permission denied", "authorization"),
    ("connection refused", "connection"),
    ("maximum context length exceeded", "context_limit"),
])
def test_failure_classes_group_across_operations(tmp_path, message, category):
    b = Builder("t")
    for name in ["alpha", "beta", "gamma"]:
        b.add(name, error=message)
    path = save(tmp_path, [b])
    result, summary = analyze(path)
    found = [f for f in result.findings if f.rule_id == "TRJ003"]
    assert len(found) == 1
    assert found[0].metadata["failure_class"] == category
    assert found[0].metadata["count"] == 3
    assert summary["failure_classes"] == {category: 3}


def test_distinct_root_causes_and_cancellations(tmp_path):
    b = Builder("t")
    for i, name in enumerate(["alpha", "beta", "gamma"]):
        b.add(name, error="request timed out", attrs={"root_cause": ["storage", "search", "network"][i]})
    assert "TRJ003" not in scan(tmp_path, b)

    b = Builder("cancelled")
    for name in ["alpha", "beta", "gamma"]:
        b.add(name, error="request cancelled")
    _, summary = analyze(save(tmp_path, [b]))
    assert summary["failure_count"] == 0


def test_declared_causes_combine_different_messages(tmp_path):
    b = Builder("t")
    first = b.add("alpha", error="timeout contacting storage")
    for name in ["beta", "gamma"]:
        b.add(name, error="schema validation failed", attrs={"caused_by": first["spanId"]})
    result = scan_trajectory_analysis(save(tmp_path, [b]))
    found = [f for f in result.findings if f.rule_id == "TRJ003"]
    assert len(found) == 1
    assert found[0].metadata["failure_class"] == "timeout"


def test_retry_storm_is_left_to_existing_rule(tmp_path):
    b = Builder("t")
    for _ in range(4):
        b.add("alpha", error="request timed out", attrs={"fallback.target": "backup"})
    path = save(tmp_path, [b])
    result, summary = analyze(path)
    assert not result.findings
    assert summary["existing_trace_findings"]["TRC015"] == 1
    assert summary["failure_groups"][0]["retry_storm_failures"] == 4
    existing = scan_trace(path)
    assert "TRC015" in {f.rule_id for f in existing.findings}


def test_independent_failures_remain_after_retry_storm(tmp_path):
    b = Builder("t")
    for _ in range(3):
        b.add("alpha", error="request timed out")
    for name in ["beta", "gamma", "delta"]:
        b.add(name, error="request timed out", attrs={"error.handled": True})
    result = scan_trajectory_analysis(save(tmp_path, [b]))
    found = [f for f in result.findings if f.rule_id == "TRJ003"]
    assert len(found) == 1 and found[0].metadata["count"] == 3


@pytest.mark.parametrize("duration", [30000, 30001, 60000])
def test_latency_outlier_boundary(tmp_path, duration):
    b = Builder("t")
    for _ in range(10):
        b.add("render_document", duration)
    for span in b.spans:
        span.pop("parentSpanId", None)
    path = save_without_root(tmp_path, b)
    result, summary = analyze(path)
    existing = {f.rule_id for f in scan_trace(path).findings}
    if duration > 30000:
        assert "TRC017" in existing
        assert summary["existing_trace_findings"]["TRC017"] == 10
        assert not result.findings
        assert summary["operations"][0]["exclusive_ms"] == 0
    else:
        assert "TRC017" not in existing
        assert [f.rule_id for f in result.findings] == ["TRJ002"]


@pytest.mark.parametrize("attrs,forward", [
    ({"error.handled": True}, True),
    ({}, False),
])
def test_feedback_requires_unhandled_forwarding(tmp_path, attrs, forward):
    b = Builder("t")
    b.add("alpha", error="record could not be decoded", attrs=attrs)
    b.add("planner", kind="llm", attrs={
        "gen_ai.input.messages": "record could not be decoded" if forward else "Please continue with cached data"
    })
    assert "TRJ004" not in scan(tmp_path, b)


def test_terminal_error_remains_existing_finding(tmp_path):
    b = Builder("t")
    sp = b.add("alpha", error="record could not be decoded")
    sp.pop("parentSpanId")
    _, summary = analyze(save_without_root(tmp_path, b))
    assert summary["existing_trace_findings"]["TRC021"] == 1
    assert not summary["findings"]


def test_tail_requires_repeated_variation(tmp_path):
    b = Builder("t")
    for i in range(10):
        b.add("render_document", 5000 if i == 9 else 100)
    assert "TRJ005" not in scan(tmp_path, b)

    b = Builder("few")
    for i in range(5):
        b.add("render_document", 5000 if i >= 3 else 100)
    assert "TRJ005" not in scan(tmp_path, b)


@pytest.mark.parametrize("mode", ["success", "disabled", "inapplicable", "recovered", "linked"])
def test_fallback_negative_cases(tmp_path, mode):
    b = Builder("t")
    attrs = {"fallback.target": "backup", "error.handled": True}
    # Use an unhandled error so fallback suppression is tested independently.
    attrs.pop("error.handled")
    if mode == "disabled":
        attrs["fallback.enabled"] = False
    if mode == "inapplicable":
        attrs["fallback.on"] = "rate_limit"
    first = b.add("alpha", error=None if mode == "success" else "request timed out", attrs=attrs)
    if mode == "recovered":
        b.add("alpha")
    elif mode == "linked":
        b.add("other_route", attrs={"fallback.for": first["spanId"]})
    b.add("final_step")
    assert "TRJ006" not in scan(tmp_path, b)


def test_separate_traces_do_not_form_parallel_groups(tmp_path):
    a, b = Builder("a"), Builder("b")
    a.add("get_weather", 1200)
    b.add("get_schedule", 1200)
    assert scan(tmp_path, a, b) == []


def test_jsonl_langsmith_and_declared_critical_path(tmp_path):
    records = [
        {"id": "1", "trace_id": "ls", "run_type": "tool", "name": "alpha",
         "start_time": "2026-01-01T00:00:00Z", "end_time": "2026-01-01T00:00:01Z"},
        {"id": "2", "trace_id": "ls", "run_type": "tool", "name": "beta",
         "start_time": "2026-01-01T00:00:01Z", "end_time": "2026-01-01T00:00:03Z",
         "extra": {"metadata": {"depends_on": "1"}}},
    ]
    path = tmp_path / "agent_trace.jsonl"
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n")
    result, summary = analyze(path)
    assert not result.errors
    assert summary["files_scanned"] == 1
    assert summary["trajectories"][0]["declared_dependency_path_ms"] == 3000
    assert summary["trajectories"][0]["operations"] == ["tool:alpha", "tool:beta"]


def test_duplicate_exports_and_cycles(tmp_path):
    b = Builder("t")
    b.add("alpha", 100, attrs={"depends_on": "t-2"})
    b.add("beta", 100, attrs={"depends_on": "t-1"})
    path = save(tmp_path, [b])
    (tmp_path / "copy_trace.json").write_bytes(path.read_bytes())
    result, summary = analyze(tmp_path)
    assert not result.errors
    assert summary["traces"] == 1
    assert sum(r["calls"] for r in summary["operations"]) == 2


def test_unrelated_invalid_and_missing_inputs(tmp_path):
    (tmp_path / "package.json").write_text('{"name":"example"}')
    (tmp_path / "other.json").write_text('{"setting": true}')
    (tmp_path / "broken.json").write_text("{invalid")
    assert scan_trajectory_analysis(tmp_path).files_scanned == 0
    assert not scan_trajectory_analysis(tmp_path).errors
    assert scan_trajectory_analysis(tmp_path / "broken.json").errors
    assert scan_trajectory_analysis(tmp_path / "missing").errors
    link = tmp_path / "link.json"
    link.symlink_to(FIXTURES / "unsafe" / "agent_trace.json")
    assert not scan_trajectory_analysis(link).findings


def test_module_is_opt_in_and_combines_without_duplicates():
    path = FIXTURES / "unsafe" / "agent_trace.json"
    _, default = resolve_modules()
    assert "trajectory_analysis" not in default
    assert all("trajectory-analysis" not in profile for profile in PROFILES.values())
    assert not any(f.rule_id.startswith("TRJ") for f in scan_auto(path).findings)
    _, selected = resolve_modules(modules=["trajectory-analysis"])
    result = scan_auto(path, allowed_scanners=selected)
    assert sorted(f.rule_id for f in result.findings) == [f"TRJ{i:03d}" for i in range(1, 7)]
    _, both = resolve_modules(modules=["trajectory-analysis", "ai-security"])
    combined = scan_auto(path, allowed_scanners=both)
    assert len([f for f in combined.findings if f.rule_id.startswith("TRJ")]) == 6
    for i in range(1, 7):
        assert RULES[f"TRJ{i:03d}"].scanner == "trajectory_analysis"


def test_cli_help_and_reports(capsys):
    for args in (["scan", "--help"], ["modules", "--help"], ["--help"]):
        with pytest.raises(SystemExit) as exc:
            cli_main(args)
        assert exc.value.code == 0
        out = capsys.readouterr().out
        assert "trajectory-analysis" in out or "trajectory-report" in out
    with pytest.raises(SystemExit) as exc:
        cli_main(["trajectory-report", "--help"])
    assert exc.value.code == 0
    assert "TRJ001-TRJ006" in capsys.readouterr().out

    path = str(FIXTURES / "unsafe" / "agent_trace.json")
    assert cli_main(["trajectory-report", path, "--format", "json"]) == 0
    output = capsys.readouterr().out
    summary = json.loads(output)
    assert summary["failure_count"] == 5
    assert len(summary["findings"]) == 6
    assert "upstream service timed out" not in output
    assert "record could not be decoded" not in output
    assert cli_main(["trajectory-report", path]) == 0
    assert "Failures: 5" in capsys.readouterr().out
    assert cli_main(["trajectory-report", path + ".missing"]) == 2
