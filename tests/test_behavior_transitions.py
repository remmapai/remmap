"""Tests for optional learned tool transitions and cross-file sessions."""

import copy
import json

import pytest

from remmap.cli import main as cli_main
from remmap.scanners import behavior_baseline as bb
from remmap.scanners.auto import scan_auto
from remmap.scanners.behavior_transitions import parse_time


def event(tool, session="current", agent="assistant", **extra):
    data = {
        "type": "tool_call",
        "session_id": session,
        "agent_id": agent,
        "tool": tool,
        "arguments": {},
    }
    data.update(extra)
    return {k: v for k, v in data.items() if v is not None}


def write(path, events):
    path.parent.mkdir(parents=True, exist_ok=True)
    content = "".join(json.dumps(e) + "\n" for e in events)
    if path.suffix == ".json":
        content = json.dumps({"events": events})
    path.write_text(content, encoding="utf-8")
    return path


def learn(tmp_path, sequences=None, **options):
    root = tmp_path / "reference"
    root.mkdir(exist_ok=True)
    if sequences is None:
        sequences = [["read_file", "review_changes", "write_file"]] * 5
    events = []
    for i, sequence in enumerate(sequences):
        events.extend(event(tool, session=f"reference-{i}") for tool in sequence)
    write(root / "reference.jsonl", events)
    return bb.learn_baseline(root, salt="test-salt", **options)[0]


def evaluate(tmp_path, model, files, **options):
    root = tmp_path / "evaluated"
    root.mkdir(exist_ok=True)
    bb.save_baseline(
        model, root / bb.BASELINE_NAME, force=(root / bb.BASELINE_NAME).exists()
    )
    for name, events in files.items():
        write(root / name, events)
    return bb.analyze(root, **options)


def ids(result):
    return sorted(f.rule_id for f in result[0].findings)


def test_transitions_are_separately_opt_in(tmp_path):
    normal = learn(tmp_path)
    assert all("transitions" not in p for p in normal["profiles"])
    assert "cross_file" not in normal
    sequence = [event(t) for t in ["read_file", "write_file", "review_changes"]]
    assert ids(evaluate(tmp_path, normal, {"trace.jsonl": sequence})) == []

    model = learn(tmp_path, learn_transitions=True)
    result = evaluate(tmp_path, model, {"trace.jsonl": sequence})
    assert ids(result) == ["BHV005"]
    finding = result[0].findings[0]
    assert finding.line == 2
    assert finding.metadata["transition_count"] == 1
    assert finding.metadata["cross_file"] is False
    serialized = json.dumps(model)
    assert "reference-0" not in serialized
    assert "review_changes" not in serialized


@pytest.mark.parametrize(
    "sequence",
    [
        ["read_file", "review_changes", "write_file"],
        ["read_file", "read_file", "review_changes", "write_file", "write_file"],
        ["review_changes", "write_file"],
        ["write_file"],
    ],
)
def test_known_repeated_and_partial_sequences_are_normal(tmp_path, sequence):
    model = learn(tmp_path, learn_transitions=True)
    assert (
        ids(evaluate(tmp_path, model, {"trace.jsonl": [event(t) for t in sequence]}))
        == []
    )


def test_repeated_deviations_are_grouped_and_unknown_tools_not_duplicated(tmp_path):
    model = learn(tmp_path, learn_transitions=True)
    sequence = [
        "read_file",
        "write_file",
        "read_file",
        "write_file",
        "unknown_tool",
        "read_file",
    ]
    result = evaluate(tmp_path, model, {"trace.jsonl": [event(t) for t in sequence]})
    assert ids(result) == ["BHV001", "BHV005"]
    transition = next(f for f in result[0].findings if f.rule_id == "BHV005")
    assert transition.metadata["transition_count"] == 2
    assert "2 transitions" in transition.message


def test_parallel_calls_and_results(tmp_path):
    parallel = {
        "role": "assistant",
        "session_id": "current",
        "agent_id": "assistant",
        "tool_calls": [
            {"id": "a", "function": {"name": "read_file", "arguments": "{}"}},
            {"id": "b", "function": {"name": "review_changes", "arguments": "{}"}},
        ],
    }
    final = event("write_file")
    root = tmp_path / "parallel-reference"
    events = []
    for i in range(3):
        for item in [parallel, final]:
            item = copy.deepcopy(item)
            item["session_id"] = f"ref-{i}"
            events.append(item)
    write(root / "ref.jsonl", events)
    model, _ = bb.learn_baseline(root, min_sessions=3, learn_transitions=True)
    ignored = {
        "role": "tool",
        "session_id": "current",
        "agent_id": "assistant",
        "content": "write_file then read_file",
    }
    blocked = event("write_file", status="blocked")
    result = evaluate(
        tmp_path, model, {"trace.jsonl": [parallel, ignored, blocked, final]}
    )
    assert ids(result) == []


def test_insufficient_support_flexible_and_allowed_tools(tmp_path):
    sequences = [
        ["read_file", "review_changes"],
        ["read_file", "review_changes"],
        ["write_file", "read_file"],
        ["delete_file"],
        ["delete_file"],
    ]
    model = learn(
        tmp_path, sequences, learn_transitions=True, allow_tools=["search_archive"]
    )
    # write_file has an outgoing transition in only one reference session.
    result = evaluate(
        tmp_path,
        model,
        {
            "trace.jsonl": [
                event("write_file"),
                event("delete_file", session="other"),
            ]
        },
    )
    assert ids(result) == []
    result = evaluate(
        tmp_path,
        model,
        {
            "trace.jsonl": [
                event("write_file"),
                event("delete_file"),
                event("read_file", session="allowed"),
                event("search_archive", session="allowed"),
                event("delete_file", session="allowed"),
            ]
        },
    )
    assert ids(result) == []

    flexible = learn(
        tmp_path,
        [["read_file", tool] for tool in ["alpha", "beta", "gamma", "delta", "epsilon"]]
        + [["search_archive"]],
        learn_transitions=True,
    )
    result = evaluate(
        tmp_path,
        flexible,
        {"trace.jsonl": [event("read_file"), event("search_archive")]},
    )
    assert ids(result) == []


def test_cross_file_is_opt_in_and_detects_boundary_transition(tmp_path):
    first = [event("read_file", timestamp="2027-01-01T10:00:01Z")]
    second = [event("write_file", timestamp="2027-01-01T10:00:02Z")]
    files = {"part-1.jsonl": second, "part-2.jsonl": first}
    normal = learn(tmp_path, learn_transitions=True)
    result = evaluate(tmp_path, normal, files)
    assert ids(result) == []
    assert result[1]["compared_sessions"] == 2

    result = bb.analyze(tmp_path / "evaluated", cross_file=True)
    assert ids(result) == ["BHV005"]
    finding = result[0].findings[0]
    assert finding.target == "part-1.jsonl"
    assert finding.metadata["cross_file"] is True
    assert result[1]["compared_sessions"] == 1


def test_saved_cross_file_setting_works_in_scanner(tmp_path):
    model = learn(tmp_path, learn_transitions=True, cross_file=True)
    assert model["cross_file"] is True
    evaluate(
        tmp_path,
        model,
        {
            "part-2.jsonl": [event("review_changes"), event("read_file")],
            "part-10.jsonl": [event("write_file")],
            "part-1.jsonl": [event("read_file")],
        },
    )
    result = scan_auto(tmp_path / "evaluated", allowed_scanners={"behavior_baseline"})
    # Natural order: read -> review -> read -> write.
    assert sorted(f.rule_id for f in result.findings) == ["BHV005", "BHV005"]
    assert not scan_auto(tmp_path / "evaluated").findings


def test_cross_file_deduplication_and_combined_volume(tmp_path):
    model = learn(tmp_path, cross_file=True)
    files = {
        "a.jsonl": [event("read_file", call_id=f"call-{i}") for i in range(15)],
        "b.jsonl": [event("read_file", call_id=f"call-{i}") for i in range(10, 25)],
    }
    result = evaluate(tmp_path, model, files)
    assert ids(result) == ["BHV004"]
    assert result[0].findings[0].metadata["call_count"] == 25

    separate = learn(tmp_path)
    assert ids(evaluate(tmp_path, separate, files)) == []


def test_cross_file_keeps_separate_sessions_agents_tasks_and_anonymous_files(tmp_path):
    model = learn(tmp_path, learn_transitions=True, cross_file=True)
    files = {
        "a.jsonl": [event("write_file", session="one")],
        "b.jsonl": [event("read_file", session="two")],
        "c.jsonl": [event("read_file", session="one", agent="different")],
        "d.jsonl": [event("read_file", session="one", task_type="different")],
        "e.jsonl": [event("write_file", session=None)],
        "f.jsonl": [event("read_file", session=None)],
    }
    result = evaluate(tmp_path, model, files)
    assert ids(result) == []
    assert result[1]["compared_sessions"] == 4
    assert result[1]["sessions_without_profile"] == 2


def test_cross_file_respects_separate_discovered_baselines(tmp_path):
    model = learn(tmp_path, learn_transitions=True, cross_file=True)
    result = evaluate(tmp_path, model, {"a.jsonl": [event("write_file")]})
    assert ids(result) == []
    root = tmp_path / "evaluated"
    (root / "nested").mkdir()
    bb.save_baseline(model, root / "nested" / bb.BASELINE_NAME)
    write(root / "nested" / "b.jsonl", [event("read_file")])
    result = bb.analyze(root)
    assert ids(result) == []
    assert result[1]["compared_sessions"] == 2


def test_learning_combines_fragments_and_shares_exclusions(tmp_path):
    root = tmp_path / "split"
    starts, middles, ends = [], [], []
    for i in range(3):
        sid = f"ref-{i}"
        middles.append(event("read_file", session=sid))
        ends.append(event("write_file", session=sid))
    starts.append(
        {"type": "session_start", "session_id": "excluded", "baseline_exclude": True}
    )
    middles.append(event("delete_file", session="excluded"))
    write(root / "1-start.jsonl", starts)
    write(root / "2-middle.jsonl", middles)
    write(root / "3-end.jsonl", ends)

    model, summary = bb.learn_baseline(
        root, min_sessions=3, learn_transitions=True, cross_file=True
    )
    assert summary["sessions"] == 3
    assert summary["excluded_sessions"] == 1
    assert model["profiles"][0]["max_calls"] == 2
    assert len(model["profiles"][0]["tools"]) == 2

    result = evaluate(
        tmp_path,
        model,
        {
            "1.jsonl": [event("read_file")],
            "2.jsonl": [event("write_file")],
        },
    )
    assert ids(result) == []
    assert result[1]["compared_sessions"] == 1


def test_trace_identifiers_and_duplicate_files(tmp_path):
    model = learn(tmp_path, learn_transitions=True, cross_file=True)
    a = {
        "type": "tool_call",
        "trace_id": "trace-1",
        "agent_id": "assistant",
        "tool": "read_file",
    }
    b = dict(a, tool="write_file")
    result = evaluate(tmp_path, model, {"a.jsonl": [a], "b.jsonl": [b], "c.jsonl": [a]})
    assert ids(result) == ["BHV005"]
    assert result[1]["compared_sessions"] == 1


@pytest.mark.parametrize(
    "mutation",
    [
        lambda m: m.update(cross_file="yes"),
        lambda m: m["profiles"][0].update(transitions=None),
        lambda m: m["profiles"][0]["transitions"].update(
            edges=[{"from": [], "to": "x"}]
        ),
        lambda m: m["profiles"][0]["transitions"].update(sources=[{}]),
        lambda m: m["profiles"][0]["transitions"].update(unexpected=[]),
    ],
)
def test_invalid_extended_baseline_is_rejected(tmp_path, mutation):
    model = learn(tmp_path, learn_transitions=True, cross_file=True)
    mutation(model)
    path = tmp_path / "invalid.json"
    path.write_text(json.dumps(model))
    with pytest.raises(ValueError):
        bb.load_baseline(path)


@pytest.mark.parametrize(
    "data, expected",
    [
        ({"timestamp": "2027-01-01T00:00:00Z"}, 1798761600.0),
        ({"timestamp": "2027-01-01T01:00:00+01:00"}, 1798761600.0),
        ({"startTimeUnixNano": "1798761600000000000"}, 1798761600.0),
        ({"timestamp": 1798761600000}, 1798761600.0),
        ({"timestamp": "2027-01-01T00:00:00"}, None),
        ({"timestamp": True}, None),
        ({"timestamp": float("nan")}, None),
        ({"arguments": {"timestamp": 1798761600}}, None),
    ],
)
def test_recorded_times(data, expected):
    assert parse_time(data) == expected


def test_cli_learns_transitions_and_combines_files(tmp_path, capsys):
    learn(tmp_path)
    output = tmp_path / "baseline.json"
    assert (
        cli_main(
            [
                "behavior-baseline",
                "learn",
                str(tmp_path / "reference"),
                "--learn-transitions",
                "--output",
                str(output),
            ]
        )
        == 0
    )
    root = tmp_path / "evaluated"
    write(root / "a.jsonl", [event("read_file")])
    write(root / "b.jsonl", [event("write_file")])
    capsys.readouterr()
    assert (
        cli_main(
            [
                "behavior-baseline",
                "check",
                str(root),
                "--baseline",
                str(output),
                "--cross-file",
                "--format",
                "json",
            ]
        )
        == 0
    )
    report = json.loads(capsys.readouterr().out)
    assert [f["rule_id"] for f in report["findings"]] == ["BHV005"]
