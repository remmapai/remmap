import json

import pytest

from remmap.cli import main
from remmap.scanners.trace import is_trace_file
from remmap.scanners.trace_tool_usage import analyze, dedicated_grant, has_tool_grants


@pytest.mark.parametrize("key", ["events", "spans"])
@pytest.mark.parametrize("value", [[433, "key", "Space", 1], [], "text", 7, None, True])
def test_nonobject_events_are_not_grants(key, value, tmp_path):
    doc = {"game": "demo", key: [value]}
    assert dedicated_grant(value) is False
    assert has_tool_grants(doc) is False
    path = tmp_path / "recording.json"
    path.write_text(json.dumps(doc))
    assert has_tool_grants({"resourceSpans": [{"scopeSpans": [doc]}]}) is False
    if key == "events":
        assert is_trace_file(path, path.read_text()) is False
    grant = {"type": "tool_grants", "agent": "demo-agent", "tools": ["lookup"]}
    doc[key].append(grant)
    assert has_tool_grants(doc) is True
    analyze(json.dumps(doc), ".json")
    with pytest.raises(ValueError):
        analyze(json.dumps(doc), ".json", strict=True)


def test_automatic_scan_continues_after_nonobject_events(tmp_path):
    (tmp_path / "game.json").write_text(
        json.dumps({"events": [[1, "key", "A", 1]], "spans": [None]})
    )
    (tmp_path / "trace.json").write_text(
        json.dumps(
            {
                "events": [
                    {"type": "tool_grants", "agent": "demo-agent", "tools": ["lookup"]}
                ]
            }
        )
    )
    output = tmp_path / "result.json"
    code = main(["scan", str(tmp_path), "--format", "json", "--output", str(output)])
    assert code in (0, 1)
    report = json.loads(output.read_text())
    assert not report.get("errors")
    assert report["files_scanned"] >= 1
