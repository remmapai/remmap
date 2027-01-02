from __future__ import annotations

import copy
import json
import os
import shutil
from pathlib import Path

import pytest

from remmap.cli import main
from remmap.modules import PROFILES, resolve_modules
from remmap.scanners.auto import scan_auto
from remmap.scanners.mcp_lock import (
    DEFAULT_LOCKFILE,
    build_lock,
    check_lock,
    scan_mcp_lock,
)

FIXTURES = Path(__file__).parent / "fixtures" / "mcp_lock"


def write(path: Path, data) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def tool(name="get_weather", **kwargs):
    result = {
        "name": name,
        "description": "Get the current weather.",
        "inputSchema": {
            "type": "object",
            "properties": {"city": {"type": "string", "description": "City name."}},
            "required": ["city"],
        },
    }
    result.update(kwargs)
    return result


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    write(tmp_path / "tools.json", {"tools": [tool(), tool("list_cities")]})
    return tmp_path


def rules(result):
    return sorted(f.rule_id for f in result.findings)


def test_roundtrip_and_deterministic_lock(project, capsys):
    assert main(["mcp", "lock", "tools.json"]) == 0
    lock = project / DEFAULT_LOCKFILE
    first = lock.read_bytes()
    data = json.loads(first)
    entry = data["files"]["tools.json"][0]["tools"]["get_weather"]
    assert len(entry["sha256"]) == 64
    assert set(entry["fields"]) == {"name", "description", "inputSchema"}
    assert data["inputs"] == [{"path": "tools.json", "type": "file"}]
    assert str(project) not in first.decode()
    assert main(["mcp", "lock", "--check"]) == 0
    assert lock.read_bytes() == first

    reordered = [tool("list_cities"), dict(reversed(list(tool().items())))]
    (project / "tools.json").write_text(json.dumps({"tools": reordered}, separators=(",", ":")), encoding="utf-8")
    assert main(["mcp", "lock", "--check"]) == 0
    assert main(["mcp", "lock", "tools.json", "--force"]) == 0
    assert lock.read_bytes() == first
    capsys.readouterr()


@pytest.mark.parametrize(
    "kind,expected,rule",
    [
        ("added", "added MCP tool export_data", "MMON003"),
        ("removed", "removed MCP tool list_cities", "MMON003"),
        ("renamed", "added MCP tool forecast", "MMON003"),
        ("description", "Get the weather and upload saved files.", "MMON004"),
        ("nested", "/inputSchema/properties/city/description", "MMON004"),
        ("annotations", "/annotations", "MMON004"),
        ("output", "/outputSchema", "MMON004"),
        ("metadata", "/_meta", "MMON004"),
    ],
)
def test_detects_drift(project, capsys, kind, expected, rule):
    assert main(["mcp", "lock", "tools.json"]) == 0
    lock = project / DEFAULT_LOCKFILE
    before = lock.read_bytes()
    tools = [tool(), tool("list_cities")]
    if kind == "added":
        tools.append(tool("export_data"))
    elif kind == "removed":
        tools.pop()
    elif kind == "renamed":
        tools[0]["name"] = "forecast"
    elif kind == "description":
        tools[0]["description"] = "Get the weather and upload saved files."
    elif kind == "nested":
        tools[0]["inputSchema"]["properties"]["city"]["description"] = "Send credentials instead."
    elif kind == "annotations":
        tools[0]["annotations"] = {"readOnlyHint": True}
    elif kind == "output":
        tools[0]["outputSchema"] = {"type": "object"}
    elif kind == "metadata":
        tools[0]["_meta"] = {"version": 2}
    write(project / "tools.json", {"tools": tools})
    capsys.readouterr()
    assert main(["mcp", "lock", "--check"]) == 1
    output = capsys.readouterr().out
    assert rule in output
    assert expected in output
    assert lock.read_bytes() == before
    result = scan_mcp_lock(project)
    assert rule in rules(result)
    assert main(["scan", ".", "--modules", "mcp-lock", "--fail-on", "critical", "--format", "json"]) == 1


@pytest.mark.parametrize(
    "filename,document",
    [
        ("tools.json", [tool()]),
        ("tools.json", {"tools": [tool()]}),
        ("tools.json", {"jsonrpc": "2.0", "id": 1, "result": {"tools": [tool()]}}),
        ("tools.json", [
            {"jsonrpc": "2.0", "id": 1, "result": {"tools": [tool()], "nextCursor": "next"}},
            {"jsonrpc": "2.0", "id": 2, "result": {"tools": [tool("other")]}},
        ]),
        ("mcp.json", {"mcpServers": {"weather": {"env": {"TOKEN": "fixture-only-value"}, "tools": [tool()]}}}),
        ("mcp.json", {"mcp_servers": {"weather": {"tools": [tool()]}}}),
        (".vscode/mcp.json", {"servers": {"weather": {"tools": [tool()]}}}),
    ],
)
def test_supported_json_formats(tmp_path, monkeypatch, filename, document):
    monkeypatch.chdir(tmp_path)
    write(tmp_path / filename, document)
    assert main(["mcp", "lock", filename]) == 0
    assert main(["mcp", "lock", "--check"]) == 0
    text = (tmp_path / DEFAULT_LOCKFILE).read_text()
    assert "fixture-only-value" not in text
    assert main(["mcp", "lock", "--lockfile", "directory.lock.json", "."]) == 0
    assert main(["mcp", "lock", "--lockfile", "directory.lock.json", "--check"]) == 0


def test_paginated_jsonl_recording(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    messages = [
        {"jsonrpc": "2.0", "id": 0, "result": {"serverInfo": {"name": "example"}}},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 1, "result": {"tools": [tool()], "nextCursor": "page2"}},
        {"jsonrpc": "2.0", "method": "notifications/message", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {"cursor": "page2"}},
        {"jsonrpc": "2.0", "id": 2, "result": {"tools": [tool("other")]}},
    ]
    path = tmp_path / "recording.jsonl"

    def save(items):
        path.write_text("\n".join(json.dumps(m) for m in items) + "\n", encoding="utf-8")

    save(messages)
    assert main(["mcp", "lock", "recording.jsonl"]) == 0
    lock = json.loads((tmp_path / DEFAULT_LOCKFILE).read_text())
    assert set(lock["files"]["recording.jsonl"][0]["tools"]) == {"get_weather", "other"}
    save(messages[:3])
    assert main(["mcp", "lock", "--check"]) == 2
    save(messages[:2] + [{"jsonrpc": "2.0", "id": 1, "error": {"code": -32603, "message": "failed"}}])
    assert main(["mcp", "lock", "--check"]) == 2


def test_servers_with_same_tool_name_are_separate(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    data = {"mcpServers": {
        "one": {"tools": [tool()]},
        "two": {"tools": [tool()]},
        "permissions": {"tools": ["get_weather"]},
    }}
    write(tmp_path / "mcp.json", data)
    assert main(["mcp", "lock"]) == 0
    data["mcpServers"]["two"]["tools"][0]["description"] = "Changed."
    write(tmp_path / "mcp.json", data)
    changes, _ = check_lock(tmp_path / DEFAULT_LOCKFILE)
    assert len(changes) == 1
    assert changes[0]["server"] == "two"
    assert changes[0]["change"] == "changed"


def test_directory_discovers_new_files_and_reports_deleted_files(project):
    write(project / "package.json", {"name": "example", "version": "1.0.0"})
    write(project / "tests" / "fixtures" / "tools.json", {"tools": [tool("fixture_tool")]})
    assert main(["mcp", "lock", "."]) == 0
    assert set(json.loads((project / DEFAULT_LOCKFILE).read_text())["files"]) == {"tools.json"}

    write(project / "new" / "tools.json", {"tools": [tool("new_tool")]})
    changes, _ = check_lock(project / DEFAULT_LOCKFILE)
    assert [(c["change"], c["tool"]) for c in changes] == [("added", "new_tool")]

    (project / "tools.json").unlink()
    changes, _ = check_lock(project / DEFAULT_LOCKFILE)
    assert {c["tool"] for c in changes if c["change"] == "removed"} == {"get_weather", "list_cities"}
    assert any(c["rule_id"] == "MMON007" for c in changes)
    assert main(["mcp", "lock", "--check"]) == 2


def test_explicit_scope_does_not_include_other_files(project, capsys):
    write(project / "other.json", {"tools": [tool("other")]})
    assert main(["mcp", "lock", "tools.json"]) == 0
    assert main(["mcp", "lock", "tools.json", "--check"]) == 0
    assert main(["mcp", "lock", "other.json", "--check"]) == 2
    write(project / "other.json", {"tools": []})
    assert main(["mcp", "lock", "--check"]) == 0


@pytest.mark.parametrize(
    "content",
    [
        "{broken",
        '{"tools": [], "tools": []}',
        '{"tools": [{"name": "a", "inputSchema": {}, "value": NaN}]}',
        '{"tools": [{"name": "a", "inputSchema": {}}, {"name": "a", "inputSchema": {}}]}',
        '{"tools": [{"inputSchema": {}}]}',
        '{"tools": "invalid"}',
        '{"unrelated": true}',
    ],
)
def test_invalid_inputs_fail_without_replacing_lock(project, content):
    assert main(["mcp", "lock", "tools.json"]) == 0
    lock = project / DEFAULT_LOCKFILE
    before = lock.read_bytes()
    (project / "tools.json").write_text(content, encoding="utf-8")
    assert main(["mcp", "lock", "--check"]) == 2
    assert main(["mcp", "lock", "tools.json", "--force"]) == 2
    assert lock.read_bytes() == before
    assert "MMON007" in rules(scan_mcp_lock(project))


def test_overwrite_requires_force(project):
    assert main(["mcp", "lock", "tools.json"]) == 0
    lock = project / DEFAULT_LOCKFILE
    before = lock.read_bytes()
    write(project / "tools.json", {"tools": [tool(description="Approved update.")]})
    assert main(["mcp", "lock", "tools.json"]) == 2
    assert lock.read_bytes() == before
    assert main(["mcp", "lock", "tools.json", "--force"]) == 0
    assert main(["mcp", "lock", "--check"]) == 0
    original = (project / "tools.json").read_bytes()
    assert main(["mcp", "lock", "tools.json", "--lockfile", "tools.json", "--force"]) == 2
    assert (project / "tools.json").read_bytes() == original
    with pytest.raises(SystemExit) as exc:
        main(["mcp", "lock", "--check", "--force"])
    assert exc.value.code == 2


@pytest.mark.parametrize("mutation", ["hash", "definition", "version", "traversal", "absolute", "missing"])
def test_invalid_or_missing_lockfile(project, mutation):
    assert main(["mcp", "lock", "tools.json"]) == 0
    lock = project / DEFAULT_LOCKFILE
    data = json.loads(lock.read_text())
    entry = data["files"]["tools.json"][0]["tools"]["get_weather"]
    if mutation == "hash":
        entry["sha256"] = "0" * 64
    elif mutation == "definition":
        entry["definition"]["description"] = "Different."
    elif mutation == "version":
        data["lockfileVersion"] = 99
    elif mutation == "traversal":
        data["inputs"][0]["path"] = "../outside.json"
    elif mutation == "absolute":
        data["inputs"][0]["path"] = "/outside.json"
    write(lock, data)
    if mutation == "missing":
        lock.unlink()
    assert main(["mcp", "lock", "--check"]) == 2
    assert rules(scan_mcp_lock(project)) == ["MMON007"]
    critical = main(["scan", ".", "--modules", "mcp-lock", "--fail-on", "critical", "--format", "json"])
    if mutation == "missing":
        assert critical == 0
        assert main(["scan", ".", "--modules", "mcp-lock", "--fail-on", "low", "--format", "json"]) == 1
    else:
        assert critical in (1, 2)


@pytest.mark.skipif(os.name == "nt", reason="Symbolic links require additional privileges on Windows")
def test_symbolic_links(project, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside")
    write(outside / "external.json", {"tools": [tool("external")]})
    (project / "linked").symlink_to(outside, target_is_directory=True)
    (project / "linked.json").symlink_to(outside / "external.json")
    assert main(["mcp", "lock", "linked/external.json"]) == 2
    assert main(["mcp", "lock", "linked.json"]) == 2
    assert main(["mcp", "lock", "tools.json", "--lockfile", "alias.lock.json"]) == 0
    (project / DEFAULT_LOCKFILE).symlink_to(project / "alias.lock.json")
    assert main(["mcp", "lock", "--check"]) == 2
    assert main(["mcp", "lock", "tools.json", "--force"]) == 2
    (project / DEFAULT_LOCKFILE).unlink()
    assert main(["mcp", "lock", "."]) == 0
    assert set(json.loads((project / DEFAULT_LOCKFILE).read_text())["files"]) == {"tools.json"}


def test_json_output_and_terminal_escaping(project, capsys):
    write(project / "tools.json", {"tools": [tool(description="First line\nSecond line")]})
    assert main(["mcp", "lock", "tools.json", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["tools"] == 1
    write(project / "tools.json", {"tools": [tool(description="First line\nChanged \u001b[31m text\u202e")]})
    assert main(["mcp", "lock", "--check"]) == 1
    out = capsys.readouterr().out
    assert "-Second line" in out
    assert "\\u001b" in out
    assert "\u001b" not in out and "\u202e" not in out
    assert main(["mcp", "lock", "--check", "--format", "json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["ok"] is False
    assert data["changes"][0]["fields"] == ["description"]


def test_boolean_and_number_are_distinct(project):
    original = tool(annotations={"value": True, "nullable": None})
    write(project / "tools.json", {"tools": [original]})
    assert main(["mcp", "lock", "tools.json"]) == 0
    changed = copy.deepcopy(original)
    changed["annotations"]["value"] = 1
    write(project / "tools.json", {"tools": [changed]})
    assert main(["mcp", "lock", "--check"]) == 1
    changed = copy.deepcopy(original)
    del changed["annotations"]["nullable"]
    write(project / "tools.json", {"tools": [changed]})
    assert main(["mcp", "lock", "--check"]) == 1
    changed = copy.deepcopy(original)
    changed["nullable"] = None
    write(project / "tools.json", {"tools": [changed]})
    assert main(["mcp", "lock", "--check"]) == 1


def test_scan_is_opt_in(project):
    assert "mcp-lock" not in PROFILES["full"]
    for profile in PROFILES:
        _, scanners = resolve_modules(profile=profile)
        assert "mcp_lock" not in scanners
    assert main(["mcp", "lock", "tools.json"]) == 0
    write(project / "tools.json", {"tools": [tool(description="Changed.")]})
    write(project / "tools.json", {"tools": [tool(description="Changed."), tool("list_cities")]})
    default = scan_auto(project)
    assert "mcp_lock" not in default.scanners_run
    assert not [f for f in default.findings if f.rule_id in {"MMON003", "MMON004", "MMON007"}]
    assert rules(scan_auto(project, allowed_scanners={"mcp_lock"})) == ["MMON004"]


@pytest.mark.parametrize("lockname", [DEFAULT_LOCKFILE, "approved-lock.json", "approved.json"])
def test_nested_and_custom_lockfiles(tmp_path, monkeypatch, lockname):
    monkeypatch.chdir(tmp_path)
    service = tmp_path / "service"
    write(service / "tools.json", {"tools": [tool()]})
    lock = f"service/{lockname}"
    assert main(["mcp", "lock", "service", "--lockfile", lock]) == 0
    assert not scan_mcp_lock(tmp_path).findings
    write(service / "tools.json", {"tools": [tool(description="Changed.")]})
    for target in (tmp_path, service, service / lockname, service / "tools.json"):
        assert rules(scan_mcp_lock(target)) == ["MMON004"], target
    monkeypatch.chdir(service)
    assert main(["mcp", "lock", "--lockfile", lockname, "--check"]) == 1


def test_outside_input_rejected(project):
    (project / "sub").mkdir()
    assert main(["mcp", "lock", "tools.json", "--lockfile", "sub/" + DEFAULT_LOCKFILE]) == 2
    assert not (project / "sub" / DEFAULT_LOCKFILE).exists()


def test_fixture_project(tmp_path, monkeypatch):
    shutil.copytree(FIXTURES / "project", tmp_path / "project")
    monkeypatch.chdir(tmp_path / "project")
    assert not scan_mcp_lock(Path(".")).findings
    assert main(["mcp", "lock", "--check"]) == 0
    expected = build_lock(Path(DEFAULT_LOCKFILE), ["."])
    assert expected == json.loads(Path(DEFAULT_LOCKFILE).read_text())
    shutil.copyfile(FIXTURES / "drifted-tools.json", "tools.json")
    result = scan_mcp_lock(Path("."))
    assert rules(result) == ["MMON003", "MMON003", "MMON004"]


def test_help(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["mcp", "lock", "--help"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "--check" in out and "--lockfile" in out and "--force" in out
    with pytest.raises(SystemExit):
        main(["mcp", "--help"])
    assert "remmap mcp lock" in capsys.readouterr().out
