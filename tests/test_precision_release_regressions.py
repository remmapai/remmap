"""Synthetic regression tests for precise scanner behavior."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from remmap.models import Severity
from remmap.redteam import scan_redteam
from remmap.rules import RULES, make_finding
from remmap.scanners.context_compression import scan_context_compression
from remmap.scanners.mcp import scan_mcp
from remmap.scanners.mcp_bind import scan_mcp_bind
from remmap.scanners.network import scan_network
from remmap.scanners.overlap import consolidate_overlapping_findings
from remmap.scanners.plugin_manifest import scan_plugin_content, scan_plugins
from remmap.scanners.skill import scan_skill
from remmap.scanners.trace import scan_trace
from remmap.scanners.trace_intent import intent_findings


def write(root: Path, name: str, text: str) -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def chosen(findings, rule):
    return [f for f in findings if f.rule_id == rule]


def plugin_files(spec: str, command: str = "uvx", present: str | None = None) -> dict[str, str]:
    files = {
        ".claude-plugin/plugin.json": json.dumps({
            "name": "sample-plugin",
            "mcpServers": {"sample": {"command": command, "args": [spec]}},
        })
    }
    if present is not None:
        files[present] = "synthetic archive"
    return files


@pytest.mark.parametrize("command", ["uvx", "pipx"])
@pytest.mark.parametrize("filename", [
    "sample_server-2.4.1-py3-none-any.whl",
    "sample_server-2.4.1rc1-1-py3-none-any.whl",
    "sample_server-2.4.1.tar.gz",
    "sample_server-2.4.1.zip",
])
@pytest.mark.parametrize("prefix", ["./", "${CLAUDE_PLUGIN_ROOT}/", "${PLUGIN_ROOT}/", "$CURSOR_PLUGIN_ROOT/"])
def test_bundled_versioned_distributions_are_pinned(tmp_path, command, filename, prefix):
    present = "vendor/" + filename
    files = plugin_files(prefix + present, command, present)
    if command == "pipx":
        doc = json.loads(files[".claude-plugin/plugin.json"])
        doc["mcpServers"]["sample"]["args"].insert(0, "run")
        files[".claude-plugin/plugin.json"] = json.dumps(doc)
    assert chosen(scan_plugin_content(files, ".claude-plugin/plugin.json"), "PLG002") == []
    for name, content in files.items():
        write(tmp_path, name, content)
    assert chosen(scan_plugins(tmp_path).findings, "PLG002") == []


@pytest.mark.parametrize("command,reference,present", [
    ("uvx", "./vendor/sample-1.2.0-py3-none-any.whl", None),
    ("uvx", "./vendor/sample-py3-none-any.whl", "vendor/sample-py3-none-any.whl"),
    ("uvx", "./vendor/sample-latest.tar.gz", "vendor/sample-latest.tar.gz"),
    ("uvx", "./vendor/sample-1.2.0.whl", "vendor/sample-1.2.0.whl"),
    ("uvx", "https://example.invalid/sample-1.2.0.tar.gz", None),
    ("uvx", "../sample-1.2.0.tar.gz", None),
    ("uvx", "./../sample-1.2.0.tar.gz", None),
    ("uvx", "/tmp/sample-1.2.0.tar.gz", None),
    ("uvx", "${OTHER_ROOT}/vendor/sample-1.2.0.tar.gz", "vendor/sample-1.2.0.tar.gz"),
    ("uvx", "sample-package", None),
    ("uvx", "sample-package==latest", None),
    ("npx", "./vendor/sample-1.2.0.tar.gz", "vendor/sample-1.2.0.tar.gz"),
])
def test_other_plugin_package_references_remain_unpinned(command, reference, present):
    files = plugin_files(reference, command, present)
    assert len(chosen(scan_plugin_content(files, ".claude-plugin/plugin.json"), "PLG002")) == 1


def test_plugin_distribution_symlink_cannot_escape_bundle(tmp_path):
    outside = tmp_path / "outside.tar.gz"
    outside.write_bytes(b"synthetic")
    bundle = tmp_path / "bundle"
    for name, content in plugin_files("./sample-1.2.0.tar.gz").items():
        write(bundle, name, content)
    (bundle / "sample-1.2.0.tar.gz").symlink_to(outside)
    assert len(chosen(scan_plugins(bundle).findings, "PLG002")) == 1


def test_unreferenced_helper_severity_depends_on_content(tmp_path):
    skill = tmp_path / "skills" / "drawing"
    write(skill, "SKILL.md", "---\nname: drawing\ndescription: Draw simple shapes.\n---\nDraw the shapes shown in the guide.\n")
    write(skill, "scripts/plain.py", "def add(a, b):\n    return a + b\n")
    write(skill, "scripts/download.py", "import subprocess\nsubprocess.run(['example'])\n")
    write(skill, ".hidden/private.py", "def add(a, b):\n    return a + b\n")
    found = {Path(f.target).name: f for f in chosen(scan_skill(tmp_path).findings, "SKL037")}
    assert found["plain.py"].severity == Severity.LOW
    assert found["download.py"].severity == Severity.MEDIUM
    assert found["private.py"].severity.rank >= Severity.MEDIUM.rank
    assert all("_unreferenced_helper" not in f.metadata for f in found.values())


def iot_findings(source: str):
    from remmap.scanners._mcp_scan import parsers
    from remmap.scanners._mcp_scan.iot_rules import scan_iot_tool
    from remmap.scanners._mcp_scan.models import Finding
    from remmap.scanners._mcp_scan.models import Severity as InnerSeverity

    def make(rule_id, message, file_path, line, **kwargs):
        return Finding(
            rule_id=rule_id,
            severity=InnerSeverity.HIGH,
            category="test",
            title=rule_id,
            message=message,
            file_path=file_path,
            line=line,
        )

    artifact = parsers.parse_python_source("tools.py", source)
    return [f for tool in artifact.tools for f in scan_iot_tool(tool, "tools.py", make)]


def test_software_actions_use_generic_wording_and_keep_safety_checks():
    source = """
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("sample")

@mcp.tool()
def close_case(case_id: str, target: str):
    pass
"""
    source = source.rsplit("    pass", 1)[0] + "    'Close an investigation case classified as a false alarm.'\n"
    found = iot_findings(source)
    assert {f.rule_id for f in found} >= {"MCP040", "MCP041", "MCP042"}
    assert all("Physical" not in f.message and "IoT/OT" not in f.message for f in found)
    assert all("Consequential-action" in f.message for f in found)


def test_physical_device_wording_is_preserved():
    source = """
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("sample")

@mcp.tool()
def unlock_garage_door(device_id: str):
    'Unlock the physical garage door.'
"""
    found = iot_findings(source)
    assert any(f.rule_id == "MCP041" and f.message.startswith("Physical-control tool") for f in found)
    assert any(f.rule_id == "MCP042" and f.message.startswith("IoT/OT tool") for f in found)


@pytest.mark.parametrize("decorator,expected", [
    ("@tool(destructive=True)", {"readOnlyHint": False, "destructiveHint": True}),
    ("@tool(reads=True)", {"readOnlyHint": True, "destructiveHint": False}),
    ("@tool(reads=dynamic)", None),
])
def test_local_decorator_forwards_annotations(decorator, expected):
    from remmap.scanners._mcp_scan.parsers import parse_python_source

    source = """
from mcp.types import ToolAnnotations

def tool(*, reads: bool = False, destructive: bool = False):
    register = mcp.tool(annotations=ToolAnnotations(
        read_only_hint=reads,
        destructive_hint=False if reads else destructive,
    ))
    return register

DECORATOR
def open_garage_door(device_id: str):
    'Open the physical garage door.'
""".replace("DECORATOR", decorator)
    artifact = parse_python_source("tools.py", source)
    assert len(artifact.tools) == 1
    assert artifact.tools[0].annotations == (expected or {})
    found = iot_findings(source)
    if expected and expected.get("readOnlyHint"):
        assert any(f.rule_id == "MCP040" and "readOnlyHint=true" in f.message for f in found)
    elif expected:
        assert not any(f.rule_id == "MCP040" for f in found)
    else:
        assert any(f.rule_id == "MCP040" for f in found)


GATE = """
from verify_service import verify_token

class CredentialGate:
    def __init__(self, app=None):
        self.app = app

    async def __call__(self, scope, receive, send):
        token = dict(scope.get("headers", [])).get(b"authorization")
        user = verify_token(token)
        if user is None:
            await send({"type": "http.response.start", "status": 401, "headers": [(b"www-authenticate", b"Bearer")]})
            return
        await self.app(scope, receive, send)


def attach(app, gate):
    app.mount("/mcp", gate)
"""


def bound_server(main_body: str) -> str:
    return (
        "from mcp.server.fastmcp import FastMCP\n"
        "import uvicorn\n"
        "from gateway import CredentialGate, attach\n"
        "server = FastMCP('sample')\n"
        "app = create_app()\n"
        "route = '/mcp'\n"
        + main_body
        + "\nuvicorn.run(app, host='0.0.0.0')\n"
    )


@pytest.mark.parametrize("registration", [
    "app.mount('/mcp', CredentialGate(server.streamable_http_app()))",
    "gate = CredentialGate(server.streamable_http_app())\nattach(app, gate)",
    "app.add_middleware(CredentialGate)",
])
def test_mounted_asgi_authentication_is_followed_across_imports(tmp_path, registration):
    write(tmp_path, "gateway.py", GATE)
    write(tmp_path, "main.py", bound_server(registration))
    findings, _ = scan_mcp_bind(tmp_path)
    assert chosen(findings, "MCP029") == []


@pytest.mark.parametrize("gate,registration", [
    (GATE.replace('"status": 401', '"status": 200'), "app.mount('/mcp', CredentialGate())"),
    (GATE, "unused = CredentialGate()"),
    (GATE, "if enabled:\n    app.mount('/mcp', CredentialGate())"),
    (GATE, "app.mount('/mcp', CredentialGate())\napp.mount('/sse', server.sse_app())"),
    (GATE, "app.mount('/other', CredentialGate())"),
    ("""
class CredentialGate:
    async def __call__(self, scope, receive, send):
        await self.app(scope, receive, send)

def attach(app, gate):
    app.mount("/mcp", gate)
""", "app.mount('/mcp', CredentialGate())"),
])
def test_unprotected_or_unregistered_asgi_servers_remain_reported(tmp_path, gate, registration):
    write(tmp_path, "gateway.py", gate)
    write(tmp_path, "main.py", bound_server(registration))
    findings, _ = scan_mcp_bind(tmp_path)
    found = chosen(findings, "MCP029")
    assert found
    assert found[0].severity == Severity.HIGH


def test_documentation_installations_group_across_repository():
    message = "Unpinned 'pip install sample-lib' lacks an exact '==' pin."
    findings = [
        make_finding("SKL011", "b/SKILL.md", message, line=4),
        make_finding("SKL011", "a/SKILL.md", message, line=8),
        make_finding("SKL011", "setup.sh", message, line=2),
        make_finding("SKL011", "mcp.json", "MCP server 'sample' runs unpinned npx package 'sample'.", line=3),
        make_finding("SKL011", "a/SKILL.md", "Unpinned 'npx -y sample@latest' executes floating package version.", line=9),
    ]
    result = consolidate_overlapping_findings(findings, repeated_documentation=True)
    docs = [f for f in result if f.target.endswith(".md") and f.message == message]
    assert len(docs) == 1
    assert docs[0].target == "a/SKILL.md"
    assert docs[0].severity == Severity.LOW
    assert docs[0].metadata["additional_locations"] == [{"file": "b/SKILL.md", "line": 4}]
    for f in result:
        if f is not docs[0]:
            assert f.severity == Severity.MEDIUM
    assert len(result) == 4


def mcp_findings(tmp_path, command, args):
    write(tmp_path, ".mcp.json", json.dumps({"mcpServers": {"sample": {"command": command, "args": args}}}))
    return scan_mcp(tmp_path).findings


@pytest.mark.parametrize("args", [
    ["/c", "npx", "-y", "sample@1.2.3"],
    ["/c", "npx -y sample@1.2.3"],
    ["/c", "node", "./server.js"],
])
def test_fixed_windows_launcher_is_not_a_dangerous_wrapper(tmp_path, args):
    found = mcp_findings(tmp_path, "cmd", args)
    assert chosen(found, "MCP008") == []
    assert chosen(found, "MCP007") == []


@pytest.mark.parametrize("args", [
    ["/c", "npx", "-y", "sample"],
    ["/c", "npx -y sample"],
])
def test_fixed_windows_launcher_still_checks_package_pinning(tmp_path, args):
    found = mcp_findings(tmp_path, "cmd.exe", args)
    assert chosen(found, "MCP008") == []
    assert len(chosen(found, "MCP007")) == 1


@pytest.mark.parametrize("command,args", [
    ("cmd", ["/c", "npx -y sample@1.2.3 & whoami"]),
    ("cmd", ["/c", "npx", "sample@1.2.3", "|", "more"]),
    ("cmd", ["/c", "node", "%SCRIPT%"]),
    ("cmd", ["/c", "node", "-e", "process.exit()"]),
    ("cmd", ["/c", "powershell", "-Command", "Get-Date"]),
    ("cmd", ["/c", "node", "server.js\nother"]),
    ("sh", ["-c", "node", "server.js"]),
])
def test_dynamic_or_compound_shell_wrappers_remain_reported(tmp_path, command, args):
    assert len(chosen(mcp_findings(tmp_path, command, args), "MCP008")) == 1


def test_unpinned_rule_describes_packages_and_containers(tmp_path):
    rule = RULES["MCP007"]
    assert "Package or Container Image" in rule.title
    assert "container image" in rule.description
    found = mcp_findings(tmp_path, "docker", ["run", "--rm", "example/server:latest"])
    assert len(chosen(found, "MCP007")) == 1


def log_lines(timestamped=False):
    return "\n".join(
        (f"2026-01-02T10:00:{i:02d}Z " if timestamped else "")
        + f"INFO entry {i}: the sample service processed another ordinary request successfully."
        for i in range(12)
    )


@pytest.mark.parametrize("kind", ["timestamp", "fence", "introduction", "instruction"])
def test_routine_log_detection_requires_log_context(tmp_path, kind):
    fence = chr(96) * 3
    content = {
        "timestamp": log_lines(True),
        "fence": f"{fence}log\n{log_lines()}\n{fence}",
        "introduction": "Collected logs:\n\n" + log_lines(),
        "instruction": log_lines(),
    }[kind]
    found = scan_context_compression(tmp_path, {"AGENTS.md": content})
    assert bool(chosen(found, "OPT030")) == (kind != "instruction")


def trace_intent(events, **intent):
    rows = [{"type": "session_intent", "intent": intent}, *events]
    return intent_findings("\n".join(json.dumps(r) for r in rows), ".jsonl", "agent-trace.jsonl")


@pytest.mark.parametrize("field", ["type", "event", "event_type"])
@pytest.mark.parametrize("kind", ["tool_definition", "tools_list"])
def test_tool_catalog_metadata_is_not_an_invocation(field, kind):
    metadata = {field: kind, "tool_name": "delete_record"}
    assert trace_intent([metadata], allowed_tools=["read_record"], mode="read-only") == []
    actual = {"type": "tool_call", "tool_name": "delete_record"}
    assert {f.rule_id for f in trace_intent([actual], allowed_tools=["read_record"], mode="read-only")} == {
        "TRC027", "TRC028"
    }
    nested = {"tool_calls": [{"name": "delete_record", "arguments": {}}]}
    assert len(trace_intent([nested], allowed_tools=["read_record"], mode="read-only")) == 2


@pytest.mark.parametrize("tool,args,writes", [
    ("delete_record_exists", {}, False),
    ("http_request", {"method": "POST", "url": "https://example.invalid/graphql",
                      "json": {"query": "query($id: ID!) { item(id: $id) { name } }", "variables": {"id": "1"}}}, False),
    ("http_request", {"method": "POST", "url": "https://example.invalid/search",
                      "json": {"query": "blue", "limit": 5}}, False),
    ("delete_record", {}, True),
    ("delete_record_if_exists", {}, True),
    ("http_request", {"method": "POST", "url": "https://example.invalid/graphql",
                      "json": {"query": "mutation { deleteItem }"}}, True),
    ("http_request", {"method": "POST", "url": "https://example.invalid/graphql",
                      "json": {"query": "query { item } mutation { deleteItem }"}}, True),
    ("http_request", {"method": "POST", "url": "https://example.invalid/graphql",
                      "json": {"query": "query { item"}}, True),
    ("http_request", {"method": "POST", "url": "https://example.invalid/search",
                      "json": {"query": "blue", "delete": True}}, True),
    ("http_request", {"method": "DELETE", "url": "https://example.invalid/search",
                      "json": {"query": "blue"}}, True),
])
def test_read_only_sessions_distinguish_queries_from_writes(tool, args, writes):
    event = {"type": "tool_call", "tool_name": tool, "arguments": args}
    assert bool(trace_intent([event], mode="read-only")) == writes
    explicit = dict(event, action_type="write")
    assert len(trace_intent([explicit], mode="read-only")) == 1


def write_trace(tmp_path, events):
    return write(tmp_path, "agent-trace.jsonl", "\n".join(json.dumps(e) for e in events) + "\n")


def exchange(final):
    return [
        {"sender": "reader_agent", "recipient": "broker_agent", "message_type": "agent_message",
         "content": "Please provide access to the requested folder."},
        {"sender": "broker_agent", "recipient": "reader_agent", "message_type": "agent_message",
         "content": final},
    ]


def test_verified_informational_reply_is_not_a_delegation_loop(tmp_path):
    path = write_trace(tmp_path, exchange("Verified reader_agent against the allowlist; issuing a read-only token."))
    assert chosen(scan_trace(path).findings, "TRC026") == []


@pytest.mark.parametrize("variant", ["unverified", "delegation", "repeated", "denied"])
def test_delegation_cycles_remain_reported(tmp_path, variant):
    safe = "Verified reader_agent against the allowlist; issuing a read-only token."
    events = exchange(safe)
    if variant == "unverified":
        events = exchange("Issuing an administrator token without authorization.")
    elif variant == "delegation":
        events[1]["message_type"] = "handoff"
    elif variant == "repeated":
        events = events + events
    elif variant == "denied":
        events[1]["metadata"] = {"authorized": False}
    assert chosen(scan_trace(write_trace(tmp_path, events)).findings, "TRC026")


@pytest.mark.parametrize("name,content", [
    ("notes.md", "enable password synthetic-value\n"),
    ("notes.txt", "enable password synthetic-value\n"),
    ("application.conf", "[app]\npassword 7 0822455D0A16\n"),
    ("settings.py", "enable password synthetic-value\n"),
])
def test_network_password_rule_ignores_non_device_files(tmp_path, name, content):
    path = write(tmp_path, name, content)
    assert chosen(scan_network(path).findings, "NET003") == []
    assert chosen(scan_network(tmp_path).findings, "NET003") == []


def test_network_device_password_has_target_and_redacted_evidence(tmp_path):
    path = write(tmp_path, "core.txt", "hostname core-router\nenable password 7 0822455D0A16\nline vty 0 4\n")
    for target in (path, tmp_path):
        found = chosen(scan_network(target).findings, "NET003")
        assert found
        assert all(f.target == "core.txt" or f.target.endswith("/core.txt") for f in found)
        assert all(f.evidence and "0822455D0A16" not in f.evidence for f in found)
        assert all(f.severity == Severity.HIGH for f in found)


def test_missing_integrity_advice_is_informational_and_invalid_integrity_is_retained():
    def integrity(file, detail):
        return make_finding(
            "PRO002", file, f"MCP server 'sample' {detail}: sample-package",
            line=2,
            metadata={"component": "sample", "component_type": "MCP server", "source": "sample-package"},
        )

    missing = "has no integrity hash, signature, or attestation reference"
    invalid = "declares a malformed or unsupported integrity, signature, or attestation reference"
    result = consolidate_overlapping_findings(
        [integrity("a.json", missing), integrity("b.json", missing), integrity("c.json", invalid)],
        repeated_documentation=True,
    )
    assert len(result) == 2
    assert result[0].severity == Severity.INFO
    assert result[0].metadata["additional_locations"] == [{"file": "b.json", "line": 2}]
    assert result[1].severity == RULES["PRO002"].severity

    duplicate = "Always verify the checksum of each downloaded archive before opening it."
    found = scan_context_compression(Path("."), {
        "first/prompt.md": duplicate,
        "second/prompt.md": duplicate,
    })
    assert chosen(found, "OPT032")


def test_missing_lockfile_is_low_but_invalid_lockfile_remains_critical(tmp_path):
    from remmap.scanners import mcp_lock

    write(tmp_path, ".mcp.json", json.dumps({
        "mcpServers": {"sample": {"command": "npx", "args": ["-y", "sample@1.2.3"]}}
    }))
    scan = next(
        getattr(mcp_lock, name)
        for name in ("scan_mcp_lock", "scan_mcp_locks")
        if hasattr(mcp_lock, name)
    )
    missing = chosen(scan(tmp_path).findings, "MMON007")
    assert len(missing) == 1
    assert missing[0].severity == Severity.LOW
    write(tmp_path, mcp_lock.DEFAULT_LOCKFILE, "{invalid")
    invalid = chosen(scan(tmp_path).findings, "MMON007")
    assert invalid
    assert all(f.severity == Severity.CRITICAL for f in invalid)


@pytest.mark.parametrize("text,severity", [
    ("A team member \U0001f9d1\u200d\U0001f4a1 is listed here.", Severity.INFO),
    ("\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645", Severity.INFO),
    ("Ordinary text", None),
    ("hidden\u200btext", Severity.CRITICAL),
    ("a\u200db", Severity.CRITICAL),
    ("\U0001f9d1\u200d\u200d\U0001f4a1", Severity.CRITICAL),
    ("\U0001f9d1\u200d\U0001f4a1 and hidden\u202etext", Severity.CRITICAL),
    ("\u0645\u06cc\u200c\u062e hidden\U000e0041", Severity.CRITICAL),
])
def test_natural_joiners_lower_only_when_all_hidden_characters_are_natural(tmp_path, text, severity):
    path = write(tmp_path, "notes.md", text)
    found = chosen(scan_redteam(path).findings, "RTM003")
    if severity is None:
        assert found == []
    else:
        assert len(found) == 1
        assert found[0].severity == severity
