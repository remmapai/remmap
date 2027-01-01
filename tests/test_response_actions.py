"""Synthetic tests for opt-in runtime response actions and configuration checks."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from remmap.cli import main
from remmap.middleware import (
    ApprovalRequest,
    GuardPolicy,
    GuardViolation,
    MemoryAuditSink,
    ToolGuard,
    stdio_proxy,
)
from remmap.middleware.response_actions import command_approval_hook
from remmap.middleware.stdio_proxy import MCPToolProxy, load_proxy_policy
from remmap.modules import PROFILES, resolve_modules
from remmap.rules import RULES
from remmap.scanners.auto import scan_auto
from remmap.scanners.response_actions_audit import scan_response_actions

FIXTURES = Path(__file__).parent / "fixtures" / "response_actions"


def guard(actions, **kwargs):
    return ToolGuard(GuardPolicy(response_actions=actions), **kwargs)


def put(root, name, data):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        data if isinstance(data, str) else json.dumps(data), encoding="utf-8"
    )
    return path


def rules(root):
    return [f.rule_id for f in scan_response_actions(root).findings]


def call(i, name="read_doc", arguments=None):
    return {
        "jsonrpc": "2.0",
        "id": i,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments or {}},
    }


def result(i, **values):
    return {"jsonrpc": "2.0", "id": i, "result": {"content": [], **values}}


def test_defaults_are_unchanged(tmp_path, monkeypatch):
    monkeypatch.setenv("REMMAP_KILL_SWITCH", "1")
    policy = GuardPolicy()
    assert policy.response_actions is None
    g = ToolGuard(policy)
    assert [g.call("delete_file", lambda: "done") for _ in range(40)] == ["done"] * 40
    assert g.evaluate_input("delete_file").verdict == "allow"
    assert g.circuit_status() == {}

    def fail():
        raise RuntimeError("synthetic failure")

    for _ in range(3):
        with pytest.raises(RuntimeError, match="synthetic failure"):
            g.call("read_doc", fail)
    assert g.call("read_doc", lambda: 7) == 7
    assert not any(
        f.rule_id in {"GRD011", "GRD012", "GRD013"}
        for f in scan_auto(FIXTURES / "unsafe").findings
    )


@pytest.mark.parametrize("mode", ["audit", "enforce"])
def test_approval_is_per_call_and_cannot_override_denial(mode):
    requests = []
    sink = MemoryAuditSink()

    def approve(request):
        requests.append(request)
        request.arguments["target"] = "changed by reviewer"
        return True

    policy = GuardPolicy(
        mode=mode,
        deny_tools=["delete_all"],
        response_actions={"approval_tools": ["DELETE_*", "files:remove_*"]},
    )
    g = ToolGuard(policy, approval_hook=approve, sinks=[sink])

    def delete(target):
        return target

    assert g.call("delete_file", delete, target="first") == "first"
    assert g.call("delete_file", delete, target="second") == "second"
    assert len(requests) == 2
    assert isinstance(requests[0], ApprovalRequest)
    assert requests[0].session_id == "default"
    if mode == "enforce":
        with pytest.raises(GuardViolation):
            g.call("delete_all", delete, target="third")
        assert len(requests) == 2
    else:
        assert g.evaluate_input("delete_all", {"target": "third"}).verdict == "warn"
        requests.pop()
    assert g.call("read_doc", lambda: "ok") == "ok"
    assert g.evaluate_input("remove_doc", {}, server_name="files").policy_rule == ""
    assert len(requests) == 3
    assert g.evaluate_input("remove_doc", {}, server_name="other").verdict == "allow"
    assert len(requests) == 3


@pytest.mark.parametrize("answer", [False, None, 1, "true", {"approved": True}])
def test_only_exact_true_approves(answer):
    sink = MemoryAuditSink()
    g = guard(
        {"approval_tools": ["*"]}, approval_hook=lambda request: answer, sinks=[sink]
    )
    executed = []
    with pytest.raises(GuardViolation) as exc:
        g.call("delete_file", lambda: executed.append(True))
    assert exc.value.policy_rule == "response_actions:approval_required"
    assert not executed
    assert len(sink.events) == 1
    assert sink.events[0].verdict == "deny"
    assert g.last_input_decision.verdict == "deny"


def test_missing_or_failing_approval_hook_denies():
    def fail(request):
        raise RuntimeError("private callback details")

    for hook in (None, fail):
        g = guard({"approval_tools": ["delete_*"]}, approval_hook=hook)
        decision = g.evaluate_input("delete_file", {})
        assert decision.verdict == "deny"
        assert "private callback details" not in decision.reason
    with pytest.raises(TypeError):
        ToolGuard(approval_hook="invalid")


def test_approval_receives_masked_arguments():
    seen = []
    policy = GuardPolicy(
        sensitive_data_action="mask",
        sensitive_fields=["internal_note"],
        response_actions={"approval_tools": ["delete_*"]},
    )
    g = ToolGuard(
        policy, approval_hook=lambda request: seen.append(request.arguments) or True
    )
    g.call(
        "delete_file",
        lambda internal_note: "done",
        internal_note="sample-private-value",
    )
    assert seen and "sample-private-value" not in str(seen)


def test_async_approval_and_direct_evaluation(tmp_path):
    requests = []

    async def approve(request):
        await asyncio.sleep(0)
        requests.append(request.session_id)
        return request.arguments.get("item") == "ok"

    sink = MemoryAuditSink()
    g = guard(
        {
            "approval_tools": ["delete_*"],
            "kill_switch": {"file": str(tmp_path / "stop")},
        },
        approval_hook=approve,
        sinks=[sink],
    )

    async def delete(item):
        return item

    async def run():
        with g.session("async-session"):
            assert await g.acall("delete_file", delete, "ok") == "ok"
            with pytest.raises(GuardViolation):
                await g.acall("delete_file", delete, "no")

    asyncio.run(run())
    assert requests == ["async-session", "async-session"]
    assert [e.verdict for e in sink.events] == ["allow", "allow", "deny"]
    assert g.evaluate_input("delete_file", {"item": "ok"}).verdict == "deny"
    with pytest.raises(GuardViolation):
        g.call("delete_file", delete, "ok")


def test_breaker_counts_denials_once_and_isolates_sessions():
    g = ToolGuard(
        GuardPolicy(
            mode="enforce",
            deny_tools=["blocked"],
            response_actions={"circuit_breaker": {"failure_threshold": 2}},
        )
    )

    def fail():
        raise ValueError("synthetic")

    with g.session("one"):
        with pytest.raises(GuardViolation):
            g.call("blocked", lambda: None)
        assert g.circuit_status()["one"]["failures"] == 1
        assert g.call("read_doc", lambda: "ok") == "ok"
        with pytest.raises(ValueError, match="synthetic"):
            g.call("read_doc", fail)
        assert g.circuit_status()["one"] == {
            "state": "open",
            "failures": 2,
            "reason": "failures",
        }
        decision = g.evaluate_input("read_doc")
        assert decision.verdict == "deny"
        assert decision.policy_rule == "response_actions:circuit_breaker"

    with g.session("two"):
        assert g.call("read_doc", lambda: "other") == "other"
    assert g.call("read_doc", lambda: "default") == "default"
    g.reset_circuit("one")
    with g.session("one"):
        assert g.call("read_doc", lambda: "reset") == "reset"


def test_async_failures_and_denied_outputs():
    policy = GuardPolicy(
        mode="enforce",
        response_actions={"circuit_breaker": {"failure_threshold": 3}},
    )
    g = ToolGuard(policy, framework="mcp")

    async def fail():
        raise LookupError("synthetic async failure")

    async def error_result():
        return {"isError": True, "content": []}

    with pytest.raises(LookupError):
        asyncio.run(g.acall("read_doc", fail))
    assert asyncio.run(g.acall("read_doc", error_result))["isError"] is True
    assert g.circuit_status()["default"] == {
        "state": "closed",
        "failures": 2,
        "reason": "",
    }


def test_output_denials_trip_breaker(monkeypatch):
    g = ToolGuard(
        GuardPolicy(
            mode="enforce",
            response_actions={"circuit_breaker": {"failure_threshold": 1}},
        )
    )

    original = g._build_decision

    def deny_output(findings, **kwargs):
        if (kwargs.get("metadata") or {}).get("phase") == "output":
            return original(
                findings,
                t0=kwargs["t0"],
                explicit_deny_rule="test",
                explicit_deny_reason="Synthetic output denial.",
                metadata=kwargs.get("metadata"),
            )
        return original(findings, **kwargs)

    monkeypatch.setattr(g, "_build_decision", deny_output)
    with pytest.raises(GuardViolation) as exc:
        g.call("read_doc", lambda: "result")
    assert exc.value.phase == "output"
    assert g.circuit_status()["default"]["failures"] == 1
    assert g.circuit_status()["default"]["state"] == "open"


def test_sliding_window_rate_limit_and_reset():
    g = guard({"circuit_breaker": {"max_calls": 2, "window_seconds": 10}})
    now = [100.0]
    g.evaluate_input("read_doc")
    g._response_controller.clock = lambda: now[0]
    g.reset_circuit()
    assert g.evaluate_input("read_doc").allowed
    now[0] = 105
    assert g.evaluate_input("read_doc").allowed
    now[0] = 110
    assert g.evaluate_input("read_doc").allowed
    denied = g.evaluate_input("read_doc")
    assert denied.verdict == "deny"
    assert g.circuit_status()["default"]["reason"] == "rate_limit"
    now[0] = 200
    assert g.evaluate_input("read_doc").verdict == "deny"
    with g.session("another"):
        assert g.evaluate_input("read_doc").allowed
    g.reset_circuit()
    assert g.evaluate_input("read_doc").allowed


def test_concurrent_calls_respect_rate_limit():
    g = guard({"circuit_breaker": {"max_calls": 5, "window_seconds": 60}})
    with ThreadPoolExecutor(max_workers=8) as pool:
        decisions = list(pool.map(lambda _: g.evaluate_input("read_doc"), range(30)))
    assert sum(d.allowed for d in decisions) == 5


def test_concurrent_async_sessions_are_independent():
    g = guard({"circuit_breaker": {"max_calls": 1}})

    async def worker(name):
        with g.session(name):
            assert g.evaluate_input("read_doc").allowed
            await asyncio.sleep(0)
            assert not g.evaluate_input("read_doc").allowed
        return g.circuit_status()[name]["state"]

    async def run():
        return await asyncio.gather(worker("a"), worker("b"))

    assert asyncio.run(run()) == ["open", "open"]
    assert g.evaluate_input("read_doc").allowed


@pytest.mark.parametrize(
    "value,halted",
    [
        ("", False),
        ("0", False),
        ("false", False),
        ("OFF", False),
        ("no", False),
        ("1", True),
        ("true", True),
        ("unexpected", True),
    ],
)
def test_environment_kill_switch(monkeypatch, value, halted):
    g = guard(
        {"kill_switch": {"env": "SYNTHETIC_AGENT_STOP"}, "approval_tools": ["*"]},
        approval_hook=lambda request: True,
    )
    monkeypatch.setenv("SYNTHETIC_AGENT_STOP", value)
    decision = g.evaluate_input("read_doc")
    assert (decision.verdict == "deny") is halted


def test_kill_switch_during_approval_and_execution(tmp_path, monkeypatch):
    stop = tmp_path / "stop"
    monkeypatch.delenv("SYNTHETIC_AGENT_STOP", raising=False)
    executed = []

    def approve(request):
        stop.write_text("stop", encoding="utf-8")
        return True

    actions = {
        "approval_tools": ["delete_*"],
        "circuit_breaker": {"failure_threshold": 2},
        "kill_switch": {"file": str(stop), "env": "SYNTHETIC_AGENT_STOP"},
    }
    sink = MemoryAuditSink()
    g = guard(actions, approval_hook=approve, sinks=[sink])
    with pytest.raises(GuardViolation) as exc:
        g.call("delete_file", lambda: executed.append(True))
    assert exc.value.policy_rule == "response_actions:kill_switch"
    assert not executed
    assert sink.events[-1].verdict == "deny"
    g.reset_circuit()
    assert not g.evaluate_input("read_doc").allowed
    stop.unlink()

    def tool():
        stop.write_text("stop", encoding="utf-8")
        return "finished"

    with pytest.raises(GuardViolation) as exc:
        g.call("read_doc", tool)
    assert exc.value.phase == "output"
    assert g.circuit_status()["default"]["failures"] == 0
    stop.unlink()
    assert g.call("read_doc", lambda: "resumed") == "resumed"


def test_dangling_kill_switch_symlink_halts(tmp_path):
    stop = tmp_path / "stop"
    try:
        stop.symlink_to(tmp_path / "missing")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    g = guard({"kill_switch": {"file": str(stop)}})
    assert not g.evaluate_input("read_doc").allowed


@pytest.mark.parametrize(
    "config",
    [
        {},
        [],
        "enabled",
        {"unknown": True},
        {"approval_tools": []},
        {"approval_tools": "delete_*"},
        {"approval_tools": [""]},
        {"circuit_breaker": {}},
        {"circuit_breaker": {"failure_threshold": 0}},
        {"circuit_breaker": {"failure_threshold": True}},
        {"circuit_breaker": {"max_calls": 1.5}},
        {"circuit_breaker": {"window_seconds": 5}},
        {"circuit_breaker": {"max_calls": 1, "window_seconds": float("inf")}},
        {"circuit_breaker": {"max_calls": 1, "window_seconds": 0}},
        {"kill_switch": {}},
        {"kill_switch": {"file": ""}},
        {"kill_switch": {"env": "BAD-NAME"}},
        {"kill_switch": {"other": "value"}},
    ],
)
def test_invalid_configuration_is_rejected(tmp_path, config):
    with pytest.raises(ValueError):
        GuardPolicy(response_actions=config)
    path = put(tmp_path, "policy.json", {"mode": "enforce", "response_actions": config})
    with pytest.raises((ValueError, TypeError)):
        load_proxy_policy(path)


def test_policy_copy_and_json_loading(tmp_path):
    actions = {
        "approval_tools": ["delete_*"],
        "circuit_breaker": {"max_calls": 3},
        "kill_switch": {"env": "SYNTHETIC_AGENT_STOP"},
    }
    path = put(
        tmp_path, "policy.json", {"mode": "enforce", "response_actions": actions}
    )
    policy = load_proxy_policy(path)
    assert policy.response_actions["circuit_breaker"]["window_seconds"] == 60
    assert (
        GuardPolicy.from_dict(
            {"runtime": {"response_actions": actions}}
        ).response_actions
        == policy.response_actions
    )
    copied = GuardPolicy(response_actions=actions)
    actions["approval_tools"].append("*")
    assert copied.response_actions["approval_tools"] == ["delete_*"]
    assert GuardPolicy(
        response_actions={"approval_tools": ["delete_*"]}
    ).response_actions == {"approval_tools": ["delete_*"]}


def test_proxy_approval_listing_and_breaker(tmp_path, monkeypatch):
    monkeypatch.delenv("SYNTHETIC_AGENT_STOP", raising=False)
    seen = []
    policy = GuardPolicy(
        mode="enforce",
        response_actions={
            "approval_tools": ["delete_*"],
            "circuit_breaker": {"failure_threshold": 2, "max_calls": 10},
            "kill_switch": {"env": "SYNTHETIC_AGENT_STOP"},
        },
    )
    proxy = MCPToolProxy(
        policy,
        "files",
        approval_hook=lambda request: (
            seen.append(request.tool_name) or request.arguments.get("ok") is True
        ),
    )
    assert proxy.check_server()
    listing = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    assert proxy.client(listing)[0] == listing
    listed = proxy.server(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "tools": [{"name": "delete_file", "inputSchema": {"type": "object"}}]
            },
        }
    )
    assert listed["result"]["tools"][0]["name"] == "delete_file"
    assert not seen

    assert proxy.client(call(2, "delete_file", {"ok": True}))[0] is not None
    assert "result" in proxy.server(result(2))
    denied = proxy.client(call(3, "delete_file"))
    assert denied[0] is None and denied[1]["error"]["code"] == -32001
    assert proxy.guard.circuit_status()["default"]["failures"] == 1

    assert proxy.client(call(4))[0] is not None
    assert "result" in proxy.server(result(4, isError=True))
    assert proxy.guard.circuit_status()["default"]["state"] == "open"
    assert proxy.client(call(5))[0] is None

    proxy.guard.reset_circuit()
    assert proxy.client(call(6))[0] is not None
    monkeypatch.setenv("SYNTHETIC_AGENT_STOP", "1")
    withheld = proxy.server(result(6))
    assert "error" in withheld and "result" not in withheld
    assert proxy.client(call(7))[0] is None
    assert proxy.guard.circuit_status()["default"]["failures"] == 0


@pytest.mark.parametrize(
    "error",
    [
        {"error": {"code": -32000, "message": "Synthetic failure"}},
        {"result": "invalid"},
        {"result": {"isError": True}},
    ],
)
def test_proxy_counts_each_failed_response_once(error):
    proxy = MCPToolProxy(
        GuardPolicy(
            mode="enforce",
            response_actions={"circuit_breaker": {"failure_threshold": 3}},
        )
    )
    assert proxy.client(call(1, "delete_file"))[0] is not None
    proxy.server({"jsonrpc": "2.0", "id": 1, **error})
    assert proxy.guard.circuit_status()["default"]["failures"] == 1


def test_proxy_without_approval_hook_denies():
    proxy = MCPToolProxy(
        GuardPolicy(
            mode="audit",
            response_actions={"approval_tools": ["delete_*"]},
        )
    )
    forwarded, response = proxy.client(call(1, "delete_file"))
    assert forwarded is None
    assert response["error"]["code"] == -32001


def test_local_approval_command(tmp_path, monkeypatch):
    script = put(
        tmp_path,
        "approve.py",
        "import json, sys\n"
        "request = json.load(sys.stdin)\n"
        "print('true' if request['arguments'].get('approved') else 'false')\n",
    )
    hook = command_approval_hook([sys.executable, str(script)])

    def request(approved):
        return ApprovalRequest(
            "delete_file", {"approved": approved}, "files", "mcp", "default"
        )

    assert hook(request(True)) is True
    assert hook(request(False)) is False
    assert command_approval_hook([str(tmp_path / "missing")])(request(True)) is False

    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], 1)

    with monkeypatch.context() as m:
        m.setattr(subprocess, "run", timeout)
        assert hook(request(True)) is False

    import argparse

    parser = argparse.ArgumentParser()
    stdio_proxy.add_parser(parser.add_subparsers(dest="command"))
    path = put(
        tmp_path,
        "policy.json",
        {
            "mode": "enforce",
            "response_actions": {"approval_tools": ["delete_*"]},
        },
    )
    captured = {}

    def run(command, policy, **kwargs):
        captured.update(kwargs)
        return 0

    monkeypatch.setattr(stdio_proxy, "run_stdio_proxy", run)
    args = parser.parse_args(
        [
            "proxy",
            "--policy",
            str(path),
            "--approval-command",
            sys.executable,
            "--approval-arg",
            str(script),
            "--",
            "server",
        ]
    )
    assert stdio_proxy.run(args) == 0
    assert callable(captured["approval_hook"])


def test_fixtures():
    assert rules(FIXTURES / "unsafe") == ["GRD011", "GRD012", "GRD013"]
    assert rules(FIXTURES / "safe") == []
    message = " ".join(
        f.message + f.evidence
        for f in scan_response_actions(FIXTURES / "unsafe").findings
    )
    assert "synthetic-private-marker" not in message


@pytest.mark.parametrize(
    "tool",
    [
        "delete_file",
        "deleteFile",
        "files:drop_table",
        "mcp__files__remove_file",
        "Bash",
        "run_command",
        "transfer_funds",
        "*",
        {"name": "custom_action", "annotations": {"destructiveHint": True}},
        {"type": "function", "function": {"name": "delete_record"}},
    ],
)
def test_destructive_tool_declarations(tmp_path, tool):
    put(tmp_path, "agent.json", {"name": "worker", "tools": [tool]})
    assert rules(tmp_path) == ["GRD011", "GRD012", "GRD013"]


@pytest.mark.parametrize(
    "data",
    [
        {"tools": ["read_doc", "list_deleted_files", "get_shell_history"]},
        {"disabled": True, "tools": ["delete_file"]},
        {"tools": ["delete_file"], "deny_tools": ["delete_*"]},
        {"tools": [{"name": "delete_file", "enabled": False}]},
        {"tools": [{"name": "delete_preview", "annotations": {"readOnlyHint": True}}]},
    ],
)
def test_readonly_disabled_and_denied_tools(tmp_path, data):
    put(tmp_path, "agent.json", data)
    assert rules(tmp_path) == []


def test_specific_approvals_and_inherited_controls(tmp_path):
    data = {
        "kill_switch": {"env": "SYNTHETIC_AGENT_STOP"},
        "circuit_breaker": {"failure_threshold": 3},
        "agents": {
            "protected": {
                "tools": ["delete_file", "drop_table"],
                "require_approval": True,
            },
            "partial": {
                "tools": ["delete_file", "drop_table"],
                "require_approval_for": ["delete_*"],
            },
            "disabled_controls": {
                "tools": ["Bash"],
                "kill_switch": False,
                "circuit_breaker": False,
                "require_approval": False,
            },
        },
    }
    put(tmp_path, "custom.json", data)
    found = scan_response_actions(tmp_path).findings
    assert sorted(f.rule_id for f in found) == ["GRD011", "GRD012", "GRD013", "GRD013"]


@pytest.mark.parametrize(
    "control",
    [
        {"kill_switch": False, "circuit_breaker": {"enabled": False, "max_calls": 3}},
        {
            "kill_switch": {"enabled": False, "file": "stop"},
            "circuit_breaker": {"max_calls": 0},
        },
        {"kill_switch_file": "", "circuit_breaker": 0},
    ],
)
def test_disabled_or_invalid_controls_do_not_count(tmp_path, control):
    put(
        tmp_path,
        "agent.json",
        {"tools": ["delete_file"], "require_approval": True, **control},
    )
    assert rules(tmp_path) == ["GRD011", "GRD012"]


@pytest.mark.parametrize(
    "name,text",
    [
        ("agent.yaml", "tools:\n  - delete_file\n"),
        ("agent.toml", 'tools = ["delete_file"]\n'),
        (
            ".cursor/mcp.json",
            '{\n // local server\n "mcpServers": {"files": {"tools": ["delete_file"]}},\n}\n',
        ),
        (".vscode/mcp.json", '{"servers": {"files": {"tools": ["delete_file"]}}}'),
        (
            "runtime.json",
            '{"runtime": {"mode": "enforce", "allow_tools": ["delete_file"]}}',
        ),
    ],
)
def test_supported_configuration_formats(tmp_path, name, text):
    put(tmp_path, name, text)
    assert rules(tmp_path) == ["GRD011", "GRD012", "GRD013"]


def test_referenced_proxy_policy(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    policy = {
        "mode": "enforce",
        "response_actions": {
            "approval_tools": ["delete_*"],
            "circuit_breaker": {"failure_threshold": 2},
            "kill_switch": {"file": "operator-stop"},
        },
    }
    put(root, "policy.json", policy)
    server = {
        "command": "remmap",
        "args": [
            "middleware",
            "proxy",
            "--policy",
            "policy.json",
            "--",
            "python",
            "server.py",
        ],
        "tools": ["delete_file"],
    }
    put(root, ".mcp.json", {"mcpServers": {"files": server}})
    assert rules(root) == []

    put(tmp_path, "outside.json", policy)
    server["args"][3] = "../outside.json"
    put(root, ".mcp.json", {"mcpServers": {"files": server}})
    assert rules(root) == ["GRD011", "GRD012", "GRD013"]


def test_unrelated_files_malformed_data_and_symlinks(tmp_path):
    put(tmp_path, "package.json", {"name": "agent", "tools": ["delete_file"]})
    put(tmp_path, "database.json", {"tools": ["delete_file"]})
    put(tmp_path, "templates/remmap.yml", "spec:\n---\n{{ template }}\n")
    assert rules(tmp_path) == []
    put(tmp_path, "agent.json", "{")
    assert scan_response_actions(tmp_path).errors
    assert scan_response_actions(tmp_path / "missing").errors
    target = put(tmp_path / "other", "source.json", {"tools": ["delete_file"]})
    link = tmp_path / "linked" / "agent.json"
    link.parent.mkdir()
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    assert rules(link.parent) == []


def test_opt_in_module_and_cli(capsys):
    assert resolve_modules(modules=["response-actions"])[1] == {"response_actions"}
    assert "response_actions" not in resolve_modules()[1]
    assert all("response-actions" not in modules for modules in PROFILES.values())
    target = FIXTURES / "unsafe"
    code = main(
        [
            "scan",
            str(target),
            "--modules",
            "response-actions",
            "--format",
            "json",
            "--fail-on",
            "high",
        ]
    )
    output = capsys.readouterr().out
    assert code == 1
    assert "GRD013" in output
    for i in range(11, 14):
        assert RULES[f"GRD{i:03d}"].scanner == "response_actions"


def test_client_defaults_and_permission_settings(tmp_path):
    zed = {
        "agent": {
            "tool_permissions": {
                "default": "confirm",
                "tools": {"terminal": {"default": "confirm"}},
            }
        }
    }
    path = put(tmp_path, ".zed/settings.json", zed)
    assert rules(tmp_path) == []
    assert rules(path) == ["GRD011", "GRD012"]

    put(tmp_path, "opencode.json", {"agent": {"build": {"tools": {"bash": True}}}})
    assert rules(tmp_path) == []
