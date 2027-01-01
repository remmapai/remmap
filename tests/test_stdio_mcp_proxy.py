import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from remmap.middleware import GuardPolicy
from remmap.middleware.stdio_proxy import (
    MCPToolProxy,
    load_proxy_policy,
    run_stdio_proxy,
)

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "mcp_proxy" / "server.py"
CONTACT = "sample" + "@" + "example.invalid"
BASE = {
    "mode": "enforce",
    "allow_tools": ["read_doc", "contact_doc", "unsafe_doc"],
    "deny_tools": ["delete_*"],
    "allow_mcp_servers": ["docs"],
}


def request(method, request_id=1, params=None):
    msg = {"jsonrpc": "2.0", "id": request_id, "method": method}
    if params is not None:
        msg["params"] = params
    return msg


def call(arguments=None, name="read_doc", request_id=1):
    return request(
        "tools/call", request_id, {"name": name, "arguments": arguments or {}}
    )


def encode(msg):
    return msg if isinstance(msg, bytes) else (json.dumps(msg) + "\n").encode()


def environment():
    return dict(
        os.environ, PYTHONPATH=str(ROOT / "src"), REMMAP_TELEMETRY="0", DO_NOT_TRACK="1"
    )


def run_cli(tmp_path, policy, messages, options=(), server=None):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(policy), encoding="utf-8")
    command = [
        sys.executable,
        "-m",
        "remmap",
        "middleware",
        "proxy",
        "--policy",
        str(path),
        "--server-name",
        "docs",
        *options,
        "--",
        *(server or [sys.executable, str(FIXTURE)]),
    ]
    proc = subprocess.run(
        command,
        input=b"".join(encode(m) for m in messages),
        capture_output=True,
        check=False,
        cwd=tmp_path,
        env=environment(),
        timeout=20,
    )
    return proc, [json.loads(line) for line in proc.stdout.splitlines()]


def test_filters_tools_and_blocks_disallowed_calls(tmp_path):
    proc, out = run_cli(
        tmp_path,
        BASE,
        [
            request("initialize", 0, {}),
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            request("tools/list", 1),
            call(request_id=2),
            call(name="delete_doc", request_id=3),
            call(name="unknown_tool", request_id="4"),
            call({"url": "http://169.254.169.254/latest/"}, request_id=5),
            call({"kind": "unsafe"}, request_id=6),
            call({"kind": "contact"}, request_id=7),
        ],
    )
    assert proc.returncode == 0, proc.stderr
    by_id = {m["id"]: m for m in out}
    assert len(out) == 8
    assert [t["name"] for t in by_id[1]["result"]["tools"]] == [
        "read_doc",
        "contact_doc",
    ]
    assert by_id[1]["result"]["nextCursor"] == "page-2"
    assert by_id[2]["result"]["structuredContent"]["tool"] == "read_doc"
    for request_id in (3, "4", 5, 6):
        assert by_id[request_id]["error"]["code"] == -32001
    assert by_id[7]["result"]["content"][0]["text"] == "Contact " + CONTACT


def test_denied_call_never_reaches_server(tmp_path):
    marker = tmp_path / "received.jsonl"
    script = (
        "import sys\n"
        f"with open({str(marker)!r}, 'w') as out:\n"
        "    for line in sys.stdin:\n"
        "        out.write(line)\n"
    )
    proc, out = run_cli(
        tmp_path,
        BASE,
        [
            call({"message": "synthetic private input"}, name="delete_doc"),
            request("ping", 2),
        ],
        server=[sys.executable, "-c", script],
    )
    assert proc.returncode == 0, proc.stderr
    received = [json.loads(line) for line in marker.read_text().splitlines()]
    assert [m["method"] for m in received] == ["ping"]
    assert out[0]["id"] == 1
    assert "synthetic private input" not in json.dumps(out)


def test_masks_tool_data_and_writes_audit(tmp_path):
    log = tmp_path / "audit.jsonl"
    policy = {
        **BASE,
        "sensitive_data_action": "mask",
        "sensitive_fields": ["customer_ref"],
    }
    proc, out = run_cli(
        tmp_path,
        policy,
        [
            request("tools/list", 1),
            call(
                {"message": CONTACT, "customer_ref": "synthetic-customer"}, request_id=2
            ),
            call({"kind": "contact"}, request_id=3),
            call({"kind": "error"}, request_id=4),
            call(name="delete_doc", request_id=5),
        ],
        options=("--log-file", str(log)),
    )
    assert proc.returncode == 0, proc.stderr
    assert CONTACT not in json.dumps(out)
    assert "synthetic-customer" not in json.dumps(out)
    by_id = {m["id"]: m for m in out}
    tools = {t["name"]: t for t in by_id[1]["result"]["tools"]}
    assert set(tools) == {"read_doc", "contact_doc"}
    assert tools["contact_doc"]["description"] == "Contact [REDACTED]"
    assert by_id[2]["result"]["structuredContent"]["arguments"] == {
        "message": "[REDACTED]",
        "customer_ref": "[REDACTED]",
    }
    assert by_id[3]["result"]["content"][0]["text"] == "Contact [REDACTED]"
    assert by_id[4]["error"]["message"] == "Contact [REDACTED]"
    audit = log.read_text()
    assert CONTACT not in audit
    assert "synthetic-customer" not in audit
    events = [json.loads(line) for line in audit.splitlines()]
    assert events
    assert all(e["server_name"] == "docs" and e["framework"] == "mcp" for e in events)
    assert any(
        e["verdict"] == "deny" and e["tool_name"] == "delete_doc" for e in events
    )


def test_audit_override_preserves_messages(tmp_path):
    log = tmp_path / "audit.jsonl"
    proc, out = run_cli(
        tmp_path,
        BASE,
        [request("tools/list", 1), call(name="delete_doc", request_id=2)],
        options=("--mode", "audit", "--log-file", str(log)),
    )
    assert proc.returncode == 0, proc.stderr
    assert len(out[0]["result"]["tools"]) == 4
    assert out[1]["result"]["structuredContent"]["tool"] == "delete_doc"
    events = [json.loads(line) for line in log.read_text().splitlines()]
    assert any(e["verdict"] == "warn" for e in events)
    assert not any(e["verdict"] == "deny" for e in events)


def test_generated_policies_and_server_arguments(tmp_path):
    policy = {
        "agents": {
            "reader": {"allow_tools": ["read_doc"]},
            "none": {"deny_tools": ["*"]},
        }
    }
    args = ["--mode", "literal;value", "--help"]
    proc, out = run_cli(
        tmp_path,
        policy,
        [call(), call(name="delete_doc", request_id=2)],
        options=("--agent", "reader"),
        server=[sys.executable, str(FIXTURE), *args],
    )
    assert proc.returncode == 0, proc.stderr
    by_id = {m["id"]: m for m in out}
    assert by_id[1]["result"]["structuredContent"]["argv"] == args
    assert by_id[2]["error"]["code"] == -32001

    proc, out = run_cli(
        tmp_path,
        policy,
        [request("tools/list"), call(request_id=2)],
        options=("--agent", "none"),
    )
    assert proc.returncode == 0, proc.stderr
    by_id = {m["id"]: m for m in out}
    assert by_id[1]["result"]["tools"] == []
    assert by_id[2]["error"]["code"] == -32001


@pytest.mark.parametrize(
    "restriction",
    [
        {"deny_mcp_servers": ["docs"]},
        {"allow_mcp_servers": ["other"]},
        {},
        {"deny_tool": ["delete_doc"]},
    ],
)
def test_policy_prevents_server_start(tmp_path, restriction):
    marker = tmp_path / "started"
    script = f"from pathlib import Path; Path({str(marker)!r}).touch()"
    proc, out = run_cli(
        tmp_path, restriction, [], server=[sys.executable, "-c", script]
    )
    assert proc.returncode == 2
    assert out == []
    assert not marker.exists()


def test_invalid_client_messages_do_not_break_session(tmp_path):
    proc, out = run_cli(
        tmp_path,
        BASE,
        [
            b"not json\n",
            b'[{"jsonrpc":"2.0","id":9,"method":"ping"}]\n',
            b'{"jsonrpc":"2.0","id":9,"method":"tools/call","method":"ping"}\n',
            b'{"jsonrpc":"2.0","id":9,"method":"ping","params":{"x":NaN}}\n',
            request("tools/call", 3, {"name": "read_doc", "arguments": []}),
            request("tools/call", 4, {"name": " read_doc"}),
            request("tools/call", 5, {"name": "read_doc", "task": {}}),
            request("ping", 6),
        ],
    )
    assert proc.returncode == 0, proc.stderr
    assert [m["error"]["code"] for m in out[:7]] == [
        -32700,
        -32600,
        -32700,
        -32700,
        -32602,
        -32602,
        -32602,
    ]
    assert out[7] == {"jsonrpc": "2.0", "id": 6, "result": {}}


@pytest.mark.parametrize(
    "message",
    [
        {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "delete_doc"}},
        b"partial",
        b"x" * 2048 + b"\n",
    ],
)
def test_fatal_client_messages_stop_proxy(message):
    out = io.BytesIO()
    code = run_stdio_proxy(
        [sys.executable, str(FIXTURE)],
        GuardPolicy(mode="enforce"),
        client_in=io.BytesIO(encode(message)),
        client_out=out,
        max_message_bytes=1024,
        shutdown_timeout=1,
    )
    assert code == 2
    assert out.getvalue() == b""


@pytest.mark.parametrize("kind", ["invalid", "unmatched"])
def test_invalid_server_output_is_not_forwarded(tmp_path, kind):
    proc, out = run_cli(tmp_path, BASE, [call({"kind": kind})])
    assert proc.returncode == 2
    assert out == []


def test_server_requests_and_notifications_are_forwarded(tmp_path):
    proc, out = run_cli(tmp_path, BASE, [request("test/server-request", "1")])
    assert proc.returncode == 0, proc.stderr
    assert out == [
        {"jsonrpc": "2.0", "id": "1", "method": "roots/list"},
        {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"},
        {"jsonrpc": "2.0", "id": "1", "result": {}},
    ]


def test_correlation_distinguishes_string_and_integer_ids():
    proxy = MCPToolProxy(GuardPolicy(mode="enforce"))
    proxy.client(call(request_id=1))
    proxy.client(request("ping", "1"))
    with pytest.raises(ValueError):
        proxy.client(call(request_id=1))
    ping = {"jsonrpc": "2.0", "id": "1", "result": {}}
    assert proxy.server(ping) == ping
    assert (
        proxy.server({"jsonrpc": "2.0", "id": 1, "result": {"content": []}})["id"] == 1
    )
    assert proxy.pending == {}


def test_argument_specific_allowlist_keeps_tool_visible():
    proxy = MCPToolProxy(GuardPolicy(mode="enforce", allow_tools=["read_doc:public"]))
    proxy.client(request("tools/list", 1))
    listing = proxy.server(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"tools": [{"name": "read_doc"}, {"name": "delete_doc"}]},
        }
    )
    assert listing["result"]["tools"] == [{"name": "read_doc"}]
    forwarded, error = proxy.client(call({"visibility": "public"}, request_id=2))
    assert forwarded is not None and error is None
    forwarded, error = proxy.client(call({"visibility": "private"}, request_id=3))
    assert forwarded is None and error["error"]["code"] == -32001


@pytest.mark.parametrize("direction", ["input", "output"])
def test_masking_respects_direction(direction):
    proxy = MCPToolProxy(
        GuardPolicy(
            mode="enforce",
            sensitive_data_action="mask",
            sensitive_data_directions=[direction],
        )
    )
    forwarded, error = proxy.client(call({"message": CONTACT}))
    assert error is None
    assert forwarded["params"]["arguments"]["message"] == (
        "[REDACTED]" if direction == "input" else CONTACT
    )
    response = proxy.server(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"content": [{"type": "text", "text": CONTACT}]},
        }
    )
    assert response["result"]["content"][0]["text"] == (
        "[REDACTED]" if direction == "output" else CONTACT
    )


def test_check_and_masking_errors_block(monkeypatch):
    proxy = MCPToolProxy(GuardPolicy(mode="audit", sensitive_data_action="mask"))

    def broken(*args, **kwargs):
        raise RuntimeError("synthetic failure")

    monkeypatch.setattr(proxy, "_mask", broken)
    forwarded, error = proxy.client(call())
    assert forwarded is None
    assert error["error"]["code"] == -32001
    assert "synthetic failure" not in json.dumps(error)

    proxy.pending[("int", 2)] = ("tools/call", "read_doc")
    monkeypatch.setattr(proxy.guard, "evaluate_output", broken)
    response = proxy.server({"jsonrpc": "2.0", "id": 2, "result": {"content": []}})
    assert "result" not in response
    assert response["error"]["code"] == -32001


@pytest.mark.parametrize(
    "policy",
    [
        [],
        {"deny_tools": "delete_doc"},
        {"mode": "enforced"},
        {"block_ssrf": "false"},
        {"max_arg_chars": True},
        {"sensitive_data_categories": ["unknown"]},
        {"sensitive_data_directions": ["both"]},
        {"agents": {"reader": {"mode": "enforce"}}},
    ],
)
def test_invalid_policy_is_rejected(tmp_path, policy):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(policy))
    with pytest.raises((ValueError, TypeError)):
        load_proxy_policy(path)


def test_policy_defaults_and_log_collision(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"runtime": {"allow_tools": ["read_doc"]}}))
    policy = load_proxy_policy(path)
    assert policy.mode == "enforce"
    assert policy.on_error == "deny"
    with pytest.raises(ValueError):
        load_proxy_policy(path, log_file=str(path))


def test_ocsf_audit_log(tmp_path):
    log = tmp_path / "ocsf.jsonl"
    proc, _ = run_cli(
        tmp_path,
        {**BASE, "log_file": str(log), "log_format": "ocsf"},
        [call(name="delete_doc")],
    )
    assert proc.returncode == 0, proc.stderr
    events = [json.loads(line) for line in log.read_text().splitlines()]
    assert events and all(e["class_uid"] == 2001 for e in events)


def test_server_exit_does_not_wait_for_client_input(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(BASE))
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "remmap",
            "middleware",
            "proxy",
            "--policy",
            str(path),
            "--server-name",
            "docs",
            "--",
            sys.executable,
            "-c",
            "raise SystemExit(7)",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=environment(),
    )
    try:
        assert proc.wait(timeout=10) == 7
        assert proc.stdout.read() == b""
        assert b"Fatal Python error" not in proc.stderr.read()
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            stream.close()


def test_requires_separator(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(BASE))
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "remmap",
            "middleware",
            "proxy",
            "--policy",
            str(path),
            sys.executable,
        ],
        capture_output=True,
        check=False,
        env=environment(),
        timeout=10,
    )
    assert proc.returncode == 2
    assert b"after '--'" in proc.stderr
