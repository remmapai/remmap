"""Opt-in local stdio MCP proxy that applies GuardPolicy to tool traffic."""

from __future__ import annotations

import argparse
import dataclasses
import fnmatch
import json
import math
import os
import signal
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

from remmap._data_masking import Masker
from remmap.middleware.core import ToolGuard
from remmap.middleware.policy import GuardPolicy

MAX_MESSAGE_BYTES = 4 * 1024 * 1024
MAX_POLICY_BYTES = 1024 * 1024
MAX_PENDING = 1024
BLOCKED = -32001


class ProtocolError(ValueError):
    """The stdio stream cannot be handled safely."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field.")
        result[key] = value
    return result


def _invalid_constant(value: str) -> Any:
    raise ValueError("Invalid JSON number.")


def _finite_float(value: str) -> float:
    result = float(value)
    if not math.isfinite(result):
        raise ValueError("Invalid JSON number.")
    return result


def _parse(raw: bytes) -> Any:
    value = json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_unique_object,
        parse_constant=_invalid_constant,
        parse_float=_finite_float,
    )
    stack = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        if depth > 40:
            raise ValueError("JSON nesting limit exceeded.")
        if isinstance(item, dict):
            stack.extend((v, depth + 1) for v in item.values())
        elif isinstance(item, list):
            stack.extend((v, depth + 1) for v in item)
    return value


def _encode(value: Any) -> bytes:
    return (
        json.dumps(value, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
        + "\n"
    ).encode("utf-8")


def _error(request_id: Any, message: str, code: int = BLOCKED) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": code, "message": message},
    }


def _key(request_id: Any) -> tuple[str, Any]:
    if isinstance(request_id, bool) or not isinstance(request_id, (str, int)):
        raise ProtocolError("Request identifier must be a string or an integer.")
    return ("str" if isinstance(request_id, str) else "int", request_id)


def _validate(msg: Any) -> None:
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        raise ProtocolError("Expected a single JSON-RPC 2.0 object.")
    if "method" in msg:
        if not isinstance(msg["method"], str) or not msg["method"]:
            raise ProtocolError("Invalid method.")
        if "result" in msg or "error" in msg:
            raise ProtocolError("Ambiguous JSON-RPC message.")
        if "id" in msg:
            _key(msg["id"])
        if "params" in msg and not isinstance(msg["params"], dict):
            raise ProtocolError("Method parameters must be an object.")
        return
    if "id" not in msg or (("result" in msg) == ("error" in msg)):
        raise ProtocolError("Invalid JSON-RPC response.")


_LIST_FIELDS = {
    "trusted_content_tools",
    "allow_tools",
    "deny_tools",
    "allow_mcp_servers",
    "deny_mcp_servers",
    "allowed_domains",
    "blocked_schemes",
    "ignore_rules",
    "sensitive_data_directions",
    "sensitive_data_categories",
    "sensitive_fields",
}
_BOOL_FIELDS = {
    "inspect_untrusted_content",
    "block_ssrf",
    "check_secrets_input",
    "check_secrets_output",
    "check_prompt_injection_input",
    "check_prompt_injection_output",
    "check_dangerous_commands",
}


def load_proxy_policy(
    path: str | Path,
    *,
    agent: str | None = None,
    mode: str | None = None,
    log_file: str | None = None,
) -> GuardPolicy:
    """Load an explicitly supplied JSON GuardPolicy and reject ambiguous settings."""
    with Path(path).open("rb") as fh:
        raw = fh.read(MAX_POLICY_BYTES + 1)
    if len(raw) > MAX_POLICY_BYTES:
        raise ValueError("Policy file is too large.")
    data = _parse(raw)
    if not isinstance(data, dict):
        raise TypeError("Policy must be a JSON object.")
    if "agents" in data:
        agents = data["agents"]
        if set(data) != {"agents"} or not isinstance(agents, dict):
            raise ValueError("Invalid multi-agent policy.")
        if agent is None or agent not in agents:
            raise ValueError("Select an existing policy with --agent.")
        data = agents[agent]
    elif agent is not None:
        raise ValueError("--agent requires a multi-agent policy.")
    if isinstance(data, dict) and "runtime" in data:
        if set(data) != {"runtime"}:
            raise ValueError("Invalid runtime policy wrapper.")
        data = data["runtime"]
    if not isinstance(data, dict) or not data:
        raise ValueError("Policy must contain GuardPolicy settings.")
    known = {f.name for f in dataclasses.fields(GuardPolicy)}
    if set(data) - known:
        raise ValueError("Policy contains unknown GuardPolicy settings.")
    data = dict(data)
    for name, value in data.items():
        if name in _LIST_FIELDS:
            if not isinstance(value, list) or not all(
                isinstance(item, str) and item.strip() for item in value
            ):
                raise ValueError(f"{name} must be a list of nonempty strings.")
        elif name in _BOOL_FIELDS:
            if not isinstance(value, bool):
                raise ValueError(f"{name} must be a boolean.")
        elif name == "max_arg_chars":
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError("max_arg_chars must be a positive integer.")
        elif name == "response_actions":
            from remmap.middleware.response_actions import normalize_response_actions
            normalize_response_actions(value)
        elif name == "log_file":
            if value is not None and (not isinstance(value, str) or not value.strip()):
                raise ValueError("log_file must be a nonempty path or null.")
        elif not isinstance(value, str):
            raise ValueError(f"{name} must be a string.")
    choices = {
        "mode": {"audit", "enforce"},
        "on_error": {"warn", "deny"},
        "fail_on": {"info", "low", "medium", "high", "critical", "none"},
        "log_format": {"jsonl", "ocsf"},
        "sensitive_data_action": {"none", "mask"},
    }
    for name, allowed in choices.items():
        if name in data and data[name] not in allowed:
            raise ValueError(f"Invalid value for {name}.")
    if not set(data.get("sensitive_data_directions", [])).issubset({"input", "output"}):
        raise ValueError("sensitive_data_directions must contain input or output.")
    data.setdefault("mode", "enforce")
    data.setdefault("on_error", "deny")
    if mode is not None:
        data["mode"] = mode
    if log_file is not None:
        data["log_file"] = log_file
    policy = GuardPolicy.from_dict(data)
    Masker(policy.sensitive_data_categories, policy.sensitive_fields)
    if policy.log_file:
        p, log = Path(path), Path(policy.log_file)
        if p.resolve() == log.resolve() or (
            p.exists() and log.exists() and os.path.samefile(p, log)
        ):
            raise ValueError("Audit log must not be the policy file.")
    return policy


def _response_proxy(direction: str) -> Any:
    def decorate(fn: Any) -> Any:
        import functools

        @functools.wraps(fn)
        def wrapped(self: Any, msg: dict[str, Any]) -> Any:
            if self.policy.response_actions is None:
                return fn(self, msg)
            from remmap.middleware.response_actions import controller, scoped_invocation

            method = ""
            if isinstance(msg, dict):
                if direction == "client":
                    if "id" in msg:
                        method = msg.get("method", "")
                elif "method" not in msg:
                    try:
                        method = self.pending.get(_key(msg.get("id")), ("", ""))[0]
                    except (ValueError, TypeError, KeyError):
                        method = ""
            with scoped_invocation(self.guard, ignored=method != "tools/call") as inv:
                result = fn(self, msg)
                ctl = controller(self.guard)
                if ctl is not None and inv is not None and method == "tools/call" and not inv.halted:
                    failed = False
                    if direction == "client":
                        forwarded, immediate = result
                        failed = forwarded is None and immediate is not None
                    else:
                        response = result if isinstance(result, dict) else {}
                        value = msg.get("result")
                        failed = (
                            "error" in msg
                            or "error" in response
                            or (isinstance(value, dict) and value.get("isError") is True)
                        )
                    if failed:
                        ctl.execution_failure()
                return result
        return wrapped
    return decorate


class MCPToolProxy:
    """Transform individual MCP messages and correlate responses with requests."""

    def __init__(
        self,
        policy: GuardPolicy,
        server_name: str = "default",
        *,
        approval_hook: Any = None,
    ) -> None:
        self.policy = policy
        self.server_name = server_name
        self.guard = ToolGuard(
            policy, framework="mcp", server_name=server_name, approval_hook=approval_hook
        )
        permission_policy = dataclasses.replace(
            policy,
            response_actions=None,
            block_ssrf=False,
            check_secrets_input=False,
            check_secrets_output=False,
            check_prompt_injection_input=False,
            check_prompt_injection_output=False,
            check_dangerous_commands=False,
            sensitive_data_action="none",
        )
        self.permissions = ToolGuard(
            permission_policy,
            sinks=self.guard.sinks,
            framework="mcp",
            server_name=server_name,
        )
        self.pending: dict[tuple[str, Any], tuple[str, str]] = {}

    def check_server(self) -> bool:
        policy = dataclasses.replace(
            self.policy,
            response_actions=None,
            allow_tools=[],
            deny_tools=[],
            log_file=None,
            block_ssrf=False,
            check_secrets_input=False,
            check_prompt_injection_input=False,
            check_dangerous_commands=False,
            sensitive_data_action="none",
        )
        guard = ToolGuard(
            policy,
            sinks=self.guard.sinks,
            framework="mcp",
            server_name=self.server_name,
        )
        return guard.evaluate_input("server_launch").verdict != "deny"

    def _mask(self, value: Any, direction: str) -> Any:
        if (
            self.policy.sensitive_data_action == "mask"
            and direction in self.policy.sensitive_data_directions
        ):
            return Masker(
                self.policy.sensitive_data_categories, self.policy.sensitive_fields
            ).mask(value)
        return value

    @_response_proxy("client")
    def client(
        self, msg: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """Return the message to forward and any immediate response to the client."""
        _validate(msg)
        if "method" not in msg:
            # Response from the client to a server-initiated request.
            return msg, None
        method = msg["method"]
        if "id" not in msg:
            if method in ("tools/call", "tools/list"):
                raise ProtocolError("Tool requests must include a request identifier.")
            return msg, None
        key = _key(msg["id"])
        if key in self.pending:
            raise ProtocolError("Request identifier is already in use.")
        if len(self.pending) >= MAX_PENDING:
            raise ProtocolError("Too many pending requests.")
        name = ""
        forwarded = msg
        if method == "tools/call":
            params = msg.get("params")
            if not isinstance(params, dict):
                return None, _error(msg["id"], "Invalid tool call parameters.", -32602)
            name = params.get("name", "")
            arguments = params.get("arguments", {})
            if (
                not isinstance(name, str)
                or not name
                or name != name.strip()
                or not isinstance(arguments, dict)
            ):
                return None, _error(msg["id"], "Invalid tool call parameters.", -32602)
            if "task" in params:
                return None, _error(
                    msg["id"],
                    "Task-augmented tool calls are not supported by this proxy.",
                    -32602,
                )
            try:
                decision = self.guard.evaluate_input(name, arguments)
                if decision.verdict == "deny":
                    return None, _error(
                        msg["id"], "Tool call blocked by RemMap policy."
                    )
                if (
                    self.policy.sensitive_data_action == "mask"
                    and "input" in self.policy.sensitive_data_directions
                ):
                    rest = {k: v for k, v in params.items() if k != "name"}
                    masked = self._mask(rest, "input")
                    if not isinstance(masked, dict) or set(masked) != set(rest):
                        raise ValueError("Tool parameters could not be masked safely.")
                    masked["name"] = name
                    forwarded = dict(msg)
                    forwarded["params"] = masked
            except Exception:  # noqa: BLE001 - stop unsafe data from being forwarded
                return None, _error(
                    msg["id"], "Tool call could not be checked or masked safely."
                )
        self.pending[key] = (method, name)
        return forwarded, None

    def _visible(self, name: str) -> bool:
        decision = self.permissions.evaluate_input(name, None)
        if decision.verdict != "deny":
            return True
        if decision.policy_rule != "allow_tools" or not self.policy.is_enforce:
            return False
        # Some allow patterns restrict only particular arguments. Keep such a tool
        # visible; every actual call is still checked against the full policy.
        for pattern in self.policy.allow_tools:
            pattern = pattern.strip().lower()
            for index, char in enumerate(pattern):
                if char == ":":
                    prefix = pattern[:index]
                    for candidate in (
                        name.lower(),
                        f"{self.server_name}:{name}".lower(),
                    ):
                        if fnmatch.fnmatchcase(candidate, prefix):
                            return True
        return False

    @_response_proxy("server")
    def server(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        _validate(msg)
        if "method" in msg:
            # Server requests use an independent identifier space.
            return msg
        if msg.get("id") is None and "error" in msg:
            return _error(None, "The MCP server reported a protocol error.", -32600)
        key = _key(msg["id"])
        if key not in self.pending:
            raise ProtocolError("Server response does not match a pending request.")
        method, name = self.pending.pop(key)
        if method not in ("tools/call", "tools/list"):
            return msg
        request_id = msg["id"]
        try:
            if "error" in msg:
                if set(msg) - {"jsonrpc", "id", "error"}:
                    return _error(
                        request_id, "The MCP server returned an invalid error.", -32600
                    )
                error = msg["error"]
                if not isinstance(error, dict):
                    return _error(
                        request_id, "The MCP server returned an invalid error.", -32600
                    )
                decision = self.guard.evaluate_output(name or "tools/list", error)
                if decision.verdict == "deny":
                    return _error(request_id, "Tool output blocked by RemMap policy.")
                masked = self._mask(error, "output")
                if not isinstance(masked, dict):
                    raise TypeError("Invalid masked error.")
                if masked == error:
                    return msg
                return {**msg, "error": masked}

            result = msg["result"]
            if not isinstance(result, dict):
                return _error(
                    request_id,
                    "The MCP server returned an invalid tool result.",
                    -32600,
                )

            if method == "tools/call":
                if result.get("resultType") not in (None, "complete", "input_required"):
                    return _error(request_id, "Unsupported tool result type.")
                decision = self.guard.evaluate_output(name, result)
                if decision.verdict == "deny":
                    return _error(request_id, "Tool output blocked by RemMap policy.")
                masked_result = self._mask(result, "output")
            else:
                tools = result.get("tools")
                if not isinstance(tools, list):
                    return _error(
                        request_id,
                        "The MCP server returned an invalid tool list.",
                        -32600,
                    )
                visible = []
                for tool in tools:
                    if (
                        not isinstance(tool, dict)
                        or not isinstance(tool.get("name"), str)
                        or not tool["name"]
                        or tool["name"] != tool["name"].strip()
                    ):
                        return _error(
                            request_id,
                            "The MCP server returned an invalid tool definition.",
                            -32600,
                        )
                    tool_name = tool["name"]
                    if not self._visible(tool_name):
                        continue
                    decision = self.guard.evaluate_output(tool_name, tool)
                    if decision.verdict == "deny":
                        continue
                    if (
                        self.policy.sensitive_data_action == "mask"
                        and "output" in self.policy.sensitive_data_directions
                    ):
                        rest = {k: v for k, v in tool.items() if k != "name"}
                        masked_tool = self._mask(rest, "output")
                        if not isinstance(masked_tool, dict) or "name" in masked_tool:
                            raise ValueError(
                                "Tool definition could not be masked safely."
                            )
                        masked_tool = {"name": tool_name, **masked_tool}
                        visible.append(masked_tool)
                    else:
                        visible.append(tool)
                rest_result = {
                    k: v for k, v in result.items() if k not in ("tools", "nextCursor")
                }
                if rest_result:
                    decision = self.guard.evaluate_output("tools/list", rest_result)
                    if decision.verdict == "deny":
                        return _error(request_id, "Tool list blocked by RemMap policy.")
                masked_result = self._mask(rest_result, "output")
                if not isinstance(masked_result, dict):
                    raise TypeError("Invalid masked tool list.")
                masked_result["tools"] = visible
                if "nextCursor" in result:
                    masked_result["nextCursor"] = result["nextCursor"]
                if masked_result == result:
                    return msg
            if not isinstance(masked_result, dict):
                raise TypeError("Invalid masked result.")
            # Inspect response-level extension fields as well.
            outer = {
                k: v for k, v in msg.items() if k not in ("jsonrpc", "id", "result")
            }
            if outer:
                decision = self.guard.evaluate_output(name or method, outer)
                if decision.verdict == "deny":
                    return _error(request_id, "Tool output blocked by RemMap policy.")
                outer = self._mask(outer, "output")
                if not isinstance(outer, dict) or set(outer) & {
                    "jsonrpc",
                    "id",
                    "result",
                    "error",
                    "method",
                }:
                    raise ValueError("Invalid masked response.")
                return {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": masked_result,
                    **outer,
                }
            if masked_result == result:
                return msg
            return {**msg, "result": masked_result}
        except Exception:  # noqa: BLE001 - stop unsafe data from being forwarded
            return _error(
                request_id, "Tool output could not be checked or masked safely."
            )


class _DescriptorReader:
    """Read client stdin without holding a buffered-stream lock during shutdown."""

    def __init__(self, fd: int) -> None:
        self.fd = fd
        self.buffer = bytearray()
        self.eof = False

    def readline(self, limit: int) -> bytes:
        while True:
            index = self.buffer.find(b"\n", 0, limit)
            if index >= 0:
                size = index + 1
                break
            if len(self.buffer) >= limit or self.eof:
                size = min(len(self.buffer), limit)
                break
            chunk = os.read(self.fd, 65536)
            if chunk:
                self.buffer.extend(chunk)
            else:
                self.eof = True
        line = bytes(self.buffer[:size])
        del self.buffer[:size]
        return line


def _read(stream: Any, max_bytes: int) -> bytes:
    line = stream.readline(max_bytes + 1)
    if not line:
        return b""
    if len(line) > max_bytes:
        raise ProtocolError("Message exceeds the size limit.")
    if not line.endswith(b"\n"):
        raise ProtocolError("Message is not terminated by a newline.")
    return line


def _write(stream: Any, data: bytes) -> None:
    stream.write(data)
    stream.flush()


def _stop(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is None:
        try:
            proc.terminate()
        except OSError:
            pass
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except OSError:
                pass
            proc.wait()


def run_stdio_proxy(
    command: list[str],
    policy: GuardPolicy,
    *,
    server_name: str = "default",
    client_in: Any = None,
    client_out: Any = None,
    max_message_bytes: int = MAX_MESSAGE_BYTES,
    shutdown_timeout: float = 5.0,
    approval_hook: Any = None,
) -> int:
    """Run a local server command directly, without a shell or listening socket."""
    if not command:
        print(
            "remmap middleware proxy: missing server command after '--'.",
            file=sys.stderr,
        )
        return 2
    proxy = (
        MCPToolProxy(policy, server_name)
        if approval_hook is None
        else MCPToolProxy(policy, server_name, approval_hook=approval_hook)
    )
    if not proxy.check_server():
        print(
            "remmap middleware proxy: server launch blocked by policy.", file=sys.stderr
        )
        return 2
    try:
        proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    except OSError:
        print(
            "remmap middleware proxy: could not start the server command.",
            file=sys.stderr,
        )
        return 2
    assert proc.stdin is not None and proc.stdout is not None
    child_in, child_out = proc.stdin, proc.stdout
    cin = client_in if client_in is not None else _DescriptorReader(sys.stdin.fileno())
    cout = client_out if client_out is not None else sys.stdout.buffer
    state_lock = threading.Lock()
    output_lock = threading.Lock()
    failed = threading.Event()

    def to_client(data: bytes) -> None:
        with output_lock:
            _write(cout, data)

    def fail(message: str) -> None:
        failed.set()
        try:
            print(f"remmap middleware proxy: {message}", file=sys.stderr)
        finally:
            _stop(proc)

    def client_loop() -> None:
        try:
            while True:
                raw = _read(cin, max_message_bytes)
                if not raw:
                    break
                try:
                    msg = _parse(raw)
                except (ValueError, UnicodeError, RecursionError):
                    to_client(_encode(_error(None, "Invalid JSON message.", -32700)))
                    continue
                if not isinstance(msg, dict):
                    to_client(
                        _encode(
                            _error(
                                None, "Expected a single JSON-RPC 2.0 object.", -32600
                            )
                        )
                    )
                    continue
                try:
                    _validate(msg)
                except ProtocolError:
                    to_client(
                        _encode(_error(None, "Invalid JSON-RPC message.", -32600))
                    )
                    continue
                with state_lock:
                    forwarded, immediate = proxy.client(msg)
                if immediate is not None:
                    to_client(_encode(immediate))
                if forwarded is not None:
                    _write(child_in, raw if forwarded is msg else _encode(forwarded))
        except BrokenPipeError:
            pass
        except ProtocolError as exc:
            fail(str(exc))
        except Exception:  # noqa: BLE001 - stop unsafe data from being forwarded
            fail("Client stream could not be processed.")
        finally:
            try:
                child_in.close()
            except (OSError, ValueError):
                pass
        # The server may finish outstanding requests after receiving EOF.
        try:
            proc.wait(timeout=shutdown_timeout)
        except subprocess.TimeoutExpired:
            fail("Server did not exit after the client closed its input.")

    previous_handler: Any = None
    installed = False

    class _Terminated(BaseException):
        pass

    def terminate_handler(signum: int, frame: Any) -> None:
        raise _Terminated()

    try:
        if threading.current_thread() is threading.main_thread():
            previous_handler = signal.signal(signal.SIGTERM, terminate_handler)
            installed = True
        thread = threading.Thread(
            target=client_loop, name="remmap-mcp-client", daemon=True
        )
        thread.start()
        while True:
            raw = _read(child_out, max_message_bytes)
            if not raw:
                break
            msg = _parse(raw)
            with state_lock:
                forwarded = proxy.server(msg)
            if forwarded is not None:
                to_client(raw if forwarded is msg else _encode(forwarded))
        try:
            code = proc.wait(timeout=shutdown_timeout)
        except subprocess.TimeoutExpired:
            _stop(proc)
            code = 1
        if failed.is_set():
            return 2
        if code < 0:
            return 128 - code
        return code
    except (KeyboardInterrupt, _Terminated):
        return 130
    except (ProtocolError, ValueError, UnicodeError, RecursionError):
        print(
            "remmap middleware proxy: invalid server message; session stopped.",
            file=sys.stderr,
        )
        return 2
    except BrokenPipeError:
        return 1
    except Exception:  # noqa: BLE001 - stop unsafe data from being forwarded
        print(
            "remmap middleware proxy: server stream could not be processed.",
            file=sys.stderr,
        )
        return 2
    finally:
        _stop(proc)
        if installed:
            signal.signal(signal.SIGTERM, previous_handler)
        try:
            child_out.close()
        except OSError:
            pass


def add_parser(sub: Any) -> None:
    parser = sub.add_parser(
        "proxy",
        help="Wrap a local stdio MCP server command and apply a JSON GuardPolicy.",
        description="Run a local stdio MCP proxy. The server starts only when this command is invoked.",
    )
    parser.add_argument("--policy", required=True, help="JSON GuardPolicy file.")
    parser.add_argument(
        "--agent",
        default=None,
        help="Select an agent from a generated multi-agent policy.",
    )
    parser.add_argument(
        "--mode",
        choices=("audit", "enforce"),
        default=None,
        help="Override the policy mode.",
    )
    parser.add_argument(
        "--server-name",
        default="default",
        help="Logical server name for MCP server rules and audit logs (default: default).",
    )
    parser.add_argument(
        "--log-file",
        default=None,
        help="Local audit log path; overrides the policy log_file.",
    )
    parser.add_argument(
        "--approval-command",
        default=None,
        metavar="EXECUTABLE",
        help="Local executable that reads an approval request as JSON and prints true to approve.",
    )
    parser.add_argument(
        "--approval-arg",
        action="append",
        default=[],
        metavar="ARG",
        help="Argument for the approval executable; repeat for multiple arguments.",
    )
    parser.add_argument(
        "server_command",
        nargs=argparse.REMAINDER,
        help="Server command and its arguments after '--'.",
    )


def run(args: argparse.Namespace) -> int:
    command = list(args.server_command or [])
    if len(command) < 2 or command[0] != "--":
        print(
            "remmap middleware proxy: specify a server command after '--'.",
            file=sys.stderr,
        )
        return 2
    if not args.server_name.strip():
        print(
            "remmap middleware proxy: --server-name must not be empty.", file=sys.stderr
        )
        return 2
    try:
        policy = load_proxy_policy(
            args.policy, agent=args.agent, mode=args.mode, log_file=args.log_file
        )
    except (OSError, ValueError, TypeError, RecursionError):
        print(
            "remmap middleware proxy: could not load a valid JSON GuardPolicy; check the policy file and options.",
            file=sys.stderr,
        )
        return 2
    approval_command = getattr(args, "approval_command", None)
    approval_args = getattr(args, "approval_arg", None) or []
    if approval_args and not approval_command:
        print("remmap middleware proxy: --approval-arg requires --approval-command.", file=sys.stderr)
        return 2
    if approval_command:
        from remmap.middleware.response_actions import command_approval_hook
        try:
            hook = command_approval_hook([approval_command, *approval_args])
        except ValueError:
            print("remmap middleware proxy: invalid approval command.", file=sys.stderr)
            return 2
        return run_stdio_proxy(
            command[1:], policy, server_name=args.server_name, approval_hook=hook
        )
    return run_stdio_proxy(command[1:], policy, server_name=args.server_name)
