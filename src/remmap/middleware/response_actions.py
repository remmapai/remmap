"""Opt-in approval gates, per-session circuit breakers, and kill switches."""

from __future__ import annotations

import copy
import dataclasses
import errno
import fnmatch
import functools
import inspect
import math
import os
import re
import threading
import time
from collections import deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from typing import Any

from remmap.embed import Decision
from remmap.middleware.policy import GuardViolation


@dataclasses.dataclass(frozen=True)
class ApprovalRequest:
    """A single tool call awaiting approval. The hook must return exactly True."""

    tool_name: str
    arguments: Any
    server_name: str | None
    framework: str
    session_id: str


def _positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _positive_number(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(value) and value > 0
    except OverflowError:
        return False


def normalize_response_actions(value: Any) -> dict[str, Any] | None:
    """Validate and copy a response-actions configuration."""
    if value is None:
        return None
    if not isinstance(value, dict) or not value:
        raise ValueError("response_actions must be a nonempty object or null")
    if set(value) - {"approval_tools", "circuit_breaker", "kill_switch"}:
        raise ValueError("response_actions contains unknown settings")
    result: dict[str, Any] = {}
    if "approval_tools" in value:
        tools = value["approval_tools"]
        if (
            not isinstance(tools, (list, tuple))
            or not tools
            or not all(isinstance(t, str) and t.strip() for t in tools)
        ):
            raise ValueError("approval_tools must be a nonempty list of tool patterns")
        result["approval_tools"] = [t.strip() for t in tools]
    if "circuit_breaker" in value:
        cb = value["circuit_breaker"]
        if not isinstance(cb, dict) or not cb:
            raise ValueError("circuit_breaker must be a nonempty object")
        if set(cb) - {"failure_threshold", "max_calls", "window_seconds"}:
            raise ValueError("circuit_breaker contains unknown settings")
        if not ({"failure_threshold", "max_calls"} & set(cb)):
            raise ValueError("circuit_breaker requires failure_threshold or max_calls")
        for key in ("failure_threshold", "max_calls"):
            if key in cb and not _positive_int(cb[key]):
                raise ValueError(f"circuit_breaker.{key} must be a positive integer")
        out = dict(cb)
        if "max_calls" in cb:
            window = cb.get("window_seconds", 60)
            if not _positive_number(window):
                raise ValueError(
                    "circuit_breaker.window_seconds must be a positive finite number"
                )
            out["window_seconds"] = window
        elif "window_seconds" in cb:
            raise ValueError("circuit_breaker.window_seconds requires max_calls")
        result["circuit_breaker"] = out
    if "kill_switch" in value:
        ks = value["kill_switch"]
        if not isinstance(ks, dict) or not ks:
            raise ValueError("kill_switch must be a nonempty object")
        if set(ks) - {"file", "env"}:
            raise ValueError("kill_switch contains unknown settings")
        for key, item in ks.items():
            if not isinstance(item, str) or not item.strip() or "\x00" in item:
                raise ValueError(f"kill_switch.{key} must be a nonempty string")
        if "env" in ks and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", ks["env"]):
            raise ValueError(
                "kill_switch.env must be a valid environment variable name"
            )
        result["kill_switch"] = dict(ks)
    return result


@dataclasses.dataclass
class _Session:
    failures: int = 0
    calls: deque[float] = dataclasses.field(default_factory=deque)
    tripped: str = ""


@dataclasses.dataclass
class _Invocation:
    guard: Any
    session: str
    counted: bool = False
    ignored: bool = False
    halted: bool = False


@dataclasses.dataclass
class _Capture:
    guard: Any
    events: list[tuple[tuple[Any, ...], dict[str, Any]]] = dataclasses.field(
        default_factory=list
    )


@dataclasses.dataclass
class _Pending:
    guard: Any
    ready: bool = False
    request: Any = None
    decision: Any = None
    capture: _Capture | None = None
    session: str = "default"


_sessions: ContextVar[tuple[Any, ...]] = ContextVar(
    "remmap_response_sessions", default=()
)
_invocation: ContextVar[_Invocation | None] = ContextVar(
    "remmap_response_invocation", default=None
)
_capture: ContextVar[_Capture | None] = ContextVar(
    "remmap_response_capture", default=None
)
_pending: ContextVar[_Pending | None] = ContextVar(
    "remmap_response_pending", default=None
)

_REASONS = {
    "kill_switch": "All tool calls are halted by the kill switch.",
    "circuit_breaker": "Tool calls are halted because the session circuit breaker is open.",
    "approval_required": "Tool call requires explicit approval before execution.",
    "session_limit": "Tool call blocked because the session capacity was reached.",
    "error": "Tool call could not be checked safely by response actions.",
}


def capture_event(guard: Any, args: tuple[Any, ...], kwargs: dict[str, Any]) -> bool:
    cap = _capture.get()
    if cap is not None and cap.guard is guard:
        cap.events.append(((), kwargs))
        return True
    return False


def _close(value: Any) -> None:
    if inspect.iscoroutine(value):
        value.close()


def _mark(decision: Decision, action: str) -> Decision:
    return dataclasses.replace(
        decision,
        metadata={**decision.metadata, "response_actions": {"action": action}},
    )


def _deny(decision: Decision, action: str) -> Decision:
    reason = _REASONS[action]
    if action == "kill_switch" and decision.metadata.get("phase") == "output":
        reason = "Tool output is withheld because the kill switch is active."
    return dataclasses.replace(
        _mark(decision, action),
        verdict="deny",
        reason=reason,
        policy_rule=f"response_actions:{action}",
    )


class ResponseController:
    """Thread-safe state for one ToolGuard; each session has independent counters."""

    max_sessions = 1024

    def __init__(self, guard: Any) -> None:
        self.guard = guard
        self.lock = threading.RLock()
        self.sessions: dict[str, _Session] = {}
        self.clock: Callable[[], float] = time.monotonic

    @property
    def config(self) -> dict[str, Any]:
        cfg = self.guard.policy.response_actions
        # Read the field on each evaluation so an accidental invalid mutation fails closed.
        normalized = normalize_response_actions(cfg)
        if normalized is None:
            raise ValueError("response actions are disabled")
        return normalized

    def session_id(self) -> str:
        inv = _invocation.get()
        if inv is not None and inv.guard is self.guard:
            return inv.session
        for guard, sid in reversed(_sessions.get()):
            if guard is self.guard:
                return str(sid)
        return "default"

    def killed(self) -> bool:
        ks = self.config.get("kill_switch")
        if not ks:
            return False
        if "env" in ks:
            value = os.environ.get(ks["env"])
            if value is not None and value.strip().lower() not in {
                "",
                "0",
                "false",
                "no",
                "off",
            }:
                return True
        if "file" in ks:
            try:
                os.lstat(ks["file"])
                return True
            except OSError as exc:
                if exc.errno not in (errno.ENOENT, errno.ENOTDIR):
                    return True
        return False

    def _state(self, sid: str) -> _Session | None:
        state = self.sessions.get(sid)
        if state is None:
            if len(self.sessions) >= self.max_sessions:
                return None
            state = self.sessions[sid] = _Session()
        return state

    def gate(self, sid: str) -> str:
        if self.killed():
            return "kill_switch"
        cfg = self.config
        if "circuit_breaker" not in cfg:
            return ""
        with self.lock:
            state = self.sessions.get(sid)
            if state is not None and state.tripped:
                return "circuit_breaker"
            if state is None and len(self.sessions) >= self.max_sessions:
                return "session_limit"
        return ""

    def admit(self, sid: str) -> str:
        with self.lock:
            gate = self.gate(sid)
            if gate:
                return gate
            cb = self.config.get("circuit_breaker")
            if not cb:
                return ""
            state = self._state(sid)
            if state is None:
                return "session_limit"
            if "max_calls" in cb:
                now = self.clock()
                window = cb["window_seconds"]
                while state.calls and now - state.calls[0] >= window:
                    state.calls.popleft()
                if len(state.calls) >= cb["max_calls"]:
                    state.tripped = "rate_limit"
                    return "circuit_breaker"
                state.calls.append(now)
            return ""

    def failure(self, sid: str) -> None:
        inv = _invocation.get()
        own = inv if inv is not None and inv.guard is self.guard else None
        if own is not None and (own.ignored or own.counted):
            return
        cb = self.config.get("circuit_breaker")
        if not cb:
            return
        with self.lock:
            if own is not None:
                own.counted = True
            state = self._state(sid)
            if state is None:
                return
            state.failures += 1
            threshold = cb.get("failure_threshold")
            if (
                threshold is not None
                and state.failures >= threshold
                and not state.tripped
            ):
                state.tripped = "failures"

    def status(self) -> dict[str, dict[str, Any]]:
        with self.lock:
            return {
                sid: {
                    "state": "open" if state.tripped else "closed",
                    "failures": state.failures,
                    "reason": state.tripped,
                }
                for sid, state in self.sessions.items()
            }

    def reset(self, sid: str) -> None:
        with self.lock:
            self.sessions.pop(sid, None)

    def emit(self, decision: Decision, cap: _Capture | None) -> None:
        if cap is not None:
            for args, kwargs in cap.events:
                changed = dict(kwargs)
                if "metadata" in changed:
                    meta = dict(changed["metadata"] or {})
                    if "response_actions" in decision.metadata:
                        meta["response_actions"] = decision.metadata["response_actions"]
                    changed["metadata"] = meta
                self.guard._emit(decision, *args, **changed)

    def save(
        self, decision: Decision, phase: str, cap: _Capture | None = None
    ) -> Decision:
        if phase == "input":
            self.guard.last_input_decision = decision
        else:
            self.guard.last_output_decision = decision
        self.emit(decision, cap)
        return decision

    def finish_approval(self, decision: Decision, sid: str, approved: bool) -> Decision:
        gate = self.gate(sid)
        if gate:
            return _deny(decision, gate)
        if approved:
            return _mark(decision, "approved")
        self.failure(sid)
        return _deny(decision, "approval_required")

    def start_approval(
        self, decision: Decision, values: dict[str, Any], sid: str
    ) -> tuple[Any, ApprovalRequest | None]:
        hook = self.guard._approval_hook
        if hook is None:
            return False, None
        args = values.get("arguments")
        try:
            if self.guard.policy.sensitive_data_action == "mask":
                args = self.guard._new_masker().mask(args)
            args = copy.deepcopy(args)
        except Exception:  # noqa: BLE001 - fail closed or preserve the original exception
            return False, None
        server = values.get("server_name")
        if server is None:
            server = self.guard.server_name
        request = ApprovalRequest(
            tool_name=(values.get("tool_name") or "").strip() or "unknown_tool",
            arguments=args,
            server_name=server,
            framework=values.get("framework") or self.guard.framework,
            session_id=sid,
        )
        return hook(request), request

    def before_execution(
        self, tool_name: str, server_name: str | None, framework: str | None
    ) -> None:
        sid = self.session_id()
        try:
            gate = self.gate(sid)
        except Exception:  # noqa: BLE001 - fail closed or preserve the original exception
            gate = "error"
        if gate:
            self.block(tool_name, gate, server_name=server_name, framework=framework)

    def block(
        self,
        tool_name: str,
        action: str,
        *,
        phase: str = "input",
        server_name: str | None = None,
        framework: str | None = None,
        raise_error: bool = True,
    ) -> Decision:
        srv = server_name if server_name is not None else self.guard.server_name
        fw = framework or self.guard.framework
        decision = _deny(
            Decision(
                verdict="deny",
                mode=self.guard.policy.mode,
                metadata={
                    "tool": tool_name,
                    "server": srv,
                    "framework": fw,
                    "phase": phase,
                },
            ),
            action,
        )
        if self.guard.policy.sensitive_data_action == "mask":
            decision = self.guard._sanitize_decision(decision)
        self.save(decision, phase)
        self.guard._emit(
            decision,
            tool_name=tool_name,
            phase=phase,
            framework=fw,
            server_name=srv,
            metadata=decision.metadata,
        )
        if raise_error:
            raise GuardViolation(
                decision,
                tool_name=tool_name,
                phase="output" if phase == "output" else "input",
            )
        return decision

    def execution_failure(self) -> None:
        # Preserve the tool's original exception even if configuration became invalid.
        with suppress(Exception):
            self.failure(self.session_id())


def controller(guard: Any) -> ResponseController | None:
    if guard.policy.response_actions is None:
        return None
    current = getattr(guard, "_response_controller", None)
    if current is None:
        with _init_lock:
            current = getattr(guard, "_response_controller", None)
            if current is None:
                current = ResponseController(guard)
                guard._response_controller = current
    return current


_init_lock = threading.RLock()


@contextmanager
def scoped_invocation(
    guard: Any, *, ignored: bool = False
) -> Iterator[_Invocation | None]:
    ctl = controller(guard)
    if ctl is None:
        yield None
        return
    inv = _Invocation(guard=guard, session=ctl.session_id(), ignored=ignored)
    token = _invocation.set(inv)
    try:
        yield inv
    finally:
        _invocation.reset(token)


@contextmanager
def session_scope(guard: Any, session_id: str) -> Iterator[Any]:
    if not isinstance(session_id, str) or not session_id.strip():
        raise ValueError("session_id must be a nonempty string")
    token = _sessions.set((*_sessions.get(), (guard, session_id)))
    # A callback may start a separate nested call in another session.
    inv = _invocation.get()
    inv_token = (
        _invocation.set(None) if inv is not None and inv.guard is guard else None
    )
    try:
        yield guard
    finally:
        if inv_token is not None:
            _invocation.reset(inv_token)
        _sessions.reset(token)


def response_evaluation(phase: str) -> Callable[[Any], Any]:
    def decorate(fn: Any) -> Any:
        signature = inspect.signature(fn)

        @functools.wraps(fn)
        def wrapped(self: Any, *args: Any, **kwargs: Any) -> Decision:
            ctl = controller(self)
            if ctl is None:
                return fn(self, *args, **kwargs)
            inv = _invocation.get()
            if inv is not None and inv.guard is self and inv.ignored:
                return fn(self, *args, **kwargs)
            bound = signature.bind(self, *args, **kwargs)
            bound.apply_defaults()
            values = dict(bound.arguments)
            sid = ctl.session_id()

            gate = ""
            try:
                gate = (
                    ctl.admit(sid)
                    if phase == "input"
                    else ("kill_switch" if ctl.killed() else "")
                )
            except Exception:  # noqa: BLE001 - fail closed or preserve the original exception
                gate = "error"

            cap = _Capture(self)
            token = _capture.set(cap)
            try:
                decision: Decision = fn(self, *args, **kwargs)
            finally:
                _capture.reset(token)

            try:
                if gate:
                    if inv is not None and inv.guard is self:
                        inv.halted = True
                    return ctl.save(_deny(decision, gate), phase, cap)
                if decision.verdict == "deny":
                    ctl.failure(sid)
                    return ctl.save(decision, phase, cap)
                if phase == "output":
                    return ctl.save(decision, phase, cap)

                gate = ctl.gate(sid)
                if gate:
                    if inv is not None and inv.guard is self:
                        inv.halted = True
                    return ctl.save(_deny(decision, gate), phase, cap)

                patterns = ctl.config.get("approval_tools", [])
                name = (values.get("tool_name") or "").strip() or "unknown_tool"
                server = values.get("server_name")
                if server is None:
                    server = self.server_name
                candidates = [name.lower()]
                if server:
                    candidates.append(f"{server}:{name}".lower())
                required = any(
                    fnmatch.fnmatchcase(candidate, pattern.lower())
                    for pattern in patterns
                    for candidate in candidates
                )
                if required:
                    # Isolate approval callbacks from the enclosing invocation counters.
                    nested = _invocation.set(None)
                    pending_token = _pending.set(None)
                    try:
                        try:
                            answer, request = ctl.start_approval(decision, values, sid)
                        except Exception:  # noqa: BLE001 - fail closed or preserve the original exception
                            answer, request = False, None
                    finally:
                        _pending.reset(pending_token)
                        _invocation.reset(nested)
                    if inspect.isawaitable(answer):
                        pending = _pending.get()
                        if (
                            pending is not None
                            and pending.guard is self
                            and not pending.ready
                        ):
                            pending.ready = True
                            pending.request = (answer, request)
                            pending.decision = decision
                            pending.capture = cap
                            pending.session = sid
                            return _deny(decision, "approval_required")
                        _close(answer)
                        answer = False
                    decision = ctl.finish_approval(decision, sid, answer is True)
                return ctl.save(decision, phase, cap)
            except Exception:  # noqa: BLE001 - fail closed or preserve the original exception
                return ctl.save(_deny(decision, "error"), phase, cap)

        return wrapped

    return decorate


async def evaluate_input_async(
    guard: Any,
    tool_name: str,
    arguments: Any,
    *,
    server_name: str | None = None,
    framework: str | None = None,
) -> Decision:
    pending = _Pending(guard=guard)
    token = _pending.set(pending)
    try:
        decision = guard.evaluate_input(
            tool_name, arguments, server_name=server_name, framework=framework
        )
    finally:
        _pending.reset(token)
    if not pending.ready:
        return decision
    ctl = controller(guard)
    answer = pending.request[0]
    if ctl is None:
        _close(answer)
        return _deny(decision, "error")
    try:
        approved = await answer
    except Exception:  # noqa: BLE001 - fail closed or preserve the original exception
        approved = False
    try:
        final = ctl.finish_approval(pending.decision, pending.session, approved is True)
    except Exception:  # noqa: BLE001 - fail closed or preserve the original exception
        final = _deny(pending.decision, "error")
    return ctl.save(final, "input", pending.capture)


def command_approval_hook(
    command: list[str], timeout: float = 60.0
) -> Callable[[ApprovalRequest], bool]:
    """Ask a user-selected local executable to approve each request without a shell."""
    import json
    import subprocess

    if not command or not all(isinstance(part, str) and part for part in command):
        raise ValueError("Approval command must contain an executable.")

    def approve(request: ApprovalRequest) -> bool:
        try:
            payload = json.dumps(dataclasses.asdict(request), ensure_ascii=True)
            result = subprocess.run(
                command,
                input=payload.encode("utf-8"),
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=timeout,
                check=False,
                shell=False,
            )
            return result.returncode == 0 and result.stdout.strip() == b"true"
        except (OSError, ValueError, TypeError, subprocess.SubprocessError):
            return False

    return approve
