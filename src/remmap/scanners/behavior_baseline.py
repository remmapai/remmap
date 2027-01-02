"""Opt-in offline learning and comparison of per-agent tool behavior."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import secrets
import stat
import statistics
import sys
import tempfile
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from remmap.models import Finding, ScanResult
from remmap.rules import make_finding
from remmap.scanners import trace_intent as ti
from remmap.scanners._trace_audit.scrubber import scrub_text
from remmap.scanners.common import (
    MAX_TEXT_BYTES,
    deduplicate_findings,
    is_fixture_path,
    iter_files,
    rel_target,
)

BASELINE_NAME = "remmap-behavior-baseline.json"
FORMAT = "remmap-behavior-baseline"
NEW_TOOL = "BHV001"
NEW_DESTINATION = "BHV002"
NEW_WRITE = "BHV003"
VOLUME = "BHV004"
NEW_TRANSITION = "BHV005"
DEFAULT_MIN_SESSIONS = 5

_EXTENSIONS = {".json", ".jsonl", ".ndjson"}
_SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    "dist",
    "build",
    "tests",
    "test",
    "__tests__",
}
_AGENT_KEYS = ("agent_id", "agentId", "agent_name", "agentName", "agent")
_AGENT_ATTRS = ("gen_ai.agent.id", "gen_ai.agent.name", "agent.id", "agent.name")
_STARTS = {"session_start", "agent_run_start", "session_meta"}
_IGNORED = {
    "tool_result",
    "tool_output",
    "tool_response",
    "function_result",
    "tool_call_result",
    "tool_call_end",
    "function_call_output",
    "custom_tool_call_output",
    "tool_definition",
    "tool_definitions",
    "tools_list",
    "tool_list",
    "tools/list",
    "tool_catalog",
    "list_tools",
    "assistant_thinking_message",
}
_MUTATION_WORDS = {
    "edit",
    "multiedit",
    "notebookedit",
    "apply_patch",
    "grant",
    "revoke",
}
_SAFE_LABEL = re.compile(r"^[A-Za-z0-9_.:/-]{1,80}$")
_ERRORS = (
    OSError,
    ValueError,
    TypeError,
    KeyError,
    AttributeError,
    IndexError,
    RecursionError,
    OverflowError,
)


@dataclass
class _Event:
    line: int
    data: dict[str, Any]
    session: str | None = None
    trace: str | None = None
    agent: str | None = None
    task: str | None = None
    channel: str = ""


@dataclass
class _Call:
    tool: str
    hosts: tuple[str, ...]
    write: bool
    target: str
    line: int
    index: int
    time: float | None = None
    cid: str | None = None


@dataclass
class _Session:
    profile: str
    calls: list[_Call] = field(default_factory=list)
    excluded: bool = False


def _digest(salt: str, *values: Any) -> str:
    raw = json.dumps(values, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256((salt + ":" + raw).encode("utf-8")).hexdigest()


def _read(path: Path) -> str:
    fd = os.open(
        path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    )
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_TEXT_BYTES:
            raise ValueError("unreadable or oversized file")
        raw = handle.read(MAX_TEXT_BYTES + 1)
    if len(raw) > MAX_TEXT_BYTES:
        raise ValueError("oversized file")
    return raw.decode("utf-8-sig")


def _first(*values: Any) -> str | None:
    for value in values:
        identifier = ti._identifier(value)
        if identifier is not None:
            return identifier
    return None


def _agent(obj: dict[str, Any]) -> str | None:
    attrs = ti._attrs(obj)
    return _first(
        *(obj.get(k) for k in _AGENT_KEYS), *(attrs.get(k) for k in _AGENT_ATTRS)
    )


def _task(obj: dict[str, Any]) -> str | None:
    attrs = ti._attrs(obj)
    value = _first(
        obj.get("task_type"), obj.get("taskType"), attrs.get("remmap.task_type")
    )
    return value


def _channel(obj: dict[str, Any]) -> str:
    if obj.get("isSidechain") is True:
        return "sidechain:" + (_first(obj.get("agentId")) or "")
    return ""


def _documents(text: str, ext: str, strict: bool) -> list[tuple[int, Any]]:
    if ext == ".json":
        try:
            return [(1, json.loads(text))]
        except ValueError:
            if strict:
                raise ValueError("invalid JSON reference file") from None
            return []
    docs: list[tuple[int, Any]] = []
    bad = False
    for line, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        try:
            docs.append((line, json.loads(raw)))
        except ValueError:
            bad = True
    if bad:
        # Some exporters write a single formatted JSON document with a .jsonl extension.
        try:
            return [(1, json.loads(text))]
        except ValueError:
            if strict:
                raise ValueError("invalid JSONL reference file") from None
    return docs


def _skipped(obj: dict[str, Any]) -> bool:
    if ti._skipped(obj):
        return True
    status = obj.get("status")
    return isinstance(status, dict) and ti._lower(status.get("name")) in ti._NOT_EXECUTED


def _calls(
    event: dict[str, Any],
) -> list[tuple[str, dict[str, Any], Any, list[Any], str | None]]:
    """Extract recorded calls without descending into arguments or tool results."""
    role = ti._lower(event.get("role"))
    if role in ("tool", "function"):
        return []
    if _skipped(event):
        return []
    kinds = {ti._lower(event.get(k)) for k in ("type", "event", "event_type")}
    if kinds & _IGNORED:
        return []
    kind = ti._lower(event.get("type", event.get("event")))

    message = event.get("message")
    if isinstance(message, dict):
        # Claude Code and chat exports: only assistant messages issue tool calls.
        if ti._lower(message.get("role")) != "assistant":
            return []
        message = dict(message)
    elif role in ("assistant",) or kind == "assistant_message":
        message = event
    else:
        message = None

    if message is not None:
        content = message.get("content")
        if isinstance(content, list):
            blocks = [
                b
                for b in content
                if isinstance(b, dict)
                and b.get("type") in ("tool_use", "server_tool_use")
            ]
            if blocks:
                out = []
                for block in blocks:
                    name = block.get("name")
                    if isinstance(name, str) and name and not _skipped(block):
                        out.append(
                            (
                                name,
                                ti._arguments(block.get("input")),
                                block.get("action_type"),
                                [],
                                _first(block.get("id")),
                            )
                        )
                return out

    payload = event.get("payload")
    if kind == "response_item" and isinstance(payload, dict):
        ptype = ti._lower(payload.get("type"))
        if _skipped(payload):
            return []
        cid = _first(payload.get("call_id"), payload.get("id"))
        if ptype == "function_call":
            name = payload.get("name")
            if isinstance(name, str) and name:
                return [
                    (
                        name,
                        ti._arguments(payload.get("arguments")),
                        payload.get("action_type"),
                        [],
                        cid,
                    )
                ]
        elif ptype == "custom_tool_call":
            name = payload.get("name")
            if isinstance(name, str) and name:
                return [(name, {}, "write" if name == "apply_patch" else None, [], cid)]
        elif ptype == "local_shell_call":
            return [("local_shell", {}, None, [], cid)]
        return []

    if event.get("method") == "tools/call" and isinstance(event.get("params"), dict):
        params = event["params"]
        name = params.get("name")
        if isinstance(name, str) and name:
            return [(name, ti._arguments(params.get("arguments")), None, [], None)]
        return []

    normalized = event
    nested = event.get("tool_calls")
    if not isinstance(nested, list) or not nested:
        nested = event.get("toolCalls")
    if (
        (not isinstance(nested, list) or not nested)
        and message is not None
        and message is not event
    ):
        nested = message.get("tool_calls", message.get("toolCalls"))

    if isinstance(nested, list) and nested:
        out = []
        for call in nested:
            if not isinstance(call, dict) or _skipped(call):
                continue
            copied = {
                k: v for k, v in event.items() if k not in ("tool_calls", "message")
            }
            copied["tool_calls"] = [call]
            for name, args, action, extra in ti._calls(copied):
                cid = _first(
                    call.get("id"), call.get("call_id"), call.get("toolCallId")
                )
                out.append((name, args, action, extra, cid))
        return out

    tool = event.get("tool")
    if isinstance(tool, dict):
        if kind not in ("tool_call", "tool_call_start"):
            return []
        normalized = dict(event)
        normalized["tool"] = tool.get("name")
    elif (
        not any(isinstance(event.get(k), str) and event.get(k) for k in ("tool", "tool_name"))
        and kind in ("tool_call", "tool_call_start", "function_call")
        and isinstance(event.get("name"), str)
    ):
        normalized = dict(event)
        normalized["tool"] = event["name"]

    if (
        normalized is event
        and "parameters" in event
        and not any(k in event for k in ("arguments", "input", "args"))
    ):
        normalized = dict(event)
        normalized["arguments"] = event["parameters"]

    cid = _first(
        event.get("toolCallId"),
        event.get("tool_call_id"),
        event.get("call_id"),
        ti._attrs(event).get("gen_ai.tool.call.id"),
    )
    return [
        (name, args, action, extra, cid)
        for name, args, action, extra in ti._calls(normalized)
    ]


def _is_write(name: str, args: dict[str, Any], action: Any) -> bool:
    if isinstance(action, str) and action.strip().lower() in ti._READ_ACTIONS:
        return False
    if ti._mutation(name, args, action):
        return True
    if isinstance(action, str) and action.strip():
        return False
    words = ti._words(name)
    if not words:
        return False
    if words[-1] in ("preview", "summary") or "dry" in words:
        return False
    return words[0] in _MUTATION_WORDS


def _extract(
    text: str,
    ext: str,
    target: str,
    file_key: str,
    *,
    strict: bool = False,
    context: Any = None,
) -> dict[str, tuple[tuple[str, str], _Session]]:
    """Return sessions with their unhashed profile descriptors."""
    events: list[_Event] = []

    def walk(obj: Any, line: int, parent: _Event | None = None, depth: int = 0) -> None:
        if depth > 12:
            raise ValueError("trace nesting exceeds the supported depth")
        if isinstance(obj, list):
            for item in obj:
                walk(item, line, parent, depth + 1)
            return
        if not isinstance(obj, dict):
            return
        session, trace = ti._ids(obj)
        agent = _agent(obj)
        task = _task(obj)
        channel = _channel(obj)
        if parent is not None:
            different = (
                session is not None
                and parent.session is not None
                and session != parent.session
            )
            if session is None and trace is None:
                session, trace = parent.session, parent.trace
            elif session is None and trace == parent.trace:
                session = parent.session
            if not different:
                agent = agent if agent is not None else parent.agent
                task = task if task is not None else parent.task
                channel = channel or parent.channel

        if "isSidechain" in obj and obj.get("isSidechain") is not True:
            channel = ""
        current = _Event(line, obj, session, trace, agent, task, channel)

        if isinstance(obj.get("resourceSpans"), list):
            for resource in obj["resourceSpans"]:
                if not isinstance(resource, dict):
                    continue
                res = resource.get("resource")
                context = _Event(
                    line,
                    {},
                    current.session,
                    current.trace,
                    current.agent,
                    current.task,
                    current.channel,
                )
                if isinstance(res, dict):
                    context.agent = _agent(res) or context.agent
                    context.task = _task(res) or context.task
                    rs, rt = ti._ids(res)
                    context.session = rs or context.session
                    context.trace = rt or context.trace
                spans: list[dict[str, Any]] = []
                scopes = resource.get("scopeSpans")
                if isinstance(scopes, list):
                    for scope in scopes:
                        if isinstance(scope, dict) and isinstance(
                            scope.get("spans"), list
                        ):
                            spans.extend(
                                s for s in scope["spans"] if isinstance(s, dict)
                            )
                times = []
                for span in spans:
                    value = span.get("startTimeUnixNano")
                    if (
                        isinstance(value, int)
                        and not isinstance(value, bool)
                        and value >= 0
                    ):
                        times.append(value)
                    elif (
                        isinstance(value, str)
                        and value.isascii()
                        and value.isdigit()
                        and len(value) <= 30
                    ):
                        times.append(int(value))
                    else:
                        break
                if len(times) == len(spans):
                    spans = [
                        spans[i]
                        for i in sorted(range(len(spans)), key=lambda i: times[i])
                    ]
                for span in spans:
                    walk(span, line, context, depth + 1)
            return

        for wrapper in ("execution_logs", "sessions"):
            if isinstance(obj.get(wrapper), list):
                for item in obj[wrapper]:
                    if not isinstance(item, dict):
                        continue
                    child = dict(item)
                    if ti._ids(child) == (None, None):
                        metadata = child.get("metadata")
                        if isinstance(metadata, dict):
                            ms, mt = ti._ids(metadata)
                            if ms is not None:
                                child["session_id"] = ms
                            elif mt is not None:
                                child["trace_id"] = mt
                        if ti._ids(child) == (None, None):
                            tid = _first(child.get("task_id"))
                            if tid is not None:
                                child["session_id"] = tid
                    walk(child, line, current, depth + 1)
                return

        for wrapper in ("events", "spans", "messages", "actions", "steps"):
            children = obj.get(wrapper)
            if isinstance(children, list):
                # Only structured containers are expanded; call arguments are never traversed.
                for child in children:
                    if isinstance(child, dict):
                        walk(child, line, current, depth + 1)
                return

        kind = ti._lower(obj.get("type"))
        if kind == "session_meta" and isinstance(obj.get("payload"), dict):
            meta = obj["payload"]
            current.session = (
                _first(meta.get("session_id"), meta.get("sessionId"), meta.get("id"))
                or current.session
            )
            current.agent = _agent(meta) or current.agent
            current.task = _task(meta) or current.task
        events.append(current)

    for line, doc in _documents(text, ext, strict):
        if isinstance(doc, dict) and doc.get("format") == FORMAT:
            return {}
        walk(doc, line)

    # Codex session metadata applies to subsequent records that have no session identifier.
    codex: _Event | None = None
    for event in events:
        if ti._lower(event.data.get("type")) == "session_meta":
            codex = event
        elif codex is not None and event.session is None and event.trace is None:
            event.session = codex.session

    aliases: dict[str, str | None] = {}
    for event in events:
        if event.session is not None and event.trace is not None:
            if event.trace in aliases and aliases[event.trace] != event.session:
                aliases[event.trace] = None
            else:
                aliases[event.trace] = event.session

    def session_key(event: _Event) -> str:
        if event.session is not None:
            key: list[Any] = ["session", event.session, event.channel]
        elif event.trace is not None:
            alias = aliases.get(event.trace)
            key = (
                ["session", alias, event.channel]
                if alias is not None
                else ["trace", event.trace, event.channel]
            )
        else:
            key = ["file", file_key, event.channel]
        return json.dumps(key, ensure_ascii=True)

    agents: dict[str, set[str]] = defaultdict(set)
    tasks: dict[str, set[str]] = defaultdict(set)
    excluded: set[str] = set()
    for event in events:
        key = session_key(event)
        trusted = ti._lower(event.data.get("role")) not in (
            "tool",
            "function",
            "assistant",
        )
        kind = ti._lower(event.data.get("type"))
        if event.agent is not None and (trusted or kind in _STARTS):
            agents[key].add(event.agent)
        if event.task is not None and (trusted or kind in _STARTS):
            tasks[key].add(event.task)
        if (
            trusted
            and event.data.get("baseline_exclude") is True
            and kind not in _IGNORED
        ):
            excluded.add(key)

    if context is not None:
        context.add(excluded)
        from remmap.scanners.behavior_transitions import parse_time

    sessions: dict[str, tuple[tuple[str, str], _Session]] = {}
    seen_calls: dict[str, dict[str, str]] = defaultdict(dict)
    for index, event in enumerate(events, 1):
        key = session_key(event)
        calls = _calls(event.data)
        if not calls:
            continue
        agent = event.agent
        task = event.task
        if agent is None and len(agents[key]) == 1:
            agent = next(iter(agents[key]))
        if task is None and len(tasks[key]) == 1:
            task = next(iter(tasks[key]))
        # Encode presence separately so an explicitly named agent never matches an unnamed one.
        agent_code = json.dumps([agent], ensure_ascii=True)
        task_code = json.dumps([task], ensure_ascii=True)
        descriptor = (agent_code, task_code)
        combined = json.dumps([key, descriptor], ensure_ascii=True)
        if combined not in sessions:
            sessions[combined] = (
                descriptor,
                _Session(profile="", excluded=key in excluded),
            )
        group = sessions[combined][1]
        for name, args, action, extra, cid in calls:
            if cid is not None:
                previous = seen_calls[key].get(cid)
                if previous is not None and previous == name:
                    continue
                seen_calls[key][cid] = name
            urls: list[Any] = [args[k] for k in ti._URL_KEYS if k in args]
            if isinstance(args.get("urls"), list):
                urls.extend(args["urls"])
            urls.extend(extra)
            hosts = tuple(
                dict.fromkeys(
                    h for h in (ti._destination(u) for u in urls) if h is not None
                )
            )
            group.calls.append(
                _Call(
                    name,
                    hosts,
                    _is_write(name, args, action),
                    target,
                    event.line,
                    index,
                    parse_time(event.data) if context is not None else None,
                    cid if context is not None else None,
                )
            )
    return {k: v for k, v in sessions.items() if v[1].calls}


def _files(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    out = []
    for path in iter_files(root):
        if (
            path.is_symlink()
            or not path.is_file()
            or path.suffix.lower() not in _EXTENSIONS
        ):
            continue
        relative = path.relative_to(root)
        if any(
            p.startswith(".") or p.lower() in _SKIP_DIRS for p in relative.parts[:-1]
        ):
            continue
        if is_fixture_path(path, root):
            continue
        name = path.name.lower()
        if name in {
            "package.json",
            "package-lock.json",
            "npm-shrinkwrap.json",
            "composer.json",
            "tsconfig.json",
        }:
            continue
        if name.endswith(".schema.json"):
            continue
        out.append(path)
    return out


def _check_root(root: Path) -> None:
    if root.is_symlink():
        raise ValueError("refusing to read a symbolic link")
    if not root.exists():
        raise ValueError("target does not exist")
    if root.is_file() and root.suffix.lower() not in _EXTENSIONS:
        raise ValueError("expected a JSON, JSONL, or NDJSON trace file or a directory")


def _threshold(counts: list[int]) -> int:
    median = statistics.median(counts)
    mad = statistics.median(abs(c - median) for c in counts)
    return max(20, max(counts) * 3, math.ceil(median + 6 * max(mad, 1)))


def learn_baseline(
    target: str | Path,
    *,
    min_sessions: int = DEFAULT_MIN_SESSIONS,
    salt: str | None = None,
    agent: str | None = None,
    allow_tools: list[str] | None = None,
    learn_transitions: bool = False,
    cross_file: bool = False,
    grants: dict[str, list[str]] | None = None,
) -> tuple[dict[str, Any], dict[str, int]]:
    """Learn profiles from reviewed reference traces. The input is never modified."""
    if isinstance(min_sessions, bool) or not isinstance(min_sessions, int) or min_sessions < 2:
        raise ValueError("minimum sessions must be an integer of at least 2")
    if agent is not None and (not isinstance(agent, str) or not agent.strip()):
        raise ValueError("agent name must be a non-empty string")
    if allow_tools is not None and any(
        not isinstance(t, str) or not t.strip() or "*" in t for t in allow_tools
    ):
        raise ValueError("allowed tools must be exact, non-empty tool names")
    if grants is not None:
        if not isinstance(grants, dict):
            raise ValueError("grants must map agents to lists of exact tool names")
        for granted_agent, granted_tools in grants.items():
            if not isinstance(granted_agent, str) or not granted_agent.strip() or not isinstance(granted_tools, list):
                raise ValueError("grants must map agents to lists of exact tool names")
            if any(
                not isinstance(t, str) or not t.strip() or any(c in t for c in "*?[]")
                for t in granted_tools
            ):
                raise ValueError("granted tools must be exact, non-empty tool names")
    root = Path(target)
    _check_root(root)
    salt = salt if salt is not None else secrets.token_hex(16)
    profiles: dict[str, dict[str, Any]] = defaultdict(
        lambda: {
            "counts": [],
            "tools": {},
            "sessions": set(),
            "tasks": set(),
            "sequences": [],
            "agent": None,
        }
    )
    seen: set[str] = set()
    read_files = 0
    excluded = 0
    unnamed = 0
    unnamed_agent = json.dumps([None])
    collected: list[Any] = []
    from remmap.scanners.behavior_transitions import Context, Fragment, merge

    context = Context() if cross_file else None
    consumed: list[Any] = []
    for path in _files(root):
        if path.name == BASELINE_NAME:
            continue
        try:
            text = _read(path)
        except (OSError, ValueError, UnicodeError):
            raise ValueError(f"{rel_target(path, root)}: unable to read reference file") from None
        content_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()
        if content_hash in seen:
            continue
        seen.add(content_hash)
        if not text.strip():
            continue
        rel = rel_target(path, root)
        try:
            extracted = _extract(
                text, path.suffix.lower(), rel, content_hash, strict=True, context=context
            )
        except _ERRORS:
            raise ValueError(f"{rel}: unable to learn from invalid reference file") from None
        if extracted:
            read_files += 1
        for key, (descriptor, session) in extracted.items():
            session_key = json.loads(key)[0]
            fragment = Fragment(session_key, descriptor, session, rel)
            # Preserve the original input order unless combining files was requested.
            if cross_file:
                collected.append(fragment)
            else:
                consumed.append(fragment)

    if context is not None:
        for fragment in collected:
            resolved = context.resolve(fragment)
            descriptor = resolved.descriptor
            if descriptor[0] == unnamed_agent and agent is not None:
                descriptor = (json.dumps([agent], ensure_ascii=True), descriptor[1])
            resolved.descriptor = descriptor
            resolved.profile_id = _digest(salt, "profile", *descriptor)
            consumed.append(resolved)
        consumed = merge(consumed)

    for fragment in consumed:
        descriptor, session = fragment.descriptor, fragment.data
        if session.excluded:
            excluded += 1
            continue
        if descriptor[0] == unnamed_agent:
            if agent is None:
                unnamed += 1
                continue
            descriptor = (json.dumps([agent], ensure_ascii=True), descriptor[1])
        profile_id = _digest(salt, "profile", *descriptor)
        profile = profiles[profile_id]
        profile["agent"] = descriptor[0]
        profile["counts"].append(len(session.calls))
        # Fragments sharing an explicit session identifier are not independent reference sessions.
        profile["sessions"].add(fragment.session)
        profile["tasks"].add(descriptor[1])
        if learn_transitions:
            profile["sequences"].append((fragment.session, session.calls))
        for call in session.calls:
            tool_id = _digest(salt, "tool", call.tool)
            tool = profile["tools"].setdefault(
                tool_id,
                {"writes": False, "destinations": set(), "browsing": _browsing(call.tool)},
            )
            tool["writes"] = tool["writes"] or call.write
            for host in call.hosts:
                tool["destinations"].add(_digest(salt, "destination", host))

    saved = []
    insufficient = 0
    learned_sessions = 0
    aliases: dict[str, str] = {}
    for profile_id, profile in sorted(profiles.items()):
        counts = profile["counts"]
        session_count = len(profile["sessions"])
        if session_count < min_sessions:
            insufficient += 1
            continue
        learned_sessions += session_count
        tools = {
            tool_id: {
                "writes": data["writes"],
                "destinations": sorted(data["destinations"]),
                "open_destinations": bool(data["browsing"] and len(data["destinations"]) >= 2),
            }
            for tool_id, data in sorted(profile["tools"].items())
        }
        profile_agent = json.loads(profile["agent"])[0]
        profile_allowed = list(dict.fromkeys([
            *(allow_tools or []),
            *((grants or {}).get(profile_agent, []) if isinstance(profile_agent, str) else []),
        ]))
        for name in profile_allowed:
            tool_id = _digest(salt, "tool", name)
            if tool_id not in tools:
                tools[tool_id] = {
                    "writes": _is_write(name, {}, None),
                    "destinations": [],
                    "open_destinations": False,
                }
        tools = dict(sorted(tools.items()))
        saved_profile: dict[str, Any] = {
            "profile": profile_id,
            "sessions": session_count,
            "max_calls": max(counts),
            "call_limit": _threshold(counts),
            "tools": tools,
        }
        if learn_transitions:
            from remmap.scanners import behavior_transitions

            saved_profile["transitions"] = behavior_transitions.learn(
                profile["sequences"], salt, profile_allowed
            )
        saved.append(saved_profile)
        if agent is not None:
            for task in sorted(profile["tasks"]):
                if profile_id == _digest(salt, "profile", json.dumps([agent], ensure_ascii=True), task):
                    aliases[_digest(salt, "profile", unnamed_agent, task)] = profile_id
    if not saved:
        message = f"no agent profile has at least {min_sessions} distinct reference sessions with tool calls"
        if unnamed:
            message += "; reference sessions without an agent were omitted; use --agent NAME for a single unnamed agent"
        raise ValueError(message)
    baseline: dict[str, Any] = {"format": FORMAT, "version": 1, "salt": salt, "profiles": saved}
    if aliases:
        baseline["unnamed_aliases"] = aliases
    if cross_file:
        baseline["cross_file"] = True
    summary = {
        "files": read_files,
        "profiles": len(saved),
        "sessions": learned_sessions,
        "insufficient_profiles": insufficient,
        "excluded_sessions": excluded,
        "unnamed_sessions": unnamed,
    }
    if grants is not None:
        matched_agents = {
            json.loads(profile["agent"])[0]
            for profile_id, profile in profiles.items()
            if len(profile["sessions"]) >= min_sessions
        }
        summary["unmatched_grant_agents"] = sum(name not in matched_agents for name in grants)
    return baseline, summary


_BROWSING_TOOLS = {
    "browser_navigate", "browser_open", "browser_goto", "browse", "browse_url",
    "visit_link", "visit_page", "open_url", "web_search", "webfetch", "web_fetch",
}


def _browsing(name: str) -> bool:
    local = re.split(r"[./:]|__", name)[-1]
    return local.strip().lower().replace("-", "_") in _BROWSING_TOOLS


def _hash(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(c in "0123456789abcdef" for c in value)
    )


def _integer(value: Any, minimum: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= minimum


def load_baseline(path: str | Path) -> dict[str, Any]:
    data = json.loads(_read(Path(path)))
    if (
        not isinstance(data, dict)
        or data.get("format") != FORMAT
        or type(data.get("version")) is not int
        or data.get("version") != 1
        or not isinstance(data.get("salt"), str)
        or not data["salt"]
        or not isinstance(data.get("profiles"), list)
        or not data["profiles"]
    ):
        raise ValueError("invalid behavior baseline")
    seen: set[str] = set()
    for profile in data["profiles"]:
        if not isinstance(profile, dict) or not _hash(profile.get("profile")):
            raise ValueError("invalid behavior baseline profile")
        if profile["profile"] in seen:
            raise ValueError("duplicate behavior baseline profile")
        seen.add(profile["profile"])
        if (
            not _integer(profile.get("sessions"), 2)
            or not _integer(profile.get("max_calls"), 1)
            or not _integer(profile.get("call_limit"), profile["max_calls"])
            or not isinstance(profile.get("tools"), dict)
            or not profile["tools"]
        ):
            raise ValueError("invalid behavior baseline profile")
        for tool_id, tool in profile["tools"].items():
            if (
                not _hash(tool_id)
                or not isinstance(tool, dict)
                or not isinstance(tool.get("writes"), bool)
                or not isinstance(tool.get("destinations"), list)
                or not all(_hash(h) for h in tool["destinations"])
                or not isinstance(tool.get("open_destinations", False), bool)
            ):
                raise ValueError("invalid behavior baseline tool profile")
        if "transitions" in profile:
            from remmap.scanners import behavior_transitions

            if not behavior_transitions.validate(profile["transitions"], profile["tools"]):
                raise ValueError("invalid behavior baseline transitions")
    if "cross_file" in data and not isinstance(data["cross_file"], bool):
        raise ValueError("invalid behavior baseline cross-file setting")
    aliases = data.get("unnamed_aliases", {})
    if not isinstance(aliases, dict) or not all(
        _hash(k) and _hash(v) and v in seen and k not in seen for k, v in aliases.items()
    ):
        raise ValueError("invalid behavior baseline aliases")
    return data


def _label(name: str) -> str:
    if not _SAFE_LABEL.fullmatch(name):
        return "Tool call"
    cleaned = scrub_text(name)
    if cleaned != name:
        return "Tool call"
    return f"Tool '{cleaned}'"


def compare_session(
    session: _Session, profile: dict[str, Any], salt: str
) -> list[Finding]:
    found: dict[tuple[str, str], dict[str, Any]] = {}
    for call in session.calls:
        tool_id = _digest(salt, "tool", call.tool)
        known = profile["tools"].get(tool_id)
        violations: list[tuple[str, str]] = []
        if known is None:
            violations.append(
                (NEW_TOOL, "uses a tool absent from the learned behavior baseline")
            )
        else:
            if not known.get("open_destinations", False) and any(
                _digest(salt, "destination", host) not in known["destinations"]
                for host in call.hosts
            ):
                violations.append(
                    (
                        NEW_DESTINATION,
                        "contacts a destination absent from this tool's learned behavior",
                    )
                )
            if call.write and not known["writes"]:
                violations.append(
                    (
                        NEW_WRITE,
                        "records a write action that this tool did not perform in reference sessions",
                    )
                )
        for rule, message in violations:
            key = (rule, tool_id)
            if key in found:
                found[key]["count"] += 1
            else:
                found[key] = {"call": call, "message": message, "count": 1}

    findings: list[Finding] = []
    for (rule, _), info in found.items():
        call = info["call"]
        count = info["count"]
        findings.append(
            make_finding(
                rule,
                call.target,
                f"{_label(call.tool)} {info['message']} "
                f"({count} call{'s' if count != 1 else ''}; first at event {call.index}; "
                f"baseline of {profile['sessions']} sessions).",
                line=call.line,
                metadata={
                    "call_count": count,
                    "first_event": call.index,
                    "baseline_sessions": profile["sessions"],
                },
            )
        )
    if len(session.calls) > profile["call_limit"]:
        call = session.calls[profile["call_limit"]]
        findings.append(
            make_finding(
                VOLUME,
                call.target,
                f"Agent session records {len(session.calls)} tool calls; learned limit is "
                f"{profile['call_limit']} (maximum {profile['max_calls']} across "
                f"{profile['sessions']} reference sessions).",
                line=call.line,
                metadata={
                    "call_count": len(session.calls),
                    "call_limit": profile["call_limit"],
                    "baseline_sessions": profile["sessions"],
                },
            )
        )
    if "transitions" in profile:
        from remmap.scanners import behavior_transitions

        findings.extend(behavior_transitions.compare(session, profile, salt))
    return findings


def analyze(
    target: str | Path,
    baseline: str | Path | None = None,
    *,
    cross_file: bool = False,
) -> tuple[ScanResult, dict[str, Any]]:
    result = ScanResult(
        subcommand="behavior_baseline",
        target=str(target),
        scanners_run=["behavior_baseline"],
    )
    summary: dict[str, Any] = {
        "files_scanned": 0,
        "compared_sessions": 0,
        "sessions_without_profile": 0,
        "baselines": 0,
        "findings": [],
    }
    root = Path(target)
    try:
        _check_root(root)
    except ValueError as exc:
        result.errors.append(f"{target}: {exc}")
        return result, summary

    boundary = root if root.is_dir() else root.parent
    loaded: dict[Path, dict[str, Any] | None] = {}
    explicit = Path(baseline) if baseline is not None else None

    def find(path: Path) -> Path | None:
        if explicit is not None:
            return explicit
        current = path.parent
        while True:
            candidate = current / BASELINE_NAME
            if candidate.exists() or candidate.is_symlink():
                return candidate
            if current == boundary or current.parent == current:
                return None
            try:
                current.relative_to(boundary)
            except ValueError:
                return None
            current = current.parent

    def get(path: Path) -> dict[str, Any] | None:
        if path not in loaded:
            try:
                loaded[path] = load_baseline(path)
                summary["baselines"] += 1
            except _ERRORS:
                loaded[path] = None
                result.errors.append(
                    f"{path.name}: invalid or unreadable behavior baseline"
                )
        return loaded[path]

    if explicit is not None and get(explicit) is None:
        return result, summary

    from remmap.scanners.behavior_transitions import Context, Fragment, merge

    seen: dict[Path, set[str]] = defaultdict(set)
    direct = root.is_file()
    grouped: dict[Path, list[Any]] = defaultdict(list)
    contexts: dict[Path, Any] = {}

    profile_cache: dict[int, dict[str, dict[str, Any]]] = {}

    def compare_fragment(fragment: Any, model: dict[str, Any]) -> None:
        if id(model) not in profile_cache:
            profile_cache[id(model)] = {p["profile"]: p for p in model["profiles"]}
        profiles = profile_cache[id(model)]
        aliases = model.get("unnamed_aliases", {})
        salt = model["salt"]
        profile_id = _digest(salt, "profile", *fragment.descriptor)
        profile = profiles.get(aliases.get(profile_id, profile_id))
        if profile is None:
            summary["sessions_without_profile"] += 1
            return
        summary["compared_sessions"] += 1
        result.findings.extend(compare_session(fragment.data, profile, salt))

    for path in _files(root):
        if path.suffix.lower() not in _EXTENSIONS:
            continue
        if path.name == BASELINE_NAME:
            continue
        selected = find(path)
        if selected is None:
            continue
        try:
            if selected.resolve() == path.resolve():
                continue
        except OSError:
            pass
        model = get(selected)
        if model is None:
            continue
        combine = cross_file or model.get("cross_file", False)
        context = contexts.setdefault(selected, Context()) if combine else None
        rel = rel_target(path, root)
        try:
            text = _read(path)
            content_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()
            if content_hash in seen[selected]:
                continue
            seen[selected].add(content_hash)
            if not text.strip():
                continue
            # Keep metadata only if the entire file is parsed successfully.
            local_context = Context() if combine else None
            extracted = _extract(
                text, path.suffix.lower(), rel, content_hash, context=local_context
            )
        except _ERRORS:
            if direct:
                result.errors.append(f"{rel}: invalid or unreadable behavior analysis input")
            continue
        if context is not None and local_context is not None:
            context.add(local_context.excluded)
        if extracted:
            result.files_scanned += 1
        # By default, separate files remain separate even when they reuse a session identifier.
        for key, (descriptor, session) in extracted.items():
            fragment = Fragment(json.loads(key)[0], descriptor, session, rel)
            if combine:
                grouped[selected].append(fragment)
            else:
                compare_fragment(fragment, model)

    for selected, fragments in grouped.items():
        model = loaded[selected]
        if model is None:
            continue
        salt = model["salt"]
        aliases = model.get("unnamed_aliases", {})
        for fragment in fragments:
            resolved = contexts[selected].resolve(fragment)
            profile_id = _digest(salt, "profile", *resolved.descriptor)
            resolved.profile_id = aliases.get(profile_id, profile_id)
            fragment.descriptor = resolved.descriptor
            fragment.data = resolved.data
            fragment.profile_id = resolved.profile_id
        for fragment in merge(fragments):
            compare_fragment(fragment, model)

    result.findings = deduplicate_findings(result.findings)
    result.findings.sort(key=lambda f: (f.target, f.line, f.rule_id, f.message))
    summary["files_scanned"] = result.files_scanned
    summary["findings"] = [f.to_dict() for f in result.findings]
    return result, summary


def scan_behavior_baseline(target: str | Path) -> ScanResult:
    return analyze(target)[0]


def save_baseline(
    data: dict[str, Any], output: str | Path, *, force: bool = False
) -> None:
    path = Path(output)
    text = json.dumps(data, indent=2, sort_keys=True) + "\n"
    if len(text.encode("utf-8")) > MAX_TEXT_BYTES:
        raise ValueError("learned behavior baseline exceeds the file size limit")
    if path.is_symlink():
        raise ValueError("refusing to write a behavior baseline to a symbolic link")
    if not force:
        fd = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        return
    if path.exists():
        # Only replace an existing behavior baseline, never arbitrary reference data.
        load_baseline(path)
    temp_name = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=".remmap-behavior-",
            delete=False,
        ) as handle:
            temp_name = handle.name
            handle.write(text)
        os.replace(temp_name, path)
        temp_name = None
    finally:
        if temp_name is not None:
            os.unlink(temp_name)


def add_parser(sub: Any) -> None:
    description = (
        "Learn offline per-agent behavior baselines from reviewed traces and compare recorded sessions "
        "against them (BHV001-BHV005)."
    )
    parser = sub.add_parser(
        "behavior-baseline", help=description, description=description
    )
    commands = parser.add_subparsers(dest="behavior_action", required=True)
    learn = commands.add_parser(
        "learn",
        help="Learn a behavior baseline from reviewed reference traces.",
        description=(
            "Learn per-agent and per-task profiles from reviewed reference traces. "
            "Store only salted hashes and aggregate counts. Use reference sessions that represent expected behavior."
        ),
        epilog=(
            "Example: remmap behavior-baseline learn reference/ "
            "--output traces/remmap-behavior-baseline.json. "
            "Then run: remmap scan traces/ --modules behavior-baseline --fail-on none"
        ),
    )
    learn.add_argument(
        "path", metavar="PATH", help="Reference trace file or directory."
    )
    learn.add_argument(
        "-o",
        "--output",
        default=BASELINE_NAME,
        help=f"Baseline output file (default: {BASELINE_NAME}).",
    )
    learn.add_argument(
        "--min-sessions",
        type=int,
        default=DEFAULT_MIN_SESSIONS,
        help=f"Minimum distinct sessions required for each profile, at least 2 (default: {DEFAULT_MIN_SESSIONS}).",
    )
    learn.add_argument(
        "--agent",
        default=None,
        metavar="NAME",
        help="Assign this agent to calls without an agent identifier, during learning and later comparisons.",
    )
    learn.add_argument(
        "--allow-tool",
        action="append",
        default=None,
        metavar="TOOL",
        help="Include an authorized tool that is absent from reference traces in every learned profile; repeat for multiple tools.",
    )
    learn.add_argument(
        "--grants",
        default=None,
        metavar="FILE",
        help="Reviewed JSON file mapping each agent to exact authorized tools; adds tools only to matching agent profiles.",
    )
    learn.add_argument(
        "--learn-transitions",
        action="store_true",
        help="Also learn transitions between successive tools and enable BHV005 for this baseline.",
    )
    learn.add_argument(
        "--cross-file",
        action="store_true",
        help="Combine fragments with the same explicit session or trace identifier and save this setting in the baseline.",
    )
    learn.add_argument(
        "--force",
        action="store_true",
        help="Replace an existing valid behavior baseline.",
    )
    check = commands.add_parser(
        "check",
        help="Compare traces with a learned behavior baseline.",
        description=(
            "Print an informational comparison with a learned behavior baseline. "
            "Exits 0 after analysis, or 2 if the input or baseline cannot be analyzed."
        ),
    )
    check.add_argument(
        "path",
        nargs="?",
        default=".",
        metavar="PATH",
        help="Trace file or directory (default: current directory).",
    )
    check.add_argument(
        "--baseline",
        default=None,
        help=f"Baseline file; otherwise discover the nearest {BASELINE_NAME} within the target.",
    )
    check.add_argument(
        "--cross-file",
        action="store_true",
        help="Combine fragments with the same explicit session or trace identifier for this comparison.",
    )
    check.add_argument(
        "-f",
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )


def run(args: argparse.Namespace) -> int:
    if args.behavior_action == "learn":
        try:
            grants = None
            if getattr(args, "grants", None):
                from remmap.scanners.trace_tool_usage import strict_json

                grants = strict_json(_read(Path(args.grants)))
                if not isinstance(grants, dict):
                    raise ValueError("grants must map agents to lists of exact tool names")
            data, summary = learn_baseline(
                args.path,
                grants=grants,
                min_sessions=args.min_sessions,
                agent=args.agent,
                allow_tools=args.allow_tool,
                learn_transitions=getattr(args, "learn_transitions", False),
                cross_file=getattr(args, "cross_file", False),
            )
            save_baseline(data, args.output, force=args.force)
        except FileExistsError:
            print(
                "Error: output already exists; use --force to replace an existing behavior baseline.",
                file=sys.stderr,
            )
            return 2
        except (OSError, ValueError) as exc:
            message = (
                str(exc)
                if not isinstance(exc, OSError)
                else "unable to write or read behavior baseline input"
            )
            print(f"Error: {message}", file=sys.stderr)
            return 2
        print(
            f"Learned {summary['profiles']} behavior profile(s) from {summary['sessions']} session(s) "
            f"in {summary['files']} file(s); saved to {args.output}."
        )
        if getattr(args, "grants", None) and summary.get("unmatched_grant_agents"):
            print(
                f"Warning: {summary['unmatched_grant_agents']} agent(s) in the grants file "
                "did not match a learned profile.",
                file=sys.stderr,
            )
        if summary["insufficient_profiles"]:
            print(
                f"Omitted {summary['insufficient_profiles']} profile(s) with too few reference sessions."
            )
        if summary["unnamed_sessions"]:
            print(
                f"Omitted {summary['unnamed_sessions']} session(s) without an agent identifier; "
                "use --agent NAME to learn a profile for a single unnamed agent."
            )
        if summary["excluded_sessions"]:
            print(f"Excluded {summary['excluded_sessions']} marked session(s).")
        return 0

    result, summary = analyze(
        args.path, args.baseline, cross_file=getattr(args, "cross_file", False)
    )
    if not summary["baselines"] and not result.errors:
        result.errors.append(
            f"no behavior baseline found; create {BASELINE_NAME} with remmap behavior-baseline learn "
            "or pass --baseline"
        )
    if args.format == "json":
        print(
            json.dumps(
                {**summary, "errors": result.errors}, indent=2, ensure_ascii=False
            )
        )
    else:
        print(
            f"Behavior baseline: compared {summary['compared_sessions']} session(s); "
            f"{summary['sessions_without_profile']} session(s) without a matching profile; "
            f"{len(result.findings)} finding(s)."
        )
        for finding in result.findings:
            print(
                f"  {finding.rule_id} {finding.target}:{finding.line} {finding.message}"
            )
        for error in result.errors:
            print(f"Error: {error}", file=sys.stderr)
    return 2 if result.errors else 0
