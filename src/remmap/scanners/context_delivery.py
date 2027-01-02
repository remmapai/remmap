"""Opt-in offline checks for reducing file content delivered to coding agents."""

from __future__ import annotations

import argparse
import bisect
import difflib
import json
import posixpath
import re
import shlex
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from remmap.models import Finding, ScanResult
from remmap.rules import make_finding
from remmap.scanners._trace_audit.scrubber import scrub_text
from remmap.scanners.common import (
    MAX_TEXT_BYTES,
    deduplicate_findings,
    is_fixture_path,
    iter_files,
    rel_target,
)

MIN_CONTEXT_CHARS = 2000
MIN_SAVED_CHARS = 1000
LARGE_FILE_CHARS = 16000
LARGE_FILE_LINES = 200
SURROUNDING_LINES = 10

_SUFFIXES = {".json", ".jsonl", ".ndjson"}
_MARKERS = (
    b"context_delivery", b"remmap-context-delivery", b"tool_use", b"tool_calls",
    b"function_call", b"custom_tool_call", b"local_shell_call",
)
_READ = {"read", "read_file", "read_text_file", "view_file", "fs_read"}
_EDIT = {"edit", "multiedit", "edit_file", "search_replace", "str_replace", "replace_file_content"}
_WRITE = {"write", "write_file"}
_DELETE = {"delete", "delete_file"}
_SHELL = {"bash", "shell", "exec_command", "local_shell", "run_terminal_cmd", "run_command"}
_RANGE_KEYS = {
    "offset", "limit", "head", "tail", "start_line", "end_line", "start_line_one_indexed",
    "end_line_one_indexed_inclusive", "view_range", "pages", "range", "symbol",
}
_NUMBERED = re.compile(r"^\s*\d+→")
_PATCH_FILE = re.compile(r"^\*\*\* (Update|Add|Delete) File: (.+)$", re.MULTILINE)


@dataclass
class _Edit:
    old: str | None
    new: str | None
    replace_all: bool = False


@dataclass
class _Event:
    kind: str
    line: int
    path: str = ""
    mode: str = "full"
    content: str | None = None
    edits: list[_Edit] = field(default_factory=list)
    selection: dict[str, Any] | None = None
    full_required: bool = False
    called: int = 0
    order: int = 0


@dataclass
class _Stream:
    events: list[_Event] = field(default_factory=list)
    full_required: bool = False


def _path(value: Any) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 4096 or "\x00" in value:
        return ""
    if re.match(r"^[A-Za-z]:[\\/]|^\\\\", value):
        value = value.replace("\\", "/")
    return posixpath.normpath(value)


def _label(value: Any) -> str:
    text = scrub_text(str(value))
    return "".join(c if c.isprintable() else " " for c in text)[:160]


def _text(value: Any) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        parts: list[str] = []
        for item in value:
            if not isinstance(item, dict) or item.get("type") not in ("text", "input_text", "output_text"):
                return None
            if not isinstance(item.get("text"), str):
                return None
            parts.append(item["text"])
        return "".join(parts)
    return None


def _object(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except (ValueError, RecursionError):
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def _first(data: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in data and data[key] is not None:
            return data[key]
    return None


def _usable(content: str | None) -> bool:
    if content is None or not content or "\x00" in content:
        return False
    return content.strip().lower() not in {
        "[redacted]", "<redacted>", "[omitted]", "[truncated]", "<truncated>",
    }


def _edits(data: dict[str, Any]) -> list[_Edit]:
    nested = _first(data, "edits", "changes")
    if isinstance(nested, list):
        out: list[_Edit] = []
        for item in nested[:21]:
            if not isinstance(item, dict):
                return [_Edit(None, None)]
            out.extend(_edits_one(item))
        return out or [_Edit(None, None)]
    return _edits_one(data)


def _edits_one(data: dict[str, Any]) -> list[_Edit]:
    old = _first(data, "old_text", "old_string", "oldText", "oldStr")
    new = _first(data, "new_text", "new_string", "newText", "newStr")
    return [_Edit(
        old if isinstance(old, str) else None,
        new if isinstance(new, str) else None,
        data.get("replace_all") is True,
    )]


def _shell_read(command: Any) -> str:
    if isinstance(command, list):
        if not command or not all(isinstance(x, str) for x in command):
            return ""
        if len(command) == 3 and posixpath.basename(command[0]) in {"bash", "sh", "zsh"} and command[1] in {"-c", "-lc"}:
            return _shell_read(command[2])
        parts = command
    elif isinstance(command, str):
        if len(command) > 4096 or any(c in command for c in "\n\r;&|<>`$"):
            return ""
        try:
            parts = shlex.split(command)
        except ValueError:
            return ""
    else:
        return ""
    if not parts or parts[0] != "cat":
        return ""
    args = parts[1:]
    if args[:1] == ["--"]:
        args = args[1:]
    elif args and args[0].startswith("-"):
        return ""
    if len(args) != 1 or args[0] == "-" or any(c in args[0] for c in "*?[]{}"):
        return ""
    return _path(args[0])


def _patch_events(patch: str, line: int) -> list[_Event]:
    matches = list(_PATCH_FILE.finditer(patch))
    out: list[_Event] = []
    for i, match in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(patch)
        body = patch[match.end():end].split("*** End Patch", 1)[0]
        path = _path(match.group(2).strip())
        action = match.group(1)
        if not path:
            continue
        if action == "Delete":
            out.append(_Event("delete", line, path))
        elif action == "Add" or "*** Move to:" in body:
            out.append(_Event("invalidate", line, path))
            for moved in body.splitlines():
                if moved.startswith("*** Move to:"):
                    target = _path(moved.split(":", 1)[1].strip())
                    if target:
                        out.append(_Event("invalidate", line, target))
        else:
            edits: list[_Edit] = []
            hunks = re.split(r"(?m)^@@.*$", body)
            for hunk in hunks:
                old: list[str] = []
                new: list[str] = []
                for row in hunk.splitlines():
                    if row.startswith("-"):
                        old.append(row[1:] + "\n")
                    elif row.startswith("+"):
                        new.append(row[1:] + "\n")
                    elif row.startswith(" "):
                        old.append(row[1:] + "\n")
                        new.append(row[1:] + "\n")
                if old or new:
                    edits.append(_Edit("".join(old) or None, "".join(new) or None))
                if len(edits) > 20:
                    break
            out.append(_Event("edit", line, path, edits=edits or [_Edit(None, None)]))
    return out


@dataclass
class _Call:
    name: str
    args: dict[str, Any]
    order: int
    key: tuple[str, str]
    epoch: int


class _Parser:
    def __init__(self) -> None:
        self.streams: dict[tuple[str, str], _Stream] = {}
        self.configs: list[tuple[int, dict[str, Any]]] = []
        self.calls: dict[tuple[str, str, str], _Call] = {}
        self.results: set[tuple[str, str, str]] = set()
        self.order = 0
        self.epoch: dict[tuple[str, str], int] = {}
        self.default_session = ""
        self.recognized = False
        self.user_full: dict[tuple[str, str], bool] = {}

    def key(self, data: dict[str, Any]) -> tuple[str, str]:
        session = _first(data, "session_id", "sessionId", "conversation_id")
        if session is None:
            session = self.default_session
        agent = _first(data, "agent_id", "agentId", "parent_tool_use_id")
        if agent is None:
            agent = "subagent" if data.get("isSidechain") is True else ""
        if not isinstance(session, (str, int)) or not isinstance(agent, (str, int)):
            raise TypeError("invalid session or agent identifier")
        return str(session), str(agent)

    def add(self, key: tuple[str, str], event: _Event) -> None:
        self.order += 1
        event.order = self.order
        if not event.called:
            event.called = self.order
        if self.user_full.get(key):
            event.full_required = True
        self.streams.setdefault(key, _Stream()).events.append(event)

    def reset(self, key: tuple[str, str], line: int) -> None:
        self.epoch[key] = self.epoch.get(key, 0) + 1
        self.add(key, _Event("reset", line))

    def config(self, value: Any, line: int) -> None:
        if not isinstance(value, dict):
            raise TypeError("invalid context delivery configuration")
        self.configs.append((line, value))
        self.recognized = True

    def normalized(self, data: Any, line: int, outer: dict[str, Any] | None = None) -> None:
        if not isinstance(data, dict):
            raise TypeError("invalid context delivery event")
        identity = dict(outer or {})
        identity.update({k: data[k] for k in ("session_id", "sessionId", "agent_id", "agentId", "conversation_id") if k in data})
        key = self.key(identity)
        self.streams.setdefault(key, _Stream())
        self.recognized = True
        kind = data.get("type")
        if kind in ("reset", "context_reset", "compaction"):
            self.reset(key, line)
            return
        if kind == "config":
            self.config(data.get("config"), line)
            return
        path = _path(_first(data, "path", "file_path"))
        if kind == "invalidate":
            if not path and _first(data, "path", "file_path") is None:
                self.reset(key, line)
            elif path:
                self.add(key, _Event("invalidate", line, path))
            else:
                raise ValueError("invalid context delivery path")
            return
        if kind not in ("read", "context", "edit", "write", "delete"):
            raise ValueError("unsupported context delivery event type")
        if not path:
            raise ValueError("missing context delivery path")
        failed = data.get("error") not in (None, False, "") or data.get("success") is False or data.get("status") in ("error", "failed", "cancelled")
        if kind in ("read", "context"):
            if failed or data.get("truncated") is True or data.get("delivered") is False:
                return
            mode = data.get("mode", "range" if any(data.get(k) is not None for k in _RANGE_KEYS) else "full")
            if mode not in ("full", "range", "diff", "outline"):
                raise ValueError("unsupported context delivery mode")
            content = data.get("content")
            selection = data.get("selection")
            self.add(key, _Event(
                "read", line, path, mode=str(mode),
                content=content if isinstance(content, str) else None,
                selection=selection if isinstance(selection, dict) else None,
                full_required=data.get("requires_full_context") is True,
            ))
        elif not failed:
            self.add(key, _Event(
                "invalidate" if kind in ("write", "delete") else "edit",
                line, path, edits=_edits(data) if kind == "edit" else [],
            ))

    def call(self, key: tuple[str, str], ident: Any, name: Any, args: Any, line: int) -> None:
        if not isinstance(ident, str) or not ident or not isinstance(name, str):
            return
        tool = name.lower()
        if tool.startswith("mcp__"):
            tool = tool.split("__")[-1]
        elif tool.startswith("functions."):
            tool = tool[len("functions."):]
        if tool not in _READ | _EDIT | _WRITE | _DELETE | _SHELL | {"apply_patch"}:
            return
        self.recognized = True
        self.streams.setdefault(key, _Stream())
        cid = (*key, ident)
        if cid in self.calls or cid in self.results:
            return
        self.order += 1
        self.calls[cid] = _Call(tool, _object(args), self.order, key, self.epoch.get(key, 0))

    def result(self, key: tuple[str, str], ident: Any, output: Any, line: int, failed: bool = False, truncated: bool = False) -> None:
        if not isinstance(ident, str):
            return
        cid = (*key, ident)
        call = self.calls.pop(cid, None)
        if call is None:
            return
        self.results.add(cid)
        args = call.args
        tool = call.name
        content = _text(output)
        if isinstance(output, dict):
            content = _text(output.get("content", output.get("output")))
            failed = failed or output.get("isError") is True or output.get("is_error") is True
            truncated = truncated or output.get("truncated") is True

        if tool in _SHELL and content is not None:
            wrapped = _object(content)
            if isinstance(wrapped.get("output"), str) and ("metadata" in wrapped or "exit_code" in wrapped):
                metadata = _object(wrapped.get("metadata"))
                code = metadata.get("exit_code", wrapped.get("exit_code"))
                failed = failed or code not in (None, 0)
                truncated = truncated or wrapped.get("truncated") is True or metadata.get("truncated") is True
                content = wrapped["output"]
            elif content.startswith("Chunk ID:") and "\nOutput:\n" in content:
                header, body = content.split("\nOutput:\n", 1)
                match = re.search(r"(?m)^Process exited with code (-?\d+)\s*$", header)
                if match:
                    failed = failed or match.group(1) != "0"
                    truncated = truncated or "truncated" in body[:300].lower()
                    content = body
                else:
                    truncated = True

        path = _path(_first(args, "file_path", "path", "target_file", "filePath"))
        if failed:
            if tool in _EDIT | _WRITE | _DELETE and path:
                self.add(key, _Event("invalidate", line, path))
            elif tool == "apply_patch":
                patch = _first(args, "input", "patch", "command")
                if isinstance(patch, str):
                    for event in _patch_events(patch, line):
                        self.add(key, _Event("invalidate", line, event.path))
            return

        events: list[_Event] = []
        if tool in _READ and path:
            mode = "range" if any(args.get(k) is not None for k in _RANGE_KEYS) else "full"
            if content is not None:
                tail = content[-500:]
                if re.search(r"(?i)(?:<system-warning>.*(?:exceed|truncat)|\[(?:content |output )?truncated\]|warning: .{0,100}(?:truncated|exceeds))", content[:500] + "\n" + tail):
                    truncated = True
            if not truncated:
                events.append(_Event("read", line, path, mode=mode, content=content))
        elif tool in _SHELL:
            command = _first(args, "command", "cmd")
            shell_path = _shell_read(command)
            if shell_path:
                if not truncated:
                    events.append(_Event("read", line, shell_path, content=content))
            elif isinstance(command, str) and command.lstrip().startswith("apply_patch "):
                events.extend(_patch_events(command, line))
            elif isinstance(command, list):
                for part in command:
                    if isinstance(part, str) and "*** Begin Patch" in part:
                        events.extend(_patch_events(part, line))
                        break
        elif tool == "apply_patch":
            patch = _first(args, "input", "patch", "command")
            if isinstance(patch, str):
                events.extend(_patch_events(patch, line))
        elif tool in _EDIT and path:
            events.append(_Event("edit", line, path, edits=_edits(args)))
        elif tool in _WRITE | _DELETE and path:
            events.append(_Event("invalidate", line, path))

        for event in events:
            event.called = call.order
            self.add(key, event)

    def user_message(self, key: tuple[str, str], content: Any) -> None:
        text = _text(content)
        if text is None:
            return
        # Respect explicit requests to inspect whole files for the current user turn.
        requested = re.search(
            r"\b(?:review|read|inspect|audit|compare|rewrite|send|show|include|return)\b[^.!?\n]{0,80}\b(?:entire|whole|complete)\s+(?:file|files|source|contents)\b",
            text[:4000], re.IGNORECASE,
        )
        self.user_full[key] = bool(requested)

    def record(self, data: Any, line: int) -> None:
        if not isinstance(data, dict):
            return
        if "context_delivery" in data:
            obj = data["context_delivery"]
            if not isinstance(obj, dict):
                raise ValueError("invalid context delivery document")
            self.recognized = True
            if "config" in obj:
                self.config(obj["config"], line)
            if "events" in obj:
                events = obj["events"]
                if not isinstance(events, list):
                    raise ValueError("context delivery events must be a list")
                key = self.key(obj)
                stream = self.streams.setdefault(key, _Stream())
                stream.full_required |= obj.get("requires_full_context") is True
                for event in events:
                    self.normalized(event, line, obj)
            elif "config" not in obj:
                raise ValueError("context delivery document requires events or config")
            return
        if data.get("format") == "remmap-context-delivery":
            self.normalized(data, line)
            return

        kind = data.get("type")
        payload = data.get("payload")
        if kind == "session_meta" and isinstance(payload, dict):
            ident = payload.get("id")
            if isinstance(ident, str):
                self.default_session = ident
            return

        key = self.key(data)
        if (kind == "system" and data.get("subtype") == "compact_boundary") or kind in ("compacted", "context_reset"):
            self.reset(key, line)
            return
        if data.get("isCompactSummary") is True:
            self.reset(key, line)
            return

        if kind == "response_item" and isinstance(payload, dict):
            ptype = payload.get("type")
            if ptype in ("function_call", "custom_tool_call", "local_shell_call"):
                ident = payload.get("call_id")
                if ptype == "custom_tool_call":
                    value = payload.get("input")
                    name = payload.get("name")
                    args: Any = {"input": value} if name == "apply_patch" else _object(value)
                elif ptype == "local_shell_call":
                    name = "local_shell"
                    args = payload.get("action", {})
                else:
                    name = payload.get("name")
                    args = payload.get("arguments")
                self.call(key, ident, name, args, line)
            elif ptype in ("function_call_output", "custom_tool_call_output"):
                self.result(key, payload.get("call_id"), payload.get("output"), line,
                            failed=payload.get("is_error") is True,
                            truncated=payload.get("truncated") is True)
            elif ptype == "message" and payload.get("role") == "user":
                self.user_message(key, payload.get("content"))
            return

        if isinstance(data.get("messages"), list):
            identity = {k: data[k] for k in ("session_id", "sessionId", "conversation_id", "agent_id", "agentId") if k in data}
            for message in data["messages"]:
                if isinstance(message, dict):
                    if "messages" in message:
                        continue
                    self.message({**identity, **message}, line)
            return
        self.message(data, line)

    def message(self, data: dict[str, Any], line: int) -> None:
        key = self.key(data)
        message = data.get("message") if isinstance(data.get("message"), dict) else data
        assert isinstance(message, dict)
        role = message.get("role", data.get("type"))
        content = message.get("content")

        if role == "tool":
            self.result(key, message.get("tool_call_id"), content, line,
                        failed=message.get("is_error") is True or data.get("is_error") is True,
                        truncated=message.get("truncated") is True)
            return

        tool_calls = message.get("tool_calls")
        if role == "assistant" and isinstance(tool_calls, list):
            for call in tool_calls:
                if isinstance(call, dict):
                    fn = _object(call.get("function"))
                    self.call(key, call.get("id"), fn.get("name"), fn.get("arguments"), line)

        user_text: list[Any] = []
        if isinstance(content, list):
            for block in content:
                if not isinstance(block, dict):
                    continue
                btype = block.get("type")
                if btype == "tool_use" and role == "assistant":
                    self.call(key, block.get("id"), block.get("name"), block.get("input"), line)
                elif btype == "tool_result":
                    self.result(key, block.get("tool_use_id"), block.get("content"), line,
                                failed=block.get("is_error") is True,
                                truncated=block.get("truncated") is True or data.get("truncated") is True)
                elif role == "user" and btype in ("text", "input_text"):
                    user_text.append(block)
        if role == "user":
            if isinstance(content, str):
                self.user_message(key, content)
            elif user_text:
                self.user_message(key, user_text)


def _diff_chars(old: str, new: str) -> int:
    """Estimate a unified diff, trimming identical leading and trailing lines."""
    a = old.splitlines(keepends=True)
    b = new.splitlines(keepends=True)
    start = 0
    limit = min(len(a), len(b))
    while start < limit and a[start] == b[start]:
        start += 1
    end_a, end_b = len(a), len(b)
    while end_a > start and end_b > start and a[end_a - 1] == b[end_b - 1]:
        end_a -= 1
        end_b -= 1
    ma, mb = a[start:end_a], b[start:end_b]
    context = sum(map(len, a[max(0, start - 3):start])) + sum(map(len, a[end_a:end_a + 3]))
    overhead = 64 + context
    if (len(ma) + 1) * (len(mb) + 1) > 250_000:
        return overhead + sum(map(len, ma)) + sum(map(len, mb)) + len(ma) + len(mb)
    size = overhead
    matcher = difflib.SequenceMatcher(None, ma, mb, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag != "equal":
            size += sum(len(x) + 1 for x in ma[i1:i2]) + sum(len(x) + 1 for x in mb[j1:j2])
    return size


def _plain(content: str) -> str:
    lines = content.splitlines(keepends=True)
    active = [line for line in lines if line.strip()]
    if active and all(_NUMBERED.match(line) for line in active):
        return "".join(_NUMBERED.sub("", line, count=1) for line in lines)
    return content


def _localized_size(event: _Event, edits: list[_Edit] | None) -> int | None:
    if event.content is None:
        return None
    content = _plain(event.content)
    lines = content.splitlines(keepends=True)
    if len(event.content) < LARGE_FILE_CHARS or len(lines) < LARGE_FILE_LINES:
        return None
    selected: set[int] = set()
    if event.selection is not None:
        start = event.selection.get("start_line")
        end = event.selection.get("end_line")
        if type(start) is not int or type(end) is not int or not (1 <= start <= end <= len(lines)):
            return None
        selected.update(range(start - 1, end))
    else:
        if not edits or len(edits) > 20:
            return None
        # Map character offsets to lines without repeatedly scanning the whole file.
        offsets = [0]
        for line in lines:
            offsets.append(offsets[-1] + len(line))
        for edit in edits:
            old = edit.old
            if edit.replace_all or not old:
                return None
            position = content.find(old)
            if position < 0 or content.find(old, position + 1) >= 0:
                return None
            first = bisect.bisect_right(offsets, position) - 1
            last = bisect.bisect_right(offsets, position + len(old) - 1) - 1
            selected.update(range(max(0, first - SURROUNDING_LINES), min(len(lines), last + 1 + SURROUNDING_LINES)))
    size = sum(len(lines[i]) for i in selected)
    if size <= len(content) * 0.25 and len(event.content) - size >= MIN_SAVED_CHARS:
        return size
    return None


@dataclass
class _Future:
    edits: list[_Edit] = field(default_factory=list)


def _analyze_stream(stream: _Stream, target: str, result: ScanResult, totals: dict[str, Any]) -> None:
    events = stream.events
    future: list[list[_Edit] | None] = [None] * len(events)
    pending: dict[str, list[_Edit]] = {}
    broad: set[str] = set()
    for i in range(len(events) - 1, -1, -1):
        e = events[i]
        if e.kind == "reset":
            pending.clear()
            broad.clear()
        elif e.kind == "invalidate":
            pending[e.path] = []
            broad.add(e.path)
        elif e.kind == "edit":
            combined = [_Edit(None, None)] if e.path in broad else e.edits + pending.get(e.path, [])
            pending[e.path] = combined[:21]
        elif e.kind == "read":
            future[i] = pending.pop(e.path, None)
            broad.discard(e.path)

    previous: dict[str, _Event] = {}
    reported: dict[tuple[str, str], dict[str, Any]] = {}
    groups: list[dict[str, Any]] = []

    for i, e in enumerate(events):
        if e.kind == "reset":
            previous.clear()
            reported.clear()
            continue
        if e.kind == "invalidate":
            previous.pop(e.path, None)
            continue
        if e.kind != "read":
            continue
        totals["file_deliveries"] += 1
        totals["delivered_chars"] += len(e.content or "")
        if e.mode != "full":
            totals["partial_deliveries"] += 1
            if e.mode in ("diff", "outline"):
                # The next full read cannot be compared reliably with a superseded snapshot.
                previous.pop(e.path, None)
            continue
        totals["full_deliveries"] += 1
        if not _usable(e.content):
            previous.pop(e.path, None)
            continue
        assert e.content is not None
        old = previous.get(e.path)
        previous[e.path] = e
        if stream.full_required or e.full_required:
            continue

        rule = ""
        saved = 0
        alternative = ""
        if old is not None and old.content is not None and e.called > old.order:
            if old.content == e.content:
                if len(e.content) >= MIN_CONTEXT_CHARS:
                    saved = len(e.content) - min(len(e.content), 80)
                    if saved >= MIN_SAVED_CHARS:
                        rule = "CTD002"
                        alternative = "Reuse the file content already in context or return a short unchanged-file notice."
            elif len(e.content) >= MIN_CONTEXT_CHARS:
                diff = _diff_chars(old.content, e.content)
                if diff <= len(e.content) * 0.25 and len(e.content) - diff >= MIN_SAVED_CHARS:
                    rule = "CTD001"
                    saved = len(e.content) - diff
                    alternative = "Send a diff against the file content already in the agent's context."

        # Parallel deliveries are also excluded from inferred localization checks.
        parallel = old is not None and e.called <= old.order
        if not rule and not parallel:
            size = _localized_size(e, future[i])
            if size is not None:
                rule = "CTD003"
                saved = len(e.content) - size
                alternative = "Read only the selected lines or the region surrounding the intended edit, with a small amount of surrounding context."
        if not rule:
            continue

        group_key = (rule, e.path)
        group = reported.get(group_key)
        if group is None:
            group = {"rule": rule, "path": e.path, "line": e.line, "count": 0,
                     "chars": 0, "saved": 0, "alternative": alternative}
            reported[group_key] = group
            groups.append(group)
        group["count"] += 1
        group["chars"] += len(e.content)
        group["saved"] += saved
        totals["estimated_saved_chars"] += saved

    descriptions = {
        "CTD001": "was delivered in full after a small change; a diff would suffice",
        "CTD002": "was delivered again in full without any change",
        "CTD003": "was delivered in full although the recorded task used only a small region",
    }
    for group in groups:
        suffix = f" ({group['count']} deliveries)" if group["count"] > 1 else ""
        message = (
            f"File {_label(group['path'])} {descriptions[group['rule']]}{suffix}; "
            f"estimated savings: {group['saved']} characters."
        )
        result.findings.append(make_finding(
            group["rule"], target, message, line=group["line"],
            evidence=f"{group['chars']} characters delivered; {group['saved']} characters avoidable",
            metadata={
                "path": _label(group["path"]),
                "deliveries": group["count"],
                "delivered_chars": group["chars"],
                "estimated_saved_chars": group["saved"],
                "estimated_saved_tokens": group["saved"] // 4,
                "recommendation": group["alternative"],
            },
        ))


def _analyze_config(config: dict[str, Any], line: int, target: str, result: ScanResult) -> None:
    if config.get("requires_full_context") is True:
        return
    settings: list[str] = []
    if config.get("after_edit") == "full":
        settings.append("after_edit")
    if config.get("repeat_reads") == "full":
        settings.append("repeat_reads")
    limit = config.get("max_file_chars")
    bounded = type(limit) is int and 0 < limit < LARGE_FILE_CHARS
    if config.get("default_read") == "full" and not bounded:
        settings.append("default_read")
    if settings:
        result.findings.append(make_finding(
            "CTD004", target,
            "Coding agent context configuration always delivers whole files: " + ", ".join(settings) + ".",
            line=line, evidence=", ".join(settings),
            metadata={"settings": settings},
        ))


def analyze(target: str | Path) -> tuple[ScanResult, dict[str, Any]]:
    """Analyze recorded coding-agent context delivery without network access."""
    root = Path(target)
    result = ScanResult(subcommand="scan", target=str(target))
    totals: dict[str, Any] = {
        "sessions": 0, "configurations": 0, "file_deliveries": 0,
        "full_deliveries": 0, "partial_deliveries": 0,
        "delivered_chars": 0, "estimated_saved_chars": 0,
    }
    if not root.exists():
        result.errors.append(f"Target does not exist: {root}")
    elif not root.is_symlink():
        direct = root.is_file()
        for path in iter_files(root):
            if path.is_symlink() or not path.is_file():
                continue
            rel = rel_target(path, root)
            if path.suffix.lower() not in _SUFFIXES:
                if direct:
                    result.errors.append(f"{rel}: context delivery input must be JSON, JSONL, or NDJSON")
                continue
            if not direct:
                relative = path.relative_to(root)
                if is_fixture_path(path, root) or any(part.startswith(".") for part in relative.parts[:-1]):
                    continue
            try:
                if path.stat().st_size > MAX_TEXT_BYTES:
                    raise ValueError("input exceeds the file size limit")
                with path.open("rb") as handle:
                    raw = handle.read(MAX_TEXT_BYTES + 1)
                if len(raw) > MAX_TEXT_BYTES:
                    raise ValueError("input exceeds the file size limit")
                if not any(marker in raw for marker in _MARKERS):
                    if direct:
                        result.errors.append(f"{rel}: unrecognized context delivery input")
                    continue
                parser = _Parser()
                text = raw.decode("utf-8-sig")
                marked = "context_delivery" in text or "remmap-context-delivery" in text
                try:
                    if path.suffix.lower() == ".json":
                        parser.record(json.loads(text), 1)
                    else:
                        for number, row in enumerate(text.split("\n"), 1):
                            if not row.strip():
                                continue
                            parser.record(json.loads(row), number)
                except (ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError, OverflowError):
                    if direct or marked or parser.recognized:
                        result.errors.append(f"{rel}: invalid context delivery input")
                    continue
                if not parser.recognized:
                    if direct:
                        result.errors.append(f"{rel}: unrecognized context delivery input")
                    continue
            except UnicodeError:
                if direct:
                    result.errors.append(f"{rel}: invalid UTF-8 context delivery input")
                continue
            except OSError:
                if direct:
                    result.errors.append(f"{rel}: unreadable context delivery input")
                continue
            except ValueError:
                if direct:
                    result.errors.append(f"{rel}: context delivery input exceeds the file size limit or is invalid")
                continue

            result.files_scanned += 1
            for stream in parser.streams.values():
                totals["sessions"] += 1
                _analyze_stream(stream, rel, result, totals)
            for line, config in parser.configs:
                totals["configurations"] += 1
                _analyze_config(config, line, rel, result)

    result.findings = deduplicate_findings(result.findings)
    counts = {rule: 0 for rule in ("CTD001", "CTD002", "CTD003", "CTD004")}
    for finding in result.findings:
        counts[finding.rule_id] = counts.get(finding.rule_id, 0) + 1
    summary = {
        "files_scanned": result.files_scanned,
        **totals,
        "estimated_saved_tokens": totals["estimated_saved_chars"] // 4,
        "findings_by_rule": counts,
        "findings": [f.to_dict() for f in _sorted(result.findings)],
        "errors": list(result.errors),
    }
    return result, summary


def _sorted(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (f.target, f.line, f.rule_id, f.message))


def scan_context_delivery(target: str | Path) -> ScanResult:
    return analyze(target)[0]


def add_parser(sub: Any) -> None:
    description = (
        "Summarize coding-agent file context delivery offline and estimate savings from diffs and line ranges (CTD001-CTD004). "
        "Prints an informational report and exits 0, or 2 if the input cannot be analyzed."
    )
    parser = sub.add_parser("context-report", help=description, description=description)
    parser.add_argument("path", nargs="?", default=".", metavar="PATH", help="Recorded trace, configuration file, or directory (default: current directory).")
    parser.add_argument("-f", "--format", choices=("text", "json"), default="text", help="Output format (default: text).")


def run(args: argparse.Namespace) -> int:
    result, summary = analyze(args.path)
    if args.format == "json":
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        print(
            f"Context delivery: {summary['sessions']} session(s) and {summary['configurations']} configuration(s) "
            f"in {summary['files_scanned']} file(s)."
        )
        print(
            f"File deliveries: {summary['file_deliveries']} "
            f"({summary['full_deliveries']} full, {summary['partial_deliveries']} partial); "
            f"{summary['delivered_chars']} characters."
        )
        print(
            f"Estimated savings: {summary['estimated_saved_chars']} characters "
            f"(approximately {summary['estimated_saved_tokens']} tokens)."
        )
        print("Findings: " + ", ".join(f"{k}={v}" for k, v in summary["findings_by_rule"].items()))
        for finding in summary["findings"][:20]:
            print(f"  {finding['rule_id']} {finding['target']}:{finding['line']} {finding['message']}")
        if len(summary["findings"]) > 20:
            print(f"  ... {len(summary['findings']) - 20} more; use --format json for all findings.")
    for error in result.errors:
        if args.format != "json":
            print(f"Error: {error}", file=sys.stderr)
    return 2 if result.errors else 0
