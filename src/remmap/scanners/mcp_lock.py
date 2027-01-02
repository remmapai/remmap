"""Committed lockfiles for approved MCP tool definitions."""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import math
import os
import stat
import sys
import tempfile
import unicodedata
from collections.abc import Sequence
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from remmap.models import ScanResult, Severity
from remmap.rules import make_finding
from remmap.scanners.common import (
    FIXTURE_DIR_NAMES,
    MAX_TEXT_BYTES,
    SKIP_DIRS,
    deduplicate_findings,
    rel_target,
)

DEFAULT_LOCKFILE = "remmap-mcp.lock.json"
FORMAT = "remmap-mcp-tools-lock"
MAX_LOCK_BYTES = 50 * 1024 * 1024
SUFFIXES = {".json", ".jsonl", ".ndjson"}

Key = tuple[str, str | None, str]


class LockError(ValueError):
    """The requested lockfile operation cannot be completed safely."""


def canonical(value: Any) -> str:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    except (TypeError, ValueError, RecursionError) as exc:
        raise LockError(f"Value cannot be represented as canonical JSON: {exc}") from exc


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def safe_text(value: Any) -> str:
    out = []
    for ch in str(value):
        category = unicodedata.category(ch)
        if category.startswith("C") or category in {"Zl", "Zp"}:
            code = ord(ch)
            out.append(f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}")
        else:
            out.append(ch)
    return "".join(out)


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise LockError(f"Duplicate JSON object key: {safe_text(key)}")
        result[key] = value
    return result


def _constant(value: str) -> Any:
    raise LockError(f"Non-finite JSON number: {value}")


def _float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise LockError("Non-finite JSON number")
    return number


def parse_json(text: str) -> Any:
    try:
        return json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant, parse_float=_float)
    except (ValueError, RecursionError) as exc:
        if isinstance(exc, LockError):
            raise
        raise LockError(f"Invalid JSON: {exc}") from exc


def _absolute(path: str | Path) -> Path:
    p = Path(path)
    return Path(os.path.abspath(p))


def _read_bytes(path: Path, limit: int = MAX_TEXT_BYTES) -> bytes:
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise LockError(f"Not a regular file (symbolic links are not followed): {path}")
        if info.st_size > limit:
            raise LockError(f"File exceeds {limit} bytes: {path}")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise LockError(f"Not a regular file: {path}")
            data = handle.read(limit + 1)
        if len(data) > limit:
            raise LockError(f"File exceeds {limit} bytes: {path}")
        return data
    except OSError as exc:
        raise LockError(f"Cannot read {path}: {exc.strerror or exc}") from exc


def _decode(data: bytes, path: Path) -> str:
    try:
        return data.decode("utf-8-sig")
    except UnicodeError as exc:
        raise LockError(f"File is not valid UTF-8: {path}") from exc


def _relative(base: Path, path: str | Path) -> str:
    p = _absolute(path)
    # Find the nearest ancestor equivalent to the lockfile directory. This allows
    # platform aliases (such as /var and /private/var) above that directory while
    # preserving and rejecting symbolic links inside it.
    for candidate in [p, *p.parents]:
        if candidate == base or candidate.resolve() == base.resolve():
            rel = p.relative_to(candidate).as_posix()
            _resolve(base, rel)
            return rel
    raise LockError(f"Input {path} must be inside the lockfile directory {base}; choose another --lockfile location")


def _resolve(base: Path, rel: Any) -> Path:
    if not isinstance(rel, str) or not rel or "\x00" in rel or "\\" in rel:
        raise LockError(f"Invalid relative path in lockfile scope: {safe_text(rel)}")
    pure = PurePosixPath(rel)
    if pure.is_absolute() or PureWindowsPath(rel).drive or ".." in pure.parts or pure.as_posix() != rel:
        raise LockError(f"Path must stay inside the lockfile directory: {safe_text(rel)}")
    current = base
    for part in pure.parts:
        if part == ".":
            continue
        current = current / part
        if current.is_symlink():
            raise LockError(f"Symbolic links are not followed: {rel}")
    return current


def _is_tool(item: Any) -> bool:
    return isinstance(item, dict) and "name" in item


def _mcp_like(tools: Any) -> bool:
    return isinstance(tools, list) and any(
        isinstance(t, dict) and ("inputSchema" in t or ("name" in t and "outputSchema" in t))
        for t in tools
    )


def _page(doc: Any) -> dict[str, Any] | None:
    if not isinstance(doc, dict):
        return None
    if "tools" in doc:
        return doc
    result = doc.get("result")
    if isinstance(result, dict) and "tools" in result:
        return result
    return None


def _server_maps(doc: Any) -> list[tuple[str, Any]]:
    if not isinstance(doc, dict):
        return []
    found = []
    for key in ("mcpServers", "mcp_servers", "servers"):
        if key in doc:
            found.append((key, doc[key]))
    return found


Servers = dict[str | None, dict[str, dict[str, Any]]]


def _entry(tool: dict[str, Any]) -> dict[str, Any]:
    return {
        "sha256": digest(tool),
        "fields": {key: digest(value) for key, value in sorted(tool.items())},
        "definition": tool,
    }


def _add_tools(servers: Servers, server: str | None, tools: Any) -> None:
    if not isinstance(tools, list):
        raise LockError("Tool definitions must be a JSON array")
    group = servers.setdefault(server, {})
    for tool in tools:
        if not _is_tool(tool) or not isinstance(tool["name"], str) or not tool["name"]:
            raise LockError("Each tool definition must be an object with a non-empty string name")
        name = tool["name"]
        if name in group:
            where = f" on server {safe_text(server)}" if server is not None else ""
            raise LockError(f"Duplicate tool name {safe_text(name)}{where}")
        group[name] = _entry(tool)


def _documents(path: Path, text: str) -> list[Any]:
    if path.suffix.lower() in {".jsonl", ".ndjson"}:
        docs = []
        for number, line in enumerate(text.split("\n"), 1):
            if not line.strip():
                continue
            try:
                docs.append(parse_json(line))
            except LockError as exc:
                raise LockError(f"Line {number}: {exc}") from exc
        return docs
    doc = parse_json(text)
    if isinstance(doc, list) and any(
        isinstance(item, dict) and ("jsonrpc" in item or "tools" in item or _server_maps(item)) and "name" not in item
        for item in doc
    ):
        return doc
    return [doc]


def _recognizable(doc: Any) -> bool:
    if isinstance(doc, list):
        return _mcp_like(doc)
    page = _page(doc)
    if page is not None:
        return _mcp_like(page.get("tools"))
    for _, mapping in _server_maps(doc):
        if isinstance(mapping, dict):
            for server in mapping.values():
                if isinstance(server, dict) and _mcp_like(server.get("tools")):
                    return True
    return False


def _serialize(servers: Servers) -> list[dict[str, Any]]:
    return [
        {"server": server, "tools": dict(sorted(servers[server].items()))}
        for server in sorted(servers, key=lambda s: (s is not None, s or ""))
    ]


def read_definitions(path: Path, *, discovery: bool = False) -> list[dict[str, Any]] | None:
    """Read one manifest or recording. Discovery returns None for unrelated files."""
    if path.suffix.lower() not in SUFFIXES:
        raise LockError(f"Unsupported input {path}; use .json, .jsonl, or .ndjson")
    data = _read_bytes(path)
    try:
        text = _decode(data, path)
        docs = _documents(path, text)
    except LockError:
        if discovery:
            lowered = data.decode("utf-8", errors="replace")
            if '"inputSchema"' not in lowered:
                return None
        raise

    if discovery and not any(_recognizable(doc) for doc in docs):
        return None
    if any(isinstance(doc, dict) and doc.get("format") == FORMAT for doc in docs):
        raise LockError(f"Cannot pin a lockfile as a tool manifest: {path}")

    servers: Servers = {}
    tool_requests: set[str] = set()
    found = False
    pending_page = False
    try:
        for doc in docs:
            if isinstance(doc, list):
                _add_tools(servers, None, doc)
                found = True
                continue
            if not isinstance(doc, dict):
                raise LockError("Expected an MCP tool manifest, tool array, or recorded tools/list response")

            if "method" in doc:
                if doc.get("method") == "tools/list" and "id" in doc:
                    tool_requests.add(canonical(doc["id"]))
                continue
            if "error" in doc:
                if "id" in doc and canonical(doc["id"]) in tool_requests:
                    raise LockError("Recorded tools/list request returned an error")
                if len(docs) == 1:
                    raise LockError("Recorded response contains an error")
                continue

            maps = _server_maps(doc)
            page = _page(doc)
            if page is not None:
                if any(key in {"mcpServers", "mcp_servers"} for key, _ in maps):
                    raise LockError("Ambiguous manifest contains both top-level tools and server definitions")
                _add_tools(servers, None, page["tools"])
                found = True
                cursor = page.get("nextCursor")
                if cursor is not None and not isinstance(cursor, str):
                    raise LockError("nextCursor must be a string")
                pending_page = bool(cursor)
                continue

            mapped = False
            for key, mapping in maps:
                if not isinstance(mapping, dict):
                    if key == "servers":
                        continue
                    raise LockError(f"{key} must be an object")
                for name, server in mapping.items():
                    if not isinstance(server, dict) or "tools" not in server:
                        continue
                    tools = server["tools"]
                    # Client configurations often list allowed tool names as strings.
                    if isinstance(tools, list) and tools and all(isinstance(t, str) for t in tools):
                        continue
                    if name in servers:
                        raise LockError(f"Duplicate server definition: {safe_text(name)}")
                    _add_tools(servers, name, tools)
                    found = True
                    mapped = True
            if mapped:
                continue
            # A recording may also contain initialize and other response messages.
            if "jsonrpc" in doc and ("result" in doc or maps):
                continue
            if maps:
                continue
            raise LockError("No MCP tool definitions found in document")
        if pending_page:
            raise LockError("Incomplete tools/list recording: the last page has a nextCursor; record all pages")
    except LockError as exc:
        raise LockError(f"{path}: {exc}") from exc
    if not found:
        if discovery:
            return None
        raise LockError(f"No MCP tool definitions found in {path}")
    return _serialize(servers)


def _walk(root: Path) -> list[Path]:
    files: list[Path] = []

    def onerror(exc: OSError) -> None:
        raise LockError(f"Cannot read directory: {exc}") from exc

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=onerror):
        base = Path(dirpath)
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_DIRS and d.lower() not in FIXTURE_DIR_NAMES and d.lower() not in {"__tests__", "tests", "test"} and not (base / d).is_symlink()
        )
        for name in sorted(filenames):
            files.append(base / name)
    return files


def _looks_like_lock(path: Path) -> bool:
    if path.name == DEFAULT_LOCKFILE:
        return True
    if path.suffix.lower() != ".json" or path.is_symlink():
        return False
    try:
        data = _read_bytes(path, MAX_LOCK_BYTES)
    except LockError:
        return False
    return b'"remmap-mcp-tools-lock"' in data


def _lock_marker(path: Path) -> bool:
    """Identify custom-named lockfiles; generated lockfiles sort the format key near the top."""
    try:
        if path.is_symlink():
            return False
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_LOCK_BYTES:
            return False
        with path.open("rb") as handle:
            head = handle.read(4096)
        if b'"remmap-mcp-tools-lock"' not in head:
            if "lock" not in path.name.lower():
                return False
            return _looks_like_lock(path)
        try:
            doc = parse_json(_decode(_read_bytes(path, MAX_LOCK_BYTES), path))
        except LockError:
            return True
        return isinstance(doc, dict) and doc.get("format") == FORMAT
    except OSError:
        return False


def _collect(base: Path, lock: Path, inputs: list[dict[str, str]], previous: dict[str, Any] | None = None) -> tuple[dict[str, Any], dict[str, str]]:
    selected: dict[str, bool] = {}
    errors: dict[str, str] = {}
    previous = previous or {}

    for item in inputs:
        rel = item["path"]
        try:
            path = _resolve(base, rel)
            if item["type"] == "file":
                if not path.is_file():
                    raise LockError(f"Input file is missing: {rel}")
                selected[rel] = True
            elif item["type"] == "directory":
                if not path.is_dir():
                    raise LockError(f"Input directory is missing: {rel}")
                for candidate in _walk(path):
                    if candidate.suffix.lower() not in SUFFIXES or candidate == lock or candidate.name == DEFAULT_LOCKFILE:
                        continue
                    sub = candidate.relative_to(base).as_posix()
                    selected.setdefault(sub, False)
            else:
                raise LockError(f"Invalid input type for {rel}")
        except LockError as exc:
            errors[rel] = str(exc)

    result: dict[str, Any] = {}
    for rel in sorted(previous):
        if rel not in selected:
            # Previously pinned files must not disappear because traversal skipped them.
            try:
                path = _resolve(base, rel)
                if path.exists():
                    selected[rel] = True
                else:
                    errors.setdefault(rel, f"Pinned file is missing: {rel}")
            except LockError as exc:
                errors[rel] = str(exc)

    for rel, explicit in sorted(selected.items()):
        try:
            if not explicit and rel not in previous and (base / rel).is_symlink():
                continue
            path = _resolve(base, rel)
            if path == lock:
                raise LockError(f"Lockfile cannot also be an input: {rel}")
            if path.is_symlink():
                raise LockError(f"Symbolic links are not followed: {rel}")
            known = rel in previous
            if not explicit and not known:
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_TEXT_BYTES:
                    # Do not silently omit a newly discovered MCP manifest that is too large to pin.
                    if stat.S_ISREG(info.st_mode):
                        with path.open("rb") as handle:
                            tail = b""
                            while True:
                                chunk = handle.read(1024 * 1024)
                                if not chunk:
                                    break
                                if b'"inputSchema"' in tail + chunk:
                                    raise LockError(f"File exceeds {MAX_TEXT_BYTES} bytes: {rel}")
                                tail = chunk[-32:]
                    continue
                if _looks_like_lock(path):
                    continue
            definitions = read_definitions(path, discovery=not explicit and not known)
            if definitions is not None:
                result[rel] = definitions
        except LockError as exc:
            errors[rel] = str(exc)
    return result, errors


def _path_input(base: Path, path: str) -> dict[str, str]:
    rel = _relative(base, path)
    resolved = _resolve(base, rel)
    if resolved.is_dir():
        kind = "directory"
    elif resolved.is_file():
        kind = "file"
    else:
        raise LockError(f"Input does not exist or is not a regular file or directory: {path}")
    return {"path": rel, "type": kind}


def _sort_inputs(inputs: list[dict[str, str]]) -> list[dict[str, str]]:
    unique = {(i["path"], i["type"]): {"path": i["path"], "type": i["type"]} for i in inputs}
    return [unique[k] for k in sorted(unique)]


def build_lock(lock: Path, paths: Sequence[str]) -> dict[str, Any]:
    lock = _absolute(lock)
    base = lock.parent
    if not base.is_dir():
        raise LockError(f"Lockfile directory does not exist: {base}")
    inputs = _sort_inputs([_path_input(base, p) for p in (list(paths) or ["."])])
    files, errors = _collect(base, lock, inputs)
    if errors:
        raise LockError("; ".join(errors[k] for k in sorted(errors)))
    if not files:
        raise LockError("No MCP tool definitions found; pass a manifest or a recorded tools/list output")
    return {
        "format": FORMAT,
        "lockfileVersion": 1,
        "algorithm": "sha256",
        "inputs": inputs,
        "files": dict(sorted(files.items())),
    }


def load_lock(lock: Path) -> dict[str, Any]:
    lock = _absolute(lock)
    if not lock.exists() and not lock.is_symlink():
        raise LockError(f"Lockfile does not exist: {lock}; create it with remmap mcp lock")
    try:
        doc = parse_json(_decode(_read_bytes(lock, MAX_LOCK_BYTES), lock))
        if not isinstance(doc, dict) or set(doc) != {"format", "lockfileVersion", "algorithm", "inputs", "files"}:
            raise LockError("Invalid lockfile structure")
        if doc["format"] != FORMAT or type(doc["lockfileVersion"]) is not int or doc["lockfileVersion"] != 1 or doc["algorithm"] != "sha256":
            raise LockError("Unsupported lockfile format, version, or hash algorithm")
        inputs = doc["inputs"]
        if not isinstance(inputs, list) or not inputs:
            raise LockError("Lockfile must record at least one input")
        for item in inputs:
            if not isinstance(item, dict) or set(item) != {"path", "type"} or item["type"] not in ("file", "directory"):
                raise LockError("Invalid lockfile input")
            _validate_relative_syntax(item["path"])
        files = doc["files"]
        if not isinstance(files, dict) or not files:
            raise LockError("Lockfile files must be a non-empty object")
        for rel, groups in files.items():
            _validate_relative_syntax(rel)
            if rel == "." or not isinstance(groups, list) or not groups:
                raise LockError(f"Invalid locked file entry: {safe_text(rel)}")
            covered = False
            for item in inputs:
                if item["type"] == "file" and item["path"] == rel:
                    covered = True
                if item["type"] == "directory" and (item["path"] == "." or rel.startswith(item["path"] + "/")):
                    covered = True
            if not covered:
                raise LockError(f"Locked file is outside the recorded inputs: {safe_text(rel)}")
            seen_servers: set[str] = set()
            for group in groups:
                if not isinstance(group, dict) or set(group) != {"server", "tools"}:
                    raise LockError("Invalid locked server entry")
                server = group["server"]
                if server is not None and not isinstance(server, str):
                    raise LockError("Invalid locked server name")
                marker = canonical(server)
                if marker in seen_servers:
                    raise LockError("Duplicate locked server entry")
                seen_servers.add(marker)
                if not isinstance(group["tools"], dict):
                    raise LockError("Invalid locked tools")
                for name, entry in group["tools"].items():
                    if not isinstance(entry, dict) or set(entry) != {"sha256", "fields", "definition"}:
                        raise LockError(f"Invalid locked tool: {safe_text(name)}")
                    definition = entry["definition"]
                    if not isinstance(definition, dict) or not name or definition.get("name") != name:
                        raise LockError(f"Invalid locked definition: {safe_text(name)}")
                    if canonical(_entry(definition)) != canonical(entry):
                        raise LockError(f"Lockfile integrity check failed for tool {safe_text(name)} in {safe_text(rel)}")
        return doc
    except LockError as exc:
        raise LockError(f"{lock}: {exc}") from exc


def _validate_relative_syntax(rel: Any) -> None:
    if not isinstance(rel, str) or not rel or "\x00" in rel or "\\" in rel:
        raise LockError(f"Invalid relative path: {safe_text(rel)}")
    pure = PurePosixPath(rel)
    if pure.is_absolute() or PureWindowsPath(rel).drive or ".." in pure.parts or pure.as_posix() != rel:
        raise LockError(f"Path must stay inside the lockfile directory: {safe_text(rel)}")


def _flatten(files: dict[str, Any]) -> dict[Key, dict[str, Any]]:
    out: dict[Key, dict[str, Any]] = {}
    for file, groups in files.items():
        for group in groups:
            for name, entry in group["tools"].items():
                out[(file, group["server"], name)] = entry
    return out


def _key_order(key: Key) -> tuple[str, int, str, str]:
    return (key[0], int(key[1] is not None), key[1] or "", key[2])


_MISSING = object()


def _short(value: Any) -> str:
    if value is _MISSING:
        return "<absent>"
    text = canonical(value)
    if not isinstance(value, str):
        try:
            text = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        except (TypeError, ValueError):
            pass
    else:
        text = json.dumps(value, ensure_ascii=False)
    text = safe_text(text)
    return text if len(text) <= 600 else text[:600] + "... [truncated]"


def _pointer(parent: str, part: str | int) -> str:
    return parent + "/" + str(part).replace("~", "~0").replace("/", "~1")


def _value_diff(old: Any, new: Any, pointer: str, lines: list[str]) -> None:
    if len(lines) >= 100:
        return
    if old is not _MISSING and new is not _MISSING and canonical(old) == canonical(new):
        return
    if isinstance(old, dict) and isinstance(new, dict):
        for key in sorted(set(old) | set(new)):
            _value_diff(old.get(key, _MISSING), new.get(key, _MISSING), _pointer(pointer, key), lines)
        return
    if isinstance(old, list) and isinstance(new, list):
        for index in range(max(len(old), len(new))):
            _value_diff(
                old[index] if index < len(old) else _MISSING,
                new[index] if index < len(new) else _MISSING,
                _pointer(pointer, index),
                lines,
            )
        return
    if isinstance(old, str) and isinstance(new, str) and ("\n" in old or "\n" in new):
        lines.append(f"  {safe_text(pointer)}:")
        for line in difflib.unified_diff(old.split("\n"), new.split("\n"), lineterm="", n=2):
            if line.startswith(("---", "+++")):
                continue
            shown = safe_text(line)
            lines.append("    " + (shown if len(shown) <= 600 else shown[:600] + "... [truncated]"))
    else:
        lines.append(f"  {safe_text(pointer)}: {_short(old)} -> {_short(new)}")


def _change(key: Key, kind: str, old: dict[str, Any] | None, new: dict[str, Any] | None) -> dict[str, Any]:
    file, server, name = key
    rule = "MMON004" if kind == "changed" else "MMON003"
    location = safe_text(file)
    if server is not None:
        location += f" [server {safe_text(server)}]"
    summary = f"{kind} MCP tool {safe_text(name)} in {location}"
    lines: list[str] = []
    fields: list[str] = []
    if kind == "changed":
        assert old is not None and new is not None
        before, after = old["definition"], new["definition"]
        fields = sorted(k for k in set(before) | set(after) if canonical(before.get(k, None)) != canonical(after.get(k, None)) or (k in before) != (k in after))
        summary += f": changed {', '.join(safe_text(f) for f in fields)}"
        for field in fields:
            _value_diff(before.get(field, _MISSING), after.get(field, _MISSING), _pointer("", field), lines)
    else:
        entry = new if new is not None else old
        assert entry is not None
        definition = entry["definition"]
        if "description" in definition:
            lines.append(f"  description: {_short(definition['description'])}")
    if len(lines) >= 100:
        lines = lines[:100] + ["  ... additional differences omitted"]
    return {
        "rule_id": rule,
        "change": kind,
        "file": file,
        "server": server,
        "tool": name,
        "fields": fields,
        "previous_sha256": old["sha256"] if old else None,
        "current_sha256": new["sha256"] if new else None,
        "message": summary,
        "diff": lines,
    }


def _problem(file: str, message: str) -> dict[str, Any]:
    return {
        "rule_id": "MMON007",
        "change": "invalid",
        "file": file,
        "server": None,
        "tool": None,
        "fields": [],
        "previous_sha256": None,
        "current_sha256": None,
        "message": safe_text(message),
        "diff": [],
    }


def check_lock(lock: Path, paths: Sequence[str] = ()) -> tuple[list[dict[str, Any]], int]:
    lock = _absolute(lock)
    doc = load_lock(lock)
    base = lock.parent
    if paths:
        try:
            supplied = _sort_inputs([_path_input(base, p) for p in paths])
        except LockError as exc:
            raise LockError(str(exc)) from exc
        if supplied != _sort_inputs(doc["inputs"]):
            raise LockError("Check inputs differ from the inputs recorded in the lockfile; omit inputs to check the full recorded scope")
    current, errors = _collect(base, lock, doc["inputs"], doc["files"])
    old = _flatten(doc["files"])
    new = _flatten(current)
    changes = [_problem(file, errors[file]) for file in sorted(errors)]

    failed = set(errors)

    def enclosing_error(file: str) -> bool:
        return any(e == "." or file == e or file.startswith(e + "/") for e in failed)

    for key in sorted(set(old) | set(new), key=_key_order):
        before, after = old.get(key), new.get(key)
        if before is None:
            changes.append(_change(key, "added", None, after))
        elif after is None:
            file = key[0]
            # An unreadable file is reported once as an error, not as a removal of every tool.
            if enclosing_error(file) and (_absolute(base / file)).exists():
                continue
            changes.append(_change(key, "removed", before, None))
        elif before["sha256"] != after["sha256"]:
            changes.append(_change(key, "changed", before, after))
    return changes, len(current)


def scan_mcp_lock(target: str | Path) -> ScanResult:
    """Verify committed MCP tool lockfiles under an opt-in scan."""
    root = _absolute(target)
    result = ScanResult(subcommand="scan", target=str(target), scanners_run=["mcp_lock"])
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    locks: list[Path] = []

    def emit(lock_or_file: Path, change: dict[str, Any]) -> None:
        file = lock_or_file
        if change["change"] != "invalid" or lock_or_file.name == DEFAULT_LOCKFILE:
            candidate = lock_or_file.parent / change["file"]
            if change["file"] and candidate.exists():
                file = candidate
        message = change["message"]
        if change["diff"]:
            message += "\n" + "\n".join(change["diff"])
        evidence = ""
        if change["previous_sha256"] or change["current_sha256"]:
            evidence = f"previous={change['previous_sha256'] or '-'} current={change['current_sha256'] or '-'}"
        result.findings.append(
            make_finding(
                change["rule_id"],
                target=safe_text(rel_target(file, root)),
                line=1,
                message=message,
                evidence=evidence,
                metadata={"change": change["change"], "tool": change["tool"], "server": change["server"]},
            )
        )

    try:
        if root.is_dir():
            for path in _walk(root):
                if path.name == DEFAULT_LOCKFILE or (path.suffix.lower() == ".json" and _lock_marker(path)):
                    locks.append(path)
        else:
            if root.name == DEFAULT_LOCKFILE or _looks_like_lock(root):
                locks.append(root)
            else:
                # Locate a containing lockfile for an individually scanned manifest.
                for parent in root.parents:
                    try:
                        siblings = sorted(p for p in parent.iterdir() if p.name == DEFAULT_LOCKFILE or (p.suffix.lower() == ".json" and _lock_marker(p)))
                    except OSError:
                        siblings = []
                    for candidate in siblings:
                        try:
                            doc = load_lock(candidate)
                        except LockError:
                            if candidate.name == DEFAULT_LOCKFILE:
                                locks.append(candidate)
                            continue
                        rel = root.relative_to(parent).as_posix()
                        covered = rel in doc["files"]
                        for item in doc["inputs"]:
                            if item["path"] == rel or (
                                item["type"] == "directory"
                                and (item["path"] == "." or rel.startswith(item["path"] + "/"))
                            ):
                                covered = True
                        if covered:
                            locks.append(candidate)
                    if locks or (parent / ".git").exists():
                        break
    except LockError as exc:
        emit(root, _problem("", str(exc)))
        return result

    if not locks:
        result.findings.append(
            make_finding(
                "MMON007",
                target=safe_text(root.name),
                message=f"No MCP tool lockfile found; create {DEFAULT_LOCKFILE} with remmap mcp lock.",
                severity=Severity.LOW,
            )
        )
        return result

    for lock in locks:
        try:
            changes, count = check_lock(lock)
        except LockError as exc:
            result.findings.append(
                make_finding("MMON007", target=safe_text(rel_target(lock, root)), message=safe_text(str(exc)))
            )
            continue
        result.files_scanned += max(1, count)
        for change in changes:
            emit(lock, change)
    result.findings = deduplicate_findings(result.findings)
    return result


def _write_lock(lock: Path, doc: dict[str, Any], force: bool) -> None:
    content = json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    try:
        data = content.encode("utf-8")
    except UnicodeError:
        data = (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8")
    if len(data) > MAX_LOCK_BYTES:
        raise LockError(f"Lockfile would exceed {MAX_LOCK_BYTES} bytes")

    if lock.is_symlink():
        raise LockError(f"Refusing to write through a symbolic link: {lock}")
    exists = lock.exists()
    if exists:
        if not force:
            raise LockError(f"Lockfile already exists: {lock}; review changes and use --force to regenerate it")
        existing = _decode(_read_bytes(lock, MAX_LOCK_BYTES), lock)
        try:
            previous = parse_json(existing)
        except LockError:
            previous = None
        if not isinstance(previous, dict) or previous.get("format") != FORMAT:
            raise LockError(f"Refusing to overwrite a file that is not a RemMap MCP lockfile: {lock}")

    temp: str | None = None
    try:
        fd, temp = tempfile.mkstemp(prefix=".remmap-mcp-", suffix=".tmp", dir=lock.parent)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp, 0o644)
        if force:
            os.replace(temp, lock)
            temp = None
        else:
            # Exclusive creation prevents replacing a lockfile created concurrently.
            try:
                os.link(temp, lock)
            except FileExistsError as exc:
                raise LockError(f"Lockfile already exists: {lock}") from exc
            except OSError:
                # Some filesystems do not support hard links.
                try:
                    out = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
                except FileExistsError as exc:
                    raise LockError(f"Lockfile already exists: {lock}") from exc
                with os.fdopen(out, "wb") as handle:
                    handle.write(data)
    except OSError as exc:
        raise LockError(f"Cannot write lockfile {lock}: {exc}") from exc
    finally:
        if temp is not None:
            try:
                os.unlink(temp)
            except FileNotFoundError:
                pass


def build_lock_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="remmap mcp lock",
        description="Write or verify a committed lockfile of approved MCP tool definitions. Works offline; never starts MCP servers.",
        epilog=(
            "Examples: remmap mcp lock tools.json | remmap mcp lock --check | "
            "remmap mcp lock tools.json --force. "
            "To audit a path literally named 'lock', use: remmap mcp ./lock. "
            "Scan rules: remmap scan . --modules mcp-lock --fail-on critical."
        ),
    )
    parser.add_argument(
        "paths",
        nargs="*",
        metavar="PATH",
        help="JSON manifest, MCP server configuration, recorded tools/list JSON or JSONL, or directory. "
        "Defaults to the current directory when writing and to the recorded inputs when checking.",
    )
    parser.add_argument(
        "--lockfile",
        "-o",
        "--output",
        dest="lockfile",
        default=DEFAULT_LOCKFILE,
        help=f"Lockfile path (default: {DEFAULT_LOCKFILE}). Inputs must be inside its directory.",
    )
    parser.add_argument("--check", action="store_true", help="Verify current definitions without writing; exit 1 on drift or 2 on invalid input.")
    parser.add_argument("--force", action="store_true", help="Regenerate an existing lockfile after reviewing and approving the current tools.")
    parser.add_argument("--format", "-f", choices=("text", "json"), default="text", help="Output format (default: text).")
    return parser


def run_lock_command(argv: Sequence[str]) -> int:
    parser = build_lock_parser()
    args = parser.parse_args(list(argv))
    if args.check and args.force:
        parser.error("--check and --force cannot be used together")
    lock = _absolute(args.lockfile)

    def error(message: Any, changes: list[dict[str, Any]] | None = None) -> int:
        if args.format == "json":
            print(json.dumps({"ok": False, "changes": changes or [], "error": safe_text(message)}, indent=2, ensure_ascii=True))
        else:
            print(f"Error: {safe_text(message)}", file=sys.stderr)
        return 2

    try:
        if not args.check:
            doc = build_lock(lock, args.paths)
            _write_lock(lock, doc, args.force)
            count = len(_flatten(doc["files"]))
            if args.format == "json":
                print(json.dumps({"ok": True, "lockfile": args.lockfile, "files": len(doc["files"]), "tools": count}, indent=2))
            else:
                print(f"Wrote {safe_text(args.lockfile)}: {count} tool(s) in {len(doc['files'])} file(s). Review and commit the lockfile with the tool definitions.")
            return 0
        changes, _ = check_lock(lock, args.paths)
    except (LockError, OSError, RecursionError) as exc:
        return error(exc)

    invalid = any(c["change"] == "invalid" for c in changes)
    code = 2 if invalid else (1 if changes else 0)
    if args.format == "json":
        print(json.dumps({"ok": not changes, "changes": changes, "error": None}, indent=2, ensure_ascii=True))
    elif not changes:
        print(f"MCP tool definitions match {safe_text(args.lockfile)}.")
    else:
        for change in changes:
            print(f"{change['rule_id']} {change['message']}")
            for line in change["diff"]:
                print(line)
            if change["change"] == "changed":
                print(f"  sha256: {change['previous_sha256'][:12]} -> {change['current_sha256'][:12]}")
        print("Review the differences. To approve the current definitions, regenerate the lockfile with --force.", file=sys.stderr)
    return code
