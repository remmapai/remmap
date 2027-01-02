"""Prompt-injection and tool-poisoning checks for realtime voice tool definitions."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any

from remmap._python_parse import literal_source as _literal_python_source
from remmap._python_parse import parse_source as _parse_python_source
from remmap.rules import make_finding
from remmap.scanners.common import iter_files, line_number_for_offset, rel_target, safe_read_text

_SKIP = {"tests", "test", "__tests__", "fixtures", "fixture", "testdata", "__mocks__", "node_modules",
         ".git", ".venv", "venv", "vendor", "site-packages", "dist", "build"}
_MARKERS = ("session.update", "session.create", "functionDeclarations", "function_declarations", "google.genai", "LiveConnectConfig")


def _tools(data: Any) -> list[dict]:
    """Extract only tools declared in recognized realtime session or Gemini declaration objects."""
    out: list[dict] = []
    stack = [data]
    visited = 0
    while stack and visited < 100000:
        obj = stack.pop()
        visited += 1
        if isinstance(obj, list):
            stack.extend(obj)
        elif isinstance(obj, dict):
            sessions = []
            if obj.get("type") in ("session.update", "session.create") and isinstance(obj.get("session"), dict):
                sessions.append(obj["session"])
            elif obj.get("type") == "realtime" and isinstance(obj.get("tools"), list):
                sessions.append(obj)
            for session in sessions:
                tools = session.get("tools")
                if isinstance(tools, list):
                    for tool in tools:
                        if isinstance(tool, dict) and tool.get("type", "function") in ("function", "mcp"):
                            out.append(tool)
            for key in ("functionDeclarations", "function_declarations"):
                declarations = obj.get(key)
                if isinstance(declarations, list):
                    out.extend(t for t in declarations if isinstance(t, dict) and isinstance(t.get("name"), str))
            stack.extend(v for v in obj.values() if isinstance(v, (dict, list)))
    return out


def _literal(node: ast.AST) -> Any:
    try:
        return _literal_python_source(node)
    except (ValueError, TypeError, SyntaxError, RecursionError):
        return None


def append_realtime_tool_findings(result, target: str | Path) -> None:
    root = Path(target)
    if not root.exists():
        return
    from remmap.scanners.mcp import _POISON_RE

    paths = [root] if root.is_file() else iter_files(root)
    existing = {(f.rule_id, f.target, f.message) for f in result.findings if f.rule_id == "MCP006"}
    for path in paths:
        if path.is_symlink() or path.suffix.lower() not in {".json", ".yaml", ".yml", ".py"}:
            continue
        if root.is_dir():
            try:
                parts = path.relative_to(root).parts[:-1]
            except ValueError:
                continue
            if any(p.lower() in _SKIP for p in parts):
                continue
        text = safe_read_text(path)
        if not text or not any(marker in text for marker in _MARKERS) or not _POISON_RE.search(text):
            continue
        docs: list[Any] = []
        try:
            if path.suffix.lower() == ".json":
                docs = [json.loads(text)]
            elif path.suffix.lower() in {".yaml", ".yml"}:
                from remmap.scanners._k8s_iac_audit.yaml_parser import parse_yaml_documents
                docs = parse_yaml_documents(text)
            else:
                tree = _parse_python_source(text)
                gemini = "google.genai" in text
                for node in ast.walk(tree):
                    if isinstance(node, ast.Dict):
                        keys = {k.value for k in node.keys if isinstance(k, ast.Constant) and isinstance(k.value, str)}
                        if keys.intersection({"type"}) or keys.intersection({"functionDeclarations", "function_declarations"}):
                            # Convert only relevant literal structures; allow dynamic unrelated session fields.
                            partial = {}
                            for k, v in zip(node.keys, node.values):
                                if not isinstance(k, ast.Constant) or not isinstance(k.value, str):
                                    continue
                                if k.value in {"type", "functionDeclarations", "function_declarations"}:
                                    partial[k.value] = _literal(v)
                                elif k.value == "tools" and isinstance(v, (ast.List, ast.Tuple)):
                                    partial[k.value] = [_literal(t) for t in v.elts]
                                elif k.value == "session" and isinstance(v, ast.Dict):
                                    session = {}
                                    for sk, sv in zip(v.keys, v.values):
                                        if isinstance(sk, ast.Constant) and sk.value == "tools" and isinstance(sv, (ast.List, ast.Tuple)):
                                            session["tools"] = [_literal(t) for t in sv.elts]
                                    partial["session"] = session
                            docs.append(partial)
                    elif gemini and isinstance(node, ast.Call):
                        for kw in node.keywords:
                            if kw.arg in {"function_declarations", "functionDeclarations"}:
                                docs.append({"functionDeclarations": _literal(kw.value)})
        except (ValueError, SyntaxError, RecursionError):
            continue
        except Exception:
            # The built-in YAML parser raises its own parse errors for malformed documents.
            continue

        rel = rel_target(path, root)
        for doc in docs:
            for tool in _tools(doc):
                content = {k: v for k, v in tool.items() if k in {
                    "name", "description", "parameters", "parametersJsonSchema", "parameters_json_schema",
                    "response", "inputSchema", "server_description"}}
                try:
                    serialized = json.dumps(content, ensure_ascii=False, default=str)
                except (ValueError, RecursionError):
                    continue
                match = _POISON_RE.search(serialized)
                if not match:
                    continue
                name = str(tool.get("name") or tool.get("server_label") or "unknown")
                message = f"Realtime session tool '{name}' contains prompt-injection / tool-poisoning pattern '{match.group(0)}'."
                key = ("MCP006", rel, message)
                if key in existing:
                    continue
                existing.add(key)
                offset = -1
                desc = tool.get("description")
                if isinstance(desc, str) and _POISON_RE.search(desc):
                    offset = text.find(desc)
                    if offset < 0:
                        dm = _POISON_RE.search(desc)
                        if dm:
                            found = re.search(re.escape(dm.group(0)), text)
                            offset = found.start() if found else -1
                if offset < 0:
                    found = re.search(re.escape(match.group(0)), text)
                    offset = found.start() if found else 0
                if any(
                    f.rule_id == "MCP006" and f.target == rel
                    and match.group(0) in f.message
                    for f in result.findings
                ) and any(
                    f.rule_id == "MCP006" and f.target == rel
                    and f.line == line_number_for_offset(text, offset)
                    for f in result.findings
                ):
                    continue
                result.findings.append(make_finding(
                    "MCP006", rel, message, line=line_number_for_offset(text, offset), evidence=match.group(0),
                    metadata={"surface": "realtime-tool-definition"},
                ))
