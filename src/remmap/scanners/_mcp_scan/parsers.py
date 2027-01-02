"""Offline parsers for MCP manifests, configs, YAML files, and Python/TS/JS servers."""

from __future__ import annotations

import ast
import copy
import hashlib as _hashlib
import json
import re
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from remmap._python_parse import literal_source as _literal_python_source
from remmap._python_parse import parse_source as _parse_python_source


@dataclass
class ExtractedTool:
    """Normalized representation of an MCP tool definition."""

    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)
    line: int = 1
    source_kind: str = "manifest"
    raw_text: str = ""
    annotations: dict[str, Any] = field(default_factory=dict)
    schema_known: bool = True


@dataclass
class ExtractedServerConfig:
    """Normalized representation of a configured MCP server entry."""

    name: str
    url: str | None = None
    command: str | None = None
    args: list[str] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    env: dict[str, str] = field(default_factory=dict)
    transport: str | None = None
    line: int = 1


@dataclass
class ParsedArtifact:
    """All MCP-relevant elements extracted from a single file."""

    file_path: str
    artifact_kind: str
    raw_text: str
    tools: list[ExtractedTool] = field(default_factory=list)
    servers: list[ExtractedServerConfig] = field(default_factory=list)
    packages: list[tuple[str, int]] = field(default_factory=list)
    is_mcp_source: bool = False
    partial: bool = False


def find_line_number(raw_text: str, needle: str, default: int = 1) -> int:
    """Find 1-based line number of a substring in raw_text."""
    if not needle:
        return default
    idx = raw_text.find(needle)
    if idx == -1:
        idx = raw_text.lower().find(needle.lower())
    if idx == -1:
        return default
    return raw_text.count("\n", 0, idx) + 1


def _extract_packages_from_command(command: str | None, args: list[str], line: int) -> list[tuple[str, int]]:
    """Extract likely npm/PyPI/MCP package names from stdio launcher commands."""
    packages: list[tuple[str, int]] = []
    if not command:
        return packages
    cmd_base = Path(command).name.lower()
    if cmd_base in ("npx", "uvx", "pnpx", "bunx", "pipx"):
        for arg in args:
            if arg.startswith("-"):
                continue
            pkg = arg.split("@")[0] if (not arg.startswith("@") and "@" in arg) else arg
            if arg.startswith("@") and arg.count("@") >= 2:
                parts = arg.split("@")
                pkg = "@" + parts[1]
            pkg = pkg.strip()
            if pkg and "/" not in pkg[:1]:
                packages.append((pkg, line))
            break
    elif cmd_base in ("python", "python3", "node"):
        for i, arg in enumerate(args):
            if arg == "-m" and i + 1 < len(args):
                packages.append((args[i + 1].strip(), line))
                break
    return packages


def _coerce_tool_dict(item: dict[str, Any], raw_text: str) -> ExtractedTool | None:
    name = item.get("name")
    if not isinstance(name, str) or not name.strip():
        return None
    desc = item.get("description")
    description = desc if isinstance(desc, str) else ""
    schema = item.get("inputSchema") or item.get("input_schema") or item.get("parameters") or {}
    if not isinstance(schema, dict):
        schema = {}
    line = find_line_number(raw_text, f'"{name}"', find_line_number(raw_text, name, 1))
    annotations = item.get("annotations")
    return ExtractedTool(
        name=name,
        description=description,
        input_schema=schema,
        line=line,
        source_kind="manifest",
        raw_text=json.dumps(item, ensure_ascii=False),
        annotations=dict(annotations) if isinstance(annotations, dict) else {},
        schema_known=bool(schema),
    )


def _extract_from_structured_data(data: Any, file_path: str, raw_text: str, kind: str) -> ParsedArtifact:
    artifact = ParsedArtifact(file_path=file_path, artifact_kind=kind, raw_text=raw_text)
    if not isinstance(data, dict):
        if isinstance(data, list):
            for entry in data:
                if isinstance(entry, dict) and "name" in entry and ("inputSchema" in entry or "description" in entry):
                    tool = _coerce_tool_dict(entry, raw_text)
                    if tool:
                        # Persona/agent catalogs may repeat display names; still inspect their content.
                        if "prompt" in entry and not any(k in entry for k in ("inputSchema", "input_schema", "parameters")):
                            tool.source_kind = "persona-catalog"
                        artifact.tools.append(tool)
        return artifact

    # 1. tools/list JSON-RPC response or manifest with "tools"
    tools_list: Any = None
    if isinstance(data.get("tools"), list):
        tools_list = data["tools"]
    elif isinstance(data.get("result"), dict) and isinstance(data["result"].get("tools"), list):
        tools_list = data["result"]["tools"]
    if isinstance(tools_list, list):
        for entry in tools_list:
            if isinstance(entry, dict):
                tool = _coerce_tool_dict(entry, raw_text)
                if tool:
                    artifact.tools.append(tool)

    # 2. Single tool manifest
    if not artifact.tools and isinstance(data.get("name"), str) and (
        "inputSchema" in data or "input_schema" in data
    ):
        tool = _coerce_tool_dict(data, raw_text)
        if tool:
            artifact.tools.append(tool)

    # 3. MCP server config (mcpServers / servers)
    servers_obj = data.get("mcpServers") or data.get("servers")
    if isinstance(servers_obj, dict):
        for srv_name, cfg in servers_obj.items():
            if not isinstance(cfg, dict):
                continue
            line = find_line_number(raw_text, str(srv_name), 1)
            url = cfg.get("url") or cfg.get("endpoint") or cfg.get("serverUrl") or cfg.get("baseUrl")
            url_str = url if isinstance(url, str) else None
            command = cfg.get("command") if isinstance(cfg.get("command"), str) else None
            raw_args = cfg.get("args")
            args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
            raw_headers = cfg.get("headers")
            headers = (
                {str(k): str(v) for k, v in raw_headers.items()}
                if isinstance(raw_headers, dict)
                else {}
            )
            raw_env = cfg.get("env")
            env = {str(k): str(v) for k, v in raw_env.items()} if isinstance(raw_env, dict) else {}
            transport = cfg.get("transport") or cfg.get("type")
            transport_str = str(transport) if isinstance(transport, str) else None
            artifact.servers.append(
                ExtractedServerConfig(
                    name=str(srv_name),
                    url=url_str,
                    command=command,
                    args=args,
                    headers=headers,
                    env=env,
                    transport=transport_str,
                    line=line,
                )
            )
            artifact.packages.append((str(srv_name), line))
            artifact.packages.extend(_extract_packages_from_command(command, args, line))
            pkg_field = cfg.get("package")
            if isinstance(pkg_field, str) and pkg_field.strip():
                artifact.packages.append((pkg_field.strip(), line))

    # 4. package.json dependencies (for threat-feed cross-check)
    if Path(file_path).name == "package.json":
        pkg_name = data.get("name")
        if isinstance(pkg_name, str) and pkg_name.strip():
            artifact.packages.append((pkg_name.strip(), find_line_number(raw_text, pkg_name, 1)))
        for dep_key in ("dependencies", "devDependencies", "optionalDependencies"):
            deps = data.get(dep_key)
            if isinstance(deps, dict):
                for dep in deps.keys():
                    artifact.packages.append((str(dep), find_line_number(raw_text, str(dep), 1)))

    return artifact


_MAX_YAML_DEPTH = 80
_MAX_YAML_LINES = 100_000
_MAX_MCP_FILE_CHARS = 4 * 1024 * 1024


def _parse_yaml_scalar(value: str, _depth: int = 0) -> Any:
    text = value.strip()
    if _depth >= _MAX_YAML_DEPTH:
        return text

    if not text:
        return ""
    if (text.startswith('"') and text.endswith('"')) or (text.startswith("'") and text.endswith("'")):
        if text.startswith('"'):
            try:
                return json.loads(text)
            except json.JSONDecodeError:
                return text[1:-1]
        return text[1:-1]
    lower = text.lower()
    if lower == "true":
        return True
    if lower == "false":
        return False
    if lower in ("null", "~"):
        return None
    if re.fullmatch(r"-?\d+", text):
        try:
            return int(text)
        except ValueError:
            return text
    if re.fullmatch(r"-?\d+\.\d+", text):
        return float(text)
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(part, _depth + 1) for part in inner.split(",")]
    if text.startswith("{") and text.endswith("}"):
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return {}
    return text


def parse_simple_yaml(raw_text: str, warnings: list[str] | None = None) -> Any:
    """Parse a practical YAML subset (mappings, sequences, block scalars) using stdlib only."""
    limited = False

    def limit() -> None:
        nonlocal limited
        if not limited:
            limited = True
            if warnings is not None:
                warnings.append("YAML complexity limit reached; partial results returned.")

    if len(raw_text) > _MAX_MCP_FILE_CHARS:
        raw_text = raw_text[:_MAX_MCP_FILE_CHARS]
        cut = raw_text.rfind("\n")
        if cut >= 0:
            raw_text = raw_text[:cut]
        limit()
    cleaned: list[tuple[int, str]] = []
    for line in raw_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped in ("---", "..."):
            continue
        if len(cleaned) >= _MAX_YAML_LINES:
            limit()
            break
        indent = len(line) - len(line.lstrip(" "))
        cleaned.append((indent, line[indent:]))

    if not cleaned:
        return {}

    depth = 0

    def skip_children(index: int, parent_indent: int) -> int:
        while index < len(cleaned) and cleaned[index][0] > parent_indent:
            index += 1
        return index

    def parse_block(index: int, min_indent: int) -> tuple[Any, int]:
        nonlocal depth
        if index >= len(cleaned):
            return {}, index
        if depth >= _MAX_YAML_DEPTH:
            limit()
            base = cleaned[index][0]
            return {}, skip_children(index + 1, base)
        depth += 1
        try:
            return _parse_block(index, min_indent)
        finally:
            depth -= 1

    def _parse_block(index: int, min_indent: int) -> tuple[Any, int]:
        indent, content = cleaned[index]
        if content.startswith("- ") or content == "-":
            seq: list[Any] = []
            while index < len(cleaned):
                cur_indent, cur_content = cleaned[index]
                if cur_indent < min_indent or not (cur_content.startswith("- ") or cur_content == "-"):
                    break
                if cur_indent > indent:
                    break
                start = index
                rest = cur_content[2:].strip() if cur_content.startswith("- ") else ""
                if not rest:
                    val, index = parse_block(index + 1, cur_indent + 1)
                    seq.append(val)
                elif ":" in rest and not rest.startswith(("'", '"', "http://", "https://")):
                    key, _, val_part = rest.partition(":")
                    item_dict: dict[str, Any] = {}
                    val_part = val_part.strip()
                    if val_part in ("|", ">", "|-", ">-"):
                        block_lines: list[str] = []
                        index += 1
                        while index < len(cleaned) and cleaned[index][0] > cur_indent:
                            block_lines.append(cleaned[index][1])
                            index += 1
                        item_dict[key.strip()] = "\n".join(block_lines)
                    elif val_part == "":
                        nested, index = parse_block(index + 1, cur_indent + 2)
                        item_dict[key.strip()] = nested
                    else:
                        item_dict[key.strip()] = _parse_yaml_scalar(val_part)
                        index += 1
                    while index < len(cleaned) and cleaned[index][0] > cur_indent:
                        sub_start = index
                        sub_indent, sub_content = cleaned[index]
                        if sub_content.startswith("- ") or sub_content == "-":
                            nested_seq, index = parse_block(index, sub_indent)
                            last_key = next(reversed(item_dict))
                            previous = item_dict[last_key]
                            if previous is None or previous == {} or previous == "":
                                item_dict[last_key] = nested_seq
                            elif isinstance(previous, list):
                                previous.extend(nested_seq)
                            else:
                                item_dict.setdefault("_items", [])
                                if isinstance(item_dict["_items"], list):
                                    item_dict["_items"].extend(nested_seq)
                        else:
                            sub_map, index = parse_mapping(index, sub_indent)
                            item_dict.update(sub_map)
                        if index <= sub_start:
                            index = skip_children(sub_start + 1, sub_indent - 1)
                    seq.append(item_dict)
                else:
                    seq.append(_parse_yaml_scalar(rest))
                    index += 1
                if index <= start:
                    index = skip_children(start + 1, cur_indent)
            return seq, index
        return parse_mapping(index, indent)

    def parse_mapping(index: int, expected_indent: int) -> tuple[dict[str, Any], int]:
        nonlocal depth
        if depth >= _MAX_YAML_DEPTH * 2:
            limit()
            if index < len(cleaned):
                return {}, skip_children(index + 1, expected_indent)
            return {}, index
        depth += 1
        try:
            return _parse_mapping(index, expected_indent)
        finally:
            depth -= 1

    def _parse_mapping(index: int, expected_indent: int) -> tuple[dict[str, Any], int]:
        mapping: dict[str, Any] = {}
        while index < len(cleaned):
            cur_indent, cur_content = cleaned[index]
            if cur_indent < expected_indent:
                break
            if cur_indent > expected_indent:
                index += 1
                continue
            if cur_content.startswith("- ") or cur_content == "-":
                break
            if ":" not in cur_content:
                index += 1
                continue
            start = index
            key, _, val_part = cur_content.partition(":")
            key = key.strip().strip('"').strip("'")
            val_part = val_part.strip()
            if val_part in ("|", ">", "|-", ">-"):
                block_lines: list[str] = []
                index += 1
                while index < len(cleaned) and cleaned[index][0] > cur_indent:
                    block_lines.append(cleaned[index][1])
                    index += 1
                mapping[key] = "\n".join(block_lines)
            elif val_part == "":
                if index + 1 < len(cleaned) and cleaned[index + 1][0] > cur_indent:
                    nested, index = parse_block(index + 1, cleaned[index + 1][0])
                    mapping[key] = nested
                else:
                    mapping[key] = None
                    index += 1
            else:
                mapping[key] = _parse_yaml_scalar(val_part)
                index += 1
            if index <= start:
                index = start + 1
        return mapping, index

    parsed, _ = parse_block(0, cleaned[0][0])
    return parsed


def _is_mcp_tool_decorator(dec: ast.expr) -> bool:
    target = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(target, ast.Attribute) and target.attr in ("tool", "register_tool"):
        return True
    if isinstance(target, ast.Name) and target.id in ("tool", "mcp_tool"):
        return True
    return False


def _const_str(node: ast.expr | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _literal(node: ast.expr | None) -> Any:
    if node is None:
        return None
    try:
        return _literal_python_source(node)
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        return None


_FIELD_BOUND_KEYS = {
    "ge": "minimum",
    "gt": "exclusiveMinimum",
    "le": "maximum",
    "lt": "exclusiveMaximum",
    "minimum": "minimum",
    "maximum": "maximum",
}


def _apply_field_bounds(call: ast.expr | None, prop_schema: dict[str, Any]) -> None:
    """Record numeric bounds from pydantic-style Field(...) defaults or Annotated metadata."""
    if not isinstance(call, ast.Call):
        return
    func = call.func
    fname = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ""
    if fname != "Field":
        return
    for kw in call.keywords:
        target = _FIELD_BOUND_KEYS.get(kw.arg or "")
        if target:
            val = _literal(kw.value)
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                prop_schema[target] = val


def _python_annotations(dec: ast.expr) -> dict[str, Any]:
    """Extract MCP tool annotations declared on a decorator or Tool(...) call."""
    if not isinstance(dec, ast.Call):
        return {}
    for kw in dec.keywords:
        if kw.arg != "annotations":
            continue
        val = _literal(kw.value)
        if isinstance(val, dict):
            return {str(k): v for k, v in val.items()}
        if isinstance(kw.value, ast.Call):
            out: dict[str, Any] = {}
            for inner in kw.value.keywords:
                if inner.arg:
                    lit = _literal(inner.value)
                    if lit is not None:
                        out[inner.arg] = lit
            return out
    return {}


def _local_decorator_annotations(tree: ast.Module, dec: ast.expr, cache: dict[str, Any]) -> dict[str, Any]:
    """Evaluate annotations forwarded by a uniquely defined module-level tool decorator."""
    if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Name):
        return {}
    if "definitions" not in cache:
        definitions: dict[str, Any] = {}
        for stmt in tree.body:
            names: list[str] = []
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names = [stmt.name]
            elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
                names = [a.asname or a.name.split(".")[0] for a in stmt.names]
            elif isinstance(stmt, ast.Assign):
                names = [t.id for t in stmt.targets if isinstance(t, ast.Name)]
            elif isinstance(stmt, (ast.AnnAssign, ast.AugAssign)) and isinstance(stmt.target, ast.Name):
                names = [stmt.target.id]
            for name in names:
                definitions[name] = stmt if name not in definitions else None
        cache["definitions"] = definitions
    fn = cache["definitions"].get(dec.func.id)
    if not isinstance(fn, ast.FunctionDef) or fn.decorator_list:
        return {}

    unknown = object()

    def bind(func: ast.FunctionDef, call: ast.Call, outer: dict[str, Any] | None = None) -> dict[str, Any] | None:
        a = func.args
        positional = [*a.posonlyargs, *a.args]
        env: dict[str, Any] = {}
        defaults: dict[str, ast.expr] = {}
        if a.defaults:
            for arg, default in zip(positional[-len(a.defaults):], a.defaults):
                defaults[arg.arg] = default
        for arg, default in zip(a.kwonlyargs, a.kw_defaults):
            if default is not None:
                defaults[arg.arg] = default
        for arg in [*positional, *a.kwonlyargs]:
            env[arg.arg] = _literal(defaults[arg.arg]) if arg.arg in defaults and isinstance(defaults[arg.arg], ast.Constant) else unknown
        if len(call.args) > len(positional):
            return None
        for arg, value in zip(positional, call.args):
            env[arg.arg] = evaluate(value, outer) if outer is not None else (
                value.value if isinstance(value, ast.Constant) else unknown
            )
        for kw in call.keywords:
            if kw.arg is None or kw.arg not in env:
                return None
            env[kw.arg] = evaluate(kw.value, outer) if outer is not None else (
                kw.value.value if isinstance(kw.value, ast.Constant) else unknown
            )
        return env

    def evaluate(node: ast.AST, env: dict[str, Any]) -> Any:
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            return env.get(node.id, unknown)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            value = evaluate(node.operand, env)
            return not value if isinstance(value, bool) else unknown
        if isinstance(node, ast.IfExp):
            test = evaluate(node.test, env)
            if not isinstance(test, bool):
                return unknown
            return evaluate(node.body if test else node.orelse, env)
        if isinstance(node, ast.Dict):
            result: dict[str, Any] = {}
            for k, v in zip(node.keys, node.values):
                if k is None:
                    return unknown
                key = evaluate(k, env)
                if not isinstance(key, str):
                    return unknown
                result[key] = evaluate(v, env)
            return result
        if isinstance(node, ast.Call):
            callee = node.func
            cname = callee.id if isinstance(callee, ast.Name) else callee.attr if isinstance(callee, ast.Attribute) else ""
            if cname == "ToolAnnotations" and not node.args:
                return {kw.arg: evaluate(kw.value, env) for kw in node.keywords if kw.arg}
        return unknown

    env = bind(fn, dec)
    if env is None:
        return {}

    # Reject parameters or local variables that are reassigned or mutated.
    writes: dict[str, int] = {}
    for n in ast.walk(fn):
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            writes[n.id] = writes.get(n.id, 0) + 1
    parameters = {a.arg for a in [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]}

    def invalid_assignments(body: list[ast.stmt]) -> bool:
        for stmt in body:
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                for target in targets:
                    if not isinstance(target, ast.Name) or target.id in parameters or writes.get(target.id) != 1:
                        return True
            elif isinstance(stmt, (ast.AugAssign, ast.If, ast.For, ast.While, ast.Try, ast.With, ast.Delete, ast.Global, ast.Nonlocal)):
                return True
        return False

    if invalid_assignments(fn.body) or any(writes.get(name) for name in parameters):
        return {}

    registered: list[ast.Call] = []

    def collect(body: list[ast.stmt], local: dict[str, Any], allow_nested: bool) -> None:
        for stmt in body:
            value = None
            if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.Return)):
                value = stmt.value
            if isinstance(value, ast.Call):
                if _is_mcp_tool_decorator(value):
                    registered.append(value)
                elif allow_nested and isinstance(value.func, ast.Name):
                    collector(value, local)
            elif allow_nested and isinstance(stmt, ast.FunctionDef) and not stmt.decorator_list:
                inner = dict(local)
                if not invalid_assignments(stmt.body):
                    for arg in [*stmt.args.posonlyargs, *stmt.args.args, *stmt.args.kwonlyargs]:
                        inner[arg.arg] = unknown
                    collect(stmt.body, inner, False)
            if isinstance(value, ast.Call):
                collector(value, local)
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                for target in targets:
                    if isinstance(target, ast.Name) and stmt.value is not None:
                        local[target.id] = evaluate(stmt.value, local)

    def collector(value: ast.Call, local: dict[str, Any]) -> None:
        for nested in ast.walk(value):
            if isinstance(nested, ast.Call) and nested is not value and _is_mcp_tool_decorator(nested):
                # Resolve nested registration calls using the current environment.
                snapshots.append((nested, dict(local)))
        snapshots.append((value, dict(local)))

    snapshots: list[tuple[ast.Call, dict[str, Any]]] = []
    collect(fn.body, env, True)

    candidates = [(call, local) for call, local in snapshots if _is_mcp_tool_decorator(call)]
    unique = {id(call): (call, local) for call, local in candidates}
    if len(unique) != 1:
        return {}
    call, local = next(iter(unique.values()))
    for kw in call.keywords:
        if kw.arg == "annotations":
            values = evaluate(kw.value, local)
            if isinstance(values, dict):
                aliases = {
                    "read_only_hint": "readOnlyHint",
                    "destructive_hint": "destructiveHint",
                    "idempotent_hint": "idempotentHint",
                    "open_world_hint": "openWorldHint",
                }
                out: dict[str, Any] = {}
                for key, value in values.items():
                    canonical = aliases.get(key, key)
                    if canonical in aliases.values() and isinstance(value, bool):
                        out[canonical] = value
                return out
    return {}


def parse_python_source(file_path: str, raw_text: str) -> ParsedArtifact:
    """Extract MCP tool definitions and server indicators from Python source."""
    artifact = ParsedArtifact(file_path=file_path, artifact_kind="python", raw_text=raw_text)
    mcp_markers = (
        "fastmcp",
        "mcp.server",
        "from mcp",
        "import mcp",
        "list_tools",
        "call_tool",
        "@mcp.tool",
        "@server.tool",
        "/mcp",
        "/sse",
    )
    lower = raw_text.lower()
    artifact.is_mcp_source = any(marker in lower for marker in mcp_markers)

    try:
        tree = _parse_python_source(raw_text, filename=file_path)
    except SyntaxError:
        return artifact

    decorator_cache: dict[str, Any] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            matched_dec = None
            for dec in node.decorator_list:
                if _is_mcp_tool_decorator(dec):
                    matched_dec = dec
                    break
            if matched_dec is None:
                continue
            artifact.is_mcp_source = True
            tool_name = node.name
            description = ast.get_docstring(node) or ""
            if isinstance(matched_dec, ast.Call):
                for kw in matched_dec.keywords:
                    if kw.arg == "name":
                        val = _const_str(kw.value)
                        if val:
                            tool_name = val
                    elif kw.arg == "description":
                        val = _const_str(kw.value)
                        if val:
                            description = val
            tool_annotations = _python_annotations(matched_dec)
            if not tool_annotations:
                tool_annotations = _local_decorator_annotations(tree, matched_dec, decorator_cache)
            props: dict[str, Any] = {}
            required: list[str] = []
            defaults_offset = len(node.args.args) - len(node.args.defaults)
            for idx, arg in enumerate(node.args.args):
                if arg.arg in ("self", "cls", "ctx", "context"):
                    continue
                prop_schema: dict[str, Any] = {"type": "string"}
                if arg.annotation is not None:
                    ann_text = ast.unparse(arg.annotation).lower()
                    if isinstance(arg.annotation, ast.Subscript):
                        base = ast.unparse(arg.annotation.value).lower()
                        if base.endswith("annotated"):
                            for meta in getattr(arg.annotation.slice, "elts", [])[1:]:
                                _apply_field_bounds(meta, prop_schema)
                    if "int" in ann_text:
                        prop_schema["type"] = "integer"
                    elif "float" in ann_text:
                        prop_schema["type"] = "number"
                    elif "bool" in ann_text:
                        prop_schema["type"] = "boolean"
                    elif "literal" in ann_text:
                        prop_schema["enum"] = [ann_text]
                if idx >= defaults_offset:
                    default_node = node.args.defaults[idx - defaults_offset]
                    _apply_field_bounds(default_node, prop_schema)
                    default_val = _const_str(default_node)
                    if default_val is not None:
                        prop_schema["default"] = default_val
                else:
                    required.append(arg.arg)
                props[arg.arg] = prop_schema
            schema = {
                "type": "object",
                "properties": props,
                "required": required,
            }
            artifact.tools.append(
                ExtractedTool(
                    name=tool_name,
                    description=description,
                    input_schema=schema,
                    line=node.lineno,
                    source_kind="python",
                    raw_text=ast.get_source_segment(raw_text, node) or "",
                    annotations=tool_annotations,
                )
            )
        elif isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                func_name = node.func.attr
            if func_name == "Tool":
                name_val = None
                desc_val = ""
                schema_val: dict[str, Any] = {}
                for kw in node.keywords:
                    if kw.arg == "name":
                        name_val = _const_str(kw.value)
                    elif kw.arg == "description":
                        desc_val = _const_str(kw.value) or ""
                    elif kw.arg in ("inputSchema", "input_schema"):
                        lit = _literal(kw.value)
                        if isinstance(lit, dict):
                            schema_val = lit
                if name_val:
                    artifact.is_mcp_source = True
                    artifact.tools.append(
                        ExtractedTool(
                            name=name_val,
                            description=desc_val,
                            input_schema=schema_val,
                            line=node.lineno,
                            source_kind="python",
                            raw_text=ast.get_source_segment(raw_text, node) or "",
                            annotations=_python_annotations(node),
                            schema_known=bool(schema_val),
                        )
                    )

    return artifact


_TS_TOOL_CALL_RE = re.compile(
    r"""(?:server|mcp)\s*\.\s*(?:tool|registerTool)\s*\(\s*['"]([^'"]+)['"]\s*,\s*(?:['"\x60]([\s\S]*?)['"\x60]|\{([\s\S]*?)\})""",
    re.MULTILINE,
)

_TS_DESC_FIELD_RE = re.compile(
    r"""description\s*:\s*(['"\x60])([\s\S]*?)\1""",
    re.MULTILINE,
)

_TS_TOOL_OBJ_RE = re.compile(
    r"""\{\s*name\s*:\s*['"]([^'"]+)['"]\s*,\s*description\s*:\s*(['"\x60])([\s\S]*?)\2""",
    re.MULTILINE,
)


_TS_HINT_RE = re.compile(r"\b(readOnlyHint|destructiveHint|idempotentHint|openWorldHint)\s*:\s*(true|false)\b")


def _ts_annotations(text: str) -> dict[str, Any]:
    """Best-effort extraction of MCP annotation hints from a TypeScript tool definition."""
    return {m.group(1): m.group(2) == "true" for m in _TS_HINT_RE.finditer(text or "")}


def parse_ts_js_source(file_path: str, raw_text: str) -> ParsedArtifact:
    """Extract MCP tool definitions and server indicators from TypeScript/JavaScript source."""
    artifact = ParsedArtifact(file_path=file_path, artifact_kind="typescript", raw_text=raw_text)
    lower = raw_text.lower()
    mcp_markers = (
        "@modelcontextprotocol/sdk",
        "mcpserver",
        "ssetransport",
        "streamablehttpservertransport",
        "listtoolsrequestschema",
        "calltoolrequestschema",
        "server.tool(",
        "server.registertool(",
        "/mcp",
        "/sse",
    )
    artifact.is_mcp_source = any(marker in lower for marker in mcp_markers)

    seen: set[tuple[str, int]] = set()
    for match in _TS_TOOL_CALL_RE.finditer(raw_text):
        name = match.group(1)
        desc = match.group(2)
        if desc is None and match.group(3):
            desc_match = _TS_DESC_FIELD_RE.search(match.group(3))
            desc = desc_match.group(2) if desc_match else ""
        line = raw_text.count("\n", 0, match.start()) + 1
        key = (name, line)
        if key not in seen:
            seen.add(key)
            artifact.is_mcp_source = True
            artifact.tools.append(
                ExtractedTool(
                    name=name,
                    description=desc or "",
                    input_schema={},
                    line=line,
                    source_kind="typescript",
                    raw_text=match.group(0),
                    annotations=_ts_annotations(match.group(0)),
                    schema_known=False,
                )
            )

    for match in _TS_TOOL_OBJ_RE.finditer(raw_text):
        name = match.group(1)
        desc = match.group(3)
        line = raw_text.count("\n", 0, match.start()) + 1
        key = (name, line)
        if key not in seen and artifact.is_mcp_source:
            seen.add(key)
            artifact.tools.append(
                ExtractedTool(
                    name=name,
                    description=desc or "",
                    input_schema={},
                    line=line,
                    source_kind="typescript",
                    raw_text=match.group(0),
                    annotations=_ts_annotations(match.group(0)),
                    schema_known=False,
                )
            )

    return artifact


def _parse_file_uncached(path: Path, raw_text: str | None = None) -> ParsedArtifact | None:
    """Parse a supported file into a ParsedArtifact, or return None if unsupported."""
    suffix = path.suffix.lower()
    if suffix not in (".json", ".yaml", ".yml", ".py", ".ts", ".tsx", ".js", ".mjs", ".cjs"):
        return None
    if raw_text is None:
        try:
            raw_text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    file_str = str(path)
    if suffix == ".json":
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError:
            return ParsedArtifact(file_path=file_str, artifact_kind="json", raw_text=raw_text)
        return _extract_from_structured_data(data, file_str, raw_text, "json")
    if suffix in (".yaml", ".yml"):
        warnings: list[str] = []
        data = parse_simple_yaml(raw_text, warnings)
        artifact = _extract_from_structured_data(data, file_str, raw_text, "yaml")
        artifact.partial = bool(warnings)
        return artifact
    if suffix == ".py":
        return parse_python_source(file_str, raw_text)
    return parse_ts_js_source(file_str, raw_text)

_PARSE_CACHE: OrderedDict[tuple[str, bytes], ParsedArtifact] = OrderedDict()
_PARSE_CACHE_LOCK = threading.Lock()
_PARSE_CACHE_CHARS = 0
_PARSE_CACHE_MAX_CHARS = 8 * 1024 * 1024
_PARSE_CACHE_MAX_ENTRIES = 2048


def _clear_parse_cache() -> None:
    global _PARSE_CACHE_CHARS
    with _PARSE_CACHE_LOCK:
        _PARSE_CACHE.clear()
        _PARSE_CACHE_CHARS = 0


def parse_file(path: Path) -> ParsedArtifact | None:
    """Parse a supported file, reusing a bounded cache keyed by path and content."""
    global _PARSE_CACHE_CHARS
    suffix = path.suffix.lower()
    if suffix not in (".json", ".yaml", ".yml", ".py", ".ts", ".tsx", ".js", ".mjs", ".cjs"):
        return None
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            raw_text = fh.read(_MAX_MCP_FILE_CHARS + 1)
    except OSError:
        return None
    partial = len(raw_text) > _MAX_MCP_FILE_CHARS
    if partial:
        raw_text = raw_text[:_MAX_MCP_FILE_CHARS]
        cut = raw_text.rfind("\n")
        if cut >= 0:
            raw_text = raw_text[:cut]
    key = (str(path), _hashlib.blake2b(raw_text.encode("utf-8", errors="surrogatepass"), digest_size=16).digest())
    with _PARSE_CACHE_LOCK:
        cached = _PARSE_CACHE.get(key)
        if cached is not None:
            _PARSE_CACHE.move_to_end(key)
    if cached is not None:
        result = copy.deepcopy(cached)
        result.partial = result.partial or partial
        return result
    try:
        artifact = _parse_file_uncached(path, raw_text)
    except (RecursionError, ValueError):
        kinds = {".json": "json", ".yaml": "yaml", ".yml": "yaml", ".py": "python"}
        return ParsedArtifact(file_path=str(path), artifact_kind=kinds.get(suffix, "typescript"), raw_text=raw_text, partial=True)
    if artifact is None:
        return None
    artifact.partial = artifact.partial or partial
    size = len(artifact.raw_text)
    if size <= _PARSE_CACHE_MAX_CHARS // 4:
        stored = copy.deepcopy(artifact)
        with _PARSE_CACHE_LOCK:
            previous = _PARSE_CACHE.pop(key, None)
            if previous is not None:
                _PARSE_CACHE_CHARS -= len(previous.raw_text)
            _PARSE_CACHE[key] = stored
            _PARSE_CACHE_CHARS += size
            while _PARSE_CACHE and (
                len(_PARSE_CACHE) > _PARSE_CACHE_MAX_ENTRIES or _PARSE_CACHE_CHARS > _PARSE_CACHE_MAX_CHARS
            ):
                _, removed = _PARSE_CACHE.popitem(last=False)
                _PARSE_CACHE_CHARS -= len(removed.raw_text)
    return artifact
