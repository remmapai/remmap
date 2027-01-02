"""Non-local $ref in MCP tool schemas (MCP045) and remote-capable schema reference resolvers (MCP046).

An MCP server controls the tool definitions it returns. A client that resolves
non-local $ref values (file:, http(s):, absolute paths, or parent-directory
traversal) inside inputSchema/outputSchema can be made to read local files or
send requests to internal hosts while listing tools, before any tool call is
approved.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from remmap.rules import make_finding
from remmap.scanners.common import iter_files, line_number_for_offset, rel_target, safe_read_text

_SKIP_DIRS = {
    "tests", "test", "__tests__", "testdata", "__mocks__", "node_modules", ".git",
    ".venv", "venv", "vendor", "_vendor", "site-packages", "dist", "build",
}
_TEST_NAME = re.compile(r"(?:^test_|[._-](?:test|spec)\.[^.]+$|_test\.[^.]+$|^conftest\.py$)", re.I)
_SCHEMA_KEYS = ("inputSchema", "input_schema", "outputSchema", "output_schema")
_REF_KEYS = ("$ref", "$dynamicRef", "$recursiveRef")
_CODE = {".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts"}
_MCP_CONTEXT = re.compile(
    r"modelcontextprotocol|\bmcp\b|input_?schema|output_?schema|tools/list|list_tools|listTools",
    re.I,
)


def _nonlocal_reason(ref: Any) -> str | None:
    """Return why a $ref leaves the local document, or None when it is local."""
    if not isinstance(ref, str):
        return None
    value = ref.strip()
    if not value or value.startswith("#"):
        return None
    if value.startswith("//"):
        return "protocol-relative URL"
    if value.startswith(("/", "\\\\")) or re.match(r"^[A-Za-z]:[\\/]", value):
        return "absolute file path"
    scheme = urlsplit(value).scheme.lower()
    if scheme and len(scheme) > 1:
        if scheme in ("http", "https"):
            return f"{scheme} URL"
        if scheme == "file":
            return "file URL"
        return f"{scheme} URI"
    path = unquote(value.split("#", 1)[0]).replace("\\", "/")
    if ".." in path.split("/"):
        return "parent-directory traversal"
    return None


def _walk_refs(node: Any, out: list[tuple[str, str]]) -> None:
    if isinstance(node, dict):
        for key, val in node.items():
            if key in _REF_KEYS:
                reason = _nonlocal_reason(val)
                if reason:
                    out.append((str(val), reason))
            _walk_refs(val, out)
    elif isinstance(node, list):
        for item in node:
            _walk_refs(item, out)


def _tool_lists(data: Any) -> list[list[Any]]:
    """Find tool arrays in tools/list responses, tool manifests, or bare tool lists."""
    found: list[list[Any]] = []

    def is_tool(t: Any) -> bool:
        return isinstance(t, dict) and any(k in t for k in _SCHEMA_KEYS)

    def visit(node: Any, depth: int) -> None:
        if depth > 6:
            return
        if isinstance(node, dict):
            tools = node.get("tools")
            if isinstance(tools, list) and any(is_tool(t) for t in tools):
                found.append(tools)
            for key, val in node.items():
                if key != "tools":
                    visit(val, depth + 1)
        elif isinstance(node, list) and any(is_tool(t) and "name" in t for t in node):
            found.append(node)

    visit(data, 0)
    return found


def scan_schema_refs_json(data: Any, rel: str, text: str) -> list:
    findings = []
    seen: set[tuple[str, str]] = set()
    for tools in _tool_lists(data):
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            name = str(tool.get("name") or "<unnamed>")
            for key in _SCHEMA_KEYS:
                schema = tool.get(key)
                if not isinstance(schema, (dict, list)):
                    continue
                refs: list[tuple[str, str]] = []
                _walk_refs(schema, refs)
                for ref, reason in refs:
                    if (name, ref) in seen:
                        continue
                    seen.add((name, ref))
                    needle = json.dumps(ref)[1:-1]
                    pos = text.find(needle) if text else -1
                    line = line_number_for_offset(text, pos) if pos >= 0 else 1
                    findings.append(
                        make_finding(
                            "MCP045",
                            rel,
                            f"MCP tool '{name}' {key} uses a non-local $ref ({reason}): {ref[:160]}",
                            line=line,
                            evidence=f"$ref: {ref[:200]}",
                        )
                    )
    return findings


def is_tools_list_json(text: str) -> bool:
    if '"tools"' not in text and "Schema" not in text and "_schema" not in text:
        return False
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return False
    return bool(_tool_lists(data))


_PY_JSONREF = re.compile(r"\bjsonref\s*\.\s*(?:replace_refs|JsonRef)\s*\(|\breplace_refs\s*\(")
_PY_REFRESOLVER = re.compile(r"\bRefResolver\s*(?:\.\s*from_schema\s*)?\(")
_PY_REFERENCING = re.compile(r"\bRegistry\s*\(\s*retrieve\s*=")
_JS_REFPARSER = re.compile(r"\b(?:\$RefParser|JsonSchemaRefParser|RefParser)\s*\.\s*(?:dereference|resolve|bundle)\s*\(")
_JS_REFPARSER_IMPORT = re.compile(r"json-schema-ref-parser")

_LOCAL_ONLY_LOADER = re.compile(
    r"loader\s*=|\bload_uri\s*=|handlers\s*=\s*\{[^}]*['\"](?:https?|file)['\"]\s*:",
    re.S,
)
_JS_RESTRICTED = re.compile(
    r"resolve\s*:\s*\{[^}]*(?:http|file|external)\s*:\s*(?:false|\{)",
    re.S,
)


def _call_window(text: str, start: int, limit: int = 800) -> str:
    depth = 0
    for i in range(start, min(len(text), start + limit)):
        c = text[i]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth <= 0:
                return text[start:i + 1]
    return text[start:start + limit]


def scan_resolver_source(text: str, rel: str, suffix: str) -> list:
    if not _MCP_CONTEXT.search(text):
        return []
    findings = []
    hits: list[tuple[int, str]] = []
    if suffix == ".py":
        imports_jsonref = bool(re.search(r"(?:^|\n)\s*(?:from\s+jsonref\s+import|import\s+jsonref\b)", text))
        for m in _PY_JSONREF.finditer(text):
            if "jsonref" not in m.group(0) and not imports_jsonref:
                continue
            call = _call_window(text, m.end() - 1)
            if _LOCAL_ONLY_LOADER.search(call):
                continue
            hits.append((m.start(), "jsonref.replace_refs resolves remote and file references by default"))
        for m in _PY_REFRESOLVER.finditer(text):
            call = _call_window(text, m.end() - 1)
            if _LOCAL_ONLY_LOADER.search(call):
                continue
            hits.append((m.start(), "jsonschema RefResolver retrieves remote and file references by default"))
        if re.search(r"\breferencing\b", text):
            for m in _PY_REFERENCING.finditer(text):
                hits.append((m.start(), "referencing Registry uses a custom retrieve callback that may load remote or file resources"))
    else:
        if _JS_REFPARSER_IMPORT.search(text) or "$RefParser" in text:
            for m in _JS_REFPARSER.finditer(text):
                tail = text[m.start(): m.start() + 1200]
                if _JS_RESTRICTED.search(tail):
                    continue
                hits.append((m.start(), "json-schema-ref-parser resolves HTTP and file references unless resolve.http and resolve.file are disabled"))
    definition = (
        re.compile(r"(?<![\w.])(?:def|class)[ \t]+$")
        if suffix == ".py"
        else re.compile(r"(?<![\w.])(?:function\*?|class)[ \t]+$")
    )
    lines = text.splitlines()
    for pos, why in hits:
        # Preserve any actual resolver call on the same line as a definition.
        if definition.search(text[max(0, pos - 128):pos]):
            continue
        line = line_number_for_offset(text, pos)
        evidence = lines[line - 1].strip()[:200] if 0 < line <= len(lines) else ""
        findings.append(
            make_finding(
                "MCP046",
                rel,
                f"MCP client resolves tool schema references with a resolver that can retrieve remote or file resources: {why}.",
                line=line,
                evidence=evidence,
            )
        )
    return findings


def _skipped(path: Path, root: Path) -> bool:
    if path.is_symlink() or path.name.endswith((".d.ts", ".min.js")):
        return True
    if root.is_dir():
        rel = path.relative_to(root)
        if any(p.lower() in _SKIP_DIRS for p in rel.parts[:-1]):
            return True
    return bool(_TEST_NAME.search(path.name))


def append_mcp_schema_refs(result, target: str | Path) -> None:
    root = Path(target)
    if not root.exists():
        return
    paths = [root] if root.is_file() else list(iter_files(root))
    bundle_has_tools = False
    loaded: list[tuple[Path, str]] = []
    for path in paths:
        suf = path.suffix.lower()
        if suf not in ({".json"} | _CODE) or _skipped(path, root):
            continue
        text = safe_read_text(path)
        if not text:
            continue
        loaded.append((path, text))
        if suf == ".json" and ('"inputSchema"' in text or '"input_schema"' in text or '"tools"' in text):
            bundle_has_tools = True
    for path, text in loaded:
        suf = path.suffix.lower()
        rel = rel_target(path, root)
        if suf == ".json":
            if "$ref" not in text and "$dynamicRef" not in text and "$recursiveRef" not in text:
                continue
            try:
                data = json.loads(text)
            except ValueError:
                continue
            result.findings.extend(scan_schema_refs_json(data, rel, text))
        else:
            probe = text
            if bundle_has_tools and not _MCP_CONTEXT.search(text):
                if not re.search(r"jsonref|RefResolver|referencing|ref-parser|replace_refs", text):
                    continue
                probe = text + "\nmcp"
            result.findings.extend(scan_resolver_source(probe, rel, suf))
