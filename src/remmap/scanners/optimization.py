"""First-class RemMap AI Optimization Pillar scanner (OPT001-OPT019).

Deterministic, zero-dependency static analysis covering:
- MCP tool/config bloat (OPT001-OPT003)
- Agent instruction & context bloat (OPT004-OPT007, OPT016)
- Prompt caching gaps (OPT008)
- Runtime caps & unbounded agent loops (OPT009-OPT010, OPT012)
- Model routing & structured outputs (OPT011, OPT013)
- RAG & embedding efficiency (OPT014-OPT015)
- Deterministic workload offloading & 3-tier routing (OPT017-OPT019)
"""

from __future__ import annotations

import ast
import json
import re
from collections import Counter, defaultdict
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from remmap.models import Finding, ScanResult, Severity
from remmap.rules import make_finding
from remmap.scanners.output_caps import js_builder_has_cap, js_fake_client, python_fake_client
from remmap.scanners.common import SKIP_DIRS, deduplicate_findings, is_fixture_path
from remmap.scanners.optimization_precision import (
    PythonContext, agent_loop_specs, config_rag_relevant, instructions_coloaded,
    is_citation, nonproduction_context, rag_call_relevant, zero_savings,
)
from remmap.scanners.scan_cache import children, parse_python, scan_session, walk_python

MAX_FILE_BYTES = 2 * 1024 * 1024
_FENCE = chr(96) * 3

_SCANNABLE_SUFFIXES: frozenset[str] = frozenset({
    ".py", ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs",
    ".go", ".rs", ".java", ".kt", ".cs", ".json", ".jsonl", ".yaml", ".yml", ".md", ".mdc", ".txt",
})

_INSTRUCTION_FILENAMES: frozenset[str] = frozenset({
    "claude.md",
    "agents.md",
    ".cursorrules",
    "skill.md",
    "copilot-instructions.md",
})

_MCP_CONFIG_NAMES: frozenset[str] = frozenset({
    ".mcp.json",
    "mcp.json",
    "claude_desktop_config.json",
    "cline_mcp_settings.json",
})

_SCOPING_KEYS: frozenset[str] = frozenset({
    "toolfilter", "tool_filter", "allowedtools", "allowed_tools",
    "lazyload", "lazy_load", "defer_loading", "deferloading",
    "dynamic", "enabledtools", "enabled_tools", "include_tools",
    "includetools", "scoped", "scopes",
})

_LLM_CALL_SUFFIXES: tuple[tuple[str, ...], ...] = (
    ("messages", "create"),
    ("messages", "stream"),
    ("chat", "completions", "create"),
    ("responses", "create"),
    ("litellm", "completion"),
    ("litellm", "acompletion"),
)

_LLM_DIRECT_FUNCS: frozenset[str] = frozenset({
    "completion",
    "acompletion",
    "generate_content",
    "generate_content_async",
})

_MAX_TOKEN_KWARGS: frozenset[str] = frozenset({
    "max_tokens",
    "max_completion_tokens",
    "max_output_tokens",
    "max_new_tokens",
    "max_tokens_to_sample",
    "generation_config",
    "config",
})

_STRUCTURED_OUTPUT_KWARGS: frozenset[str] = frozenset({
    "response_format",
    "output_schema",
    "response_schema",
    "response_mime_type",
    "tools",
    "tool_choice",
    "functions",
    "function_call",
    "text_format",
})

_FRONTIER_MODEL_RE = re.compile(
    r"(?:claude-(?:opus-4|3-opus|3\.5-opus)|(?:^|[/\-_])opus(?:[/\-_0-9.]|$)|"
    r"\bo1(?:-preview|-pro|-202\d)?\b|\bo3(?:-pro|-202\d)?\b|\bgpt-5-pro\b)",
    re.IGNORECASE,
)

_LIGHTWEIGHT_FUNC_RE = re.compile(
    r"(?:^|_)(?:route|router|classify|classifier|triage|summarize|summary|"
    r"extract|extractor|tag|tagger|title|titler|commit_msg|commit_message)(?:$|_)",
    re.IGNORECASE,
)

_RERANK_SIGNAL_RE = re.compile(
    r"\b(?:rerank|reranker|cross_?encoder|coherererank|flashrank|contextualcompressionretriever|"
    r"bge[-_]reranker|rank_bm25)\b",
    re.IGNORECASE,
)

_TS_LLM_CALL_RE = re.compile(
    r"\b(?:messages\.create|chat\.completions\.create|responses\.create|generateContent)\s*\(\s*\{",
)

_TS_MAX_TOKENS_RE = re.compile(
    r"\b(?:max_tokens|maxTokens|max_completion_tokens|maxCompletionTokens|"
    r"max_output_tokens|maxOutputTokens|generationConfig)\b|\.\.\.",
)

_TS_DESC_RE = re.compile(
    r"""\bdescription\s*:\s*(?P<q>["'\x60])(?P<body>(?:\\.|(?!(?P=q)).)*)(?P=q)""",
    re.DOTALL,
)

_FRONTMATTER_RE = re.compile(r"\A---\s*\r?\n(.*?)\r?\n---\s*(?:\r?\n|\Z)", re.DOTALL)

# Deterministic offload patterns (OPT017, OPT018, OPT019)
_OPT017_RE = re.compile(
    r"(?:"
    r"\b(?:validate|check|verify)\s+(?:whether\s+)?(?:the\s+|this\s+|an?\s+)?(?:email(?:\s+address)?|url|uri|uuid|ipv[46]|ip\s+address|date|timestamp|iso[- ]?8601|json(?:\s+syntax)?|regex|regular\s+expression|phone\s+number)\b"
    r"|\bconvert\s+(?:the\s+|this\s+)?(?:csv|json|yaml|yml|xml|toml)\s+(?:to|into)\s+(?:csv|json|yaml|yml|xml|toml)\b"
    r"|\b(?:parse|transform)\s+(?:this\s+|the\s+)?(?:csv|xml|yaml|toml)\s+(?:to|into)\s+(?:json|csv|yaml|xml)\b"
    r"|\b(?:sort|dedupe|deduplicate|remove\s+duplicates?\s+from|filter)\s+(?:this\s+|the\s+)?(?:list|array|rows|items|records|json)\b"
    r")",
    re.IGNORECASE,
)

_OPT018_RE = re.compile(
    r"(?:"
    r"\b(?:calculate|compute|sum|average|total)\s+(?:the\s+|these\s+)?(?:sum|average|mean|median|total|subtotal|tax|discount|percentage|numbers|values|prices|costs)\b"
    r"|\bconvert\s+(?:the\s+|this\s+)?(?:temperature|celsius|fahrenheit|kilometers?|miles?|pounds?|kilograms?|units?|timezone|utc\s+to|est\s+to|pst\s+to|currency\s+at\s+(?:a\s+)?fixed\s+rate)\b"
    r"|\bif\s+(?:the\s+)?(?:input|text|message|query)\s+(?:contains|starts\s+with|equals|matches)\s+['\"]?[a-z0-9_-]+['\"]?\s*(?:,|then)?\s*(?:return|output|route\s+to|respond\s+with)\b"
    r")",
    re.IGNORECASE,
)

_OPT019_TEMPLATE_RE = re.compile(
    r"(?:"
    r"\b(?:format|render|convert)\s+(?:this\s+|the\s+)?(?:json|dict|object|data|rows|records)\s+(?:into|as)\s+(?:a\s+)?(?:markdown\s+table|html\s+table|csv\s+row|bullet\s+list|fixed\s+template)\b"
    r"|\bfill\s+in\s+(?:this\s+|the\s+)?(?:template|placeholders?)\s+with\s+(?:the\s+|these\s+)?(?:fields|values|variables)\b"
    r"|\b(?:capitalize|uppercase|lowercase|title[- ]case|trim\s+whitespace)\s+(?:and\s+format\s+)?(?:this\s+|the\s+)?(?:string|text|address|name|fields)\b"
    r")",
    re.IGNORECASE,
)

_DATA_FENCE_LANGS: frozenset[str] = frozenset({
    "json", "jsonc", "jsonl", "yaml", "yml", "csv", "tsv", "log", "logs", "txt", "text", "",
})


def _opt_metadata(
    category: str,
    tokens_saved: int,
    *,
    offload_tier: str = "tier3_optimize_frontier",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    saved = max(1, int(tokens_saved))
    per_10k = saved * 10_000
    if per_10k >= 1_000_000:
        per_10k_str = f"~{per_10k / 1_000_000:.1f}M tokens per 10k turns"
    elif per_10k >= 1_000:
        per_10k_str = f"~{per_10k // 1_000}k tokens per 10k turns"
    else:
        per_10k_str = f"~{per_10k:,} tokens per 10k turns"
    md: dict[str, Any] = {
        "pillar": "optimization",
        "optimization_category": category,
        "estimated_tokens_saved_per_turn": saved,
        "estimated_monthly_savings_note": f"~{saved:,} tokens/turn ({per_10k_str})",
        "offload_tier": offload_tier,
    }
    if extra:
        md.update(extra)
    return md


def is_instruction_file(path: Path) -> bool:
    """Return True if path is an always-loaded or skill agent instruction file."""
    name = path.name.lower()
    if name in _INSTRUCTION_FILENAMES:
        return True
    parts = [p.lower() for p in path.parts]
    if ".github" in parts and name == "copilot-instructions.md":
        return True
    return False


def is_cursor_mdc(path: Path) -> bool:
    parts = [p.lower() for p in path.parts]
    return path.suffix.lower() == ".mdc" and (
        (".cursor" in parts and "rules" in parts) or "rules" in parts
    )


def is_prompt_markdown(path: Path) -> bool:
    if is_instruction_file(path) or is_cursor_mdc(path):
        return True
    if path.suffix.lower() == ".md":
        parts = [p.lower() for p in path.parts]
        if any(p in ("prompts", "skills", "agents") for p in parts):
            return True
    return False


def is_mcp_config_path(path: Path) -> bool:
    if path.suffix.lower() != ".json":
        return False
    name = path.name.lower()
    if name in _MCP_CONFIG_NAMES:
        return True
    parts = [p.lower() for p in path.parts]
    if name == "mcp.json" and any(p in (".cursor", ".vscode", ".claude", ".windsurf") for p in parts):
        return True
    return "mcp" in name


def is_optimization_file(path: Path) -> bool:
    return path.suffix.lower() in _SCANNABLE_SUFFIXES or is_instruction_file(path)


def _iter_opt_files(root: Path) -> list[Path]:
    if root.is_file():
        return [root] if is_optimization_file(root) else []
    files: list[Path] = []
    is_project_with_src = (root / "src").is_dir() and (root / "tests").is_dir()
    for item in sorted(root.rglob("*")):
        if not item.is_file():
            continue
        rel_parts = item.relative_to(root).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        if is_fixture_path(item, root):
            continue
        if is_project_with_src and rel_parts and rel_parts[0] == "tests":
            continue
        if is_optimization_file(item):
            files.append(item)
    return files


def _line_of_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def _find_key_line(text: str, key: str) -> int:
    m = re.search(rf'"{re.escape(key)}"\s*:', text)
    return _line_of_offset(text, m.start()) if m else 1


def _call_chain(node: ast.expr) -> tuple[str, ...]:
    parts: list[str] = []
    cur: ast.expr = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    parts.reverse()
    return tuple(parts)


def _is_llm_api_call(call: ast.Call) -> tuple[bool, str]:
    chain = _call_chain(call.func)
    if not chain:
        return False, ""
    for suffix in _LLM_CALL_SUFFIXES:
        if len(chain) >= len(suffix) and chain[-len(suffix):] == suffix:
            return True, ".".join(suffix)
    if chain[-1] in _LLM_DIRECT_FUNCS:
        if chain[-1] in ("completion", "acompletion"):
            if len(chain) >= 2 and chain[-2] in ("litellm", "llm", "client"):
                return True, ".".join(chain[-2:])
            return False, ""
        return True, chain[-1]
    return False, ""


def _has_kwarg(call: ast.Call, names: frozenset[str] | set[str]) -> bool:
    for kw in call.keywords:
        if kw.arg is None:
            return True
        if kw.arg in names:
            return True
    return False


def _get_kwarg(call: ast.Call, name: str) -> ast.expr | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _const_str(node: ast.expr | None, str_vars: dict[str, str] | None = None) -> str | None:
    if node is None:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and str_vars and node.id in str_vars:
        return str_vars[node.id]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _const_str(node.left, str_vars)
        right = _const_str(node.right, str_vars)
        if left is not None and right is not None:
            return left + right
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for v in node.values:
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                parts.append(v.value)
            else:
                parts.append("{var}")
        return "".join(parts)
    return None


def _collect_strings_from_expr(node: ast.expr | None, str_vars: dict[str, str]) -> list[str]:
    out: list[str] = []
    if node is None:
        return out
    direct = _const_str(node, str_vars)
    if direct is not None:
        out.append(direct)
        return out
    for sub in walk_python(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            out.append(sub.value)
        elif isinstance(sub, ast.Name) and sub.id in str_vars:
            out.append(str_vars[sub.id])
    return out


def _expr_contains_key(node: ast.expr | None, key_name: str, dict_vars: dict[str, ast.expr]) -> bool:
    if node is None:
        return False
    seen: set[int] = set()
    stack: list[ast.AST] = [node]
    while stack:
        cur = stack.pop()
        if id(cur) in seen:
            continue
        seen.add(id(cur))
        if isinstance(cur, ast.Constant) and cur.value == key_name:
            return True
        if isinstance(cur, ast.keyword) and cur.arg == key_name:
            return True
        if isinstance(cur, ast.Name) and cur.id in dict_vars:
            stack.append(dict_vars[cur.id])
        stack.extend(ast.iter_child_nodes(cur))
    return False


def _has_scoping_config(obj: Any) -> bool:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in _SCOPING_KEYS and v not in (None, False, "", [], {}):
                return True
            if isinstance(v, dict) and _has_scoping_config(v):
                return True
    return False


def _opt003_context(rel: str) -> str:
    """Return the independent configuration context used by cross-file OPT003 checks."""
    from pathlib import PurePosixPath
    import re

    p = PurePosixPath(rel.replace("\\", "/"))
    parts = p.parts
    for i, part in enumerate(parts[:-1]):
        low = part.lower()
        if low in ("benchmarks", "benchmark"):
            # Benchmark data records schemas and configurations; it is not an active agent setup.
            return "recorded:" + p.as_posix()
        if low in (
            "example", "examples", "example_projects", "example-projects",
            "sample", "samples", "sample_projects", "sample-projects",
        ):
            end = i + 2 if i + 2 < len(parts) else i + 1
            return "example:" + "/".join(parts[:end]).lower()
    if re.search(r"[._-](?:example|sample|template)\.json$", p.name, re.I):
        return "template:" + p.as_posix()
    return ""


def _opt003_groups(
    locations: dict[str, list[tuple[str, int]]],
) -> list[tuple[str, list[tuple[str, int]]]]:
    result: list[tuple[str, list[tuple[str, int]]]] = []
    for name, locs in sorted(locations.items()):
        groups: dict[str, list[tuple[str, int]]] = {}
        for loc in locs:
            groups.setdefault(_opt003_context(loc[0]), []).append(loc)
        result.extend((name, group) for group in groups.values())
    return result


def _scan_json_file(
    fpath: Path,
    rel: str,
    text: str,
    mcp_server_locations: dict[str, list[tuple[str, int]]],
    mcp_tool_locations: dict[str, list[tuple[str, int]]],
) -> list[Finding]:
    findings: list[Finding] = []
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return findings

    if not isinstance(data, dict):
        return findings

    servers_obj = data.get("mcpServers") or data.get("mcp_servers")
    if servers_obj is None and is_mcp_config_path(fpath) and isinstance(data.get("servers"), dict):
        servers_obj = data.get("servers")

    if isinstance(servers_obj, dict):
        active_servers: list[str] = []
        for sname, scfg in servers_obj.items():
            if isinstance(scfg, dict) and (scfg.get("disabled") is True or scfg.get("enabled") is False):
                continue
            active_servers.append(str(sname))
            mcp_server_locations[str(sname)].append((rel, _find_key_line(text, str(sname))))

        if len(active_servers) > 8 and not _has_scoping_config(data):
            excess = len(active_servers) - 8
            findings.append(
                make_finding(
                    "OPT002",
                    target=rel,
                    line=_find_key_line(text, "mcpServers") if "mcpServers" in data else 1,
                    message=(
                        f"MCP config enables {len(active_servers)} always-on servers without tool filtering "
                        f"or lazy loading (threshold: 8)."
                    ),
                    evidence=f"{len(active_servers)} active MCP servers configured",
                    metadata=_opt_metadata(
                        "mcp-bloat",
                        excess * 350,
                        extra={"active_servers": len(active_servers), "threshold": 8},
                    ),
                )
            )

    tools = data.get("tools")
    if isinstance(tools, list) and tools and all(isinstance(t, dict) for t in tools[:5]):
        looks_like_mcp_tools = any(
            isinstance(t, dict) and ("inputSchema" in t or "parameters" in t or ("name" in t and "description" in t))
            for t in tools
        )
        if looks_like_mcp_tools:
            if len(tools) > 30 and not _has_scoping_config(data):
                excess = len(tools) - 30
                findings.append(
                    make_finding(
                        "OPT002",
                        target=rel,
                        line=_find_key_line(text, "tools"),
                        message=(
                            f"MCP tool manifest exposes {len(tools)} static tools simultaneously "
                            f"without scoping or lazy loading (threshold: 30)."
                        ),
                        evidence=f"{len(tools)} static tools in manifest",
                        metadata=_opt_metadata(
                            "mcp-bloat",
                            excess * 180,
                            extra={"tool_count": len(tools), "threshold": 30},
                        ),
                    )
                )

            local_tool_counts: Counter[str] = Counter()
            for t in tools:
                if not isinstance(t, dict):
                    continue
                tname = str(t.get("name", "") or "")
                desc = t.get("description")
                if tname:
                    local_tool_counts[tname] += 1
                    mcp_tool_locations[tname].append((rel, _find_key_line(text, tname)))
                if isinstance(desc, str) and len(desc) > 500:
                    saved = max(1, (len(desc) - 250) // 4)
                    findings.append(
                        make_finding(
                            "OPT001",
                            target=rel,
                            line=_find_key_line(text, tname) if tname else 1,
                            message=(
                                f"MCP tool '{tname or 'unnamed'}' description is {len(desc)} chars "
                                f"(exceeds 500-char budget; inflates every turn)."
                            ),
                            evidence=f"description length={len(desc)} chars",
                            metadata=_opt_metadata(
                                "mcp-bloat",
                                saved,
                                extra={"tool_name": tname, "description_chars": len(desc)},
                            ),
                        )
                    )
            for tname, cnt in local_tool_counts.items():
                if cnt > 1:
                    findings.append(
                        make_finding(
                            "OPT003",
                            target=rel,
                            line=_find_key_line(text, tname),
                            message=f"Duplicate MCP tool definition '{tname}' appears {cnt} times in {rel}.",
                            evidence=f"duplicate tool: {tname} ({cnt}x)",
                            metadata=_opt_metadata("mcp-bloat", 180 * (cnt - 1), extra={"duplicate_tool": tname}),
                        )
                    )

    has_rerank = bool(_RERANK_SIGNAL_RE.search(text)) or not config_rag_relevant(rel, text)
    if not has_rerank:
        for k_key in ("top_k", "topK"):
            val = data.get(k_key)
            if isinstance(val, int) and val > 20:
                findings.append(
                    make_finding(
                        "OPT014",
                        target=rel,
                        line=_find_key_line(text, k_key),
                        message=f"RAG config sets {k_key}={val} (>20) without a reranker, flooding context with low-relevance chunks.",
                        evidence=f"{k_key}={val}",
                        metadata=_opt_metadata("rag-efficiency", (val - 10) * 250, extra={k_key: val}),
                    )
                )
        cs = data.get("chunk_size") or data.get("chunkSize")
        if isinstance(cs, int) and cs > 2000:
            findings.append(
                make_finding(
                    "OPT014",
                    target=rel,
                    line=_find_key_line(text, "chunk_size" if "chunk_size" in data else "chunkSize"),
                    message=f"RAG config sets chunk_size={cs} (>2000) without reranking, inflating retrieved context.",
                    evidence=f"chunk_size={cs}",
                    metadata=_opt_metadata("rag-efficiency", max(100, (cs - 1000) // 4), extra={"chunk_size": cs}),
                )
            )

    prompt_texts: list[str] = []
    for pkey in ("system_prompt", "systemPrompt", "system", "prompt"):
        pv = data.get(pkey)
        if isinstance(pv, str) and len(pv) >= 15:
            prompt_texts.append(pv)
    msgs = data.get("messages")
    if isinstance(msgs, list):
        for m in msgs:
            if isinstance(m, dict) and m.get("role") in ("system", "user") and isinstance(m.get("content"), str):
                prompt_texts.append(m["content"])
    if prompt_texts:
        findings.extend(_check_prompt_offload_texts(rel, text, prompt_texts, default_line=1))

    return findings


def _scan_yaml_file(fpath: Path, rel: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    if "inputSchema" in text or "mcpServers" in text or "tools:" in text:
        for m in re.finditer(r'(?m)^[ \t]*description\s*:\s*["\']?([^"\'\n]{501,})["\']?\s*$', text):
            desc = m.group(1)
            findings.append(
                make_finding(
                    "OPT001",
                    target=rel,
                    line=_line_of_offset(text, m.start()),
                    message=f"MCP/tool YAML description is {len(desc)} chars (exceeds 500-char budget).",
                    evidence=f"description length={len(desc)} chars",
                    metadata=_opt_metadata("mcp-bloat", max(1, (len(desc) - 250) // 4)),
                )
            )

    if not _RERANK_SIGNAL_RE.search(text) and config_rag_relevant(rel, text):
        for m in re.finditer(r"(?m)^[ \t]*(top_k|topK)\s*:\s*(\d+)\b", text):
            val = int(m.group(2))
            if val > 20:
                findings.append(
                    make_finding(
                        "OPT014",
                        target=rel,
                        line=_line_of_offset(text, m.start()),
                        message=f"RAG YAML config sets {m.group(1)}={val} (>20) without reranking.",
                        evidence=f"{m.group(1)}: {val}",
                        metadata=_opt_metadata("rag-efficiency", (val - 10) * 250),
                    )
                )
        for m in re.finditer(r"(?m)^[ \t]*(chunk_size|chunkSize)\s*:\s*(\d+)\b", text):
            val = int(m.group(2))
            if val > 2000:
                findings.append(
                    make_finding(
                        "OPT014",
                        target=rel,
                        line=_line_of_offset(text, m.start()),
                        message=f"RAG YAML config sets {m.group(1)}={val} (>2000) without reranking.",
                        evidence=f"{m.group(1)}: {val}",
                        metadata=_opt_metadata("rag-efficiency", max(100, (val - 1000) // 4)),
                    )
                )

    if re.search(r"(?m)^[ \t]*(?:system_prompt|system|prompt|instructions)\s*:", text):
        findings.extend(_check_prompt_offload_texts(rel, text, [text], default_line=1))

    return findings


def _is_small_output_template(lines: list[str], fence_index: int, lang: str, block_lines: list[str], tokens: int) -> bool:
    """A compact required response format is more useful next to its output instructions."""
    if tokens > 800 or lang not in ("json", "jsonc", "yaml", "yml"):
        return False
    body = "\n".join(block_lines).strip()
    if lang in ("json", "jsonc"):
        if not body.startswith("{") or not body.endswith("}"):
            return False
    elif not body or not re.search(r"(?m)^\s*[\w$\"'-]+\s*:", body):
        return False

    # Look only at the introduction immediately preceding this block.
    seen = 0
    for j in range(fence_index - 1, max(-1, fence_index - 6), -1):
        line = lines[j].strip()
        if not line:
            continue
        if line.startswith(_FENCE):
            return False
        label = re.sub(r"^#{1,6}\s*", "", line).strip("*_ :.").strip()
        if re.fullmatch(
            r"(?i)(?:expected |required |desired )?(?:output|response|result)"
            r"(?: (?:format|schema|example|template|structure))?"
            r"|(?:example|sample) (?:output|response)",
            label,
        ):
            return True
        if re.search(
            r"(?i)\b(?:return|respond|output|emit|produce)\b.{0,80}\b"
            r"(?:following|this)\b.{0,40}\b(?:format|schema|structure|json|yaml|template)\b",
            line,
        ):
            return True
        seen += 1
        if line.startswith("#") or seen >= 3:
            return False
    return False


def _scan_instruction_file(
    fpath: Path,
    rel: str,
    text: str,
    paragraph_index: dict[str, list[tuple[str, int, str]]],
) -> list[Finding]:
    findings: list[Finding] = []

    if is_instruction_file(fpath):
        est_tokens = len(text) // 4
        if est_tokens > 3500:
            excess = est_tokens - 3500
            on_demand = fpath.name.lower() == "skill.md"
            skill_meta: dict[str, Any] = {"load_mode": "always"}
            if on_demand:
                skill_meta = {
                    "load_mode": "on-demand",
                    "savings_kind": "conditional",
                    "estimated_tokens_saved_per_turn": 0,
                    "estimated_conditional_tokens_saved": excess,
                    "estimated_monthly_savings_note": f"~{excess:,} tokens only when this skill is activated",
                }
            if on_demand:
                opt4_message = (
                    f"On-demand skill '{fpath.name}' is ~{est_tokens:,} estimated tokens "
                    f"(exceeds 3,500-token budget by ~{excess:,} tokens when activated)."
                )
            else:
                opt4_message = (
                    f"Agent instruction file '{fpath.name}' is ~{est_tokens:,} estimated tokens "
                    f"(exceeds 3,500-token budget by ~{excess:,} tokens/turn)."
                )
            findings.append(
                make_finding(
                    "OPT004",
                    target=rel,
                    line=1,
                    message=opt4_message,
                    evidence=f"estimated_tokens={est_tokens} ({len(text):,} chars)",
                    metadata=_opt_metadata(
                        "context-bloat",
                        excess,
                        extra={"estimated_tokens": est_tokens, "excess_tokens": excess, "budget": 3500, **skill_meta},
                    ),
                    severity=Severity.LOW if on_demand else None,
                )
            )

        in_fence = False
        cur_para_lines: list[str] = []
        para_start = 1
        for idx, raw_line in enumerate(text.splitlines(), start=1):
            stripped = raw_line.strip()
            if stripped.startswith(_FENCE):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            if not stripped:
                if cur_para_lines:
                    joined = " ".join(cur_para_lines)
                    norm = re.sub(r"\s+", " ", joined).strip()
                    if len(norm) > 200 and not is_citation(norm):
                        paragraph_index[norm.lower()].append((rel, para_start, norm[:120]))
                    cur_para_lines = []
            else:
                if not cur_para_lines:
                    para_start = idx
                cur_para_lines.append(stripped)
        if cur_para_lines:
            joined = " ".join(cur_para_lines)
            norm = re.sub(r"\s+", " ", joined).strip()
            if len(norm) > 200 and not is_citation(norm):
                paragraph_index[norm.lower()].append((rel, para_start, norm[:120]))

    if is_cursor_mdc(fpath):
        fm_match = _FRONTMATTER_RE.match(text)
        if fm_match:
            fm = fm_match.group(1)
            aa_match = re.search(r"(?im)^[ \t]*alwaysApply\s*:\s*true\b", fm)
            if aa_match:
                globs_match = re.search(r"(?im)^[ \t]*globs\s*:\s*(.+)$", fm)
                has_globs = bool(
                    globs_match
                    and globs_match.group(1).strip() not in ("", "[]", "''", '""', "null", "~")
                )
                est_tokens = len(text) // 4
                if has_globs or est_tokens > 800:
                    aa_line = _line_of_offset(text, fm_match.start(1) + aa_match.start())
                    reason = (
                        "globs: is already defined so alwaysApply: true overrides file scoping"
                        if has_globs
                        else f"rule file is ~{est_tokens:,} tokens (>800) with no file scoping"
                    )
                    findings.append(
                        make_finding(
                            "OPT005",
                            target=rel,
                            line=aa_line,
                            message=f"Overbroad 'alwaysApply: true' in {rel}: {reason}.",
                            evidence="alwaysApply: true",
                            metadata=_opt_metadata(
                                "context-bloat",
                                max(100, est_tokens),
                                extra={"has_globs": has_globs, "estimated_tokens": est_tokens},
                            ),
                        )
                    )

    if is_prompt_markdown(fpath):
        lines = text.splitlines()
        i = 0
        while i < len(lines):
            stripped = lines[i].strip()
            if stripped.startswith(_FENCE):
                lang = stripped[3:].strip().lower().split()[0] if len(stripped) > 3 else ""
                start_line = i + 1
                block_lines: list[str] = []
                i += 1
                while i < len(lines) and not lines[i].strip().startswith(_FENCE):
                    block_lines.append(lines[i])
                    i += 1
                if len(block_lines) > 40 and lang in _DATA_FENCE_LANGS:
                    is_data_block = lang in ("json", "jsonc", "jsonl", "yaml", "yml", "csv", "tsv", "log", "logs")
                    if not is_data_block:
                        sample = block_lines[:20]
                        data_like = sum(
                            1
                            for ln in sample
                            if (
                                ln.strip().startswith(("{", "}", "[", "]", '"', "- "))
                                or ln.count(",") >= 2
                                or re.match(r"^\s*[\w.-]+\s*:", ln)
                                or re.match(r"^\d{4}-\d{2}-\d{2}", ln.strip())
                            )
                        )
                        is_data_block = data_like >= 12
                    if is_data_block:
                        block_chars = sum(len(ln) + 1 for ln in block_lines)
                        block_tokens = block_chars // 4
                        if block_tokens < 400 or _is_small_output_template(
                            lines, start_line - 1, lang, block_lines, block_tokens
                        ):
                            i += 1
                            continue
                        findings.append(
                            make_finding(
                                "OPT007",
                                target=rel,
                                line=start_line,
                                message=(
                                    f"Bloated inline data block ({len(block_lines)} lines, ~{block_chars // 4:,} tokens) "
                                    f"inside prompt/skill file {rel}; reference an external helper file instead."
                                ),
                                evidence=f"{_FENCE}{lang} ({len(block_lines)} lines)",
                                metadata=_opt_metadata(
                                    "context-bloat",
                                    max(100, block_chars // 4),
                                    extra={"block_lines": len(block_lines), "lang": lang or "data"},
                                ),
                            )
                        )
            i += 1

    return findings


def _check_prompt_offload_texts(
    rel: str,
    full_text: str,
    prompt_texts: Sequence[str],
    *,
    default_line: int = 1,
) -> list[Finding]:
    findings: list[Finding] = []
    emitted: set[str] = set()
    for ptxt in prompt_texts:
        if "OPT017" not in emitted:
            m17 = _OPT017_RE.search(ptxt)
            if m17:
                emitted.add("OPT017")
                findings.append(
                    make_finding(
                        "OPT017",
                        target=rel,
                        line=default_line,
                        message=(
                            f"LLM invoked for deterministic validation, parsing, or format conversion "
                            f"('{m17.group(0)}'); replace with pure deterministic code (100% accurate, $0)."
                        ),
                        evidence=m17.group(0)[:180],
                        metadata=_opt_metadata(
                            "deterministic-offload",
                            1200,
                            offload_tier="tier1_deterministic",
                            extra={"matched_task": m17.group(0)},
                        ),
                    )
                )
        if "OPT018" not in emitted:
            m18 = _OPT018_RE.search(ptxt)
            if m18:
                emitted.add("OPT018")
                findings.append(
                    make_finding(
                        "OPT018",
                        target=rel,
                        line=default_line,
                        message=(
                            f"LLM used for deterministic math, aggregation, or static lookup routing "
                            f"('{m18.group(0)}'); offload to deterministic code."
                        ),
                        evidence=m18.group(0)[:180],
                        metadata=_opt_metadata(
                            "deterministic-offload",
                            900,
                            offload_tier="tier1_deterministic",
                            extra={"matched_task": m18.group(0)},
                        ),
                    )
                )
        if "OPT019" not in emitted:
            m19 = _OPT019_TEMPLATE_RE.search(ptxt)
            if m19:
                emitted.add("OPT019")
                findings.append(
                    make_finding(
                        "OPT019",
                        target=rel,
                        line=default_line,
                        message=(
                            f"LLM invoked for static deterministic formatting/templating "
                            f"('{m19.group(0)}'); use a deterministic formatter/template or cache."
                        ),
                        evidence=m19.group(0)[:180],
                        metadata=_opt_metadata(
                            "deterministic-offload",
                            1000,
                            offload_tier="tier1_deterministic",
                            extra={"matched_task": m19.group(0)},
                        ),
                    )
                )
    return findings


def _labeled_generation_dataset(rel: str, text: str) -> bool:
    """Identify a labeled corpus of generated samples rather than an agent execution trace."""
    from pathlib import PurePosixPath

    parts = [p.lower() for p in PurePosixPath(rel).parts[:-1]]
    if not any(p in {"data", "dataset", "datasets", "corpus", "corpora"} for p in parts):
        return False
    allowed = {
        "id", "lang", "language", "label", "genre", "model", "licence", "license",
        "date", "title", "prompt", "text", "source", "domain", "category",
    }
    ids: set[str] = set()
    records = 0
    for raw in text.splitlines():
        if not raw.strip():
            continue
        try:
            obj = json.loads(raw)
        except (json.JSONDecodeError, ValueError):
            return False
        if not isinstance(obj, dict) or not set(obj).issubset(allowed):
            return False
        if not all(k in obj for k in ("id", "label", "model", "prompt", "text")):
            return False
        if not isinstance(obj["id"], str) or obj["id"] in ids:
            return False
        if obj["label"] not in ("ai", "human", "generated", "synthetic"):
            return False
        ids.add(obj["id"])
        records += 1
    return records >= 3


def _scan_jsonl_trace(rel: str, text: str) -> list[Finding]:
    """OPT019: Detect repeated identical normalized agent/LLM turns in JSONL traces."""
    findings: list[Finding] = []
    turn_counts: Counter[str] = Counter()
    first_line: dict[str, int] = {}
    sample_text: dict[str, str] = {}
    llm_record_count = 0

    for lineno, raw in enumerate(text.splitlines(), start=1):
        s = raw.strip()
        if not s or not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except (json.JSONDecodeError, ValueError):
            continue
        if not isinstance(obj, dict):
            continue
        if not any(k in obj for k in ("prompt", "messages", "input", "tool_calls", "model", "completion", "response")):
            continue
        llm_record_count += 1
        key_val = obj.get("prompt") or obj.get("input")
        if key_val is None and isinstance(obj.get("messages"), list):
            key_val = json.dumps(obj["messages"], sort_keys=True)
        if not isinstance(key_val, str):
            continue
        norm = re.sub(r"\s+", " ", key_val).strip()
        if len(norm) < 20:
            continue
        norm_key = norm.lower()
        turn_counts[norm_key] += 1
        if norm_key not in first_line:
            first_line[norm_key] = lineno
            sample_text[norm_key] = norm[:140]

    if llm_record_count < 3:
        return findings
    if turn_counts and max(turn_counts.values()) >= 3 and _labeled_generation_dataset(rel, text):
        return findings

    for norm_key, count in turn_counts.items():
        if count >= 3:
            findings.append(
                make_finding(
                    "OPT019",
                    target=rel,
                    line=first_line[norm_key],
                    message=(
                        f"Trace repeats an identical LLM/agent turn {count} times without caching "
                        f"or a deterministic pre-processor."
                    ),
                    evidence=f"{count}x identical turn: {sample_text[norm_key]}",
                    metadata=_opt_metadata(
                        "deterministic-offload",
                        (count - 1) * 400,
                        offload_tier="tier1_deterministic",
                        extra={"repeat_count": count},
                    ),
                )
            )
            break
    return findings


def _is_tool_decorator(dec: ast.expr) -> bool:
    target = dec.func if isinstance(dec, ast.Call) else dec
    chain = _call_chain(target)
    return bool(chain) and chain[-1] == "tool"


def _has_slice_or_truncation(node: ast.AST, func_body: list[ast.stmt]) -> bool:
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
        return True
    for sub in walk_python(node):
        if isinstance(sub, ast.Subscript) and isinstance(sub.slice, ast.Slice):
            return True
        if isinstance(sub, ast.Call):
            chain = _call_chain(sub.func)
            if chain and chain[-1] in ("truncate", "splitlines", "head", "tail", "islice"):
                return True
    if isinstance(node, ast.Name):
        vname = node.id
        for stmt in func_body:
            for sub in walk_python(stmt):
                if isinstance(sub, ast.Subscript) and isinstance(sub.slice, ast.Slice):
                    if isinstance(sub.value, ast.Name) and sub.value.id == vname:
                        return True
                if isinstance(sub, ast.Assign):
                    for t in sub.targets:
                        if isinstance(t, ast.Name) and t.id == vname:
                            if isinstance(sub.value, ast.Subscript) and isinstance(sub.value.slice, ast.Slice):
                                return True
                            if isinstance(sub.value, ast.Call):
                                chain = _call_chain(sub.value.func)
                                if chain and chain[-1] in ("truncate",):
                                    return True
    return False


def _is_unbounded_io_expr(node: ast.expr) -> str | None:
    if isinstance(node, ast.Attribute) and node.attr in ("stdout", "stderr"):
        if isinstance(node.value, ast.Call):
            chain = _call_chain(node.value.func)
            if chain[-2:] == ("subprocess", "run") or chain[-1] == "run":
                return "subprocess.run(...).stdout"
    if isinstance(node, ast.Call):
        chain = _call_chain(node.func)
        if chain[-2:] == ("subprocess", "check_output"):
            return "subprocess.check_output(...)"
        if chain and chain[-1] == "read_text":
            return "Path(...).read_text()"
        if chain and chain[-1] == "read" and not node.args:
            return "file.read()"
    return None


def _scan_python_file(rel: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        tree = parse_python(text)
    except SyntaxError:
        return findings

    imported_modules: set[str] = set()
    for node in walk_python(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_modules.add(alias.name.split(".")[0].lower())
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_modules.add(node.module.split(".")[0].lower())

    str_vars: dict[str, str] = {}
    list_lens: dict[str, int] = {}
    expr_vars: dict[str, ast.expr] = {}
    for node in walk_python(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            vname = node.targets[0].id
            expr_vars[vname] = node.value
            s = _const_str(node.value, str_vars)
            if s is not None:
                str_vars[vname] = s
            elif isinstance(node.value, (ast.List, ast.Tuple)):
                list_lens[vname] = len(node.value.elts)

    has_rerank = bool(_RERANK_SIGNAL_RE.search(text))
    precision_ctx: PythonContext | None = None
    file_context = nonproduction_context(rel)
    fake_client_cache: dict[str, Any] = {}

    def context() -> PythonContext:
        nonlocal precision_ctx
        if precision_ctx is None:
            precision_ctx = PythonContext(tree)
        return precision_ctx

    for node in walk_python(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            is_tool = any(_is_tool_decorator(d) for d in node.decorator_list)
            if is_tool:
                for d in node.decorator_list:
                    if isinstance(d, ast.Call):
                        desc_val = _const_str(_get_kwarg(d, "description"), str_vars)
                        if desc_val and len(desc_val) > 500:
                            findings.append(
                                make_finding(
                                    "OPT001",
                                    target=rel,
                                    line=d.lineno,
                                    message=(
                                        f"MCP tool '{node.name}' description is {len(desc_val)} chars "
                                        f"(exceeds 500-char budget)."
                                    ),
                                    evidence=f"@tool description length={len(desc_val)} chars",
                                    metadata=_opt_metadata("mcp-bloat", max(1, (len(desc_val) - 250) // 4)),
                                )
                            )
                doc = ast.get_docstring(node) or ""
                if len(doc) > 500:
                    findings.append(
                        make_finding(
                            "OPT001",
                            target=rel,
                            line=node.lineno,
                            message=(
                                f"MCP tool '{node.name}' docstring description is {len(doc)} chars "
                                f"(exceeds 500-char budget)."
                            ),
                            evidence=f"docstring length={len(doc)} chars",
                            metadata=_opt_metadata("mcp-bloat", max(1, (len(doc) - 250) // 4)),
                        )
                    )

                unbounded_vars: dict[str, str] = {}
                for stmt in node.body:
                    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                        io_kind = _is_unbounded_io_expr(stmt.value)
                        if io_kind:
                            unbounded_vars[stmt.targets[0].id] = io_kind
                    for sub in walk_python(stmt):
                        if isinstance(sub, ast.Return) and sub.value is not None:
                            if _has_slice_or_truncation(sub.value, node.body):
                                continue
                            io_kind = _is_unbounded_io_expr(sub.value)
                            if io_kind is None and isinstance(sub.value, ast.Name) and sub.value.id in unbounded_vars:
                                io_kind = unbounded_vars[sub.value.id]
                            if io_kind:
                                findings.append(
                                    make_finding(
                                        "OPT016",
                                        target=rel,
                                        line=sub.lineno,
                                        message=(
                                            f"Tool handler '{node.name}' returns unbounded {io_kind} "
                                            f"directly into agent context without truncation/slicing."
                                        ),
                                        evidence=f"return {io_kind}",
                                        metadata=_opt_metadata("context-bloat", 2500, extra={"tool_name": node.name}),
                                    )
                                )
        elif isinstance(node, ast.Call):
            chain = _call_chain(node.func)
            if chain and chain[-1] == "Tool":
                desc_val = _const_str(_get_kwarg(node, "description"), str_vars)
                if desc_val and len(desc_val) > 500:
                    findings.append(
                        make_finding(
                            "OPT001",
                            target=rel,
                            line=node.lineno,
                            message=f"Tool(...) description is {len(desc_val)} chars (exceeds 500-char budget).",
                            evidence=f"Tool description length={len(desc_val)} chars",
                            metadata=_opt_metadata("mcp-bloat", max(1, (len(desc_val) - 250) // 4)),
                        )
                    )

    for node in walk_python(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _call_chain(node.func)
        is_llm, llm_name = _is_llm_api_call(node)

        if is_llm:
            sys_arg = _get_kwarg(node, "system")
            tools_arg = _get_kwarg(node, "tools")
            sys_str = _const_str(sys_arg, str_vars) if sys_arg is not None else None
            if sys_str is None:
                msgs_arg = _get_kwarg(node, "messages")
                if isinstance(msgs_arg, ast.List):
                    for elt in msgs_arg.elts:
                        if isinstance(elt, ast.Dict):
                            kv = {
                                _const_str(k, str_vars): v
                                for k, v in zip(elt.keys, elt.values)
                                if k is not None
                            }
                            if _const_str(kv.get("role"), str_vars) == "system":
                                c_str = _const_str(kv.get("content"), str_vars)
                                if c_str and len(c_str) > 2000:
                                    sys_str = c_str
                                    break

            large_sys = sys_str is not None and len(sys_str) > 2000
            multi_tools = False
            tool_count = 0
            if isinstance(tools_arg, (ast.List, ast.Tuple)) and len(tools_arg.elts) >= 3:
                multi_tools = True
                tool_count = len(tools_arg.elts)
            elif isinstance(tools_arg, ast.Name) and list_lens.get(tools_arg.id, 0) >= 3:
                multi_tools = True
                tool_count = list_lens[tools_arg.id]

            if (large_sys or multi_tools) and not _expr_contains_key(node, "cache_control", expr_vars):
                prompt_chars = len(sys_str) if sys_str else tool_count * 400
                saved = max(300, int((prompt_chars // 4) * 0.8))
                reason = (
                    f"static system prompt ({len(sys_str):,} chars)"
                    if large_sys and sys_str
                    else f"multi-tool array ({tool_count} tools)"
                )
                findings.append(
                    make_finding(
                        "OPT008",
                        target=rel,
                        line=node.lineno,
                        message=(
                            f"LLM call '{llm_name}' passes a large {reason} without 'cache_control' "
                            f"prompt caching."
                        ),
                        evidence=f"{llm_name}(...) missing cache_control",
                        metadata=_opt_metadata("prompt-caching", saved),
                    )
                )

            if not _has_kwarg(node, _MAX_TOKEN_KWARGS):
                findings.append(
                    make_finding(
                        "OPT009",
                        target=rel,
                        line=node.lineno,
                        message=(
                            f"LLM API call '{llm_name}' omits max_tokens / max_completion_tokens / "
                            f"max_output_tokens cap, risking unbounded output token burn."
                        ),
                        evidence=f"{llm_name}(...) without max_tokens",
                        metadata=_opt_metadata("runtime-caps", 1024, extra={"call": llm_name}),
                    )
                )

                if file_context == "test" and python_fake_client(tree, node, fake_client_cache):
                    findings[-1].message = (
                        f"Mocked LLM API call '{llm_name}' in a test omits an output-token cap."
                    )
                    findings[-1].metadata["context"] = "test"
                    findings[-1].metadata["mock_client"] = True
                    zero_savings(findings[-1], "informational", "Mocked test client; no inference token savings.", Severity.INFO)

            prompt_strs: list[str] = []
            for pkw in ("system", "messages", "prompt", "contents", "input"):
                arg = _get_kwarg(node, pkw)
                if arg is not None:
                    prompt_strs.extend(_collect_strings_from_expr(arg, str_vars))
            for pos in node.args:
                prompt_strs.extend(_collect_strings_from_expr(pos, str_vars))
            if prompt_strs:
                findings.extend(
                    _check_prompt_offload_texts(rel, text, prompt_strs, default_line=node.lineno)
                )

        candidate_name = node.func.attr if isinstance(node.func, ast.Attribute) else node.func.id if isinstance(node.func, ast.Name) else ""
        if (
            candidate_name in (
                "Agent", "AgentExecutor", "run", "run_sync", "run_streamed",
                "initiate_chat", "a_initiate_chat", "invoke", "ainvoke", "stream", "astream",
            )
            or (isinstance(node.func, ast.Name) and (" as " + candidate_name) in text and candidate_name)
        ):
            for loop in agent_loop_specs(context(), node):
                default = loop["default"]
                display = loop["display"]
                cap = loop["cap"]
                extra: dict[str, Any] = {
                    "framework": loop["framework"],
                    "runtime_cap": cap,
                    "framework_default_limit": default,
                    "savings_kind": "runtime-cap",
                }
                if default is not None:
                    message = (
                        f"{loop['framework']} '{display}' uses the framework default for '{cap}'. "
                        f"Set an explicit runtime cap if the workload requires a different limit."
                    )
                    sev = Severity.INFO
                else:
                    message = f"{loop['framework']} '{display}' omits '{cap}', allowing an unbounded agent conversation."
                    sev = Severity.MEDIUM
                if loop["unresolved"]:
                    extra["confidence"] = "low"
                loop_finding = make_finding(
                    "OPT010",
                    target=rel,
                    line=node.lineno,
                    message=message,
                    evidence=f"{display} without {cap}",
                    metadata=_opt_metadata("runtime-caps", 1, extra=extra),
                    severity=sev,
                )
                zero_savings(loop_finding, "runtime-cap", "Runtime safety cap; no fixed per-turn token savings estimated.")
                findings.append(loop_finding)

        if not has_rerank:
            top_k_arg = _get_kwarg(node, "top_k")
            if isinstance(top_k_arg, ast.Constant) and isinstance(top_k_arg.value, int) and top_k_arg.value > 20 and file_context != "test" and rag_call_relevant(context(), node, "top_k"):
                findings.append(
                    make_finding(
                        "OPT014",
                        target=rel,
                        line=node.lineno,
                        message=f"RAG retrieval sets top_k={top_k_arg.value} (>20) without reranking.",
                        evidence=f"top_k={top_k_arg.value}",
                        metadata=_opt_metadata("rag-efficiency", (top_k_arg.value - 10) * 250),
                    )
                )
            sk_arg = _get_kwarg(node, "search_kwargs")
            if isinstance(sk_arg, ast.Dict):
                for k_node, v_node in zip(sk_arg.keys, sk_arg.values):
                    if (
                        isinstance(k_node, ast.Constant)
                        and k_node.value == "k"
                        and isinstance(v_node, ast.Constant)
                        and isinstance(v_node.value, int)
                        and v_node.value > 20
                        and file_context != "test"
                        and rag_call_relevant(context(), node, "search_kwargs")
                    ):
                        findings.append(
                            make_finding(
                                "OPT014",
                                target=rel,
                                line=node.lineno,
                                message=f"RAG retriever sets search_kwargs={{'k': {v_node.value}}} (>20) without reranking.",
                                evidence=f"search_kwargs={{'k': {v_node.value}}}",
                                metadata=_opt_metadata("rag-efficiency", (v_node.value - 10) * 250),
                            )
                        )
            cs_arg = _get_kwarg(node, "chunk_size")
            if isinstance(cs_arg, ast.Constant) and isinstance(cs_arg.value, int) and cs_arg.value > 2000 and file_context != "test" and rag_call_relevant(context(), node, "chunk"):
                findings.append(
                    make_finding(
                        "OPT014",
                        target=rel,
                        line=node.lineno,
                        message=f"RAG splitter sets chunk_size={cs_arg.value} (>2000) without reranking.",
                        evidence=f"chunk_size={cs_arg.value}",
                        metadata=_opt_metadata("rag-efficiency", max(100, (cs_arg.value - 1000) // 4)),
                    )
                )

    for node in walk_python(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not _LIGHTWEIGHT_FUNC_RE.search(node.name):
                continue
            for sub in walk_python(node):
                if isinstance(sub, ast.Call):
                    m_arg = _get_kwarg(sub, "model")
                    m_str = _const_str(m_arg, str_vars)
                    if m_str and _FRONTIER_MODEL_RE.search(m_str):
                        findings.append(
                            make_finding(
                                "OPT011",
                                target=rel,
                                line=sub.lineno,
                                message=(
                                    f"Lightweight utility function '{node.name}' hardcodes frontier/reasoning "
                                    f"model '{m_str}'; downgrade to a fast small/local model."
                                ),
                                evidence=f"def {node.name}: model={m_str!r}",
                                metadata=_opt_metadata(
                                    "model-routing",
                                    1500,
                                    offload_tier="tier2_small_model",
                                    extra={"function": node.name, "model": m_str},
                                ),
                            )
                        )
                        break

    text_lines = text.splitlines()

    def _slice_src(n: ast.AST) -> str:
        start = max(0, (getattr(n, "lineno", 1) or 1) - 1)
        end = getattr(n, "end_lineno", None) or (start + 1)
        return "\n".join(text_lines[start:end])

    scope_cache: dict[ast.AST, tuple[ast.AST, ...]] = {}

    def _iter_scope_nodes(root_n: ast.AST):
        cached_nodes = scope_cache.get(root_n)
        if cached_nodes is not None:
            return iter(cached_nodes)
        collected: list[ast.AST] = []
        stack = children(root_n)
        while stack:
            cur = stack.pop()
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            collected.append(cur)
            stack.extend(children(cur))
        cached_nodes = tuple(collected)
        scope_cache[root_n] = cached_nodes
        return iter(cached_nodes)

    def _check_loops_in_scope(scope_node: ast.AST, scope_has_batch: bool, scope_has_cache: bool) -> None:
        if scope_has_batch and scope_has_cache:
            return
        for node in _iter_scope_nodes(scope_node):
            if not isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
                continue
            for stmt in node.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                for sub in _iter_scope_nodes(stmt):
                    if not isinstance(sub, ast.Call):
                        continue
                    is_llm, llm_name = _is_llm_api_call(sub)
                    if is_llm and not scope_has_batch:
                        findings.append(
                            make_finding(
                                "OPT012",
                                target=rel,
                                line=sub.lineno,
                                message=(
                                    f"Sequential LLM API call '{llm_name}' inside a loop without "
                                    f"async/parallel batching (asyncio.gather, ThreadPoolExecutor, or batch API)."
                                ),
                                evidence=f"loop -> {llm_name}(...)",
                                metadata=_opt_metadata("runtime-caps", 600),
                            )
                        )
                        break
                    chain = _call_chain(sub.func)
                    is_embed = (
                        (len(chain) >= 2 and chain[-2:] == ("embeddings", "create"))
                        or (bool(chain) and chain[-1] in ("embed_documents", "embed_query", "aembed_documents", "aembed_query"))
                    )
                    if is_embed and not scope_has_cache:
                        findings.append(
                            make_finding(
                                "OPT015",
                                target=rel,
                                line=sub.lineno,
                                message=(
                                    f"Uncached embedding call '{'.'.join(chain)}' inside a loop without "
                                    f"batching or content-hash caching."
                                ),
                                evidence=f"loop -> {'.'.join(chain)}(...)",
                                metadata=_opt_metadata("rag-efficiency", 500),
                            )
                        )
                        break

    # OPT020: Multi-agent orchestration / delegation loops without turn or budget caps
    for node in walk_python(tree):
        if isinstance(node, ast.Call):
            chain = _call_chain(node.func)
            last = chain[-1] if chain else ""
            if last == "Crew":
                if not _has_kwarg(node, {"max_rpm", "max_iter", "max_iterations", "max_execution_time", "token_budget", "max_budget_usd"}):
                    findings.append(
                        make_finding(
                            "OPT020",
                            target=rel,
                            line=node.lineno,
                            message="Multi-agent Crew(...) orchestrator omits max_rpm / max_iter / max_execution_time / token_budget cap.",
                            evidence="Crew(...) without multi-agent turn or budget cap",
                            metadata=_opt_metadata("multi-agent-governance", 3500, extra={"framework": "crewai"}),
                        )
                    )
            elif last in ("GroupChat", "GroupChatManager"):
                if not _has_kwarg(node, {"max_round", "max_turns", "max_consecutive_auto_reply", "token_budget"}):
                    findings.append(
                        make_finding(
                            "OPT020",
                            target=rel,
                            line=node.lineno,
                            message=f"Multi-agent {last}(...) omits 'max_round' / 'max_turns' cap, risking runaway cross-agent loops.",
                            evidence=f"{last}(...) without max_round",
                            metadata=_opt_metadata("multi-agent-governance", 3500, extra={"framework": "autogen"}),
                        )
                    )
            elif last == "Agent":
                deleg = _get_kwarg(node, "allow_delegation")
                if isinstance(deleg, ast.Constant) and deleg.value is True:
                    if not _has_kwarg(node, {"max_iter", "max_iterations", "max_turns", "max_rpm", "token_budget"}):
                        findings.append(
                            make_finding(
                                "OPT020",
                                target=rel,
                                line=node.lineno,
                                message="Delegating Agent(..., allow_delegation=True) omits max_iter / max_turns / token_budget cap.",
                                evidence="Agent(allow_delegation=True) without loop/budget cap",
                                metadata=_opt_metadata("multi-agent-governance", 3000, extra={"framework": "crewai"}),
                            )
                        )
            elif len(chain) >= 2 and "swarm" in chain[-2].lower() and last == "run":
                if not _has_kwarg(node, {"max_turns", "token_budget"}):
                    findings.append(
                        make_finding(
                            "OPT020",
                            target=rel,
                            line=node.lineno,
                            message=f"Multi-agent {'.'.join(chain)}(...) omits 'max_turns' cap, risking unbounded handoff loops.",
                            evidence=f"{'.'.join(chain)}(...) without max_turns",
                            metadata=_opt_metadata("multi-agent-governance", 3000, extra={"framework": "swarm"}),
                        )
                    )

    file_has_loops = any(isinstance(n, (ast.For, ast.AsyncFor, ast.While)) for n in walk_python(tree))
    for node in walk_python(tree) if file_has_loops else ():
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            seg = _slice_src(node)
            has_batch = bool(re.search(r"\b(?:asyncio\.gather|TaskGroup|ThreadPoolExecutor|ProcessPoolExecutor|abatch|batch)\b", seg))
            has_cache = bool(re.search(r"\b(?:lru_cache|cache|sha256|md5|blake2b|hashlib|CacheBackedEmbeddings)\b", seg))
            _check_loops_in_scope(node, has_batch, has_cache)

    top_loops = [s for s in tree.body if isinstance(s, (ast.For, ast.AsyncFor, ast.While))]
    if top_loops:
        mod_has_batch = bool(re.search(r"\b(?:asyncio\.gather|TaskGroup|ThreadPoolExecutor|ProcessPoolExecutor|abatch|batch)\b", text))
        mod_has_cache = bool(re.search(r"\b(?:lru_cache|cache|sha256|md5|blake2b|hashlib|CacheBackedEmbeddings)\b", text))
        for lp in top_loops:
            _check_loops_in_scope(ast.Module(body=[lp], type_ignores=[]), mod_has_batch, mod_has_cache)

    def _check_block_for_opt013(stmts: list[ast.stmt]) -> None:
        unstructured_vars: dict[str, int] = {}
        derived_vars: dict[str, int] = {}
        for stmt in stmts:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                val = stmt.value
                if isinstance(val, ast.Await):
                    val = val.value
                if isinstance(val, ast.Call):
                    is_llm, _ = _is_llm_api_call(val)
                    if is_llm and not _has_kwarg(val, _STRUCTURED_OUTPUT_KWARGS):
                        unstructured_vars[stmt.targets[0].id] = val.lineno
                        continue
                for sub in walk_python(stmt.value):
                    if isinstance(sub, ast.Name) and (sub.id in unstructured_vars or sub.id in derived_vars):
                        derived_vars[stmt.targets[0].id] = unstructured_vars.get(sub.id, derived_vars.get(sub.id, stmt.lineno))
                        break

            if unstructured_vars or derived_vars:
                tracked = set(unstructured_vars) | set(derived_vars)
                for sub in walk_python(stmt):
                    if isinstance(sub, ast.Call):
                        chain = _call_chain(sub.func)
                        is_scrape = chain[-2:] == ("json", "loads") or (
                            len(chain) >= 2 and chain[-2] == "re" and chain[-1] in ("search", "findall", "match")
                        )
                        if is_scrape:
                            refs = {n.id for n in walk_python(sub) if isinstance(n, ast.Name)}
                            hit = refs & tracked
                            if hit:
                                v = next(iter(hit))
                                findings.append(
                                    make_finding(
                                        "OPT013",
                                        target=rel,
                                        line=sub.lineno,
                                        message=(
                                            f"Raw prose JSON scraping ('{'.'.join(chain)}') on LLM response '{v}' "
                                            f"without structured output (response_format / with_structured_output / tools)."
                                        ),
                                        evidence=f"{'.'.join(chain)}({v})",
                                        metadata=_opt_metadata("model-routing", 250),
                                    )
                                )
                                unstructured_vars.pop(v, None)
                                derived_vars.pop(v, None)
                                break

    _check_block_for_opt013(tree.body)
    for node in walk_python(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _check_block_for_opt013(node.body)

    return findings


def _strip_js_comments(text: str) -> str:
    out = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.DOTALL)
    out = re.sub(r"(?m)//[^\n]*", "", out)
    return out


def _extract_balanced_braces(text: str, open_idx: int) -> str:
    depth = 0
    in_str: str | None = None
    esc = False
    for idx in range(open_idx, min(len(text), open_idx + 8000)):
        ch = text[idx]
        if esc:
            esc = False
            continue
        if in_str:
            if ch == "\\":
                esc = True
            elif ch == in_str:
                in_str = None
            continue
        if ch in ('"', "'", chr(96)):
            in_str = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_idx:idx + 1]
    return text[open_idx:open_idx + 2000]


def _scan_ts_js_file(rel: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    cleaned = _strip_js_comments(text)
    js_fake_cache: dict[str, Any] = {}

    if any(tok in cleaned for tok in ("@modelcontextprotocol", "McpServer", "server.tool", "mcp.tool", "inputSchema")):
        for m in _TS_DESC_RE.finditer(cleaned):
            body = m.group("body")
            if len(body) > 500:
                findings.append(
                    make_finding(
                        "OPT001",
                        target=rel,
                        line=_line_of_offset(cleaned, m.start()),
                        message=f"MCP tool description in {rel} is {len(body)} chars (exceeds 500-char budget).",
                        evidence=f"description length={len(body)} chars",
                        metadata=_opt_metadata("mcp-bloat", max(1, (len(body) - 250) // 4)),
                    )
                )

    for m in _TS_LLM_CALL_RE.finditer(cleaned):
        brace_idx = cleaned.find("{", m.start())
        if brace_idx == -1:
            continue
        block = _extract_balanced_braces(cleaned, brace_idx)
        lineno = _line_of_offset(cleaned, m.start())
        if not _TS_MAX_TOKENS_RE.search(block) and not (
            ("config" in block or "Config" in block) and js_builder_has_cap(cleaned, block)
        ):
            findings.append(
                make_finding(
                    "OPT009",
                    target=rel,
                    line=lineno,
                    message="TS/JS LLM API call omits max_tokens / max_completion_tokens / max_output_tokens cap.",
                    evidence=m.group(0).strip(),
                    metadata=_opt_metadata("runtime-caps", 1024),
                )
            )
            if nonproduction_context(rel) == "test" and js_fake_client(cleaned, m.start(), js_fake_cache):
                findings[-1].message = "Mocked TS/JS LLM API call in a test omits an output-token cap."
                findings[-1].metadata["context"] = "test"
                findings[-1].metadata["mock_client"] = True
                zero_savings(findings[-1], "informational", "Mocked test client; no inference token savings.", Severity.INFO)
        sys_m = re.search(r"""\bsystem\s*:\s*(?P<q>["'\x60])(?P<body>(?:\\.|(?!(?P=q)).){2001,})(?P=q)""", block, re.DOTALL)
        if sys_m and "cache_control" not in block:
            saved = max(300, int((len(sys_m.group("body")) // 4) * 0.8))
            findings.append(
                make_finding(
                    "OPT008",
                    target=rel,
                    line=lineno,
                    message="TS/JS LLM API call passes a large static system prompt (>2,000 chars) without 'cache_control'.",
                    evidence="messages.create(...) missing cache_control",
                    metadata=_opt_metadata("prompt-caching", saved),
                )
            )

    for fm in re.finditer(r"\b(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)\s*\{", cleaned):
        fname = fm.group(1)
        if not _is_lightweight_func_name(fname):
            continue
        body = _extract_balanced_braces(cleaned, cleaned.find("{", fm.start()))
        mm = re.search(r"""\bmodel\s*:\s*["']([^"']+)["']""", body)
        if mm and _FRONTIER_MODEL_RE.search(mm.group(1)):
            findings.append(
                make_finding(
                    "OPT011",
                    target=rel,
                    line=_line_of_offset(cleaned, fm.start()),
                    message=(
                        f"Lightweight utility function '{fname}' hardcodes frontier/reasoning model "
                        f"'{mm.group(1)}'; downgrade to a fast small/local model."
                    ),
                    evidence=f"function {fname}: model='{mm.group(1)}'",
                    metadata=_opt_metadata(
                        "model-routing",
                        1500,
                        offload_tier="tier2_small_model",
                        extra={"function": fname, "model": mm.group(1)},
                    ),
                )
            )


    if _TS_LLM_CALL_RE.search(cleaned):
        for wm in re.finditer(r"\bwhile\s*\(\s*true\s*\)\s*\{", cleaned):
            body = _extract_balanced_braces(cleaned, cleaned.find("{", wm.start()))
            if _TS_LLM_CALL_RE.search(body) and not _POLYGLOT_LOOP_BOUND_RE.search(body):
                findings.append(
                    make_finding(
                        "OPT010",
                        target=rel,
                        line=_line_of_offset(cleaned, wm.start()),
                        message="Unbounded TS/JS 'while (true)' loop invokes an LLM API without an explicit max-iteration cap.",
                        evidence="while (true) { ... LLM call ... }",
                        metadata=_opt_metadata("agent-loops", 4000),
                    )
                )
        for rm in re.finditer(r"\bfor\s*\([^)]+\)\s*\{", cleaned):
            body = _extract_balanced_braces(cleaned, cleaned.find("{", rm.start()))
            if _TS_LLM_CALL_RE.search(body) and "await " in body and "Promise.all" not in body:
                findings.append(
                    make_finding(
                        "OPT012",
                        target=rel,
                        line=_line_of_offset(cleaned, rm.start()),
                        message="Sequential 'await' LLM call inside TS/JS loop; batch concurrently with Promise.all.",
                        evidence="for (...) { await LLM }",
                        metadata=_opt_metadata("concurrency", 600),
                    )
                )
        prompts = _extract_polyglot_prompts(cleaned)
        if prompts:
            findings.extend(_check_prompt_offload_texts(rel, cleaned, prompts, default_line=1))


    # OPT020: Multi-agent orchestration in TS/JS without turn/round/budget cap
    for ma_m in re.finditer(r"\bnew\s+(?:Crew|GroupChat|GroupChatManager|Swarm|MultiAgentOrchestrator)\s*\(", cleaned):
        paren_idx = cleaned.find("(", ma_m.start())
        call_args = cleaned[paren_idx : paren_idx + 400]
        if not re.search(r"\b(?:maxTurns|max_turns|maxIterations|max_iterations|maxIter|max_iter|maxRounds|max_round|recursionLimit|recursion_limit|tokenBudget|token_budget|maxBudget)\b", call_args):
            findings.append(
                make_finding(
                    "OPT020",
                    target=rel,
                    line=_line_of_offset(cleaned, ma_m.start()),
                    message=f"Multi-agent orchestrator '{ma_m.group(0).strip()}' omits maxTurns / maxIterations / tokenBudget cap.",
                    evidence=ma_m.group(0).strip(),
                    metadata=_opt_metadata("multi-agent-governance", 3000, extra={"language": "ts/js"}),
                )
            )

    return findings

_POLYGLOT_LOOP_BOUND_RE = re.compile(
    r"\b(?:max_?iter\w*|max_?steps?|max_?turns?|max_?loops?|max_?retries|budget)\b"
    r"|\b(?:step|steps|iter|iters|turn|turns|count|attempts?)\s*(?:>=?|<=?|==)\s*\d+",
    re.I,
)

_QUOTED_PROMPT_STR_RE = re.compile(
    r'"([^"\n]{20,1200})"|`([^`]{20,1200})`',
    re.DOTALL,
)


def _is_lightweight_func_name(name: str) -> bool:
    snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower()
    return bool(_LIGHTWEIGHT_FUNC_RE.search(snake))


def _extract_polyglot_prompts(cleaned: str) -> list[str]:
    prompts: list[str] = []
    for m in _QUOTED_PROMPT_STR_RE.finditer(cleaned):
        val = m.group(1) if m.group(1) is not None else m.group(2)
        if val:
            prompts.append(val)
    return prompts


def _scan_go_file(rel: str, text: str) -> list[Finding]:
    """Polyglot AI optimization & deterministic-offload checks for Go (.go)."""
    findings: list[Finding] = []
    cleaned = _strip_js_comments(text)

    if any(tok in cleaned for tok in ("mcp-go", "mcp.WithDescription", "mcp.NewTool")):
        for m in re.finditer(r'mcp\.WithDescription\s*\(\s*"([^"]+)"\s*\)', cleaned):
            body = m.group(1)
            if len(body) > 500:
                findings.append(
                    make_finding(
                        "OPT001",
                        target=rel,
                        line=_line_of_offset(cleaned, m.start()),
                        message=f"Go MCP tool description in {rel} is {len(body)} chars (exceeds 500-char budget).",
                        evidence=f"mcp.WithDescription length={len(body)} chars",
                        metadata=_opt_metadata("mcp-bloat", max(1, (len(body) - 250) // 4)),
                    )
                )

    go_llm_re = re.compile(
        r"\b(?:Chat\.Completions\.New|Responses\.New|Messages\.New|CreateChatCompletion)\s*\(",
    )
    has_llm = bool(go_llm_re.search(cleaned))

    for m in go_llm_re.finditer(cleaned):
        lineno = _line_of_offset(cleaned, m.start())
        brace_idx = cleaned.find("{", m.start())
        block = _extract_balanced_braces(cleaned, brace_idx) if brace_idx != -1 and brace_idx - m.start() < 200 else cleaned[m.start():m.start() + 600]
        if not re.search(r"\b(?:MaxTokens|MaxCompletionTokens|MaxOutputTokens)\b", block):
            findings.append(
                make_finding(
                    "OPT009",
                    target=rel,
                    line=lineno,
                    message="Go LLM API call omits MaxTokens / MaxCompletionTokens / MaxOutputTokens cap.",
                    evidence=m.group(0).strip(),
                    metadata=_opt_metadata("runtime-caps", 1024),
                )
            )
        if "Messages.New" in m.group(0):
            sys_m = re.search(r'System\s*:[\s\S]{0,120}"([^"]{2001,})"', block)
            if sys_m and "CacheControl" not in block:
                saved = max(300, int((len(sys_m.group(1)) // 4) * 0.8))
                findings.append(
                    make_finding(
                        "OPT008",
                        target=rel,
                        line=lineno,
                        message="Go Anthropic Messages.New passes a large static system prompt (>2,000 chars) without CacheControl.",
                        evidence="Messages.New missing CacheControl",
                        metadata=_opt_metadata("prompt-caching", saved),
                    )
                )

    if has_llm:
        for fm in re.finditer(r"\bfunc\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)[^{]*\{", cleaned):
            fname = fm.group(1)
            if not _is_lightweight_func_name(fname):
                continue
            body = _extract_balanced_braces(cleaned, cleaned.find("{", fm.start()))
            mm = re.search(r'\bModel\s*:\s*(?:[A-Za-z0-9_.]+\.)?["`]?([A-Za-z0-9._-]+)["`]?', body)
            if mm and _FRONTIER_MODEL_RE.search(mm.group(1)):
                findings.append(
                    make_finding(
                        "OPT011",
                        target=rel,
                        line=_line_of_offset(cleaned, fm.start()),
                        message=f"Lightweight Go function '{fname}' hardcodes frontier model '{mm.group(1)}'; downgrade to a small/local model.",
                        evidence=f"func {fname}: Model={mm.group(1)}",
                        metadata=_opt_metadata("model-routing", 1500, offload_tier="tier2_small_model", extra={"function": fname, "model": mm.group(1)}),
                    )
                )

        for lm in re.finditer(r"\bfor\s*\{", cleaned):
            body = _extract_balanced_braces(cleaned, cleaned.find("{", lm.start()))
            if go_llm_re.search(body) and not _POLYGLOT_LOOP_BOUND_RE.search(body):
                findings.append(
                    make_finding(
                        "OPT010",
                        target=rel,
                        line=_line_of_offset(cleaned, lm.start()),
                        message="Unbounded Go 'for {}' loop invokes an LLM API without an explicit max-iteration or token-budget cap.",
                        evidence="for { ... LLM call ... }",
                        metadata=_opt_metadata("agent-loops", 4000),
                    )
                )

        for rm in re.finditer(r"\bfor\s+[^\n{]*\brange\b[^\n{]*\{", cleaned):
            body = _extract_balanced_braces(cleaned, cleaned.find("{", rm.start()))
            if go_llm_re.search(body) and not re.search(r"\b(?:errgroup|WaitGroup|go\s+func)\b", body):
                findings.append(
                    make_finding(
                        "OPT012",
                        target=rel,
                        line=_line_of_offset(cleaned, rm.start()),
                        message="Sequential Go LLM call inside 'for ... range' loop; parallelize with errgroup or bounded goroutine workers.",
                        evidence="for ... range { LLM call }",
                        metadata=_opt_metadata("concurrency", 600),
                    )
                )

        prompts = _extract_polyglot_prompts(cleaned)
        if prompts:
            findings.extend(_check_prompt_offload_texts(rel, cleaned, prompts, default_line=1))

    return findings


def _scan_rust_file(rel: str, text: str) -> list[Finding]:
    """Polyglot AI optimization & deterministic-offload checks for Rust (.rs)."""
    findings: list[Finding] = []
    cleaned = _strip_js_comments(text)

    if any(tok in cleaned for tok in ("rmcp", "#[tool")):
        for m in re.finditer(r'description\s*=\s*"([^"]+)"', cleaned):
            body = m.group(1)
            if len(body) > 500:
                findings.append(
                    make_finding(
                        "OPT001",
                        target=rel,
                        line=_line_of_offset(cleaned, m.start()),
                        message=f"Rust MCP tool description in {rel} is {len(body)} chars (exceeds 500-char budget).",
                        evidence=f"#[tool(description=...)] length={len(body)} chars",
                        metadata=_opt_metadata("mcp-bloat", max(1, (len(body) - 250) // 4)),
                    )
                )

    rs_builder_re = re.compile(
        r"\b(?:CreateChatCompletionRequestArgs::default\s*\(|messages\s*\(\s*\)\.create\s*\(\s*\{|chat\s*\(\s*\)\.create\s*\(\s*\{)",
    )
    rs_call_re = re.compile(
        r"\b(?:chat\s*\(\s*\)\.create|messages\s*\(\s*\)\.create|\.prompt\s*\(|\.completion\s*\()",
    )
    has_llm = bool(rs_builder_re.search(cleaned) or (any(k in cleaned for k in ("async_openai", "rig::", "anthropic")) and rs_call_re.search(cleaned)))

    for m in rs_builder_re.finditer(cleaned):
        lineno = _line_of_offset(cleaned, m.start())
        semi = cleaned.find(";", m.start())
        stmt = cleaned[m.start():semi + 1] if semi != -1 else cleaned[m.start():m.start() + 600]
        if not re.search(r"\b(?:max_tokens|max_completion_tokens|max_output_tokens)\b", stmt):
            findings.append(
                make_finding(
                    "OPT009",
                    target=rel,
                    line=lineno,
                    message="Rust LLM request builder omits max_tokens / max_completion_tokens cap.",
                    evidence=m.group(0).strip(),
                    metadata=_opt_metadata("runtime-caps", 1024),
                )
            )

    if has_llm:
        for fm in re.finditer(r"\b(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*[<(][^{]*\{", cleaned):
            fname = fm.group(1)
            if not _is_lightweight_func_name(fname):
                continue
            body = _extract_balanced_braces(cleaned, cleaned.find("{", fm.start()))
            mm = re.search(r'\.model\s*\(\s*"([^"]+)"\s*\)|model\s*:\s*"([^"]+)"', body)
            model_name = (mm.group(1) or mm.group(2)) if mm else ""
            if model_name and _FRONTIER_MODEL_RE.search(model_name):
                findings.append(
                    make_finding(
                        "OPT011",
                        target=rel,
                        line=_line_of_offset(cleaned, fm.start()),
                        message=f"Lightweight Rust function '{fname}' hardcodes frontier model '{model_name}'; downgrade to a small/local model.",
                        evidence=f"fn {fname}: model='{model_name}'",
                        metadata=_opt_metadata("model-routing", 1500, offload_tier="tier2_small_model", extra={"function": fname, "model": model_name}),
                    )
                )

        for lm in re.finditer(r"\bloop\s*\{", cleaned):
            body = _extract_balanced_braces(cleaned, cleaned.find("{", lm.start()))
            if rs_call_re.search(body) and not _POLYGLOT_LOOP_BOUND_RE.search(body):
                findings.append(
                    make_finding(
                        "OPT010",
                        target=rel,
                        line=_line_of_offset(cleaned, lm.start()),
                        message="Unbounded Rust 'loop {}' invokes an LLM API without an explicit max-iteration or token-budget cap.",
                        evidence="loop { ... LLM call ... }",
                        metadata=_opt_metadata("agent-loops", 4000),
                    )
                )

        for rm in re.finditer(r"\bfor\s+[^\n{]+\bin\b[^\n{]+\{", cleaned):
            body = _extract_balanced_braces(cleaned, cleaned.find("{", rm.start()))
            if rs_call_re.search(body) and ".await" in body and not re.search(r"\b(?:join_all|try_join_all|buffer_unordered|tokio::spawn)\b", body):
                findings.append(
                    make_finding(
                        "OPT012",
                        target=rel,
                        line=_line_of_offset(cleaned, rm.start()),
                        message="Sequential '.await' LLM call inside Rust 'for ... in' loop; use futures::future::join_all or buffer_unordered.",
                        evidence="for ... in { LLM.await }",
                        metadata=_opt_metadata("concurrency", 600),
                    )
                )

        prompts = _extract_polyglot_prompts(cleaned)
        if prompts:
            findings.extend(_check_prompt_offload_texts(rel, cleaned, prompts, default_line=1))

    return findings


def _scan_java_kotlin_file(rel: str, text: str) -> list[Finding]:
    """Polyglot AI optimization & deterministic-offload checks for Java/Kotlin (.java, .kt)."""
    findings: list[Finding] = []
    cleaned = _strip_js_comments(text)

    if not any(
        tok in cleaned
        for tok in (
            "springframework.ai",
            "langchain4j",
            "OpenAiChatOptions",
            "AnthropicChatOptions",
            "OpenAiChatModel",
            "AnthropicChatModel",
            "ChatClient",
            "ChatLanguageModel",
        )
    ):
        return findings

    builder_re = re.compile(
        r"\b(?:OpenAiChatOptions|AnthropicChatOptions|OpenAiChatModel|AnthropicChatModel)\.builder\s*\(\s*\)",
    )
    llm_call_re = re.compile(r"\b(?:chatClient|chatModel|model)\s*\.(?:prompt|call|chat|generate)\s*\(")

    for m in builder_re.finditer(cleaned):
        lineno = _line_of_offset(cleaned, m.start())
        end_idx = cleaned.find(".build()", m.start())
        stmt = cleaned[m.start():end_idx + 8] if end_idx != -1 else cleaned[m.start():m.start() + 600]
        if not re.search(r"\b(?:maxTokens|withMaxTokens|maxCompletionTokens|maxOutputTokens)\b", stmt):
            findings.append(
                make_finding(
                    "OPT009",
                    target=rel,
                    line=lineno,
                    message="Java/Kotlin LLM options/model builder omits maxTokens / maxCompletionTokens cap.",
                    evidence=m.group(0).strip(),
                    metadata=_opt_metadata("runtime-caps", 1024),
                )
            )

    for fm in re.finditer(
        r"(?:\bfun\s+|\b(?:public|private|protected)\s+(?:static\s+)?[A-Za-z0-9_<>,?\s]+\s+)([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)[^{]*\{",
        cleaned,
    ):
        fname = fm.group(1)
        if not _is_lightweight_func_name(fname):
            continue
        body = _extract_balanced_braces(cleaned, cleaned.find("{", fm.start()))
        mm = re.search(r'(?:model|modelName|withModel)\s*\(\s*"([^"]+)"\s*\)', body)
        if mm and _FRONTIER_MODEL_RE.search(mm.group(1)):
            findings.append(
                make_finding(
                    "OPT011",
                    target=rel,
                    line=_line_of_offset(cleaned, fm.start()),
                    message=f"Lightweight method '{fname}' hardcodes frontier model '{mm.group(1)}'; downgrade to a small/local model.",
                    evidence=f"{fname}: model='{mm.group(1)}'",
                    metadata=_opt_metadata("model-routing", 1500, offload_tier="tier2_small_model", extra={"function": fname, "model": mm.group(1)}),
                )
            )

    for wm in re.finditer(r"\bwhile\s*\(\s*true\s*\)\s*\{", cleaned):
        body = _extract_balanced_braces(cleaned, cleaned.find("{", wm.start()))
        if llm_call_re.search(body) and not _POLYGLOT_LOOP_BOUND_RE.search(body):
            findings.append(
                make_finding(
                    "OPT010",
                    target=rel,
                    line=_line_of_offset(cleaned, wm.start()),
                    message="Unbounded Java/Kotlin 'while (true)' loop invokes an LLM API without an explicit max-iteration cap.",
                    evidence="while (true) { ... LLM call ... }",
                    metadata=_opt_metadata("agent-loops", 4000),
                )
            )

    for rm in re.finditer(r"\bfor\s*\([^)]+\)\s*\{", cleaned):
        body = _extract_balanced_braces(cleaned, cleaned.find("{", rm.start()))
        if llm_call_re.search(body) and not re.search(r"\b(?:CompletableFuture|parallelStream|coroutineScope|async\s*\{)\b", body):
            findings.append(
                make_finding(
                    "OPT012",
                    target=rel,
                    line=_line_of_offset(cleaned, rm.start()),
                    message="Sequential LLM call inside Java/Kotlin 'for' loop; parallelize with CompletableFuture or Kotlin coroutines.",
                    evidence="for (...) { LLM call }",
                    metadata=_opt_metadata("concurrency", 600),
                )
            )

    prompts = _extract_polyglot_prompts(cleaned)
    if prompts:
        findings.extend(_check_prompt_offload_texts(rel, cleaned, prompts, default_line=1))

    return findings


def _scan_csharp_file(rel: str, text: str) -> list[Finding]:
    """Polyglot AI optimization & deterministic-offload checks for C#/.NET (.cs)."""
    findings: list[Finding] = []
    cleaned = _strip_js_comments(text)

    if not any(
        tok in cleaned
        for tok in (
            "SemanticKernel",
            "Microsoft.Extensions.AI",
            "OpenAI.Chat",
            "IChatClient",
            "OpenAIPromptExecutionSettings",
            "ChatCompletionOptions",
            "GetChatMessageContentAsync",
            "CompleteChatAsync",
            "GetResponseAsync",
        )
    ):
        return findings

    opts_re = re.compile(
        r"\bnew\s+(?:OpenAIPromptExecutionSettings|ChatCompletionOptions|ChatOptions)\s*(?:\(\s*\))?\s*\{",
    )
    cs_call_re = re.compile(
        r"\b(?:GetChatMessageContentAsync|CompleteChatAsync|GetResponseAsync|InvokePromptAsync)\s*\(",
    )

    for m in opts_re.finditer(cleaned):
        lineno = _line_of_offset(cleaned, m.start())
        brace_idx = cleaned.find("{", m.start())
        block = _extract_balanced_braces(cleaned, brace_idx)
        if not re.search(r"\b(?:MaxTokens|MaxOutputTokenCount|MaxCompletionTokens)\b", block):
            findings.append(
                make_finding(
                    "OPT009",
                    target=rel,
                    line=lineno,
                    message="C#/.NET LLM options object omits MaxTokens / MaxOutputTokenCount cap.",
                    evidence=m.group(0).strip(),
                    metadata=_opt_metadata("runtime-caps", 1024),
                )
            )

    for fm in re.finditer(
        r"\b(?:public|private|internal|protected)\s+(?:static\s+)?(?:async\s+)?[A-Za-z0-9_<>,?\s]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)\s*\{",
        cleaned,
    ):
        fname = fm.group(1)
        if not _is_lightweight_func_name(fname):
            continue
        body = _extract_balanced_braces(cleaned, cleaned.find("{", fm.start()))
        mm = re.search(r'(?:ModelId|model)\s*[:=]\s*"([^"]+)"', body)
        if mm and _FRONTIER_MODEL_RE.search(mm.group(1)):
            findings.append(
                make_finding(
                    "OPT011",
                    target=rel,
                    line=_line_of_offset(cleaned, fm.start()),
                    message=f"Lightweight C# method '{fname}' hardcodes frontier model '{mm.group(1)}'; downgrade to a small/local model.",
                    evidence=f"{fname}: ModelId='{mm.group(1)}'",
                    metadata=_opt_metadata("model-routing", 1500, offload_tier="tier2_small_model", extra={"function": fname, "model": mm.group(1)}),
                )
            )

    for wm in re.finditer(r"\bwhile\s*\(\s*true\s*\)\s*\{", cleaned):
        body = _extract_balanced_braces(cleaned, cleaned.find("{", wm.start()))
        if cs_call_re.search(body) and not _POLYGLOT_LOOP_BOUND_RE.search(body):
            findings.append(
                make_finding(
                    "OPT010",
                    target=rel,
                    line=_line_of_offset(cleaned, wm.start()),
                    message="Unbounded C# 'while (true)' loop invokes an LLM API without an explicit max-iteration cap.",
                    evidence="while (true) { ... LLM call ... }",
                    metadata=_opt_metadata("agent-loops", 4000),
                )
            )

    for rm in re.finditer(r"\b(?:foreach|for)\s*\([^)]+\)\s*\{", cleaned):
        body = _extract_balanced_braces(cleaned, cleaned.find("{", rm.start()))
        if cs_call_re.search(body) and "await " in body and not re.search(r"\b(?:Task\.WhenAll|Parallel\.ForEachAsync)\b", body):
            findings.append(
                make_finding(
                    "OPT012",
                    target=rel,
                    line=_line_of_offset(cleaned, rm.start()),
                    message="Sequential 'await' LLM call inside C# loop; parallelize with Task.WhenAll or Parallel.ForEachAsync.",
                    evidence="foreach/for { await LLM }",
                    metadata=_opt_metadata("concurrency", 600),
                )
            )

    prompts = _extract_polyglot_prompts(cleaned)
    if prompts:
        findings.extend(_check_prompt_offload_texts(rel, cleaned, prompts, default_line=1))

    return findings


_ALWAYS_ROOT_NAMES = {
    "agents.md", "claude.md", "gemini.md", ".cursorrules", ".windsurfrules", ".clinerules",
    "copilot-instructions.md",
}
_IMPORT_ONLY_RE = re.compile(r"^\s*@[^\s]+\s*$")
_COMBINED_BUDGET = 3500


def _frontmatter_text(text: str) -> str:
    if not text.startswith("---"):
        return ""
    m = re.match(r"^---[ \t]*\r?\n(.*?)\r?\n---", text, re.DOTALL)
    return m.group(1) if m else ""


def _always_loaded_group(fpath: Path, text: str) -> tuple[str, str] | None:
    """Return (group, harness) for a file that is loaded into every session, else None."""
    parts = [p.lower() for p in fpath.parts]
    name = fpath.name.lower()
    parent = fpath.parent

    def group_above(marker: str) -> str:
        idx = len(parts) - 1 - parts[::-1].index(marker)
        return str(Path(*fpath.parts[:idx])) if idx > 0 else "."

    if name in _ALWAYS_ROOT_NAMES:
        if name == "copilot-instructions.md" and ".github" not in parts:
            return None
        base = parent.parent if name == "copilot-instructions.md" else parent
        return str(base), "root"
    # Claude Code project rules: loaded at launch unless path-scoped with "paths:".
    if fpath.suffix.lower() == ".md" and ".claude" in parts and "rules" in parts:
        fm = _frontmatter_text(text)
        if re.search(r"(?m)^paths\s*:", fm):
            return None
        return group_above(".claude"), "claude"
    # Kiro steering: inclusion defaults to always.
    if fpath.suffix.lower() == ".md" and "steering" in parts and any(p in (".kiro", "steering") for p in parts):
        if "steering" in parts and (".kiro" in parts or "kiro" in "/".join(parts)):
            fm = _frontmatter_text(text)
            inc = re.search(r"(?m)^inclusion\s*:\s*([A-Za-z]+)", fm)
            if inc and inc.group(1).lower() != "always":
                return None
            return group_above("steering"), "kiro"
    # Cursor rules: only alwaysApply: true rules are loaded into every session.
    if fpath.suffix.lower() == ".mdc" and "rules" in parts:
        fm = _frontmatter_text(text)
        if re.search(r"(?im)^alwaysApply\s*:\s*true\b", fm):
            return group_above("rules"), "cursor"
    return None


def _combined_always_loaded_findings(root: Path, files: list[Path]) -> list[Finding]:
    """OPT004 extension: several always-loaded steering/rule files whose combined size
    exceeds the per-file budget even though no single file does."""
    groups: dict[tuple[str, str], list[tuple[str, int]]] = defaultdict(list)
    for fpath in files:
        if fpath.suffix.lower() not in (".md", ".mdc") and not fpath.name.lower().startswith("."):
            continue
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        hit = _always_loaded_group(fpath, text)
        if hit is None:
            continue
        lines = [ln for ln in text.splitlines() if ln.strip()]
        if lines and all(_IMPORT_ONLY_RE.match(ln) for ln in lines):
            continue  # a stub that only @-imports another instruction file
        rel = fpath.name if root.is_file() else fpath.relative_to(root).as_posix()
        groups[hit].append((rel, len(text) // 4))

    # Root instruction files (AGENTS.md, CLAUDE.md, copilot-instructions) load alongside
    # each harness's always-loaded rules, so add them to every harness group in the same base,
    # and evaluate the root group on its own.
    out: list[Finding] = []
    root_groups = {g: v for (g, h), v in groups.items() if h == "root"}
    for (g, harness), members in sorted(groups.items()):
        combined = list(members)
        if harness != "root":
            combined += root_groups.get(g, [])
        if len(combined) < 2:
            continue
        if any(tok > _COMBINED_BUDGET for _, tok in combined):
            continue  # already reported per file
        total = sum(tok for _, tok in combined)
        if total <= _COMBINED_BUDGET:
            continue
        combined.sort()
        anchor = combined[0][0]
        names = ", ".join(rel for rel, _ in combined)
        out.append(
            make_finding(
                "OPT004",
                target=anchor,
                line=1,
                message=(
                    f"Always-loaded instruction, steering, and rule files together are ~{total:,} estimated tokens "
                    f"(exceeds the 3,500-token budget by ~{total - _COMBINED_BUDGET:,} tokens/turn): {names}."
                ),
                evidence=f"combined_estimated_tokens={total} across {len(combined)} always-loaded files",
                metadata=_opt_metadata(
                    "context-bloat",
                    total - _COMBINED_BUDGET,
                    extra={"combined_estimated_tokens": total, "files": [rel for rel, _ in combined], "budget": _COMBINED_BUDGET},
                ),
            )
        )
    return out


@scan_session
def scan_optimization(target_path: str | Path) -> ScanResult:
    """Run RemMap's first-class AI Optimization scanner (OPT001-OPT019)."""
    root = Path(target_path)
    result = ScanResult(subcommand="optimize", target=str(target_path), scanners_run=["optimization"])
    if not root.exists():
        result.errors.append(f"Target does not exist: {target_path}")
        return result

    resolved = root.resolve()
    files = _iter_opt_files(resolved)
    findings: list[Finding] = []

    mcp_server_locations: dict[str, list[tuple[str, int]]] = defaultdict(list)
    mcp_tool_locations: dict[str, list[tuple[str, int]]] = defaultdict(list)
    paragraph_index: dict[str, list[tuple[str, int, str]]] = defaultdict(list)
    instruction_texts: dict[str, str] = {}
    compression_documents: dict[str, str] = {}

    for fpath in files:
        try:
            if fpath.stat().st_size > MAX_FILE_BYTES:
                continue
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        result.files_scanned += 1
        rel = fpath.name if resolved.is_file() else fpath.relative_to(resolved).as_posix()
        suffix = fpath.suffix.lower()

        if suffix == ".json":
            findings.extend(_scan_json_file(fpath, rel, text, mcp_server_locations, mcp_tool_locations))
        elif suffix in (".yaml", ".yml"):
            findings.extend(_scan_yaml_file(fpath, rel, text))
        elif suffix == ".py":
            findings.extend(_scan_python_file(rel, text))
        elif suffix in (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"):
            findings.extend(_scan_ts_js_file(rel, text))
        elif suffix == ".go":
            findings.extend(_scan_go_file(rel, text))
        elif suffix == ".rs":
            findings.extend(_scan_rust_file(rel, text))
        elif suffix in (".java", ".kt"):
            findings.extend(_scan_java_kotlin_file(rel, text))
        elif suffix == ".cs":
            findings.extend(_scan_csharp_file(rel, text))
        elif suffix == ".jsonl":
            findings.extend(_scan_jsonl_trace(rel, text))

        if suffix in (".py", ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"):
            from remmap.scanners.additional_optimization import scan_additional_optimization
            findings.extend(scan_additional_optimization(rel, text, suffix))
            from remmap.scanners.clock_text_offload import scan_clock_text_offload
            from pathlib import PurePosixPath
            import re
            opt_parts = PurePosixPath(rel).parts
            opt_skip = {"tests", "test", "__tests__", "fixtures", "fixture", "examples", "example", "samples", "docs", "node_modules", "vendor", "_vendor"}
            if not (any(part.lower() in opt_skip for part in opt_parts[:-1]) or re.search(r"(?:^test_|[._-](?:test|spec)\.[^.]+$)", opt_parts[-1] if opt_parts else "")):
                findings.extend(scan_clock_text_offload(rel, text, suffix))
                from remmap.scanners.predicate_embedding_optimization import scan_extra_optimization
                findings.extend(scan_extra_optimization(rel, text, suffix))
                from remmap.scanners.agent_safeguards import scan_duplicate_request_tools
                findings.extend(scan_duplicate_request_tools(rel, text, suffix))
                from remmap.scanners.mcp_compact_json import scan_mcp_compact_json
                findings.extend(scan_mcp_compact_json(rel, text, suffix))

        if ("enable_prefix_caching" in text or "enable-prefix-caching" in text) and not fpath.is_symlink():
            from remmap.scanners.agent_runtime_checks import scan_vllm_prefix_cache, _excluded, _relevant
            from remmap.scanners.optimization_precision import zero_savings as _zero_prefix_savings
            if _relevant(fpath.name, "optimization") and not _excluded(fpath, resolved):
                prefix_findings = scan_vllm_prefix_cache(rel, text)
                for prefix_finding in prefix_findings:
                    _zero_prefix_savings(prefix_finding, "inference-performance", "Prefix caching can reduce repeated inference computation; token savings are not estimated.")
                findings.extend(prefix_findings)

        from remmap.scanners.context_compression import is_context_file
        compression_path = fpath.as_posix() if resolved.is_file() else rel
        if is_context_file(compression_path) and (
            resolved.is_file() or (not fpath.is_symlink() and not nonproduction_context(rel))
        ):
            compression_documents[rel] = text

        if is_instruction_file(fpath) or is_cursor_mdc(fpath) or is_prompt_markdown(fpath):
            instruction_texts[rel] = text
            findings.extend(_scan_instruction_file(fpath, rel, text, paragraph_index))

    from pathlib import PurePosixPath

    for sname, locs in _opt003_groups(mcp_server_locations):
        distinct_files = sorted({loc[0] for loc in locs})
        if len(distinct_files) > 1:
            from remmap.scanners.distribution_bundles import distribution, alternative_distributions, plugin_server_config_client
            bundles = {f: plugin_server_config_client(resolved, f) or distribution(resolved, f) for f in distinct_files}
            plugin_configs = {f: plugin_server_config_client(resolved, f, include_shared=True) for f in distinct_files}

            def example_client(f: str) -> tuple[str, str] | None:
                pure = PurePosixPath(f)
                parts = [part.lower() for part in pure.parts[:-1]]
                if not any(part in {"examples", "example", "samples"} for part in parts):
                    return None
                stem = pure.stem.lower()
                clients = {
                    "cursor": "cursor", "cursor-mcp": "cursor",
                    "claude-desktop": "claude-desktop", "claude_desktop_config": "claude-desktop",
                    "claude-code": "claude-code", "windsurf": "windsurf",
                    "vscode": "vscode", "vs-code": "vscode", "cline": "cline",
                    "zed": "zed", "gemini": "gemini", "codex": "codex",
                }
                client = clients.get(stem)
                return (pure.parent.as_posix(), client) if client else None

            def separate_bundles(a: str, b: str) -> bool:
                ea, eb = example_client(a), example_client(b)
                if ea and eb and ea[0] == eb[0] and ea[1] != eb[1]:
                    return True
                pa, pb = plugin_configs[a], plugin_configs[b]
                if pa is not None and pb is not None and pa[1] == pb[1]:
                    return pa[0] != pb[0] and "shared" not in (pa[0], pb[0])
                da, db = bundles[a], bundles[b]
                # A portable plugin bundle and a repository-level active config are
                # separate distributions, but two active workspace configs still overlap.
                if (da is None) != (db is None):
                    return True
                return alternative_distributions(da, db)

            for index, (loc_file, loc_line) in enumerate(locs[1:], start=1):
                previous = {prev[0] for prev in locs[:index]} - {loc_file}
                overlapping = {f for f in previous if not separate_bundles(f, loc_file)}
                if previous and not overlapping:
                    continue
                reported_files = sorted({loc_file} | {
                    f for f in distinct_files if f != loc_file and not separate_bundles(f, loc_file)
                })
                if len(reported_files) < 2:
                    continue
                findings.append(
                    make_finding(
                        "OPT003",
                        target=loc_file,
                        line=loc_line,
                        message=(
                            f"MCP server '{sname}' is duplicated across multiple agent configs "
                            f"({', '.join(reported_files)}), inflating tool context."
                        ),
                        evidence=f"duplicate MCP server '{sname}' across {len(reported_files)} configs",
                        metadata=_opt_metadata("mcp-bloat", 350, extra={"server": sname, "configs": reported_files}),
                    )
                )

    for tname, locs in _opt003_groups(mcp_tool_locations):
        distinct_files = sorted({loc[0] for loc in locs})
        if len(distinct_files) > 1:
            for loc_file, loc_line in locs[1:]:
                findings.append(
                    make_finding(
                        "OPT003",
                        target=loc_file,
                        line=loc_line,
                        message=(
                            f"MCP tool '{tname}' is defined across multiple manifests "
                            f"({', '.join(distinct_files)})."
                        ),
                        evidence=f"duplicate MCP tool '{tname}' across {len(distinct_files)} files",
                        metadata=_opt_metadata("mcp-bloat", 180, extra={"tool": tname, "files": distinct_files}),
                    )
                )

    emitted_opt006: set[tuple[str, int]] = set()
    for norm_para, locs in paragraph_index.items():
        distinct_files = sorted({loc[0] for loc in locs})
        if len(distinct_files) < 2:
            continue
        primary = locs[0][0]
        for dup_file, dup_line, excerpt in locs[1:]:
            if dup_file == primary or (dup_file, dup_line) in emitted_opt006:
                continue
            from remmap.scanners.distribution_bundles import distribution, alternative_distributions
            dup_bundle = distribution(resolved, dup_file)
            source_file = primary
            primary_bundle = distribution(resolved, primary)
            copied_from_primary = (
                (dup_bundle is None) != (primary_bundle is None)
                or alternative_distributions(dup_bundle, primary_bundle)
            )
            if copied_from_primary:
                earlier = [loc[0] for loc in locs[:locs.index((dup_file, dup_line, excerpt))]]
                compatible = []
                for candidate in earlier:
                    if candidate == dup_file:
                        continue
                    cb = distribution(resolved, candidate)
                    if (cb is None) != (dup_bundle is None):
                        continue
                    if not alternative_distributions(cb, dup_bundle):
                        compatible.append(candidate)
                if not compatible:
                    continue
                source_file = compatible[0]
            emitted_opt006.add((dup_file, dup_line))
            co_loaded = instructions_coloaded(source_file, dup_file, instruction_texts)
            if not co_loaded:
                for candidate, _, _ in locs:
                    if candidate == dup_file:
                        break
                    cb = distribution(resolved, candidate)
                    if (cb is None) != (dup_bundle is None) or alternative_distributions(cb, dup_bundle):
                        continue
                    if instructions_coloaded(candidate, dup_file, instruction_texts):
                        source_file = candidate
                        co_loaded = True
                        break
            duplicate = make_finding(
                "OPT006",
                target=dup_file,
                line=dup_line,
                message=(
                    f"Duplicate instruction paragraph ({len(norm_para)} chars) repeated from "
                    f"'{source_file}' in '{dup_file}'; consolidate into one canonical file."
                    if co_loaded else
                    f"Reusable instruction paragraph ({len(norm_para)} chars) shared by "
                    f"'{source_file}' and '{dup_file}'; these files are not normally loaded together."
                ),
                evidence=f"{excerpt}...",
                metadata=_opt_metadata(
                    "context-bloat",
                    max(50, len(norm_para) // 4),
                    extra={
                        "duplicated_from": source_file,
                        "paragraph_chars": len(norm_para),
                        "co_loaded": co_loaded,
                    },
                ),
            )
            if not co_loaded:
                duplicate.metadata["reusable_tokens"] = max(50, len(norm_para) // 4)
                zero_savings(duplicate, "informational", "Repository-wide reusable text; excluded from per-turn savings.", Severity.INFO)
            findings.append(duplicate)

    findings = _group_reusable_skill_copies(findings, texts=instruction_texts)
    findings = _aggregate_reusable_instructions(findings)
    from remmap.scanners.agent_runtime_checks import append_agent_runtime_checks
    append_agent_runtime_checks(findings, resolved, "optimization", additional_only=True)

    findings.extend(_combined_always_loaded_findings(resolved, files))

    kept: list[Finding] = []
    for finding in findings:
        context_kind = nonproduction_context(finding.target)
        if resolved.is_file():
            context_kind = context_kind or nonproduction_context(resolved.as_posix())
        if finding.rule_id == "OPT014" and context_kind == "test":
            continue
        if (
            finding.rule_id == "OPT010"
            and context_kind in ("test", "example")
            and not resolved.is_file()
            and finding.metadata.get("framework_default_limit") is not None
        ):
            continue
        if finding.rule_id in ("OPT010", "OPT014") and finding.metadata.get("savings_kind") != "runtime-cap":
            if finding.rule_id == "OPT010":
                zero_savings(
                    finding, "runtime-cap",
                    "Runtime safety cap; no fixed per-turn token savings estimated.",
                )
                finding.metadata.setdefault("runtime_cap", "iteration-limit")
        if finding.rule_id in ("OPT010", "OPT014") and context_kind:
            finding.severity = Severity.INFO
            finding.metadata["context"] = context_kind
            zero_savings(finding, finding.metadata.get("savings_kind", "informational"),
                         f"{context_kind.capitalize()} context; excluded from per-turn savings.", Severity.INFO)
        kept.append(finding)
    if compression_documents:
        from remmap.scanners.context_compression import scan_context_compression
        if not resolved.is_file():
            compression_findings = scan_context_compression(resolved, compression_documents)
        else:
            compression_findings = scan_context_compression(resolved.parent, compression_documents, directory_scan=False)
        kept.extend(compression_findings)

    findings = deduplicate_findings(kept)
    findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.target, f.line))
    result.findings = findings
    return result


def _group_reusable_skill_copies(findings: list[Finding], texts: dict[str, str]) -> list[Finding]:
    # Preserve actionable co-loaded duplicates and unrelated instruction files.
    from pathlib import PurePosixPath

    def skill_key(path: str) -> tuple[str, str] | None:
        p = PurePosixPath(path)
        name = p.name.lower()
        if name == "skill.md" or name.endswith(".skill.md"):
            return p.parent.name.lower(), name
        return None

    groups: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    for f in findings:
        if f.rule_id != "OPT006" or f.severity != Severity.INFO or f.metadata.get("co_loaded") is not False:
            continue
        source = str(f.metadata.get("duplicated_from") or "")
        key = skill_key(source)
        if key is not None and key == skill_key(f.target):
            groups[key].append(f)

    replacements: dict[int, Finding] = {}
    removed: set[int] = set()
    for key, group in groups.items():
        if len(group) < 2:
            continue
        first = group[0]
        files: set[str] = set()
        occurrences: list[dict[str, Any]] = []
        paragraphs: set[tuple[str, str]] = set()
        reusable = 0
        for f in group:
            source = str(f.metadata["duplicated_from"])
            files.update((source, f.target))
            occurrences.append({"file": f.target, "line": f.line, "duplicated_from": source})
            marker = (str(f.metadata.get("paragraph_chars", "")), f.evidence)
            if marker not in paragraphs:
                paragraphs.add(marker)
                reusable += int(f.metadata.get("reusable_tokens", 0))
        ordered = sorted(files, key=lambda x: (len(PurePosixPath(x).parts), x))
        identical = len({texts.get(path) for path in ordered}) == 1
        first.message = (
            f"Reusable instructions for skill '{key[0]}' are shared by {len(files)} distribution copies "
            f"({len(group)} repeated paragraphs); these files are not normally loaded together."
        )
        first.metadata["grouped_distribution_copies"] = True
        first.metadata["files"] = ordered
        first.metadata["occurrences"] = occurrences
        first.metadata["identical_content"] = identical
        first.metadata["reusable_tokens"] = reusable
        first.metadata["source_skill"] = ordered[0]
        replacements[id(first)] = first
        for f in group[1:]:
            removed.add(id(f))
    return [f for f in findings if id(f) not in removed]


def _aggregate_reusable_instructions(findings: list[Finding]) -> list[Finding]:
    """Emit one maintenance note for instructional text that is not loaded together."""
    group = [
        f for f in findings
        if f.rule_id == "OPT006"
        and f.severity == Severity.INFO
        and f.metadata.get("co_loaded") is False
    ]
    if len(group) < 2:
        return findings

    from pathlib import PurePosixPath
    # Keep the existing detailed note when all entries already form one skill group.
    # Multiple groups and unrelated reusable paragraphs become one repository note.
    first = group[0]
    files: set[str] = set()
    occurrences: list[dict[str, Any]] = []
    reusable = 0
    for f in group:
        source = str(f.metadata.get("duplicated_from") or "")
        files.update((source, f.target))
        if f.metadata.get("grouped_distribution_copies"):
            files.update(str(x) for x in f.metadata.get("files", []))
            occurrences.extend(dict(o) for o in f.metadata.get("occurrences", []))
        else:
            occurrences.append({"file": f.target, "line": f.line, "duplicated_from": source})
        reusable += int(f.metadata.get("reusable_tokens", 0))
    files.discard("")
    first.message = (
        f"Reusable instructions are shared across {len(files)} files "
        f"({len(occurrences)} repeated paragraphs); these files are not normally loaded together."
    )
    first.metadata.pop("grouped_distribution_copies", None)
    first.metadata.pop("identical_content", None)
    first.metadata.pop("source_skill", None)
    first.metadata["grouped_reusable_instructions"] = True
    first.metadata["files"] = sorted(files, key=lambda x: (len(PurePosixPath(x).parts), x))
    first.metadata["occurrences"] = occurrences
    first.metadata["reusable_tokens"] = reusable
    removed = {id(f) for f in group[1:]}
    return [f for f in findings if id(f) not in removed]


def summarize_optimization_impact(findings: Sequence[Finding]) -> dict[str, Any]:
    """Quantify token savings, deterministic offload score (0-100), and 3-tier routing recommendations."""
    opt_findings = [
        f
        for f in findings
        if f.scanner in ("optimization", "optimize")
        or f.rule_id.startswith("OPT")
        or (isinstance(f.metadata, dict) and f.metadata.get("pillar") == "optimization")
    ]
    total = len(opt_findings)
    total_tokens_per_turn = 0
    by_category: dict[str, int] = {}
    tier1 = 0
    tier2 = 0
    tier3 = 0

    for f in opt_findings:
        md = f.metadata if isinstance(f.metadata, dict) else {}
        if md.get("savings_kind") in ("runtime-cap", "conditional", "informational"):
            tokens = 0
        else:
            tokens = int(md.get("estimated_tokens_saved_per_turn") or md.get("estimated_reclaimable_tokens") or 0)
        total_tokens_per_turn += max(0, tokens)
        cat = str(md.get("optimization_category") or md.get("pillar") or "general")
        by_category[cat] = by_category.get(cat, 0) + 1

        tier = str(md.get("offload_tier") or "")
        if tier == "tier1_deterministic" or f.rule_id in ("OPT017", "OPT018", "OPT019"):
            tier1 += 1
        elif tier == "tier2_small_model" or f.rule_id in ("OPT011", "OPT-COST-006"):
            tier2 += 1
        else:
            tier3 += 1

    if total == 0:
        offload_score = 0
        det_pct = 0.0
        rec_summary = "Workload is already lean — no deterministic offload or optimization gaps detected."
    else:
        det_pct = round((tier1 / total) * 100.0, 1)
        if tier1 == 0 and tier2 == 0:
            offload_score = min(35, round((tier3 / max(1, total)) * 20) + min(15, tier3 * 3))
        else:
            weighted = (1.0 * tier1) + (0.65 * tier2) + (0.20 * tier3)
            offload_score = min(100, max(1, round((weighted / total) * 100.0)))

        parts: list[str] = []
        if tier1:
            parts.append(f"move {tier1} finding(s) to Tier 1 deterministic code ($0, 100% accurate)")
        if tier2:
            parts.append(f"downgrade {tier2} finding(s) to Tier 2 fast/small/local models")
        if tier3:
            parts.append(f"optimize {tier3} Tier 3 frontier/context finding(s) via caching, caps, or trimming")
        rec_summary = "3-Tier Routing: " + "; ".join(parts) + "."

    return {
        "total_findings": total,
        "estimated_tokens_saved_per_turn": total_tokens_per_turn,
        "tokens_per_10k_turns": total_tokens_per_turn * 10_000,
        "estimated_conditional_tokens_saved": sum(
            max(0, int(f.metadata.get("estimated_conditional_tokens_saved") or 0))
            for f in opt_findings if isinstance(f.metadata, dict)
        ),
        "runtime_cap_findings": sum(
            1 for f in opt_findings
            if isinstance(f.metadata, dict) and f.metadata.get("savings_kind") == "runtime-cap"
        ),
        "by_category": dict(sorted(by_category.items())),
        "offload_score": offload_score,
        "estimated_deterministic_offload_pct": det_pct,
        "routing_recommendation": {
            "tier1_deterministic_candidates": tier1,
            "tier2_small_model_candidates": tier2,
            "tier3_keep_frontier_or_optimize": tier3,
            "summary": rec_summary,
        },
    }


def format_optimization_summary_text(summary: dict[str, Any]) -> str:
    """Format a crisp human-readable Optimization Impact Summary block."""
    per_10k = int(summary.get("tokens_per_10k_turns", 0))
    if per_10k >= 1_000_000:
        per_10k_str = f"~{per_10k / 1_000_000:.1f}M tokens / 10k turns"
    elif per_10k >= 1_000:
        per_10k_str = f"~{per_10k // 1_000:,}k tokens / 10k turns"
    else:
        per_10k_str = f"{per_10k:,} tokens / 10k turns"

    rec = summary.get("routing_recommendation", {})
    lines = [
        "",
        "Optimization Impact Summary:",
        f"  Total Optimization Findings: {summary.get('total_findings', 0)}",
        f"  Estimated Savings:           ~{summary.get('estimated_tokens_saved_per_turn', 0):,} tokens/turn ({per_10k_str})",
        f"  Deterministic Offload Score: {summary.get('offload_score', 0)}/100 "
        f"({summary.get('estimated_deterministic_offload_pct', 0.0):.1f}% of flagged turns movable to deterministic code)",
        f"  3-Tier Routing Breakdown:    "
        f"Tier 1 Deterministic={rec.get('tier1_deterministic_candidates', 0)} | "
        f"Tier 2 Small/Local Model={rec.get('tier2_small_model_candidates', 0)} | "
        f"Tier 3 Optimize Frontier={rec.get('tier3_keep_frontier_or_optimize', 0)}",
    ]
    by_cat = summary.get("by_category") or {}
    if by_cat:
        cat_str = ", ".join(f"{k}={v}" for k, v in by_cat.items())
        lines.append(f"  By Category:                 {cat_str}")
    if rec.get("summary"):
        lines.append(f"  Recommendation:              {rec['summary']}")
    return "\n".join(lines) + "\n"


_MCP_BUDGET_CONFIG_NAMES: frozenset[str] = frozenset({
    ".mcp.json",
    "mcp.json",
    "claude_desktop_config.json",
    "cline_mcp_settings.json",
    "gemini-extension.json",
})


def _schema_depth(obj: Any, depth: int = 0) -> int:
    if isinstance(obj, dict):
        if not obj:
            return depth
        return max(_schema_depth(v, depth + 1) for v in obj.values())
    if isinstance(obj, list):
        if not obj:
            return depth
        return max(_schema_depth(v, depth + 1) for v in obj)
    return depth


def _est_json_tokens(obj: Any) -> int:
    raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
    return max(1, (len(raw) + 3) // 4)


def analyze_mcp_token_budget(target_path: str | Path) -> dict[str, Any]:
    """Deterministically analyze MCP config & tool-schema token footprints and compression savings."""
    root = Path(target_path)
    if not root.exists():
        return {
            "target": str(target_path),
            "files_analyzed": 0,
            "servers": [],
            "tools": [],
            "top_token_draining_tools": [],
            "flagged_oversized_tools": [],
            "totals": {
                "server_count": 0,
                "tool_count": 0,
                "current_tokens": 0,
                "optimized_tokens": 0,
                "reclaimable_tokens": 0,
                "savings_pct": 0.0,
            },
            "recommendations": [],
        }

    resolved = root.resolve()
    files = _iter_opt_files(resolved)
    servers: list[dict[str, Any]] = []
    tools: list[dict[str, Any]] = []
    files_analyzed = 0

    for fpath in files:
        if fpath.suffix.lower() != ".json":
            continue
        try:
            if fpath.stat().st_size > MAX_FILE_BYTES:
                continue
            text = fpath.read_text(encoding="utf-8", errors="replace")
            data = json.loads(text)
        except Exception:
            continue
        if not isinstance(data, dict):
            continue

        rel = fpath.name if resolved.is_file() else fpath.relative_to(resolved).as_posix()
        fname_l = fpath.name.lower()
        is_mcp_cfg = (
            fname_l in _MCP_BUDGET_CONFIG_NAMES
            or rel.endswith((".cursor/mcp.json", ".vscode/mcp.json"))
            or isinstance(data.get("mcpServers"), dict)
            or (isinstance(data.get("servers"), dict) and fname_l == "mcp.json")
        )
        raw_tools = data.get("tools")
        has_tool_list = isinstance(raw_tools, list) and any(
            isinstance(t, dict) and ("inputSchema" in t or "parameters" in t or "description" in t)
            for t in raw_tools
        )
        if not is_mcp_cfg and not has_tool_list:
            continue

        files_analyzed += 1

        if is_mcp_cfg:
            srv_map = data.get("mcpServers") if isinstance(data.get("mcpServers"), dict) else data.get("servers")
            if isinstance(srv_map, dict):
                for sname, scfg in srv_map.items():
                    if not isinstance(scfg, dict):
                        continue
                    cfg_tokens = _est_json_tokens({sname: scfg})
                    srv_tools = scfg.get("tools") if isinstance(scfg.get("tools"), list) else []
                    has_scoping = any(k.lower() in _SCOPING_KEYS for k in scfg.keys())
                    est_runtime_tokens = sum(_est_json_tokens(t) for t in srv_tools if isinstance(t, dict)) if srv_tools else 450
                    reclaimable = 0 if has_scoping else int(est_runtime_tokens * 0.45)
                    servers.append({
                        "server": str(sname),
                        "file": rel,
                        "config_tokens": cfg_tokens,
                        "estimated_runtime_tokens": est_runtime_tokens,
                        "tool_count": len(srv_tools),
                        "scoped": has_scoping,
                        "reclaimable_tokens": reclaimable,
                    })
                    for idx, t in enumerate(srv_tools):
                        if not isinstance(t, dict):
                            continue
                        tname = str(t.get("name") or f"{sname}.tool[{idx}]")
                        desc = str(t.get("description") or "")
                        schema = t.get("inputSchema") or t.get("parameters") or {}
                        total_tok = _est_json_tokens(t)
                        desc_tok = max(0, (len(desc) + 3) // 4)
                        schema_tok = _est_json_tokens(schema) if schema else 0
                        depth = _schema_depth(schema) if isinstance(schema, dict) else 0
                        oversized_desc = len(desc) > 500
                        oversized_schema = schema_tok > 800 or depth >= 4
                        opt_desc_tok = min(desc_tok, 50) if oversized_desc else desc_tok
                        opt_schema_tok = int(schema_tok * 0.65) if oversized_schema else schema_tok
                        saved = max(0, (desc_tok - opt_desc_tok) + (schema_tok - opt_schema_tok))
                        tools.append({
                            "tool": tname,
                            "server": str(sname),
                            "file": rel,
                            "tokens": total_tok,
                            "description_chars": len(desc),
                            "description_tokens": desc_tok,
                            "schema_tokens": schema_tok,
                            "schema_depth": depth,
                            "oversized_description": oversized_desc,
                            "oversized_schema": oversized_schema,
                            "reclaimable_tokens": saved,
                        })

        if has_tool_list and isinstance(raw_tools, list):
            for idx, t in enumerate(raw_tools):
                if not isinstance(t, dict):
                    continue
                tname = str(t.get("name") or f"tool[{idx}]")
                desc = str(t.get("description") or "")
                schema = t.get("inputSchema") or t.get("parameters") or {}
                total_tok = _est_json_tokens(t)
                desc_tok = max(0, (len(desc) + 3) // 4)
                schema_tok = _est_json_tokens(schema) if schema else 0
                depth = _schema_depth(schema) if isinstance(schema, dict) else 0
                oversized_desc = len(desc) > 500
                oversized_schema = schema_tok > 800 or depth >= 4
                opt_desc_tok = min(desc_tok, 50) if oversized_desc else desc_tok
                opt_schema_tok = int(schema_tok * 0.65) if oversized_schema else schema_tok
                saved = max(0, (desc_tok - opt_desc_tok) + (schema_tok - opt_schema_tok))
                tools.append({
                    "tool": tname,
                    "server": str(data.get("name") or fpath.stem),
                    "file": rel,
                    "tokens": total_tok,
                    "description_chars": len(desc),
                    "description_tokens": desc_tok,
                    "schema_tokens": schema_tok,
                    "schema_depth": depth,
                    "oversized_description": oversized_desc,
                    "oversized_schema": oversized_schema,
                    "reclaimable_tokens": saved,
                })

    tools.sort(key=lambda x: (-x["tokens"], x["tool"]))
    servers.sort(key=lambda x: (-x["estimated_runtime_tokens"], x["server"]))
    flagged = [t for t in tools if t["oversized_description"] or t["oversized_schema"]]

    server_only_tokens = sum(s["estimated_runtime_tokens"] for s in servers if s["tool_count"] == 0)
    tool_tokens = sum(t["tokens"] for t in tools)
    current_tokens = server_only_tokens + tool_tokens

    reclaimable = sum(s["reclaimable_tokens"] for s in servers if s["tool_count"] == 0) + sum(
        t["reclaimable_tokens"] for t in tools
    )
    if len(tools) > 15:
        reclaimable += int(tool_tokens * 0.25)
    reclaimable = min(reclaimable, current_tokens)
    optimized_tokens = max(0, current_tokens - reclaimable)
    savings_pct = round((reclaimable / current_tokens) * 100.0, 1) if current_tokens > 0 else 0.0

    recs: list[str] = []
    if any(t["oversized_description"] for t in flagged):
        recs.append("Trim verbose tool descriptions (>500 chars) to concise <=200-char action summaries.")
    if any(t["oversized_schema"] for t in flagged):
        recs.append("Flatten deeply nested (>=4) or oversized (>800 tokens) inputSchema definitions and strip redundant title/examples.")
    if any(not s["scoped"] for s in servers):
        recs.append("Add explicit toolFilter / allowedTools or defer_loading to unscoped MCP servers.")
    if len(tools) > 15:
        recs.append(f"Catalog exposes {len(tools)} tools; enable dynamic/lazy tool loading to cut per-turn prompt overhead.")

    return {
        "target": str(target_path),
        "files_analyzed": files_analyzed,
        "servers": servers,
        "tools": tools,
        "top_token_draining_tools": tools[:10],
        "flagged_oversized_tools": flagged,
        "totals": {
            "server_count": len(servers),
            "tool_count": len(tools),
            "current_tokens": current_tokens,
            "optimized_tokens": optimized_tokens,
            "reclaimable_tokens": reclaimable,
            "savings_pct": savings_pct,
        },
        "recommendations": recs,
    }


def format_mcp_budget_text(budget: dict[str, Any]) -> str:
    """Render a concise human-readable MCP Tool-Schema Token-Budget report."""
    tot = budget.get("totals", {})
    lines = [
        f"MCP Tool-Schema Token-Budget Analysis: {budget.get('target', '.')}",
        f"  Files analyzed:    {budget.get('files_analyzed', 0)}",
        f"  MCP Servers:       {tot.get('server_count', 0)} | Tools: {tot.get('tool_count', 0)}",
        f"  Current footprint: ~{tot.get('current_tokens', 0):,} tokens/turn",
        f"  Optimized target:  ~{tot.get('optimized_tokens', 0):,} tokens/turn "
        f"(reclaimable: ~{tot.get('reclaimable_tokens', 0):,} tokens, -{tot.get('savings_pct', 0.0):.1f}%)",
    ]
    top_tools = budget.get("top_token_draining_tools") or []
    if top_tools:
        lines.append("")
        lines.append("Top Token-Draining MCP Tools:")
        for t in top_tools[:10]:
            flags = []
            if t.get("oversized_description"):
                flags.append(f"desc={t['description_chars']}ch")
            if t.get("oversized_schema"):
                flags.append(f"depth={t['schema_depth']}")
            flag_s = f" [{', '.join(flags)}]" if flags else ""
            lines.append(
                f"  - {t['tool']} ({t['file']}): ~{t['tokens']:,} tokens "
                f"(save ~{t['reclaimable_tokens']:,}){flag_s}"
            )
    servers = budget.get("servers") or []
    if servers:
        lines.append("")
        lines.append("MCP Servers:")
        for s in servers[:10]:
            scope_lbl = "scoped" if s.get("scoped") else "unscoped"
            lines.append(
                f"  - {s['server']} ({s['file']}): ~{s['estimated_runtime_tokens']:,} tokens [{scope_lbl}]"
            )
    recs = budget.get("recommendations") or []
    if recs:
        lines.append("")
        lines.append("Deterministic Compression Recommendations:")
        for r in recs:
            lines.append(f"  * {r}")
    return "\n".join(lines) + "\n"
