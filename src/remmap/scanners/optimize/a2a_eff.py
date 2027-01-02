"""AI-for-AI optimization checks: strict tool/agent schemas, handoff budgets, and tiered model routing."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

from remmap._python_parse import parse_source as _parse_python_source
from remmap.models import Finding
from remmap.rules import make_finding
from remmap.scanners.common import is_fixture_path, line_number_for_offset, line_snippet

_FRONTIER_MODEL_RE = re.compile(
    r"""["'](claude-(?:3-)?opus[^"']*|o1(?:-pro)?|o3(?:-pro)?|gpt-5-pro|gemini-2\.5-pro)["']""",
    re.IGNORECASE,
)
_LOOP_CONTEXT_RE = re.compile(
    r"\b(classify|router|route_|triage|extract_|summarize_batch|for\s+\w+\s+in\s+|while\s+True)\b",
    re.IGNORECASE,
)
_HANDOFF_RE = re.compile(
    r"\b(handoff|delegate_to|spawn_agent|subagent|AgentTeam|Crew\(|AutoGen|Swarm\()\b",
    re.IGNORECASE,
)
_BUDGET_RE = re.compile(
    r"\b(max_tokens|max_turns|max_steps|max_iterations|token_budget|cost_limit|timeout)\b",
    re.IGNORECASE,
)


_DELEGATION_NAMES = re.compile(
    r"(?:handoffs?|delegate_to|delegate|delegateto|spawn_agent|spawnagent|"
    r"transfer_to(?:_\w+)?|transferto\w*|send_message_to_agent|subagents?|"
    r"agentteam|crew|swarm|roundrobingroupchat|selectorsgroupchat|magenticonegroupchat|"
    r"transfer_handoff|create_handoff|createhandoff|invoke_subagent|run_subagent)",
    re.I,
)
_CONTROL_BUDGET = re.compile(
    r"\b(max_tokens|max_turns|max_steps|max_iterations|max_iter|max_round|max_rounds|"
    r"token_budget|cost_limit|timeout|recursion_limit|maxTokens|maxTurns|maxSteps|"
    r"maxIterations|max_output_tokens|maxOutputTokens|stopWhen|AbortSignal|"
    r"termination_condition|max_consecutive_auto_reply|deadline)\b"
)
_JS_LEX = re.compile(
    r"//[^\n]*|/\*[\s\S]*?\*/|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|"
    + re.escape(chr(96)) + r"(?:\\[\s\S]|[^" + re.escape(chr(96)) + r"\\])*" + re.escape(chr(96))
)


def _mask_js(text: str) -> str:
    def blank(m: re.Match[str]) -> str:
        return "\n".join(" " * len(part) for part in m.group(0).split("\n"))
    return _JS_LEX.sub(blank, text)


def _delegation_line(text: str, suffix: str) -> int | None:
    if suffix == ".py":
        try:
            tree = _parse_python_source(text)
        except (SyntaxError, ValueError):
            return None
        parents: dict[ast.AST, ast.AST] = {}
        aliases: dict[str, str] = {}
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                parents[child] = parent
            if isinstance(parent, ast.ImportFrom):
                for alias in parent.names:
                    aliases[alias.asname or alias.name] = alias.name
        found: list[int] = []
        scope_budgets: dict[ast.AST, bool] = {}
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ""
            name = aliases.get(name, name)
            delegated = bool(_DELEGATION_NAMES.fullmatch(name))
            if not delegated:
                for kw in node.keywords:
                    if kw.arg in ("handoffs", "subagents", "agents", "members") and name in (
                        "Agent", "AgentTeam", "Crew", "create_supervisor", "create_deep_agent",
                        "create_swarm", "Supervisor", "Orchestrator",
                    ):
                        if not (isinstance(kw.value, (ast.List, ast.Tuple)) and not kw.value.elts):
                            delegated = True
            if not delegated:
                continue
            guarded = False
            cur: ast.AST = node
            first = True
            while not guarded:
                source = ast.get_source_segment(text, cur) if first else ""
                if first and source and _CONTROL_BUDGET.search(source):
                    guarded = True
                first = False
                if cur not in parents:
                    break
                cur = parents[cur]
                if isinstance(cur, ast.Call):
                    outer = cur.func
                    outer_name = outer.attr if isinstance(outer, ast.Attribute) else outer.id if isinstance(outer, ast.Name) else ""
                    if outer_name in ("wait_for", "timeout", "fail_after") or any(
                        kw.arg and _CONTROL_BUDGET.fullmatch(kw.arg) for kw in cur.keywords
                    ):
                        guarded = True
                if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module)):
                    # Limits declared directly in the enclosing orchestration scope.
                    if cur not in scope_budgets:
                        scope_guarded = False
                        stack: list[ast.AST] = list(cur.body)
                        while stack and not scope_guarded:
                            item = stack.pop()
                            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                                continue
                            if isinstance(item, ast.keyword) and item.arg and _CONTROL_BUDGET.fullmatch(item.arg):
                                scope_guarded = True
                            elif isinstance(item, ast.Name) and _CONTROL_BUDGET.fullmatch(item.id):
                                scope_guarded = True
                            elif isinstance(item, ast.Attribute) and _CONTROL_BUDGET.fullmatch(item.attr):
                                scope_guarded = True
                            elif isinstance(item, ast.Constant) and isinstance(item.value, str) and _CONTROL_BUDGET.fullmatch(item.value):
                                scope_guarded = True
                            stack.extend(ast.iter_child_nodes(item))
                        scope_budgets[cur] = scope_guarded
                    guarded = guarded or scope_budgets[cur]
                    break
            if not guarded:
                found.append(node.lineno)
        return min(found) if found else None

    code = _mask_js(text)
    # Existing JS budgets apply at file scope.
    if _CONTROL_BUDGET.search(code):
        return None
    for m in re.finditer(r"\b([A-Za-z_$][\w$]*)\s*\(", code):
        name = m.group(1)
        line_start = code.rfind("\n", 0, m.start()) + 1
        prefix = code[line_start:m.start()]
        if re.search(r"\b(?:function\*?|class)\s*$", prefix):
            continue
        if _DELEGATION_NAMES.fullmatch(name):
            return code.count("\n", 0, m.start()) + 1
    # Agent({ handoffs: [...] }) and handoff arrays registered on an agent.
    for m in re.finditer(r"\b(?:handoffs|subagents)\s*:\s*\[\s*[^\s\]]", code):
        return code.count("\n", 0, m.start()) + 1
    return None


def scan_a2a_efficiency(path: Path, text: str, rel: str) -> list[Finding]:
    """Detect AI-for-AI schema looseness, unbudgeted multi-agent handoffs, and frontier-model overuse."""
    findings: list[Finding] = []
    suffix = path.suffix.lower()

    # OPT-A2A-001: JSON tool / agent-card schemas missing additionalProperties: false or required
    if suffix == ".json" and ('"inputSchema"' in text or '"parameters"' in text):
        try:
            data = json.loads(text)
        except Exception:
            data = None
        if isinstance(data, dict):
            tools = data.get("tools") or data.get("skills") or []
            if isinstance(tools, list):
                loose: list[str] = []
                for idx, item in enumerate(tools):
                    if not isinstance(item, dict):
                        continue
                    schema = item.get("inputSchema") or item.get("parameters")
                    if not isinstance(schema, dict) or schema.get("type") != "object":
                        continue
                    props = schema.get("properties")
                    if isinstance(props, dict) and len(props) >= 2:
                        if schema.get("additionalProperties") is not False and not schema.get("required"):
                            loose.append(str(item.get("name") or item.get("id") or f"tool[{idx}]"))
                if loose:
                    findings.append(
                        make_finding(
                            "OPT-A2A-001",
                            target=rel,
                            line=1,
                            evidence=f"{len(loose)} schema(s) lack additionalProperties:false and required: {', '.join(loose[:5])}",
                        )
                    )

    # OPT-A2A-002 & OPT-COST-006 on Python / TS / JS agent code (comments and test/fixture paths excluded)
    if suffix in (".py", ".ts", ".tsx", ".js", ".mjs") and not is_fixture_path(path):
        rel_l = rel.lower()
        if any(tok in rel_l for tok in (".test.", ".spec.", "_test.", "/tests/", "/__tests__/")):
            return findings
        stripped_lines = []
        for ln in text.splitlines():
            s = ln.lstrip()
            if s.startswith(("#", "//", "/*", "*")):
                stripped_lines.append("")
            else:
                stripped_lines.append(ln)
        code_only = "\n".join(stripped_lines)
        delegation_line = _delegation_line(text, suffix) if (_HANDOFF_RE.search(text) or _DELEGATION_NAMES.search(text)) else None
        if delegation_line is not None:
            line_no = delegation_line
            findings.append(
                make_finding(
                    "OPT-A2A-002",
                    target=rel,
                    line=line_no,
                    evidence=line_snippet(text, line_no),
                )
            )
        fm = _FRONTIER_MODEL_RE.search(code_only)
        if fm and _LOOP_CONTEXT_RE.search(code_only):
            line_no = line_number_for_offset(code_only, fm.start())
            findings.append(
                make_finding(
                    "OPT-COST-006",
                    target=rel,
                    line=line_no,
                    evidence=line_snippet(text, line_no),
                )
            )

    return findings
