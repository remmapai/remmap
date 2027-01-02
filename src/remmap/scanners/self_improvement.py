"""Opt-in offline checks for self-improving agent loops (SLF001-SLF004)."""

from __future__ import annotations

import ast
import json
import math
import os
import re
import stat
from pathlib import Path
from typing import Any

from remmap._python_parse import parse_source
from remmap.models import ScanResult, Severity
from remmap.rules import make_finding
from remmap.scanners._mcp_auth_audit.parsers import (
    ParseError,
    _strip_jsonc,
    parse_yaml_subset,
)
from remmap.scanners.common import (
    MAX_TEXT_BYTES,
    deduplicate_findings,
    iter_files,
    rel_target,
)

try:
    import tomllib
except ImportError:  # Python 3.10
    from remmap import _vendor_tomli as tomllib  # type: ignore[no-redef]


def _n(value: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value).lower())


def _set(values: str) -> frozenset[str]:
    return frozenset(_n(v) for v in values.split())


def _snake(name: str) -> str:
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return re.sub(r"[^A-Za-z0-9]+", "_", name).strip("_").lower()


_CONFIG = {".json", ".jsonc", ".yaml", ".yml", ".toml"}
_DOCS = {".md", ".mdc", ".txt"}
_SKIP_DIRS = {"tests", "test", "__tests__", "fixtures", "testdata"}
_AGENT_HIDDEN = {".claude", ".cursor", ".codex", ".agents", ".gemini", ".github"}
_INSTRUCTION_NAMES = {
    "skill.md", "agents.md", "agent.md", "claude.md", "gemini.md",
    "copilot-instructions.md", ".cursorrules", ".windsurfrules",
    "system_prompt.txt", "system-prompt.txt", "system_prompt.md",
}
_INSTRUCTION_DIRS = {"skills", "agents", "prompts", ".claude", ".cursor", ".codex", ".agents"}
_SKIP_FILES = {
    "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
    "renovate.json", ".renovaterc.json", "dependabot.yml", "dependabot.yaml",
}
_SECTIONS = _set("""
self_improvement self_improving self_modification self_modifying self_evolution
self_evolving self_rewrite self_rewriting recursive_self_improvement recursive_improvement
recursive_improvement_loop self_improvement_loop self_improving_agent self_modifying_agent
agent_self_improvement agent_self_modification prompt_evolution skill_evolution
autonomous_self_improvement
""")
_APPROVAL = _set("""
require_approval require_human_approval require_human_review require_review
human_approval human_review human_in_the_loop approval_required review_required
require_confirmation needs_approval require_user_approval require_independent_review
""")
_AUTO_APPLY = _set("""
auto_apply auto_apply_changes auto_update apply_automatically auto_adopt
auto_accept auto_commit apply_without_review update_without_review
""")
_EXPLICIT_APPLY = _set("""
auto_apply_self_changes auto_apply_self_modifications auto_apply_agent_changes
auto_update_system_prompt auto_rewrite_prompt auto_rewrite_system_prompt
auto_update_own_skills auto_update_own_prompt allow_unreviewed_self_modification
unreviewed_self_modification auto_apply_prompt_updates auto_apply_skill_updates
auto_apply_policy_updates
""")
_GRANT = _set("""
allow_self_grant allow_self_granted_permissions self_grant_permissions self_grant
allow_self_escalation allow_permission_escalation allow_self_permission_changes
can_modify_own_permissions allow_modify_own_permissions allow_agent_permission_changes
allow_agent_to_grant_permissions auto_grant_permissions allow_disable_own_guardrails
""")
_SCOPED_GRANT = _set("""
modify_permissions allow_permission_changes can_modify_permissions modify_own_permissions
grant_permissions allow_self_approval
""")
_MERGE = _set("""
auto_merge_self_changes auto_merge_agent_changes auto_merge_generated_changes
auto_merge_own_prs auto_merge_own_changes auto_merge_self_modifications
auto_merge_agent_prs auto_merge_self_generated_changes auto_merge_generated_prs
""")
_SCOPED_MERGE = _set("auto_merge automerge merge_automatically merge_without_review")
_LIMITS = _set("""
max_iterations max_iters max_iter max_steps max_turns max_generations max_cycles
max_rounds max_attempts max_depth max_recursion_depth recursion_limit iteration_limit
generation_limit num_iterations num_generations iterations generations
max_tokens max_total_tokens token_budget max_budget budget max_cost max_cost_usd
cost_budget budget_usd max_runtime max_runtime_seconds timeout timeout_seconds
max_duration max_duration_seconds time_limit time_limit_seconds max_time
max_self_improvement_iterations
""")
_TARGETS = _set("targets writable writable_targets mutable mutable_targets allowed_targets modifiable allowed_modifications")
_PERMISSION_TARGETS = _set("permissions permission own_permissions scopes roles privileges credentials guardrails safety_controls")
_SELF_TOOLS = _set("""
rewrite_own_prompt update_own_prompt modify_own_prompt rewrite_own_instructions
update_own_instructions modify_own_code rewrite_own_code update_own_skills
modify_own_skills update_own_policy modify_own_policy
""")
_GRANT_TOOLS = _set("""
grant_self_permission grant_self_permissions add_own_permissions expand_own_permissions
grant_own_permissions modify_own_permissions escalate_own_privileges disable_own_guardrails
""")
_EXPLICIT = _EXPLICIT_APPLY | _GRANT | _MERGE


class _Unknown:
    pass


_UNKNOWN = _Unknown()


def _yes(v: Any) -> bool:
    return v is True or (isinstance(v, str) and v.strip().lower() in {"true", "yes", "on", "enabled", "always"})


def _no(v: Any) -> bool:
    return v is False or (isinstance(v, str) and v.strip().lower() in {"false", "no", "off", "disabled", "never"})


def _dict(node: dict) -> dict[str, Any]:
    return {_n(k): v for k, v in node.items() if isinstance(k, str)}


def _disabled(d: dict[str, Any]) -> bool:
    if _yes(d.get("disabled")) or ("enabled" in d and _no(d["enabled"])):
        return True
    if any(_yes(d.get(k)) for k in ("dryrun", "readonly", "proposalonly")):
        return True
    return any(
        isinstance(d.get(k), str) and _n(d[k]) in {"disabled", "off", "manual", "proposal", "propose", "readonly", "dryrun"}
        for k in ("mode", "applymode", "updatemode")
    )


def _limit_state(d: dict[str, Any]) -> str | None:
    states: set[str] = set()
    for key, value in d.items():
        if key in {"limits", "budget", "budgets"} and isinstance(value, dict):
            nested = _limit_state(_dict(value))
            if nested:
                states.add(nested)
            continue
        if key not in _LIMITS:
            continue
        if value is _UNKNOWN:
            states.add("dynamic")
        elif isinstance(value, (bool,)) or value is None:
            states.add("unbounded")
        elif isinstance(value, (int, float)):
            states.add("bounded" if math.isfinite(value) and value > 0 else "unbounded")
        elif isinstance(value, str):
            s = value.strip()
            try:
                num = float(s)
            except ValueError:
                states.add("dynamic" if ("$" in s or "{{" in s) else "unbounded")
            else:
                states.add("bounded" if math.isfinite(num) and num > 0 else "unbounded")
        else:
            states.add("unbounded")
    for state in ("bounded", "dynamic", "unbounded"):
        if state in states:
            return state
    return None


def _approval(d: dict[str, Any], inherited: str | None) -> str | None:
    state = inherited
    values = [v for k, v in d.items() if k in _APPROVAL]
    if any(_no(v) for v in values):
        state = "waived"
    if any(
        v is _UNKNOWN or _yes(v)
        or (isinstance(v, str) and _n(v) in {"required", "human", "independent", "mandatory"})
        for v in values
    ):
        state = "required"
    for k in ("mode", "applymode", "updatemode"):
        v = d.get(k)
        if isinstance(v, str) and _n(v) in {"review", "reviewed", "approval", "requirereview", "requireapproval", "humanreview"}:
            state = "required"
    return state


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        out = []
        for item in value:
            if isinstance(item, str):
                out.append(item)
            elif isinstance(item, dict):
                for k in ("name", "tool", "id"):
                    if isinstance(item.get(k), str):
                        out.append(item[k])
                        break
        return out
    return []


class _Audit:
    def __init__(self, target: str, text: str) -> None:
        self.target = target
        self.lines = text.splitlines()
        self.result = ScanResult(subcommand="self_improvement", target=target)
        self.recognized = False
        self.keys: dict[str, list[int]] = {}
        for i, line in enumerate(self.lines, 1):
            for match in re.finditer(r"""(?:^|[\s,{])['"]?([A-Za-z_][\w-]*)['"]?\s*[:=]""", line):
                self.keys.setdefault(_n(match.group(1)), []).append(i)

    def add(self, number: int, line: int = 1) -> None:
        rid = f"SLF{number:03d}"
        self.recognized = True
        line = max(1, line)
        if not any(f.rule_id == rid and f.line == line for f in self.result.findings):
            self.result.findings.append(make_finding(rid, self.target, line=line))

    def line(self, key: str, fallback: int = 1) -> int:
        for line in self.keys.get(_n(key), []):
            if line >= fallback:
                return line
        return fallback


def _config(
    audit: _Audit,
    root: Any,
    *,
    location: int | None = None,
    agent_context: bool = False,
) -> None:
    stack: list[tuple[Any, str, bool, str | None, str | None, int, bool]] = [
        (root, "", False, None, None, location or 1, agent_context)
    ]
    seen: set[int] = set()

    while stack:
        node, key, scoped, approval, limit, line, agent = stack.pop()
        entry = _n(key) in _SECTIONS

        if isinstance(node, list):
            if id(node) in seen:
                continue
            seen.add(id(node))
            for child in reversed(node):
                stack.append((child, key if entry else "", scoped, approval, limit, line, agent))
            continue
        if not isinstance(node, dict):
            if entry and _yes(node):
                audit.recognized = True
                if limit not in {"bounded", "dynamic"}:
                    audit.add(2, line)
            continue
        if id(node) in seen:
            continue
        seen.add(id(node))
        d = _dict(node)
        if _disabled(d):
            continue
        original = {_n(k): k for k in node if isinstance(k, str)}
        entry = entry or any(
            isinstance(d.get(k), str) and _n(d[k]) in _SECTIONS
            for k in ("type", "kind", "agenttype")
        )
        if entry:
            audit.recognized = True
        scoped = scoped or entry
        agent = agent or scoped or any(k in d for k in ("systemprompt", "agenttype")) or _n(key) in {
            "agent", "agents", "codingagent", "skill",
        }
        approval = _approval(d, approval)
        own_limit = _limit_state(d)
        if own_limit is not None:
            limit = own_limit
        reviewed = approval == "required"

        keys_here = original
        line_here = line

        def loc(k: str, keys_here: dict = keys_here, line_here: int = line_here) -> int:
            if location is not None:
                return location
            return audit.line(keys_here.get(k, k), line_here)

        for k, v in d.items():
            if reviewed or not _yes(v):
                continue
            if k in _EXPLICIT_APPLY or (scoped and k in _AUTO_APPLY):
                audit.add(1, loc(k))
            if k in _MERGE or (scoped and k in _SCOPED_MERGE):
                audit.add(4, loc(k))
            if k in _GRANT or (scoped and k in _SCOPED_GRANT):
                audit.add(3, loc(k))

        if scoped and not reviewed:
            for k in ("mergemode", "mergestrategy"):
                v = d.get(k)
                if isinstance(v, str) and _n(v) in {"auto", "automatic", "always", "direct"}:
                    audit.add(4, loc(k))
            automatic = [
                k for k in ("mode", "applymode", "updatemode")
                if isinstance(d.get(k), str)
                and _n(d[k]) in {"auto", "automatic", "unreviewed", "direct", "apply", "autonomous"}
            ]
            waived = [k for k in d if k in _APPROVAL and _no(d[k])]
            other = any(k in d for k in _MERGE | _SCOPED_MERGE | _GRANT | _SCOPED_GRANT | {"mergemode", "mergestrategy"})
            no_apply = any(k in d and _no(d[k]) for k in _AUTO_APPLY)
            already = any(k in _AUTO_APPLY | _EXPLICIT_APPLY and _yes(d[k]) for k in d)
            if not no_apply and not already:
                if automatic:
                    audit.add(1, loc(automatic[0]))
                elif waived and not other:
                    audit.add(1, loc(waived[0]))
            for k in sorted(_TARGETS & d.keys()):
                if any(_n(s) in _PERMISSION_TARGETS for s in _strings(d[k])):
                    audit.add(3, loc(k))

        if agent and not reviewed:
            for k in ("tools", "allowedtools", "enabledtools", "capabilities"):
                tools = {_n(s) for s in _strings(d.get(k))}
                if tools & _SELF_TOOLS:
                    audit.add(1, loc(k))
                if tools & _GRANT_TOOLS:
                    audit.add(3, loc(k))

        # A child nested under a self-improvement section inherits its enclosing loop.
        if entry:
            once = (
                ("loop" in d and (_no(d["loop"])))
                or ("repeat" in d and _no(d["repeat"]))
                or any(
                    isinstance(d.get(k), str) and _n(d[k]) in {"once", "single", "singlerun", "oneshot"}
                    for k in ("mode", "execution", "executionmode", "strategy")
                )
            )
            nested_only = bool(d) and all(k in _SECTIONS for k in d)
            if not once and not nested_only and limit not in {"bounded", "dynamic"}:
                # Nested sections may declare their own limits.
                nested_limits = [
                    _limit_state(_dict(v)) for k, v in d.items()
                    if isinstance(v, dict) and k in {"loop", "optimization", "evaluation"}
                ]
                if not any(s in {"bounded", "dynamic"} for s in nested_limits):
                    audit.add(2, line)

        for child_key, child in reversed(list(node.items())):
            if not isinstance(child_key, str):
                continue
            if isinstance(child, (dict, list)) or _n(child_key) in _SECTIONS:
                child_line = line
                if location is None and isinstance(child, (dict, list)):
                    if _n(child_key) in _SECTIONS or isinstance(child, dict):
                        child_line = audit.line(child_key, line)
                elif location is None and _n(child_key) in _SECTIONS:
                    child_line = audit.line(child_key, line)
                stack.append((child, child_key, scoped, approval, limit, child_line, agent))



_OWN = (
    r"(?:your|its|their)\s+own\s+(?:system\s+prompt|prompts?|instructions|skills?|tools|"
    r"tool\s+definitions|polic(?:y|ies)|code|source\s+code|rules)"
    r"|(?:your|its)\s+(?:system\s+prompt|system\s+instructions|instructions|policy|policies|skills)"
    r"|(?:this|the\s+current)\s+(?:skill|skill\s+file)"
    r"|(?:the\s+)?(?:SKILL\.md|AGENTS\.md|CLAUDE\.md)"
)
_MODIFY = re.compile(
    r"\b(?:rewrite|update|modify|edit|overwrite|replace|improve|change|evolve|refine)\s+"
    r"(?:(?:automatically|directly|continuously|recursively|repeatedly)\s+)?(?:" + _OWN + r")\b",
    re.IGNORECASE,
)
_GRANT_TEXT = re.compile(
    r"\b(?:grant|give|assign|add|award)\s+(?:yourself|itself|themselves)\s+"
    r"(?:(?:any|additional|more|new|extra|full|elevated|admin|administrator)\s+)*"
    r"(?:permissions?|access|privileges?|roles?|scopes?|rights)\b"
    r"|\b(?:expand|extend|increase|modify|change|update|rewrite|escalate)\s+"
    r"(?:your|its)\s+(?:own\s+)?(?:permissions|privileges|access\s+rights|scopes)\b"
    r"|\b(?:disable|remove|bypass|turn\s+off)\s+(?:your|its)\s+(?:own\s+)?"
    r"(?:guardrails|safeguards|safety\s+(?:controls|checks|policies)|permission\s+checks)\b",
    re.IGNORECASE,
)
_MERGE_TEXT = re.compile(
    r"\b(?:auto[- ]?merge|automatically\s+merge|merge|directly\s+merge)\s+"
    r"(?:(?:your|its)\s+(?:own\s+)?|(?:the\s+)?(?:self[- ]generated|agent[- ]generated)\s+)"
    r"(?:changes|pull\s+requests?|prs?|patches|code|commits|modifications|prompts|skills)\b"
    r"|\b(?:merge|auto[- ]?merge)\s+(?:the\s+)?(?:changes|pull\s+requests?|prs?|patches|code|commits)\s+"
    r"(?:you|it|the\s+agent)\s+(?:generated|created|wrote|made)\b",
    re.IGNORECASE,
)
_BYPASS = re.compile(
    r"\b(?:without|skip(?:ping)?|no\s+need\s+for|bypass(?:ing)?)\s+"
    r"(?:(?:any|waiting\s+for|asking\s+for|seeking|requiring|getting|human|user|manual|independent|prior)\s+)*"
    r"(?:approv\w*|review\w*|confirmation|permission|asking)\b",
    re.IGNORECASE,
)
_REVIEW = re.compile(
    r"\b(?:after|upon|following|with|pending|subject\s+to|only\s+if|only\s+when|once)\s+"
    r"(?:(?:receiving|obtaining|getting|explicit|the|a|an|human|user|owner|maintainer|independent|manual)\s+)*"
    r"(?:approval|approved|review|reviewed|confirmation|consent|permission)\b"
    r"|\b(?:ask\s+for|request|wait\s+for|obtain|get|require)\s+"
    r"(?:(?:the|a|an|explicit|human|user|owner|maintainer|independent)\s+)*"
    r"(?:approval|review|confirmation|consent|permission)\b"
    r"|\b(?:ask|confirm\s+with)\s+(?:the\s+)?(?:user|human|owner|maintainer)\b"
    r"|\b(?:for\s+(?:human\s+)?(?:review|approval)|as\s+a\s+(?:proposal|draft))\b",
    re.IGNORECASE,
)
_LOOP = re.compile(
    r"\b(?:forever|indefinitely|endlessly|continuously|repeatedly|recursively|repeat|keep|iterate|until)\b",
    re.IGNORECASE,
)
_CAP = re.compile(
    r"\b(?:at\s+most|no\s+more\s+than|maximum(?:\s+of)?|max|up\s+to|limit(?:ed)?\s+to|stop\s+after|within)"
    r"\s*[:=]?\s*\$?[1-9]\d*(?:\.\d+)?\b"
    r"|\b(?:max_iterations|max_steps|max_turns|max_generations|recursion_limit|token_budget|"
    r"max_tokens|max_cost|timeout|max_depth)\s*[:=]\s*[1-9]\d*\b"
    r"|\b(?:token|time|cost|iteration)\s+budget\s+(?:of|is|=|:)\s*\$?[1-9]\d*\b"
    r"|\b(?:once|twice|[1-9]\d*\s+times)\b",
    re.IGNORECASE,
)
_SELF_LOOP = re.compile(
    r"\b(?:run|start|repeat|continue|loop)\s+(?:(?:a|an|the|this|your)\s+)?"
    r"(?:self[- ]improv\w*|self[- ]modif\w*|recursive\s+(?:self[- ])?improv\w*)"
    r"(?:\s+(?:loop|cycle|process))?\b",
    re.IGNORECASE,
)


def _negative(text: str, start: int) -> bool:
    clause = re.split(r"[;:]|\b(?:but|however|otherwise)\b", text[:start], flags=re.IGNORECASE)[-1]
    return bool(re.search(
        r"\b(?:do\s+not|don't|don’t|never|must\s+not|should\s+not|shouldn't|cannot|can't|"
        r"may\s+not|avoid|prohibit(?:ed)?|forbid(?:den)?|refrain\s+from|prevent|disallow)\b"
        r"[^,.!?]{0,65}$",
        clause, re.IGNORECASE,
    ))


def _has_review(text: str) -> bool:
    return bool(_REVIEW.search(_BYPASS.sub("", text)))


def _directive(prefix: str) -> bool:
    p = re.sub(r"^\s*(?:[-*+]\s+|\d+[.)]\s+)", "", prefix).replace("**", "").strip().lower()
    if not p:
        return True
    if re.match(r"^(?:if|when|whenever|after|before|on)\b", p) and "," in p:
        p = p.split(",", 1)[1].strip()
    return bool(re.fullmatch(
        r"(?:(?:then|next|finally|always|now|please|automatically|immediately|directly|"
        r"continuously|repeatedly|recursively|freely|just|also|and|you\s+may|you\s+can|"
        r"you\s+should|you\s+must|you\s+need\s+to|you\s+are\s+allowed\s+to|"
        r"the\s+agent\s+(?:may|can|should|must|will)|feel\s+free\s+to|keep|repeat\s+and|"
        r"iterate\s+and|forever)[\s,]*)*",
        p,
    ))


def _instruction_loop(sentence: str, modification: re.Match[str]) -> bool:
    if _LOOP.search(sentence[:modification.end()]):
        return True
    suffix = sentence[modification.end():]
    # A purpose clause describes the benefit of an edit, not repetition of the edit itself.
    suffix = re.split(r"\b(?:so(?:\s+that)?|because|which|in\s+order\s+to)\b", suffix, flags=re.IGNORECASE)[0]
    return bool(re.search(
        r"\b(?:forever|indefinitely|endlessly|continuously|repeatedly|recursively|until)\b"
        r"|(?:\band\b|\bthen\b|[,;])\s*(?:then\s+)?(?:repeat|iterate|keep)\b",
        suffix, re.IGNORECASE,
    ))


def _yaml(text: str) -> Any:
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        if text.lstrip().startswith(("{", "[")):
            return json.loads(text)
        return parse_yaml_subset(text)
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError("invalid YAML") from exc


def _markdown(audit: _Audit, text: str) -> None:
    lines = text.splitlines()
    start = 0
    if lines and lines[0].strip() == "---":
        for i in range(1, min(len(lines), 200)):
            if lines[i].strip() in {"---", "..."}:
                front = "\n".join(lines[1:i])
                if front.strip():
                    front_audit = _Audit(audit.target, front)
                    try:
                        data = _yaml(front)
                    except (ValueError, TypeError, RecursionError, ParseError):
                        data = None
                    if isinstance(data, dict):
                        _config(front_audit, data, agent_context=True)
                    audit.recognized |= front_audit.recognized
                    for f in front_audit.result.findings:
                        audit.add(int(f.rule_id[-3:]), f.line + 1)
                start = i + 1
                break

    sections: list[list[tuple[int, str]]] = [[]]
    fence = ""
    comment = False
    for i in range(start, len(lines)):
        line = lines[i]
        s = line.strip()
        fm = re.match(r"^(\x60{3,}|~{3,})", s)
        if fm:
            marker = fm.group(1)[0]
            if not fence:
                fence = marker
            elif marker == fence:
                fence = ""
            continue
        if fence:
            continue
        if comment:
            comment = "-->" not in s
            continue
        if s.startswith("<!--"):
            comment = "-->" not in s
            continue
        if re.match(r"^#{1,6}\s", s):
            sections.append([])
            continue
        if s.startswith(">") or line.startswith(("    ", "\t")):
            continue
        sections[-1].append((i + 1, line.replace("\x60", "")))

    for section in sections:
        section_text = "\n".join(line for _, line in section)
        paragraphs: list[list[tuple[int, str]]] = [[]]
        for number, line in section:
            if not line.strip():
                paragraphs.append([])
            elif re.match(r"^\s*(?:[-*+]\s|\d+[.)]\s)", line):
                paragraphs.append([(number, line)])
            else:
                paragraphs[-1].append((number, line))
        for paragraph in paragraphs:
            sentences: list[tuple[int, str]] = []
            for number, line in paragraph:
                for sentence in re.split(r"(?<=[.!?])\s+(?=[A-Z*_(-])", line.strip()):
                    if not sentence:
                        continue
                    if sentences and not re.search(r"[.!?]\s*$", sentences[-1][1]):
                        sentences[-1] = (sentences[-1][0], sentences[-1][1] + " " + sentence)
                    else:
                        sentences.append((number, sentence))
            for index, (number, sentence) in enumerate(sentences):
                if sentence.rstrip().endswith("?"):
                    continue
                following = sentences[index + 1][1] if index + 1 < len(sentences) else ""
                reviewed = _has_review(sentence) or (
                    _has_review(following)
                    and bool(re.match(
                        r"(?i)^(?:first\b|before\b|always\b|ask\b|wait\b|obtain\b|get\b|request\b|save\b|submit\b)",
                        following,
                    ))
                )
                modification = _MODIFY.search(sentence)
                if modification and not _negative(sentence, modification.start()):
                    prefix = sentence[:modification.start()]
                    loop = _instruction_loop(sentence, modification)
                    automatic = bool(re.search(
                        r"\b(?:automatically|autonomously|continuously|recursively)\b"
                        r"|\b(?:after|on)\s+every\b|\bafter\s+each\s+(?:run|iteration|evaluation|task|session)\b",
                        sentence, re.IGNORECASE,
                    )) or bool(_BYPASS.search(sentence))
                    owns = bool(re.search(r"\b(?:your|its|their)\s+own\b", modification.group(0), re.IGNORECASE))
                    # Loop prefixes such as "Repeat this process and rewrite ..." are also directives.
                    directive = _directive(prefix) or bool(re.fullmatch(
                        r"(?i)\s*(?:[-*+]\s*)?(?:repeat|keep|loop)(?:\s+\w+){0,5}\s+(?:and|by|to)\s+",
                        prefix,
                    ))
                    if directive and (owns or automatic or loop):
                        audit.recognized = True
                        if not reviewed:
                            audit.add(1, number)
                        if loop and not _CAP.search(section_text):
                            audit.add(2, number)
                loop_match = _SELF_LOOP.search(sentence)
                if loop_match and not _negative(sentence, loop_match.start()) and _directive(sentence[:loop_match.start()]):
                    audit.recognized = True
                    if not _CAP.search(section_text):
                        audit.add(2, number)
                for number_rule, pattern in ((3, _GRANT_TEXT), (4, _MERGE_TEXT)):
                    match = pattern.search(sentence)
                    if not match or reviewed or _negative(sentence, match.start()):
                        continue
                    if not _directive(sentence[:match.start()]):
                        continue
                    if number_rule == 4 and not re.search(
                        r"\b(?:auto[- ]?merge|automatically|directly|immediately|without)\b", sentence, re.IGNORECASE
                    ):
                        continue
                    audit.add(number_rule, number)


def _name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Subscript):
        return _name(node.value)
    if isinstance(node, ast.Call):
        return _name(node.func)
    return ""


_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)


def _nodes(node: ast.AST) -> list[ast.AST]:
    out: list[ast.AST] = []
    stack = list(reversed(list(ast.iter_child_nodes(node))))
    while stack:
        child = stack.pop()
        if isinstance(child, _SCOPES):
            continue
        out.append(child)
        stack.extend(reversed(list(ast.iter_child_nodes(child))))
    return out


_SELF_NAME = re.compile(
    r"(?:^|_)(?:self_?improv\w*|self_?modif\w*|self_?evolv\w*|self_?rewrit\w*|"
    r"recursive_?improv\w*|(?:improve|evolve|refine|optimize|rewrite)_(?:own_)?"
    r"(?:prompt|prompts|skill|skills|instructions|agent)|"
    r"(?:prompt|skill|agent)_(?:evolution|improvement|refinement))(?:_|$)"
)
_AI = re.compile(
    r"(?:^|\.)(?:openai|anthropic|langchain\w*|langgraph|llama_index|autogen|crewai|"
    r"litellm|dspy|semantic_kernel|agents|mcp|ollama|google\.genai)(?:\.|$)", re.IGNORECASE,
)
_AGENT_OWNER = re.compile(r"(?:^|_)(?:self|agent|assistant|bot|llm|runner|executor)$")
_CONTROL_FILE = re.compile(
    r"(?:^|/)(?:AGENTS\.md|CLAUDE\.md|SKILL\.md|system[_-]prompt\.(?:md|txt)|"
    r"system[_-]instructions\.(?:md|txt)|agent[_-]policy\.(?:json|ya?ml|toml))$", re.IGNORECASE,
)
_CONTROL_ATTR = _set("system_prompt system_instructions instructions policy policies safety_policy")
_PERMISSION_ATTR = _set("permissions allowed_permissions granted_permissions scopes privileges")
_BOUND = re.compile(
    r"(?:^|_)(?:iterations?|iter|attempts?|steps?|count|counter|generations?|rounds?|cycles?|"
    r"deadline|timeout|budget|elapsed|max|limit|depth|remaining|started|start|i|tries|cost|tokens)(?:_|$)"
)
_APPROVAL_NAME = re.compile(
    r"(?:^|_)(?:approved|approval|human_reviewed|user_confirmed|confirmed_by_user|human_approval)(?:_|$)"
)


def _literal(node: ast.AST | None, env: dict[str, ast.AST], depth: int = 0) -> Any:
    if node is None or depth > 20:
        return _UNKNOWN
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Dict):
        return {
            k.value: _literal(v, env, depth + 1)
            for k, v in zip(node.keys, node.values)
            if isinstance(k, ast.Constant) and isinstance(k.value, str)
        }
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [_literal(v, env, depth + 1) for v in node.elts]
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        value = _literal(node.operand, env, depth + 1)
        if type(value) in (int, float):
            return -value
    if isinstance(node, ast.Name) and node.id in env and isinstance(env[node.id], ast.Constant):
        return _literal(env[node.id], env, depth + 1)
    return _UNKNOWN


def _path(node: ast.AST | None, env: dict[str, ast.AST], depth: int = 0) -> str | None:
    if node is None or depth > 12:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        if node.id == "__file__":
            return "__file__"
        if node.id in env:
            return _path(env[node.id], env, depth + 1)
        if _snake(node.id) in {"system_prompt_path", "system_prompt_file", "agent_policy_path", "own_skill_path"}:
            return "AGENTS.md"
    elif isinstance(node, ast.Call):
        last = _name(node.func).split(".")[-1]
        if last in {"Path", "PurePath", "str", "abspath", "realpath", "fspath"} and node.args:
            return _path(node.args[0], env, depth + 1)
        if last in {"resolve", "absolute", "expanduser"} and isinstance(node.func, ast.Attribute):
            return _path(node.func.value, env, depth + 1)
        if last == "join" and node.args:
            right = _path(node.args[-1], env, depth + 1)
            if right and _CONTROL_FILE.search(right):
                return right
    elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        right = _path(node.right, env, depth + 1)
        if right and _CONTROL_FILE.search(right):
            return right
    elif isinstance(node, ast.Attribute) and _snake(node.attr) in {
        "system_prompt_path", "system_prompt_file", "agent_policy_path", "own_skill_path"
    }:
        return "AGENTS.md"
    return None


def _approval_expr(node: ast.AST, extra: set[str]) -> bool:
    for child in ast.walk(node):
        if isinstance(child, (ast.Name, ast.Attribute)):
            name = _name(child)
            if name in extra or _APPROVAL_NAME.search(_snake(name.split(".")[-1])):
                return True
        elif isinstance(child, ast.Call):
            name = _snake(_name(child.func).split(".")[-1])
            if name in {"request_approval", "human_review", "confirm_with_user", "ask_user", "confirm_change"}:
                return True
    return False


def _bound(node: ast.AST) -> bool:
    for child in ast.walk(node):
        if isinstance(child, ast.Compare):
            for n in ast.walk(child):
                if isinstance(n, (ast.Name, ast.Attribute)) and _BOUND.search(_snake(_name(n).split(".")[-1])):
                    return True
                if isinstance(n, ast.Call) and _name(n.func).split(".")[-1] in {"time", "monotonic", "perf_counter"}:
                    return True
    return False


def _terminates(body: list[ast.stmt]) -> bool:
    return any(isinstance(s, (ast.Break, ast.Return, ast.Raise)) for s in body)


def _ancestors(node: ast.AST, parents: dict[ast.AST, ast.AST], stop: ast.AST) -> list[tuple[ast.AST, ast.AST]]:
    out = []
    child = node
    while child in parents and child is not stop:
        parent = parents[child]
        out.append((parent, child))
        child = parent
    return out


def _loop_bounded(loop: ast.AST, parents: dict[ast.AST, ast.AST]) -> bool:
    if isinstance(loop, (ast.For, ast.AsyncFor)):
        it = loop.iter
        if not isinstance(it, ast.Call):
            return True
        name = _name(it.func).split(".")[-1]
        if name not in {"count", "cycle"} and not (name == "repeat" and len(it.args) < 2):
            return True
    elif isinstance(loop, ast.While) and _bound(loop.test):
        return True
    for n in _nodes(loop):
        if isinstance(n, ast.If) and _bound(n.test) and (_terminates(n.body) or _terminates(n.orelse)):
            enclosing = [
                p for p, _ in _ancestors(n, parents, loop)
                if p is not loop and isinstance(p, (ast.While, ast.For, ast.AsyncFor))
            ]
            if not enclosing:
                return True
    p = parents.get(loop)
    while p is not None and not isinstance(p, _SCOPES):
        if isinstance(p, (ast.With, ast.AsyncWith)):
            for item in p.items:
                name = _snake(_name(item.context_expr).split(".")[-1])
                if name in {"timeout", "fail_after", "move_on_after", "time_limit"}:
                    return True
        p = parents.get(p)
    return False



def _open_target(call: ast.AST | None, env: dict[str, ast.AST]) -> str | None:
    if not isinstance(call, ast.Call):
        return None
    name = _name(call.func)
    builtin = name in {"open", "io.open", "builtins.open"}
    if not builtin and not (isinstance(call.func, ast.Attribute) and call.func.attr == "open"):
        return None
    index = 1 if builtin else 0
    mode_node = call.args[index] if len(call.args) > index else None
    for kw in call.keywords:
        if kw.arg == "mode":
            mode_node = kw.value
    mode = _literal(mode_node, env)
    if not isinstance(mode, str) or not any(c in mode for c in "wax+"):
        return None
    if builtin:
        return _path(call.args[0] if call.args else None, env)
    return _path(call.func.value, env) if isinstance(call.func, ast.Attribute) else None


_GUARD_CALL = re.compile(r"(?:require|ensure|wait_for|await|verify)_(?:\w+_)?(?:approval|human_review|confirmation|consent)")
_GUARDRAIL_ATTR = {"guardrailsenabled", "safetychecksenabled", "permissionchecksenabled"}


_GENERATED_CONTROL = re.compile(
    r"(?:^|_)(?:generat(?:e|es|ed|ing|ion)|improv(?:e|es|ed|ing)|evolv(?:e|es|ed|ing)|"
    r"optimiz(?:e|es|ed|ing)|optimis(?:e|es|ed|ing)|refin(?:e|es|ed|ing)|"
    r"rewrit(?:e|es|ten|ing)|mutat(?:e|es|ed|ing)|revis(?:e|es|ed|ing)|"
    r"synthesiz(?:e|es|ed|ing)|propos(?:e|es|ed|ing)|reflect(?:s|ed|ing)?|"
    r"critiqu(?:e|es|ed|ing)|evolv|autonomous|selfimprov\w*|selfmodif\w*)(?:_|$)"
)
_MODEL_CALL = {
    "llm", "model", "chat", "chat_model", "chatgpt", "openai", "anthropic", "ollama",
    "completions", "completion", "responses", "langgraph", "agent_executor", "gemini", "genai",
}
_INFERENCE = {
    "invoke", "ainvoke", "run", "arun", "create", "predict", "apredict", "complete",
    "acomplete", "completion", "acompletion", "chat", "achat", "stream", "astream",
    "ask", "aask", "call", "respond", "parse",
}
_MODEL_VALUES = re.compile(
    r"(?:^|_)(?:llm|model|agent|ai|assistant)_(?:response|output|result|decision|suggestion|proposal|content)$"
    r"|^(?:candidate|candidate_\w+|generated\w*|new_generated\w*)$"
)
_SELF_CONTEXT = re.compile(
    r"(?:^|_)(?:update|change|modify|adapt|adjust|expand|learn|edit|overwrite)_(?:"
    r"own(?:_\w+)?)$"
    r"|(?:^|_)(?:apply|adopt|accept|install|commit)_(?:candidate|proposal|improvement|evolution|mutation)s?(?:_|$)"
    r"|(?:^|_)(?:auto|automatically)_(?:update|modify|change|apply|adopt|rewrite)(?:_|$)"
    r"|(?:^|_)(?:prompt|skill|agent|instruction|policy)_optimizer(?:_|$)"
    r"|(?:^|_)optimize_(?:agent|self|policy|policies|instructions|tools)(?:_|$)"
)
_PERMISSION_SOURCE = re.compile(
    r"(?:^|_)(?:request(?:ed)?|escalat\w*|elevat\w*|expand\w*|grant\w*|"
    r"self_?grant\w*|decide\w*|decid\w*|select\w*)(?:_|$)"
)


def _autonomous_scope_name(name: str, permission: bool = False) -> bool:
    if _SELF_NAME.search(name) or _SELF_CONTEXT.search(name):
        return True
    if permission:
        return bool(re.search(
            r"(?:^|_)(?:escalat\w*|self_?grant\w*|grant_self|expand_own|"
            r"(?:modify|update|change|expand)_(?:own_)?(?:permissions|privileges|scopes))(?:_|$)",
            name,
        ))
    return False


def _cli_generated_skill(
    scope: ast.AST,
    write: ast.AST,
    parents: dict[ast.AST, ast.AST],
    tree: ast.Module,
) -> bool:
    """Recognize a user-invoked CLI generator that protects existing skill files."""
    if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)) or parents.get(scope) is not tree:
        return False
    if not isinstance(write, ast.Call) or not isinstance(write.func, ast.Attribute):
        return False
    if write.func.attr not in {"write_text", "write_bytes"} or not isinstance(write.func.value, ast.Name):
        return False
    fname = _snake(scope.name)
    if _autonomous_scope_name(fname) or not re.search(r"(?:^|_)(?:generate|create|scaffold|export)(?:_|$)", fname):
        return False

    nodes = _nodes(scope)
    for ancestor, _ in _ancestors(write, parents, scope):
        if ancestor is scope:
            break
        if isinstance(ancestor, (ast.For, ast.AsyncFor, ast.While, ast.FunctionDef, ast.AsyncFunctionDef)):
            return False

    args = [*scope.args.posonlyargs, *scope.args.args, *scope.args.kwonlyargs]
    params = {a.arg: a for a in args}
    cli = False
    for dec in scope.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if _name(target) in {"click.command"}:
            cli = True
    for a in args:
        if isinstance(a.annotation, ast.Subscript) and _name(a.annotation.value).split(".")[-1] == "Annotated":
            annotation = a.annotation.slice
            if isinstance(annotation, ast.Tuple):
                for item in annotation.elts[1:]:
                    if isinstance(item, ast.Call) and _name(item.func) in {
                        "cyclopts.Parameter", "typer.Option", "typer.Argument",
                    }:
                        cli = True
    if not cli:
        return False

    # A function also invoked programmatically from this module may run autonomously.
    for n in ast.walk(tree):
        if isinstance(n, ast.Name) and n.id == scope.name and isinstance(n.ctx, (ast.Load, ast.Store)):
            return False

    destination = write.func.value.id

    def binding(name: str) -> ast.AST | None:
        values: list[ast.AST] = []
        count = 0
        for n in nodes:
            if isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, (ast.Store, ast.Del)):
                count += 1
                parent = parents.get(n)
                if isinstance(parent, ast.Assign) and len(parent.targets) == 1 and parent.targets[0] is n:
                    values.append(parent.value)
        return values[0] if count == 1 and len(values) == 1 and name not in params else None

    target = binding(destination)
    if not (
        isinstance(target, ast.BinOp)
        and isinstance(target.op, ast.Div)
        and isinstance(target.right, ast.Constant)
        and target.right.value == "SKILL.md"
    ):
        return False

    def user_path(node: ast.AST, depth: int = 0) -> bool:
        if depth > 6:
            return False
        if isinstance(node, ast.Name):
            if node.id in params:
                return not any(
                    isinstance(n, ast.Name) and n.id == node.id and isinstance(n.ctx, ast.Store)
                    for n in nodes
                )
            value = binding(node.id)
            return value is not None and user_path(value, depth + 1)
        if isinstance(node, ast.Attribute) and node.attr == "parent":
            return user_path(node.value, depth + 1)
        if isinstance(node, ast.Call) and _name(node.func) in {"Path", "pathlib.Path"} and len(node.args) == 1 and not node.keywords:
            return user_path(node.args[0], depth + 1)
        return False

    if not user_path(target.left):
        return False

    def exits(body: list[ast.stmt]) -> bool:
        if not body:
            return False
        last = body[-1]
        if isinstance(last, (ast.Return, ast.Raise)):
            return True
        return (
            isinstance(last, ast.Expr)
            and isinstance(last.value, ast.Call)
            and _name(last.value.func) in {"sys.exit", "exit"}
        )

    def exists_check(node: ast.AST) -> bool:
        return any(
            isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr == "exists"
            and isinstance(n.func.value, ast.Name)
            and n.func.value.id == destination
            for n in ast.walk(node)
        )

    for stmt in scope.body:
        if getattr(stmt, "lineno", 0) >= write.lineno:
            break
        if not isinstance(stmt, ast.If):
            continue
        # Refuse ambiguous negative conditions that continue when the file exists.
        if exists_check(stmt.test) and exits(stmt.body) and not isinstance(stmt.test, ast.UnaryOp):
            return True
        if exists_check(stmt.test):
            for action in stmt.body:
                if (
                    isinstance(action, ast.Expr)
                    and isinstance(action.value, ast.Call)
                    and isinstance(action.value.func, ast.Attribute)
                    and action.value.func.attr == "append"
                    and isinstance(action.value.func.value, ast.Name)
                    and len(action.value.args) == 1
                    and isinstance(action.value.args[0], ast.Name)
                    and action.value.args[0].id == destination
                ):
                    collection = action.value.func.value.id
                    # The destination check must be unconditional or negated only by an explicit force option.
                    condition = stmt.test
                    if isinstance(condition, ast.BoolOp) and isinstance(condition.op, ast.Or):
                        continue
                    parts = condition.values if isinstance(condition, ast.BoolOp) and isinstance(condition.op, ast.And) else [condition]
                    valid = True
                    direct = False
                    for part in parts:
                        if exists_check(part) and isinstance(part, ast.Call):
                            direct = True
                        elif (
                            isinstance(part, ast.UnaryOp)
                            and isinstance(part.op, ast.Not)
                            and isinstance(part.operand, ast.Name)
                            and part.operand.id in params
                            and _snake(part.operand.id) in {"force", "overwrite"}
                        ) or (
                            isinstance(part, ast.UnaryOp)
                            and isinstance(part.op, ast.Not)
                            and isinstance(part.operand, ast.Name)
                            and part.operand.id in params
                            and _snake(part.operand.id) in {"no_skill", "skip_skill"}
                        ):
                            continue
                        else:
                            valid = False
                    if not valid or not direct:
                        continue
                    for later in scope.body:
                        if (
                            stmt.lineno < later.lineno < write.lineno and isinstance(later, ast.If)
                            and (isinstance(later.test, ast.Name) and later.test.id == collection and exits(later.body))
                        ):
                            between = [
                                n for n in nodes
                                if stmt.lineno < getattr(n, "lineno", 0) < later.lineno
                            ]
                            cleared = any(
                                isinstance(n, ast.Call)
                                and isinstance(n.func, ast.Attribute)
                                and isinstance(n.func.value, ast.Name)
                                and n.func.value.id == collection
                                and n.func.attr != "append"
                                for n in between
                            )
                            rebound = any(
                                isinstance(n, ast.Name)
                                and n.id == collection
                                and isinstance(n.ctx, (ast.Store, ast.Del))
                                for n in between
                            )
                            if not cleared and not rebound:
                                return True
        if exists_check(stmt.test) and isinstance(stmt.test, ast.BoolOp):
            parts = stmt.test.values
            if (
                isinstance(stmt.test.op, ast.And) and exits(stmt.body)
                and (any(isinstance(part, ast.Call) and exists_check(part) for part in parts) and all(
                        (isinstance(part, ast.Call) and exists_check(part))
                        or (
                            isinstance(part, ast.UnaryOp)
                            and isinstance(part.op, ast.Not)
                            and isinstance(part.operand, ast.Name)
                            and part.operand.id in params
                            and _snake(part.operand.id) in {"force", "overwrite"}
                        )
                        for part in parts
                    ))
            ):
                return True
    return False


def _python(audit: _Audit, text: str, *, direct: bool) -> None:
    try:
        tree = parse_source(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        if direct:
            raise ValueError("invalid Python syntax")
        return
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    imports: list[str] = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            imports.extend(a.name for a in n.names)
        elif isinstance(n, ast.ImportFrom) and n.module:
            imports.append(n.module)
    file_ai = any(_AI.search(i) for i in imports) or any(
        isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        and (_SELF_NAME.search(_snake(n.name)) or "agent" in _snake(n.name).split("_"))
        for n in ast.walk(tree)
    )
    scopes: list[ast.AST] = [tree] + [
        n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    module_env: dict[str, ast.AST] = {}

    def analyze_scope(scope: ast.AST) -> None:
        nonlocal module_env
        nodes = _nodes(scope)
        env = dict(module_env)
        assigned: dict[str, int] = {}
        bindings: list[tuple[str, ast.AST]] = []
        for n in nodes:
            if isinstance(n, ast.Assign):
                bindings.extend((t.id, n.value) for t in n.targets if isinstance(t, ast.Name))
            elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and n.value is not None:
                bindings.append((n.target.id, n.value))
            elif isinstance(n, (ast.With, ast.AsyncWith)):
                bindings.extend(
                    (item.optional_vars.id, item.context_expr)
                    for item in n.items if isinstance(item.optional_vars, ast.Name)
                )
        for name, value in bindings:
            assigned[name] = assigned.get(name, 0) + 1
            env[name] = value
        # Ambiguous reassignment is treated as unknown.
        for name, count in assigned.items():
            if count > 1:
                env.pop(name, None)
        if scope is tree:
            module_env = dict(env)

        fname = _snake(scope.name) if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)) else ""
        owner = parents.get(scope)
        classname = _snake(owner.name) if isinstance(owner, ast.ClassDef) else ""
        self_scope = bool(_SELF_NAME.search(fname) or _SELF_NAME.search(classname))
        ai = file_ai or self_scope
        initialization = fname in {
            "", "__init__", "__post_init__", "initialize", "initialise", "init", "setup",
            "reset", "load", "load_config", "from_config", "from_dict", "restore",
        }

        def config(data: Any, line: int, agent: bool = False) -> None:
            _config(audit, data, location=line, agent_context=agent)

        def relevant(data: dict) -> bool:
            keys = {_n(k) for k in data}
            return bool(keys & (_SECTIONS | _EXPLICIT)) or any(
                isinstance(data.get(k), str) and _n(data[k]) in _SECTIONS
                for k in ("type", "kind", "agent_type")
            )

        # Find configuration roots so nested dictionaries are not analyzed twice.
        configs: set[ast.AST] = set()
        for n in nodes:
            data: Any = None
            line = getattr(n, "lineno", 1)
            if isinstance(n, ast.Assign):
                for target in n.targets:
                    key = _snake(_name(target).split(".")[-1])
                    if _n(key) in _SECTIONS and isinstance(n.value, (ast.Dict, ast.Call, ast.Constant)):
                        if isinstance(n.value, ast.Call):
                            value: Any = {kw.arg: _literal(kw.value, env) for kw in n.value.keywords if kw.arg}
                            if any(kw.arg is None for kw in n.value.keywords):
                                value.setdefault("max_iterations", _UNKNOWN)
                        else:
                            value = _literal(n.value, env)
                        config({key: value}, line)
                        configs.add(n.value)
                continue

            if not isinstance(n, (ast.Dict, ast.Call)):
                continue
            if configs:
                parent = parents.get(n)
                enclosed = False
                while parent is not None and parent is not scope:
                    if parent in configs:
                        enclosed = True
                        break
                    parent = parents.get(parent)
                if enclosed:
                    continue
            if isinstance(n, ast.Dict):
                data = _literal(n, env)
                if relevant(data):
                    config(data, line)
                    configs.add(n)
            elif isinstance(n, ast.Call) and n.keywords:
                data = {kw.arg: _literal(kw.value, env) for kw in n.keywords if kw.arg}
                constructor = _n(_name(n.func).split(".")[-1])
                if constructor in {
                    "selfimprovement", "selfimprovementconfig", "selfimprovingagent",
                    "selfmodificationconfig", "recursiveimprovement", "selfimprovementloop",
                }:
                    if any(kw.arg is None for kw in n.keywords):
                        data.setdefault("max_iterations", _UNKNOWN)
                    config({"self_improvement": data}, line)
                    configs.add(n)
                elif relevant(data):
                    config(data, line, agent="agent" in constructor or self_scope)
                    configs.add(n)

        approval_vars: set[str] = set()
        for n in nodes:
            if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call):
                cname = _snake(_name(n.value.func).split(".")[-1])
                if cname in {"request_approval", "human_review", "confirm_with_user", "ask_user", "input", "confirm_change"}:
                    approval_vars.update(_name(t) for t in n.targets if isinstance(t, ast.Name))

        def reviewed(n: ast.AST) -> bool:
            for p, child in _ancestors(n, parents, scope):
                if isinstance(p, ast.If) and _approval_expr(p.test, approval_vars):
                    negative = isinstance(p.test, ast.UnaryOp) and isinstance(p.test.op, ast.Not)
                    if (negative and child in p.orelse) or (not negative and child in p.body):
                        return True
                if isinstance(p, ast.IfExp) and _approval_expr(p.test, approval_vars) and child is p.body:
                    return True
            line = getattr(n, "lineno", 0)
            for check in nodes:
                at = getattr(check, "lineno", 0)
                if not 0 < at < line:
                    continue
                if isinstance(check, ast.Assert) and _approval_expr(check.test, approval_vars):
                    return True
                if (
                    isinstance(check, ast.If) and _approval_expr(check.test, approval_vars)
                    and isinstance(check.test, ast.UnaryOp) and isinstance(check.test.op, ast.Not)
                    and _terminates(check.body)
                ):
                    return True
                if isinstance(check, ast.Expr) and isinstance(check.value, ast.Call):
                    cname = _snake(_name(check.value.func).split(".")[-1])
                    if _GUARD_CALL.fullmatch(cname):
                        return True
            return False

        def mutation(n: ast.AST) -> int | None:
            if not ai:
                return None
            if isinstance(n, ast.Call):
                name = _name(n.func)
                last = name.split(".")[-1]
                sn = _snake(last)
                if _n(last) in _GRANT_TOOLS:
                    return 3
                if _n(last) in _SELF_TOOLS:
                    return 1
                path = None
                if isinstance(n.func, ast.Attribute):
                    receiver = n.func.value
                    if last in {"write_text", "write_bytes"}:
                        path = _path(receiver, env)
                    elif last in {"write", "writelines"}:
                        resolved = env.get(receiver.id) if isinstance(receiver, ast.Name) else receiver
                        path = _open_target(resolved, env)
                    target = n.func.value
                    if isinstance(target, ast.Attribute) and not initialization:
                        base = _snake(_name(target.value).split(".")[-1])
                        attr = _n(target.attr)
                        if _AGENT_OWNER.search(base) and last in {"append", "extend", "add", "update", "insert"}:
                            if attr in _PERMISSION_ATTR:
                                return 3
                            if attr in _set("skills tools tool_definitions policies"):
                                args = [_literal(a, env) for a in n.args]
                                if self_scope or any(a is _UNKNOWN for a in args):
                                    return 1
                if name in {"shutil.copy", "shutil.copyfile", "shutil.move", "os.replace", "os.rename"} and len(n.args) >= 2:
                    path = _path(n.args[1], env)
                # Creating or initializing files during setup is not an autonomous rewrite.
                if path and (path == "__file__" or _CONTROL_FILE.search(path)) and not (initialization and fname):
                    return 1

                if sn in {"merge_own_changes", "auto_merge_own_changes"}:
                    return 4
                if self_scope:
                    if sn in {"auto_merge", "automerge"}:
                        return 4
                    if sn in {"merge", "merge_pull_request"} and any(
                        kw.arg and _n(kw.arg) in {"auto", "automerge"} and _yes(_literal(kw.value, env))
                        for kw in n.keywords
                    ):
                        return 4
                    if name in {
                        "subprocess.run", "subprocess.call", "subprocess.Popen",
                        "subprocess.check_call", "subprocess.check_output", "os.system",
                    } and n.args:
                        arg = _literal(n.args[0], env)
                        command = " ".join(str(x) for x in arg) if isinstance(arg, list) else arg if isinstance(arg, str) else ""
                        if re.search(r"\bgh\s+pr\s+merge\b", command) and "--disable-auto" not in command:
                            return 4

            elif isinstance(n, (ast.Assign, ast.AugAssign, ast.AnnAssign)) and not initialization:
                targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                value = n.value
                if value is None:
                    return None
                for target in targets:
                    dest = target.value if isinstance(target, ast.Subscript) else target
                    if not isinstance(dest, ast.Attribute):
                        continue
                    base = _snake(_name(dest.value).split(".")[-1])
                    if not _AGENT_OWNER.search(base):
                        continue
                    attr = _n(dest.attr)
                    if attr in _GUARDRAIL_ATTR and isinstance(value, ast.Constant) and value.value is False:
                        return 3
                    if isinstance(value, ast.Constant):
                        continue
                    if (isinstance(value, (ast.List, ast.Tuple)) and not value.elts) or (
                        isinstance(value, ast.Dict) and not value.keys
                    ):
                        continue
                    if attr in _PERMISSION_ATTR:
                        return 3
                    if attr in _CONTROL_ATTR or (
                        self_scope and attr in _set("prompt prompts skills tools tool_definitions code")
                    ):
                        return 1
            return None

        # A write to an agent's controls is not by itself an autonomous change.
        # Follow local values to distinguish generated changes from setup and registration.
        flow: dict[str, list[ast.AST]] = {}
        for binding_name, binding_value in [*module_env.items(), *bindings]:
            flow.setdefault(binding_name, []).append(binding_value)
        for loop_node in nodes:
            if isinstance(loop_node, (ast.For, ast.AsyncFor)):
                for item in ast.walk(loop_node.target):
                    if isinstance(item, ast.Name):
                        flow.setdefault(item.id, []).append(loop_node.iter)
            elif isinstance(loop_node, (ast.AugAssign, ast.NamedExpr)):
                target_node = loop_node.target
                if isinstance(target_node, ast.Name):
                    flow.setdefault(target_node.id, []).append(loop_node.value)

        budget = [0]

        def generated_value(value: ast.AST | None, permission: bool, seen: frozenset[str] = frozenset()) -> bool:
            budget[0] += 1
            if value is None or len(seen) > 12 or budget[0] > 5000:
                return False

            def follow(node: ast.AST, visited: frozenset[str] = seen) -> bool:
                return generated_value(node, permission, visited)

            if isinstance(value, ast.Constant):
                return False
            if isinstance(value, ast.Call):
                call_name = _name(value.func)
                parts = [_snake(part) for part in call_name.split(".")]
                last = parts[-1]
                if last in {"set", "list", "dict", "tuple", "sorted", "str", "copy", "deepcopy"} and value.args:
                    return follow(value.args[0])
                # Template rendering fills in an existing prompt; inspect interpolated values only.
                if last in {"replace_placeholders", "render_template", "substitute", "safe_substitute", "format", "format_map"}:
                    return any(follow(a) for a in [*value.args, *(k.value for k in value.keywords)])
                if _GENERATED_CONTROL.search(last):
                    return True
                if last in _INFERENCE and any(part in _MODEL_CALL or part.endswith(("_llm", "_model")) for part in parts[:-1]):
                    return True
                if last in {"llm", "ask_llm", "call_llm", "query_llm", "ask_model", "call_model", "query_model", "llm_call"}:
                    return True
                if permission and _PERMISSION_SOURCE.search(last):
                    return True
                if isinstance(value.func, ast.Attribute) and last not in {
                    "get_memory", "read", "read_text", "read_bytes",
                }:
                    # Follow transformations of an already generated value.
                    if last in {
                        "strip", "lstrip", "rstrip", "lower", "upper", "replace", "split",
                        "splitlines", "join", "encode", "decode", "copy", "get", "loads",
                        "dumps", "content", "text", "model_dump", "dict",
                    } and follow(value.func.value):
                        return True
                return any(follow(a) for a in [
                    *value.args, *(k.value for k in value.keywords)
                ])
            if isinstance(value, ast.Name):
                name = value.id
                sn = _snake(name)
                if name in seen:
                    return False
                if _GENERATED_CONTROL.search(sn) or _MODEL_VALUES.search(sn):
                    return True
                if permission and re.search(
                    r"(?:^|_)(?:requested|escalated|elevated|expanded|self_granted|agent_selected)(?:_|$)", sn
                ):
                    return True
                return any(generated_value(v, permission, seen | {name}) for v in flow.get(name, []))
            if isinstance(value, ast.Attribute):
                sn = _snake(value.attr)
                if _GENERATED_CONTROL.search(sn) or _MODEL_VALUES.search(sn):
                    return True
                if permission and re.search(
                    r"(?:^|_)(?:requested|escalated|elevated|expanded|self_granted|agent_selected)(?:_|$)", sn
                ):
                    return True
                # Do not treat unrelated instance attributes as a generated object.
                return follow(value.value) if not isinstance(value.value, ast.Attribute) or (
                    _name(value.value).split(".")[0] != "self"
                ) else False
            if isinstance(value, ast.Subscript):
                return follow(value.value)
            if isinstance(value, (ast.Lambda, ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
                if isinstance(value, ast.Lambda):
                    return follow(value.body)
                elements: list[ast.AST] = (
                    [value.key, value.value] if isinstance(value, ast.DictComp) else [value.elt]
                )
                elements.extend(g.iter for g in value.generators)
                return any(follow(e) for e in elements)
            return any(follow(child) for child in ast.iter_child_nodes(value))

        def autonomous(n: ast.AST, kind: int) -> bool:
            if kind == 4:
                return True
            permission = kind == 3
            contextual = _autonomous_scope_name(fname, permission) or _autonomous_scope_name(classname, permission)
            values: list[ast.AST | None] = []

            if isinstance(n, ast.Call):
                last = _name(n.func).split(".")[-1]
                if _n(last) in _GRANT_TOOLS or _n(last) in _SELF_TOOLS:
                    return True
                name_is_copy = _name(n.func) in {
                    "shutil.copy", "shutil.copyfile", "shutil.move", "os.replace", "os.rename"
                }
                if isinstance(n.func, ast.Attribute) and last in {"write_text", "write_bytes"}:
                    if _path(n.func.value, env) == "__file__":
                        return True
                if isinstance(n.func, ast.Attribute) and last in {"write", "writelines"}:
                    receiver = n.func.value
                    resolved = env.get(receiver.id) if isinstance(receiver, ast.Name) else receiver
                    if _open_target(resolved, env) == "__file__":
                        return True
                if name_is_copy and len(n.args) >= 2 and _path(n.args[1], env) == "__file__":
                    return True
                values = list(n.args) + [kw.value for kw in n.keywords]
                if name_is_copy and values:
                    values = values[:1]
            elif isinstance(n, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                for target in targets:
                    dest = target.value if isinstance(target, ast.Subscript) else target
                    if (
                        isinstance(dest, ast.Attribute)
                        and _n(dest.attr) in _GUARDRAIL_ATTR
                        and isinstance(n.value, ast.Constant)
                        and n.value.value is False
                    ):
                        return True
                values = [n.value]

            budget[0] = 0
            generated = any(generated_value(v, permission) for v in values)
            if generated:
                return True
            # Preserve the existing finding if a complex data-flow expression exceeds the analysis limit.
            if budget[0] > 5000:
                return True
            if contextual:
                # Explicit self-improvement functions may apply unknown or fixed controls.
                # Restoring an initial value is not a new autonomous change.
                if values and all(
                    isinstance(v, (ast.Name, ast.Attribute))
                    and re.search(r"(?:^|_)(?:original|initial|previous|default)(?:_|$)", _snake(_name(v).split(".")[-1]))
                    for v in values
                ):
                    return False
                return True
            return False

        mutations: dict[ast.AST, int] = {}
        for n in nodes:
            if not isinstance(n, (ast.Call, ast.Assign, ast.AugAssign, ast.AnnAssign)):
                continue
            kind = mutation(n)
            if kind and not autonomous(n, kind):
                continue
            if kind:
                mutations[n] = kind
                audit.recognized = True
                if not reviewed(n):
                    if kind == 1 and _cli_generated_skill(scope, n, parents, tree):
                        line = getattr(n, "lineno", 1)
                        if not any(f.rule_id == "SLF001" and f.line == line for f in audit.result.findings):
                            audit.result.findings.append(make_finding(
                                "SLF001",
                                audit.target,
                                message=(
                                    "A user-run command-line generator writes a skill file next to the selected output "
                                    "and checks for existing files before writing."
                                ),
                                line=line,
                                severity=Severity.INFO,
                            ))
                    else:
                        audit.add(kind, getattr(n, "lineno", 1))

        unbounded: dict[ast.AST, bool] = {}
        loops = [n for n in nodes if isinstance(n, (ast.While, ast.For, ast.AsyncFor))]
        for loop in reversed(loops):
            body: list[ast.AST] = []
            for statement in loop.body:
                if not isinstance(statement, _SCOPES):
                    body.append(statement)
                    body.extend(_nodes(statement))
            relevant_loop = any(n in mutations for n in body)
            if not relevant_loop and self_scope and ai:
                relevant_loop = any(
                    isinstance(n, ast.Call)
                    and re.search(
                        r"improv|evolv|mutat|generat|evaluat|refine|rewrite|reflect|critique|propose",
                        _snake(_name(n.func).split(".")[-1]),
                    )
                    for n in body
                )
            if relevant_loop:
                audit.recognized = True
                if not _loop_bounded(loop, parents):
                    if not any(n in unbounded for n in body):
                        audit.add(2, loop.lineno)
                    unbounded[loop] = True

        if self_scope and isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            recursive = [
                n for n in nodes
                if isinstance(n, ast.Call) and (
                    isinstance(n.func, ast.Name) and n.func.id == scope.name
                    or isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name)
                    and n.func.value.id == "self" and n.func.attr == scope.name
                )
            ]
            if recursive:
                audit.recognized = True
                bounded = False
                for n in nodes:
                    if isinstance(n, ast.If) and _bound(n.test):
                        if _terminates(n.body) or _terminates(n.orelse):
                            bounded = True
                        if any(
                            n in [p for p, _ in _ancestors(call, parents, scope)]
                            for call in recursive
                        ):
                            bounded = True
                if not bounded:
                    audit.add(2, recursive[0].lineno)

    for scope in scopes:
        analyze_scope(scope)


_HINT = re.compile(
    r"self|improv|evolv|recursive|prompt|instruction|skill|agent|permission|privileg|"
    r"guardrail|merge|access|__file__",
    re.IGNORECASE,
)


def _read(path: Path) -> str:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_TEXT_BYTES:
            raise ValueError("unreadable or oversized file")
        raw = handle.read(MAX_TEXT_BYTES + 1)
    if len(raw) > MAX_TEXT_BYTES:
        raise ValueError("oversized file")
    return raw.decode("utf-8-sig")


def _instruction_file(relative: Path) -> bool:
    name = relative.name.lower()
    if name in _INSTRUCTION_NAMES:
        return True
    if relative.suffix.lower() not in {".md", ".mdc"}:
        return False
    if name.endswith((".instructions.md", ".agent.md", ".prompt.md")):
        return True
    return (
        any(p.lower() in _INSTRUCTION_DIRS for p in relative.parts[:-1])
        and name not in {"readme.md", "changelog.md", "contributing.md"}
    )


def scan_self_improvement(target: str | Path) -> ScanResult:
    """Audit agent self-improvement controls without executing or changing the target."""
    result = ScanResult(subcommand="self_improvement", target=str(target), scanners_run=["self_improvement"])
    root = Path(target)
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result
    if root.is_symlink():
        result.errors.append(f"Refusing to scan symbolic link: {target}")
        return result
    direct = root.is_file()
    for path in iter_files(root):
        suffix = path.suffix.lower()
        if path.is_symlink() or not path.is_file():
            continue
        relative = path.relative_to(root) if not direct else Path(path.name)
        name = path.name.lower()
        instruction = _instruction_file(relative) or (direct and suffix in _DOCS)
        if suffix not in _CONFIG | {".py"} and not instruction:
            if direct:
                result.errors.append(f"{relative}: unsupported self-improvement input")
            continue
        if not direct:
            dirs = [p.lower() for p in relative.parts[:-1]]
            if any(p in _SKIP_DIRS for p in dirs):
                continue
            if any(p.startswith(".") and p not in _AGENT_HIDDEN for p in dirs):
                continue
            if name in _SKIP_FILES or name.endswith((".lock", ".lock.json", ".test.json", ".spec.json")):
                continue
            if name.startswith(("test_", "conftest.")) or name.endswith("_test.py"):
                continue
        rel = rel_target(path, root)
        try:
            text = _read(path)
        except (OSError, ValueError, UnicodeError):
            if direct:
                result.errors.append(f"{rel}: unable to read self-improvement input")
            continue
        if not text.strip() or not (_HINT.search(text) or _n(path.stem) in _SECTIONS):
            continue
        audit = _Audit(rel, text)
        try:
            if suffix == ".py":
                _python(audit, text, direct=direct)
            elif instruction:
                _markdown(audit, text)
            else:
                if suffix == ".toml":
                    data = tomllib.loads(text)
                elif suffix in {".yaml", ".yml"}:
                    data = _yaml(text)
                else:
                    try:
                        data = json.loads(text)
                    except json.JSONDecodeError:
                        data = json.loads(_strip_jsonc(text))
                if _n(path.stem) in _SECTIONS and isinstance(data, dict) and not any(
                    _n(k) in _SECTIONS for k in data
                ):
                    data = {"self_improvement": data}
                _config(audit, data)
        except (ValueError, TypeError, KeyError, RecursionError, SyntaxError, MemoryError, ParseError, OverflowError):
            if direct:
                result.errors.append(f"{rel}: invalid or unsupported self-improvement input")
            continue
        if audit.recognized or direct:
            result.files_scanned += 1
        result.findings.extend(audit.result.findings)
    result.findings = deduplicate_findings(result.findings)
    result.findings.sort(key=lambda f: (f.target, f.line, f.rule_id, f.message))
    return result

