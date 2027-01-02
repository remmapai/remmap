"""Offline audit of AI spend anomalies and denial-of-wallet patterns."""

from __future__ import annotations

import ast
import itertools
import json
import math
import os
import re
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from statistics import median
from typing import Any

from remmap._python_parse import literal_source as _literal_python_source
from remmap._python_parse import parse_source as _parse_python_source
from remmap.models import ScanResult
from remmap.rules import make_finding
from remmap.scanners._api_audit.yaml_parser import YAMLParseError, parse_yaml_with_lines
from remmap.scanners.common import (
    FIXTURE_DIR_NAMES,
    SKIP_DIRS,
    deduplicate_findings,
    rel_target,
    safe_read_text,
)

_SKIP = (
    {s.lower() for s in SKIP_DIRS}
    | set(FIXTURE_DIR_NAMES)
    | {
        "tests",
        "test",
        "__tests__",
        "testing",
        "bench",
        "benchmark",
        "benchmarks",
        "evals",
        "eval",
        "datasets",
        "dataset",
        "corpus",
        "vendor",
        "third_party",
        "site-packages",
    }
)
_EXTS = {".json", ".jsonl", ".ndjson", ".yaml", ".yml", ".py"}
_COST = (
    "cost_usd",
    "total_cost_usd",
    "gen_ai.usage.cost",
    "llm.cost.total",
    "llm.cost",
    "calculatedTotalCost",
    "response_cost",
)
_INPUT = (
    "input_tokens",
    "prompt_tokens",
    "gen_ai.usage.input_tokens",
    "gen_ai.usage.prompt_tokens",
    "llm.token_count.prompt",
)
_OUTPUT = (
    "output_tokens",
    "completion_tokens",
    "gen_ai.usage.output_tokens",
    "gen_ai.usage.completion_tokens",
    "llm.token_count.completion",
)
_TOTAL = ("total_tokens", "gen_ai.usage.total_tokens", "llm.token_count.total")
_SPEND_PARAMS = {
    "max_tokens",
    "max_completion_tokens",
    "max_output_tokens",
    "n",
    "best_of",
    "num_retries",
    "max_retries",
    "max_iterations",
    "max_turns",
    "max_steps",
    "recursion_limit",
    "candidate_count",
    "num_candidates",
    "model",
}
_LIMITS = {
    "max_fanout",
    "max_fan_out",
    "fanout_limit",
    "max_children",
    "max_child_calls",
    "max_calls",
    "max_tool_calls",
    "max_model_calls",
    "max_iterations",
    "max_turns",
    "max_steps",
    "max_budget",
    "budget_usd",
    "max_cost_usd",
    "session_budget_usd",
    "max_total_tokens",
    "token_budget",
    "max_agents",
    "max_subagents",
}


def _num(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, str):
        value = value.strip()
        if not re.fullmatch(r"[+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?", value):
            return None
    if not isinstance(value, (int, float, str)):
        return None
    try:
        result = float(value)
    except (ValueError, OverflowError):
        return None
    return result if math.isfinite(result) and result >= 0 else None


def _positive(value: Any) -> bool:
    n = _num(value)
    return n is not None and n > 0


def _id(value: Any) -> str | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (str, int)) and str(value) != "":
        return str(value)
    return None


def _first(data: dict[str, Any], keys: Any) -> Any:
    for key in keys:
        if key in data and data[key] is not None:
            return data[key]
    return None


def _number(data: dict[str, Any], keys: Any) -> float | None:
    for key in keys:
        n = _num(data.get(key))
        if n is not None:
            return n
    return None


def _decode(value: Any, depth: int = 0) -> Any:
    if depth > 12 or not isinstance(value, dict):
        return value
    for key in ("stringValue", "intValue", "doubleValue", "boolValue"):
        if key in value:
            return value[key]
    if "arrayValue" in value:
        arr = value["arrayValue"]
        values = arr.get("values", []) if isinstance(arr, dict) else []
        return (
            [_decode(v, depth + 1) for v in values] if isinstance(values, list) else []
        )
    if "kvlistValue" in value:
        kv = value["kvlistValue"]
        return _attrs(kv.get("values", []), depth + 1) if isinstance(kv, dict) else {}
    return value


def _attrs(value: Any, depth: int = 0) -> dict[str, Any]:
    if isinstance(value, dict):
        return {str(k): _decode(v, depth + 1) for k, v in value.items()}
    out: dict[str, Any] = {}
    if isinstance(value, list):
        for item in value:
            if isinstance(item, dict) and isinstance(item.get("key"), str):
                out[item["key"]] = _decode(item.get("value"), depth + 1)
    return out


def _norm(name: Any) -> str:
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(name))
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")


def _env(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    return bool(
        re.fullmatch(
            r"(?:os\.environ/[A-Za-z_]\w*|env:[A-Za-z_]\w*|[\$][A-Z_][A-Z0-9_]*|"
            r"[\$]\{[A-Za-z_]\w*\})",
            value.strip(),
        )
    )


def _time(data: dict[str, Any]) -> float | None:
    value = _first(
        data,
        (
            "startTimeUnixNano",
            "start_time_unix_nano",
            "timestamp",
            "ts",
            "start_time",
            "startTime",
        ),
    )
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (ValueError, TypeError, OverflowError):
        if not isinstance(value, str):
            return None
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                return None
            return dt.timestamp()
        except (ValueError, OverflowError, OSError):
            return None
    if not math.isfinite(number):
        return None
    for threshold, divisor in ((1e17, 1e9), (1e14, 1e6), (1e11, 1e3)):
        if number > threshold:
            return number / divisor
    return number


@dataclass(eq=False)
class _Event:
    line: int
    data: dict[str, Any]
    group: tuple[str, str]
    kind: str
    operation: str
    span: str | None
    parent: str | None
    trace: str
    cost: float | None
    input_tokens: float | None
    output_tokens: float | None
    tokens: float | None
    time: float | None


def _records(obj: Any, line: int = 1) -> list[tuple[int, dict[str, Any]]]:
    out: list[tuple[int, dict[str, Any]]] = []
    stack: list[tuple[Any, dict[str, Any], int]] = [(obj, {}, 0)]
    containers = (
        "resourceSpans",
        "resource_spans",
        "scopeSpans",
        "scope_spans",
        "instrumentationLibrarySpans",
        "spans",
        "events",
        "traces",
    )
    while stack:
        current, inherited, depth = stack.pop()
        if depth > 30:
            continue
        if isinstance(current, list):
            for item in reversed(current):
                stack.append((item, inherited, depth + 1))
            continue
        if not isinstance(current, dict):
            continue
        context = dict(inherited)
        for key in (
            "session_id",
            "sessionId",
            "trace_id",
            "traceId",
            "conversation_id",
        ):
            if _id(current.get(key)) is not None:
                context[key] = current[key]
        resource = current.get("resource")
        if isinstance(resource, dict):
            ra = _attrs(resource.get("attributes"))
            for key in ("session.id", "gen_ai.conversation.id"):
                if key in ra:
                    context[key] = ra[key]
        container = next(
            (current[k] for k in containers if isinstance(current.get(k), list)), None
        )
        if container is not None:
            stack.append((container, context, depth + 1))
            continue
        data = dict(context)
        data.update(_attrs(current.get("attributes")))
        usage = _first(current, ("usage", "usageDetails", "token_usage"))
        if isinstance(usage, dict):
            data.update(
                {str(k): v for k, v in usage.items() if k not in ("input", "output")}
            )
            if isinstance(current.get("usageDetails"), dict):
                for key in ("input", "output"):
                    if usage.get(key) is not None:
                        data[key + "_tokens"] = usage[key]
        data.update({k: v for k, v in current.items() if k != "attributes"})
        out.append((line, data))
    return out


def _load(text: str, suffix: str) -> list[tuple[int, Any]]:
    if suffix in (".jsonl", ".ndjson"):
        rows: list[tuple[int, Any]] = []
        for n, line in enumerate(text.splitlines(), 1):
            if line.strip():
                try:
                    rows.append((n, json.loads(line)))
                except (ValueError, RecursionError):
                    continue
        return rows
    try:
        return [(1, json.loads(text))]
    except (ValueError, RecursionError):
        return []


def _event(line: int, d: dict[str, Any]) -> _Event:
    tool = _id(_first(d, ("tool", "tool_name", "gen_ai.tool.name", "tool.name")))
    model = _id(
        _first(
            d,
            (
                "model",
                "gen_ai.response.model",
                "gen_ai.request.model",
                "llm.model_name",
            ),
        )
    )
    types = {
        str(d.get(k, "")).lower()
        for k in (
            "gen_ai.operation.name",
            "openinference.span.kind",
            "run_type",
            "type",
            "kind",
        )
    }
    name = _id(d.get("name"))
    kind, operation = "", ""
    if tool or types & {"tool", "execute_tool", "call_tool", "mcp_tool"}:
        kind, operation = "tool", tool or name or "tool"
    elif types & {"invoke_agent", "agent", "create_agent", "chain", "workflow"}:
        kind, operation = "agent", name or model or "agent"
    elif model or types & {
        "llm",
        "chat",
        "generation",
        "text_completion",
        "generate_content",
        "embeddings",
    }:
        kind, operation = "model", model or name or "model"
    session = _id(
        _first(
            d,
            (
                "session_id",
                "sessionId",
                "session.id",
                "gen_ai.conversation.id",
                "conversation_id",
            ),
        )
    )
    trace = _id(_first(d, ("trace_id", "traceId", "traceID"))) or ""
    group = (
        ("session", session)
        if session is not None
        else (("trace", trace) if trace else ("file", ""))
    )
    cost = _number(d, _COST)
    if (
        cost is None
        and str(_first(d, ("currency", "cost_currency")) or "").upper() == "USD"
    ):
        cost = _number(d, ("cost", "total_cost"))
    inp = _number(d, _INPUT)
    out = _number(d, _OUTPUT)
    total = _number(d, _TOTAL)
    if total is None and (inp is not None or out is not None):
        total = (inp or 0) + (out or 0)
    return _Event(
        line=line,
        data=d,
        group=group,
        kind=kind,
        operation=operation,
        span=_id(_first(d, ("span_id", "spanId", "id"))),
        parent=_id(
            _first(
                d,
                (
                    "parent_span_id",
                    "parentSpanId",
                    "parent_id",
                    "parentId",
                    "parent_run_id",
                ),
            )
        ),
        trace=trace,
        cost=cost,
        input_tokens=inp,
        output_tokens=out,
        tokens=total,
        time=_time(d),
    )


def _cached(e: _Event) -> bool:
    return any(e.data.get(k) is True for k in ("cached", "cache_hit", "from_cache"))


def _limited(e: _Event) -> bool:
    d = e.data
    return (
        any(_positive(d.get(k)) for k in _LIMITS)
        or d.get("budget_enforced") is True
        or d.get("fanout_limited") is True
    )


def _canon(value: Any) -> str:
    try:
        return json.dumps(value, sort_keys=True, ensure_ascii=True)
    except (TypeError, ValueError, RecursionError):
        return ""


class _Collector:
    def __init__(self, target: Path):
        self.result = ScanResult(
            subcommand="cost-anomalies",
            target=str(target),
            scanners_run=["cost_anomalies"],
        )
        self.rel = ""

    def add(self, rule: int, line: int, message: str, **metadata: Any) -> None:
        self.result.findings.append(
            make_finding(
                f"TRC{rule:03d}",
                self.rel,
                message,
                line=line,
                metadata=metadata or None,
            )
        )


def _trace(c: _Collector, records: list[tuple[int, dict[str, Any]]]) -> None:
    groups: dict[tuple[str, str], list[_Event]] = defaultdict(list)
    seen: set[tuple[tuple[str, str], str, str]] = set()
    for line, data in records:
        ev = _event(line, data)
        if ev.span is not None:
            key = (ev.group, ev.trace, ev.span)
            if key in seen:
                continue
            seen.add(key)
        groups[ev.group].append(ev)

    for events in groups.values():
        if all(e.time is not None for e in events):
            events = sorted(events, key=lambda e: e.time or 0.0)

        by_id: dict[tuple[str, str], _Event] = {}
        for e in events:
            if e.span is not None:
                by_id.setdefault((e.trace, e.span), e)

        def linked(
            e: _Event, ident: str | None, index: dict[tuple[str, str], _Event] = by_id
        ) -> _Event | None:
            if ident is None:
                return None
            found = index.get((e.trace, ident))
            return found if found is not e else None

        children: dict[int, list[_Event]] = defaultdict(list)
        for e in events:
            parent = linked(e, e.parent)
            if parent is not None:
                children[id(parent)].append(e)

        calls = [
            e
            for e in events
            if e.kind
            and not _cached(e)
            and e.data.get("aggregate") is not True
            and not (e.kind == "agent" and children.get(id(e)))
        ]
        emitted: set[int] = set()

        def emit(
            rule: int,
            e: _Event,
            message: str,
            seen_rules: set[int] = emitted,
            **meta: Any,
        ) -> None:
            if rule not in seen_rules:
                seen_rules.add(rule)
                c.add(rule, e.line, message, **meta)

        history: dict[tuple[str, str, str], deque[float]] = defaultdict(
            lambda: deque(maxlen=8)
        )
        for e in calls:
            if e.cost is not None:
                metric, value, minimum, base_key = (
                    "cost",
                    e.cost,
                    1.0,
                    "baseline_cost_usd",
                )
            elif e.tokens is not None:
                metric, value, minimum, base_key = (
                    "tokens",
                    e.tokens,
                    20000.0,
                    "baseline_tokens",
                )
            else:
                continue
            window = history[(e.kind, e.operation, metric)]
            declared = _num(e.data.get(base_key))
            baseline = (
                declared
                if declared is not None and declared > 0
                else (float(median(window)) if len(window) >= 5 else None)
            )
            if baseline is not None and value >= minimum and value / baseline >= 5:
                ratio = value / baseline
                if metric == "cost":
                    message = (
                        f"AI call cost USD {value:.2f}, {ratio:.1f} times its session "
                        f"baseline of USD {baseline:.2f}."
                    )
                else:
                    message = (
                        f"AI call used {value:.0f} tokens, {ratio:.1f} times its session "
                        f"baseline of {baseline:.0f}."
                    )
                emit(32, e, message, metric=metric, value=value, baseline=baseline)
            if value > 0:
                window.append(value)

        def pair(e: _Event) -> tuple[str, str] | None:
            d = e.data
            inp = _first(
                d,
                (
                    "arguments",
                    "input",
                    "prompt",
                    "messages",
                    "input_hash",
                    "gen_ai.tool.call.arguments",
                    "gen_ai.input.messages",
                ),
            )
            out = _first(
                d,
                (
                    "output",
                    "result",
                    "response",
                    "output_hash",
                    "gen_ai.tool.call.result",
                    "gen_ai.output.messages",
                ),
            )
            if inp is None or out is None:
                return None
            return _canon(inp), _canon(out)

        def progress_of(e: _Event) -> Any:
            return _first(e.data, ("progress", "progress_made", "agent.progress"))

        streak: list[_Event] = []
        for e in calls:
            progress = progress_of(e)
            expensive = (
                e.cost >= 0.05
                if e.cost is not None
                else e.tokens is not None and e.tokens >= 2000
            )
            if not expensive or e.data.get("polling") is True or progress is True:
                streak = []
                continue
            same = bool(streak) and (streak[-1].kind, streak[-1].operation) == (
                e.kind,
                e.operation,
            )
            current_pair = pair(e)
            explicit = same and progress is False and progress_of(streak[-1]) is False
            repeated = (
                same and current_pair is not None and current_pair == pair(streak[-1])
            )
            if explicit or repeated:
                streak.append(e)
            else:
                streak = [e]
            if len(streak) >= 3:
                cost = sum(x.cost or 0 for x in streak)
                tokens = sum(x.tokens or 0 for x in streak)
                if cost >= 0.25 or tokens >= 10000:
                    emit(
                        33,
                        e,
                        f"{len(streak)} expensive AI calls repeated without recorded progress "
                        f"(USD {cost:.2f}, {tokens:.0f} tokens).",
                        calls=len(streak),
                        cost_usd=round(cost, 6),
                        tokens=tokens,
                    )

        for parent in events:
            kids = [
                k for k in children.get(id(parent), []) if k.kind and not _cached(k)
            ]
            if len(kids) < 20:
                continue
            cost = sum(k.cost or 0 for k in kids)
            tokens = sum(k.tokens or 0 for k in kids)
            limited = _limited(parent) or all(_limited(k) for k in kids)
            if not limited and (cost >= 5 or tokens >= 200000):
                emit(
                    34,
                    kids[19],
                    f"One parent started {len(kids)} AI calls (USD {cost:.2f}, {tokens:.0f} tokens) "
                    "without a recorded fan-out or spending limit.",
                    calls=len(kids),
                    cost_usd=round(cost, 6),
                    tokens=tokens,
                )

        downstream: dict[int, list[_Event]] = defaultdict(list)
        chains: dict[tuple[str, str], list[_Event]] = defaultdict(list)
        for e in calls:
            d = e.data
            origin = str(
                _first(d, ("input_source", "input.source", "input_trust")) or ""
            ).lower()
            controlled = d.get("user_controlled_parameters")
            if origin in {
                "user",
                "untrusted",
                "external",
                "http",
                "request",
                "tool_output",
                "retrieved",
            } and isinstance(controlled, list):
                params = sorted(
                    {_norm(p) for p in controlled if isinstance(p, str)} & _SPEND_PARAMS
                )
                if (
                    params
                    and d.get("server_limits_enforced") is not True
                    and d.get("budget_enforced") is not True
                ):
                    emit(
                        35,
                        e,
                        "Recorded AI call allowed untrusted input to control spending parameters: "
                        + ", ".join(params)
                        + ".",
                        parameters=params,
                    )
            source = linked(e, _id(_first(d, ("input_from", "previous_span_id"))))
            if source is not None and source.kind and e.kind == "model":
                downstream[id(source)].append(e)
            chain = _id(d.get("chain_id"))
            if chain is not None and e.kind == "model":
                chains[(e.trace, chain)].append(e)

        def trimmed(e: _Event) -> bool:
            return (
                e.data.get("input_truncated") is True
                or e.data.get("context_truncated") is True
            )

        objects = {id(e): e for e in events}
        for source_id, consumers in downstream.items():
            source = objects[source_id]
            output = source.output_tokens
            if output is None or output <= 0:
                continue
            relevant = [
                k for k in consumers if k.input_tokens is not None and not trimmed(k)
            ]
            total = sum(k.input_tokens or 0 for k in relevant)
            if relevant and total >= 50000 and total / output >= 10:
                emit(
                    37,
                    relevant[-1],
                    f"{output:.0f} output tokens fed {len(relevant)} downstream model calls "
                    f"using {total:.0f} input tokens ({total / output:.1f} times amplification).",
                    source_output_tokens=output,
                    downstream_input_tokens=total,
                )

        for chain_events in chains.values():
            if len(chain_events) < 3:
                continue
            initial = chain_events[0].output_tokens
            if initial is None or initial <= 0:
                continue
            for previous, current in itertools.pairwise(chain_events):
                if (
                    trimmed(current)
                    or previous.output_tokens is None
                    or current.input_tokens is None
                    or current.input_tokens <= previous.output_tokens
                ):
                    break
                if (
                    current.input_tokens >= 50000
                    and current.input_tokens / initial >= 10
                ):
                    emit(
                        37,
                        current,
                        f"A chain of model calls grew from {initial:.0f} output tokens "
                        f"to {current.input_tokens:.0f} input tokens.",
                        source_output_tokens=initial,
                        downstream_input_tokens=current.input_tokens,
                    )
                    break


_GATEWAY_ROOTS = {
    "llm_gateway",
    "ai_gateway",
    "agent_gateway",
    "mcp_gateway",
    "llm_middleware",
    "ai_middleware",
    "agent_middleware",
    "mcp_middleware",
}
_GATEWAY_NAME = re.compile(
    r"(?:litellm|llm[-_]?gateway|ai[-_]?gateway|agent[-_]?gateway|llm[-_]?middleware|"
    r"ai[-_]?middleware|agent[-_]?middleware|mcp[-_]?middleware)",
    re.IGNORECASE,
)
_SCOPED = {
    "per_user_budget",
    "per_user_budget_usd",
    "user_budget",
    "user_budget_usd",
    "max_user_budget",
    "max_budget_per_user",
    "max_end_user_budget",
    "per_session_budget",
    "per_session_budget_usd",
    "session_budget",
    "session_budget_usd",
    "max_session_budget",
    "max_budget_per_session",
    "max_session_cost",
    "max_user_cost",
    "user_budget_limit",
    "session_budget_limit",
    "per_user_token_limit",
    "per_session_token_limit",
    "max_tokens_per_user",
    "max_tokens_per_session",
    "user_token_limit",
    "session_token_limit",
    "per_key_budget",
    "max_budget_per_key",
    "default_user_budget",
    "default_key_budget",
    "budget_per_user",
    "budget_per_session",
}
_SCOPE_FIELDS = {
    "budget",
    "max_budget",
    "max_cost_usd",
    "max_tokens",
    "token_limit",
    "budget_usd",
}
_SCOPE_OBJECTS = {
    "per_user": _SCOPE_FIELDS,
    "per_session": _SCOPE_FIELDS,
    "default_internal_user_params": {"max_budget"},
    "default_key_generate_params": {"max_budget"},
    "default_end_user_budget": {"budget_limit", "max_budget"},
}
_EXTERNAL = {
    "external_budget_enforcement",
    "budget_enforced_externally",
    "upstream_budget_enforced",
}


def _limit_value(value: Any) -> bool:
    return _positive(value) or _env(value)


def _disabled_limit(value: Any) -> bool:
    if value is None or value is False:
        return True
    if isinstance(value, (int, float)):
        return value <= 0
    if isinstance(value, str):
        return value.strip().lower() in {
            "",
            "null",
            "none",
            "unlimited",
            "disabled",
            "false",
            "-1",
            "0",
        }
    return False


def _is_public(key: str, value: Any) -> bool:
    if key in {"public", "allow_anonymous", "multi_tenant", "public_access"}:
        return value is True
    return (
        key in {"exposure", "visibility"}
        and isinstance(value, str)
        and value.lower() == "public"
    )


def _gateway_config(c: _Collector, data: Any, text: str, path: Path) -> None:
    if not isinstance(data, dict):
        return
    roots: list[tuple[dict[str, Any], str]] = []
    nested = [
        (v, str(k))
        for k, v in data.items()
        if _norm(k) in _GATEWAY_ROOTS and isinstance(v, dict)
    ]
    if nested:
        roots.extend(nested)
    elif _GATEWAY_NAME.search(path.name) or (
        "model_list" in data
        and any(
            k in data
            for k in ("litellm_settings", "general_settings", "router_settings")
        )
    ):
        roots.append((data, "model_list"))

    for root, _root_name in roots:
        if root.get("enabled") is False:
            continue
        public: str | None = None
        disabled: list[str] = []
        capped = False
        stack: list[tuple[Any, int]] = [(root, 0)]
        visited: set[int] = set()

        # A wrapper may share limits with its siblings in the same document.
        if (
            nested
            and len(nested) == 1
            and any(
                k in data
                for k in ("litellm_settings", "general_settings", "router_settings")
            )
        ):
            stack.append((data, 3))

        while stack:
            node, depth = stack.pop()
            if depth > 30:
                continue
            if isinstance(node, (dict, list)):
                if id(node) in visited:
                    continue
                visited.add(id(node))
            if isinstance(node, list):
                stack.extend((v, depth + 1) for v in node)
                continue
            if not isinstance(node, dict):
                continue
            inactive = node.get("enabled") is False

            for raw, value in node.items():
                key = _norm(raw)
                if depth <= 2 and _is_public(key, value):
                    public = key
                if key in _SCOPED:
                    if _limit_value(value) and not inactive:
                        capped = True
                    elif _disabled_limit(value) or inactive:
                        disabled.append(key)
                elif key in _SCOPE_OBJECTS:
                    if isinstance(value, dict):
                        for sub, val in value.items():
                            if _norm(sub) in _SCOPE_OBJECTS[key]:
                                off = inactive or value.get("enabled") is False
                                if _limit_value(val) and not off:
                                    capped = True
                                elif _disabled_limit(val) or off:
                                    disabled.append(key + "_" + _norm(sub))
                    elif _disabled_limit(value):
                        disabled.append(key)
                elif key in _EXTERNAL and value is True:
                    capped = True
                if isinstance(value, (dict, list)):
                    stack.append((value, depth + 1))

        # Limits declared at the root also cover a single nested gateway.
        if nested and len(nested) == 1:
            for k, v in data.items():
                nk = _norm(k)
                if (nk in _SCOPED and _limit_value(v)) or (
                    nk in _EXTERNAL and v is True
                ):
                    capped = True

        if capped or not (disabled or public):
            continue
        marker = _norm(public or disabled[0])
        line = 1
        candidates = [marker]
        if disabled and not public:
            candidates.extend(disabled)
            for raw_key in (*_SCOPED, *_SCOPE_OBJECTS):
                if marker == raw_key or marker.startswith(raw_key + "_"):
                    candidates.append(raw_key)
        found = False
        for candidate in candidates:
            for n, content in enumerate(text.splitlines(), 1):
                m = re.match(
                    r"""\s*(?:-\s*)?["']?([A-Za-z_][\w.-]*)["']?\s*:""", content
                )
                if m and _norm(m.group(1)) == candidate:
                    line = n
                    found = True
                    break
            if found:
                break
        reason = (
            "is declared public or multi-tenant without a per-user or per-session spending limit"
            if public
            else "explicitly disables a per-user or per-session spending limit"
        )
        c.add(36, line, f"AI gateway or middleware configuration {reason}.")


def _chain(node: ast.AST | None) -> str:
    parts: list[str] = []
    for _ in range(30):
        if isinstance(node, ast.Name):
            parts.append(node.id)
            break
        if isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        elif isinstance(node, ast.Call):
            parts.append("()")
            node = node.func
        elif isinstance(node, ast.Await):
            node = node.value
        elif isinstance(node, ast.Subscript):
            parts.append("[]")
            node = node.value
        else:
            break
    return ".".join(reversed(parts))


def _ai_call(call: ast.Call) -> bool:
    lower = _chain(call.func).lower()
    if lower in {
        "completion",
        "acompletion",
        "litellm.completion",
        "litellm.acompletion",
    }:
        return lower.startswith("litellm.") or any(
            k.arg == "model" for k in call.keywords
        )
    if lower.endswith((".invoke", ".ainvoke")):
        return bool(
            re.search(
                r"(?:^|[._])(llm|model|chat_model|chatmodel|agent|chain)(?:[._]|$)",
                lower,
            )
        )
    if lower.endswith((".messages.create", ".messages.stream")):
        return any(k.arg in ("model", "messages") for k in call.keywords)
    return lower.endswith(
        (
            ".chat.completions.create",
            ".completions.create",
            ".chat.completions.parse",
            ".chat.completions.stream",
            ".responses.create",
            ".responses.parse",
            ".messages.create",
            ".messages.stream",
            ".embeddings.create",
            ".generate_content",
            ".generate_content_async",
            ".call_tool",
        )
    )


_REQUEST = re.compile(
    r"^(?:request|req|self\.request)\."
    r"(?:json|form|args|query_params|GET|POST|body|data|get_json|get_data)(?:\.|$)"
)
_CLAMP = re.compile(
    r"(?:^|_)(?:clamp|validate|validated|allowed|sanitize|sanitise|bounded|limit|limited|"
    r"check_budget|enforce_budget|enforce_limit)(?:_|$)",
    re.IGNORECASE,
)


def _own_nodes(fn: ast.AST) -> list[ast.AST]:
    out: list[ast.AST] = []
    stack = list(ast.iter_child_nodes(fn))
    while stack:
        node = stack.pop()
        if isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
        ):
            continue
        out.append(node)
        stack.extend(ast.iter_child_nodes(node))
    out.sort(key=lambda n: (getattr(n, "lineno", 0), getattr(n, "col_offset", 0)))
    return out


def _route(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in fn.decorator_list:
        if not isinstance(dec, ast.Call) or not dec.args:
            continue
        name = _chain(dec.func)
        if "." in name and name.rsplit(".", 1)[-1] in {
            "route",
            "get",
            "post",
            "put",
            "patch",
            "delete",
            "websocket",
            "api_route",
        }:
            arg = dec.args[0]
            if (
                isinstance(arg, ast.Constant)
                and isinstance(arg.value, str)
                and arg.value.startswith("/")
            ):
                return True
    return False


def _names(node: ast.AST) -> set[str]:
    if isinstance(node, ast.Name):
        return {node.id}
    if isinstance(node, (ast.Tuple, ast.List)):
        result: set[str] = set()
        for item in node.elts:
            result.update(_names(item))
        return result
    if isinstance(node, ast.Subscript):
        return _names(node.value)
    return set()


def _constant_limit(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and _positive(node.value)


def _tainted(node: ast.AST | None, taint: set[str]) -> bool:
    if node is None:
        return False
    stack = [node]
    while stack:
        n = stack.pop()
        if (isinstance(n, (ast.Name, ast.Attribute, ast.Subscript, ast.Call))) and (
            _REQUEST.match(_chain(n))
        ):
            return True
        if isinstance(n, ast.Name) and n.id in taint:
            return True
        if isinstance(n, ast.Call):
            name = _chain(n.func).rsplit(".", 1)[-1]
            if name == "min" and any(_constant_limit(a) for a in n.args):
                continue
            if _CLAMP.search(name):
                continue
            if name in {"islice"} and len(n.args) >= 2 and _constant_limit(n.args[-1]):
                continue
            stack.extend(n.args)
            stack.extend(k.value for k in n.keywords)
            if isinstance(n.func, ast.Attribute):
                stack.append(n.func.value)
            continue
        if isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Slice):
            upper = n.slice.upper
            if (
                isinstance(upper, ast.Constant)
                and isinstance(upper.value, int)
                and upper.value >= 0
            ):
                continue
        stack.extend(ast.iter_child_nodes(n))
    return False


def _initial_taint(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    if not _route(fn):
        return set()
    out: set[str] = set()
    positional = list(fn.args.posonlyargs) + list(fn.args.args)
    defaults: dict[str, ast.AST] = {}
    offset = len(positional) - len(fn.args.defaults)
    for arg, default in zip(positional[offset:], fn.args.defaults):
        defaults[arg.arg] = default
    for arg, default in zip(fn.args.kwonlyargs, fn.args.kw_defaults):
        if default is not None:
            defaults[arg.arg] = default
    for arg in [*positional, *fn.args.kwonlyargs]:
        annotation = _chain(arg.annotation).rsplit(".", 1)[-1] if arg.annotation else ""
        default = defaults.get(arg.arg)
        if arg.arg in {"self", "cls", "request", "req"}:
            continue
        if annotation in {
            "Request",
            "WebSocket",
            "Session",
            "AsyncSession",
            "BackgroundTasks",
            "Response",
            "bool",
        }:
            continue
        if isinstance(default, ast.Call):
            if _chain(default.func).rsplit(".", 1)[-1] == "Depends":
                continue
            if any(
                k.arg in {"le", "lt", "max_length"}
                and isinstance(k.value, ast.Constant)
                and k.value.value is not None
                for k in default.keywords
            ):
                continue
        if isinstance(arg.annotation, ast.Subscript):
            if _chain(arg.annotation.value).endswith("Literal"):
                continue
            if _chain(arg.annotation.value).endswith("Annotated"):
                raw = ast.unparse(arg.annotation)
                if re.search(r"\b(?:le|lt|max_length)\s*=\s*\d+", raw):
                    continue
        out.add(arg.arg)
    return out


def _guards(nodes: list[ast.AST], taint: set[str]) -> dict[str, int]:
    guards: dict[str, int] = {}
    for node in nodes:
        if not isinstance(node, ast.If):
            continue
        if not any(isinstance(s, (ast.Return, ast.Raise)) for s in node.body):
            continue
        test = node.test
        terms: list[ast.AST] = []
        if isinstance(test, ast.BoolOp):
            if isinstance(test.op, ast.Or):
                terms = list(test.values)
        else:
            terms = [test]
        candidates: list[str] = []

        def capped_name(n: ast.AST, allow_len: bool = True) -> str | None:
            if isinstance(n, ast.Name):
                return n.id
            if (
                allow_len
                and isinstance(n, ast.Call)
                and _chain(n.func) == "len"
                and n.args
            ) and isinstance(n.args[0], ast.Name):
                return n.args[0].id
            return None

        for term in terms:
            name = None
            if isinstance(term, ast.Compare) and len(term.ops) == 1:
                left, right, op = term.left, term.comparators[0], term.ops[0]
                if isinstance(op, (ast.Gt, ast.GtE)):
                    if not _tainted(right, taint):
                        name = capped_name(left)
                elif isinstance(op, (ast.Lt, ast.LtE)):
                    if not _tainted(left, taint):
                        name = capped_name(right)
                elif isinstance(op, ast.NotIn):
                    if not _tainted(right, taint):
                        name = capped_name(left, False)
                elif (isinstance(op, ast.NotEq)) and (isinstance(right, ast.Constant)):
                    name = capped_name(left, False)
            elif isinstance(term, ast.UnaryOp) and isinstance(term.op, ast.Not):
                call = term.operand
                if isinstance(call, ast.Call) and _CLAMP.search(
                    _chain(call.func).rsplit(".", 1)[-1]
                ):
                    candidates.extend(
                        a.id for a in call.args if isinstance(a, ast.Name)
                    )
            if name:
                candidates.append(name)
        for name in candidates:
            if name in taint:
                guards.setdefault(
                    name, getattr(node, "end_lineno", None) or node.lineno
                )
    return guards


_UNKNOWN = object()


def _literal(node: ast.AST) -> Any:
    try:
        return _literal_python_source(node)
    except (ValueError, TypeError, SyntaxError, RecursionError, MemoryError):
        return _UNKNOWN


def _python(c: _Collector, text: str) -> None:
    try:
        tree = _parse_python_source(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        constructor = _chain(node.func).rsplit(".", 1)[-1]
        if not re.fullmatch(
            r"(?:LLM|AI|Agent|MCP|Model)"
            r"(?:Gateway|Middleware|Router|Proxy|BudgetMiddleware|CostMiddleware)",
            constructor,
        ):
            continue
        if any(k.arg is None for k in node.keywords):
            continue
        kwargs = {_norm(k.arg): _literal(k.value) for k in node.keywords if k.arg}
        scoped = [v for k, v in kwargs.items() if k in _SCOPED]
        if any(_limit_value(v) or v is _UNKNOWN for v in scoped):
            continue
        if any(kwargs.get(k) is True for k in _EXTERNAL):
            continue
        if any(_disabled_limit(v) for v in scoped) or any(
            _is_public(k, v) for k, v in kwargs.items()
        ):
            c.add(
                36,
                node.lineno,
                f"{constructor} has no per-user or per-session spending limit.",
            )

    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        nodes = _own_nodes(fn)
        # Follow assignments in order; overwritten variables lose previous taint.
        taint = _initial_taint(fn)
        snapshots: dict[ast.AST, set[str]] = {}
        initial = set(taint)
        all_taint = set(taint)

        for iteration in range(2):
            taint = set(initial)
            guards = _guards(nodes, all_taint)
            expired: set[str] = set()

            for node in nodes:
                if isinstance(node, ast.comprehension):
                    continue
                line = getattr(node, "lineno", 0)
                for name, end in guards.items():
                    if name not in expired and line > end:
                        expired.add(name)
                        taint.discard(name)
                snapshots[node] = set(taint)
                assignments: list[tuple[ast.AST, ast.AST | None, bool]] = []
                if isinstance(node, ast.Assign):
                    assignments = [(t, node.value, False) for t in node.targets]
                elif isinstance(node, ast.AnnAssign) and node.value is not None:
                    assignments = [(node.target, node.value, False)]
                elif isinstance(node, ast.AugAssign):
                    assignments = [(node.target, node.value, True)]
                elif isinstance(node, (ast.For, ast.AsyncFor)):
                    assignments = [(node.target, node.iter, False)]
                elif isinstance(
                    node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)
                ):
                    for gen in node.generators:
                        local = set(taint)
                        if _tainted(gen.iter, local):
                            taint.update(_names(gen.target))
                for target, value, additive in assignments:
                    dirty = _tainted(value, taint)
                    for name in _names(target):
                        if dirty:
                            taint.add(name)
                        elif not additive and isinstance(target, ast.Name):
                            taint.discard(name)
            all_taint.update(taint)
            if iteration == 0:
                # Collect all assignment targets that received tainted data.
                for node in nodes:
                    active = snapshots.get(node)
                    if active is None:
                        continue
                    if isinstance(node, ast.Assign) and _tainted(node.value, active):
                        for target in node.targets:
                            all_taint.update(_names(target))
                    elif isinstance(node, ast.AnnAssign) and _tainted(
                        node.value, active
                    ):
                        all_taint.update(_names(node.target))

        parents: dict[ast.AST, ast.AST] = {}
        for parent in [fn, *nodes]:
            for child in ast.iter_child_nodes(parent):
                parents[child] = parent

        def loop_stops(loop: ast.For | ast.AsyncFor) -> bool:
            for stmt in loop.body:
                for inner in ast.walk(stmt):
                    if (
                        isinstance(inner, ast.If)
                        and any(
                            isinstance(s, (ast.Break, ast.Return, ast.Raise))
                            for s in inner.body
                        )
                    ) and (isinstance(inner.test, ast.Compare)):
                        condition = ast.unparse(inner.test).lower()
                        if re.search(
                            r"count|calls|steps|iteration|budget|cost|spend|spent|tokens|limit|elapsed",
                            condition,
                        ):
                            return True
            return False

        for node in nodes:
            if not isinstance(node, ast.Call):
                continue
            active = snapshots.get(node, set())
            if (
                _chain(node.func).rsplit(".", 1)[-1] in {"map", "amap"}
                and len(node.args) >= 2
            ) and (isinstance(node.args[0], (ast.Attribute, ast.Name))):
                probe = ast.Call(func=node.args[0], args=[], keywords=[])
                callee = _chain(node.args[0]).lower()
                known = _ai_call(probe) or callee.endswith(
                    (
                        ".messages.create",
                        ".chat.completions.create",
                        ".responses.create",
                    )
                )
                if known and _tainted(node.args[1], active):
                    c.add(
                        34,
                        node.lineno,
                        "Request-controlled collection is mapped to AI calls without a call or spending limit.",
                    )
            if not _ai_call(node):
                continue

            controlled: set[str] = set()
            for kw in node.keywords:
                if (
                    kw.arg
                    and _norm(kw.arg) in _SPEND_PARAMS
                    and _tainted(kw.value, active)
                ):
                    controlled.add(_norm(kw.arg))
                elif kw.arg in {
                    "config",
                    "generation_config",
                    "extra_body",
                } and isinstance(kw.value, ast.Dict):
                    for key, value in zip(kw.value.keys, kw.value.values):
                        if isinstance(key, ast.Constant) and isinstance(key.value, str):
                            name = _norm(key.value)
                            if name in _SPEND_PARAMS and _tainted(value, active):
                                controlled.add(name)
            if controlled:
                params = sorted(controlled)
                c.add(
                    35,
                    node.lineno,
                    "Request-controlled input determines AI spending parameters without an enforced limit: "
                    + ", ".join(params)
                    + ".",
                    parameters=params,
                )

            if any(
                k.arg is not None
                and _norm(k.arg) in (_LIMITS | _SCOPED | {"budget"})
                and _positive(_literal(k.value))
                for k in node.keywords
            ):
                continue

            current: ast.AST = node
            while current in parents and current is not fn:
                parent = parents[current]
                found = False
                if isinstance(parent, (ast.For, ast.AsyncFor)):
                    if current in parent.body:
                        found = _tainted(
                            parent.iter, snapshots.get(parent, set())
                        ) and not loop_stops(parent)
                elif isinstance(
                    parent, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)
                ):
                    local = set(snapshots.get(parent, set()))
                    previous_generators: list[ast.comprehension] = []
                    for gen in parent.generators:
                        if current is gen:
                            break
                        if _tainted(gen.iter, local):
                            found = True
                            break
                        if current is not gen:
                            previous_generators.append(gen)
                        if _tainted(gen.iter, local):
                            local.update(_names(gen.target))
                if found:
                    c.add(
                        34,
                        node.lineno,
                        "Request-controlled collection drives the number of AI model or tool calls "
                        "without a limit on the number of calls or total spending.",
                    )
                    break
                current = parent


def _excluded_file(name: str) -> bool:
    lower = name.lower()
    return (
        lower.startswith(("test_", "conftest."))
        or lower.endswith("_test.py")
        or lower in {"package-lock.json", "package.json"}
    )


def _files(root: Path) -> list[Path]:
    if root.is_file():
        return [root] if root.suffix.lower() in _EXTS and not root.is_symlink() else []
    files: list[Path] = []
    for directory, dirs, names in os.walk(root, followlinks=False):
        current = Path(directory)
        dirs[:] = sorted(
            d for d in dirs if d.lower() not in _SKIP and not (current / d).is_symlink()
        )
        for name in sorted(names):
            path = current / name
            if (
                path.suffix.lower() in _EXTS
                and not path.is_symlink()
                and not _excluded_file(name)
            ):
                files.append(path)
    return files


def scan_cost_anomalies(target: str | Path) -> ScanResult:
    """Audit local traces, AI gateway configuration, and Python request handlers."""
    root = Path(target)
    c = _Collector(root)
    if not root.exists():
        c.result.errors.append(f"Target does not exist: {target}")
        return c.result
    for path in _files(root):
        suffix = path.suffix.lower()
        text = safe_read_text(path)
        if not text:
            continue
        c.rel = rel_target(path, root)
        try:
            if suffix == ".py":
                if not any(
                    s in text
                    for s in (
                        "Gateway",
                        "Middleware",
                        "Router",
                        "Proxy",
                        "completions",
                        "responses.",
                        "messages.",
                        "embeddings",
                        "generate_content",
                        "invoke",
                        "call_tool",
                        "completion",
                    )
                ):
                    continue
                c.result.files_scanned += 1
                _python(c, text)
            elif suffix in (".yaml", ".yml"):
                if not (
                    _GATEWAY_NAME.search(path.name)
                    or re.search(r"(?i)gateway|middleware|litellm", text)
                ):
                    continue
                c.result.files_scanned += 1
                try:
                    data, _ = parse_yaml_with_lines(text)
                except (
                    YAMLParseError,
                    ValueError,
                    TypeError,
                    KeyError,
                    IndexError,
                    AttributeError,
                ):
                    continue
                _gateway_config(c, data, text, path)
            else:
                if not any(
                    s in text.lower()
                    for s in (
                        "cost",
                        "tokens",
                        "token_count",
                        "general_settings",
                        "router_settings",
                        "user_controlled_parameters",
                        "gateway",
                        "middleware",
                        "litellm",
                    )
                ):
                    continue
                rows = _load(text, suffix)
                if not rows:
                    continue
                c.result.files_scanned += 1
                records: list[tuple[int, dict[str, Any]]] = []
                eval_keys = {"expect", "expected", "ground_truth", "should_block"}
                for line, obj in rows:
                    if isinstance(obj, dict) and set(obj) & eval_keys:
                        continue
                    _gateway_config(c, obj, text, path)
                    if (
                        suffix in (".jsonl", ".ndjson")
                        or isinstance(obj, list)
                        or (
                            isinstance(obj, dict)
                            and any(
                                k in obj
                                for k in (
                                    "resourceSpans",
                                    "resource_spans",
                                    "spans",
                                    "events",
                                    "traces",
                                    "session_id",
                                    "sessionId",
                                    "trace_id",
                                    "traceId",
                                )
                            )
                        )
                    ):
                        records.extend(_records(obj, line))
                _trace(c, records)
        except (RecursionError, MemoryError):
            c.result.errors.append(
                f"Could not analyze {c.rel}: input structure is too complex."
            )
    c.result.findings = deduplicate_findings(c.result.findings)
    return c.result
