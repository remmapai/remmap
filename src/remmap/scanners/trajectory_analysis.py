"""Opt-in offline latency and failure-mode analysis of recorded agent trajectories."""

from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import math
import re
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from remmap.models import ScanResult
from remmap.rules import make_finding
from remmap.scanners._trace_audit.model import AuditConfig, Trace, TraceSpan
from remmap.scanners._trace_audit.parsers import group_spans_into_traces, parse_file
from remmap.scanners._trace_audit.rules import evaluate_traces
from remmap.scanners._trace_audit.scrubber import scrub_text
from remmap.scanners.common import (
    MAX_TEXT_BYTES,
    deduplicate_findings,
    is_fixture_path,
    iter_files,
    rel_target,
)

_TEXT = {".json", ".jsonl", ".ndjson"}
_BINARY = {".pb", ".otlp"}
_MARKERS = (
    b"resourceSpans", b"scopeSpans", b"traceId", b"trace_id", b"traceID", b"gen_ai.",
    b"openinference", b"llm.model_name", b"run_type", b"crew_id", b"crew_name",
    b"agent_steps", b"tasks_output", b"chat_history", b"conversation_id", b"invocation_id",
    b"wrapper_id", b"sender", b"source_name", b"session_id", b"tool_input",
    b"observation", b"delegated_to", b"coworker", b"token_usage", b"context",
)
_READ_VERBS = {
    "get", "list", "fetch", "search", "lookup", "read", "query", "describe", "retrieve", "find",
}
_WRITE_WORDS = {
    "write", "create", "update", "delete", "remove", "set", "send", "post", "put", "patch",
    "insert", "add", "execute", "run", "approve", "pay", "transfer", "cancel", "save", "drop",
}
_HANDLED = (
    "error.handled", "error_handled", "handled", "agent.error_handled",
    "recovered", "error.recovered", "fallback.triggered", "fallback_triggered", "fallback.used",
)
_FALLBACK_KEYS = (
    "fallback.target", "fallback.model", "fallback.tool", "agent.fallback",
    "fallback", "fallbacks", "fallback_models", "fallback_model",
)
_CLASSES = (
    ("cancelled", re.compile(r"\b(cancell?ed|cancellation|client disconnect(?:ed)?)\b", re.IGNORECASE)),
    ("rate_limit", re.compile(r"rate[ _-]?limit|too many requests|resource[ _-]?exhausted|quota exceeded|\b429\b|throttl", re.IGNORECASE)),
    ("timeout", re.compile(r"time(?:d)?[ _-]?out|deadline[ _-]?exceeded|\b504\b", re.IGNORECASE)),
    ("context_limit", re.compile(r"context[ _-]?(?:length|window)|maximum context|too many tokens", re.IGNORECASE)),
    ("schema_error", re.compile(r"validation[ _-]?error|validation failed|json[ _-]?schema|\bschema\b|invalid[ _-]?(?:arguments|parameters)|missing required|field required|unexpected (?:keyword|field)|json[ _-]?decode", re.IGNORECASE)),
    ("authentication", re.compile(r"unauthori[sz]ed|unauthenticated|authentication (?:failed|error)|invalid[ _-]?api[ _-]?key|\b401\b", re.IGNORECASE)),
    ("authorization", re.compile(r"\bforbidden\b|permission[ _-]?denied|access[ _-]?denied|\b403\b", re.IGNORECASE)),
    ("connection", re.compile(r"connection[ _-]?(?:refused|reset|error|failed)|connecterror|dns|service unavailable|\b502\b|\b503\b", re.IGNORECASE)),
)
_STATUS = {
    429: "rate_limit", 408: "timeout", 504: "timeout", 401: "authentication",
    403: "authorization", 502: "connection", 503: "connection", 422: "schema_error",
}


def _attr(sp: TraceSpan, *keys: str, default: Any = None) -> Any:
    attrs = sp.attributes if isinstance(sp.attributes, dict) else {}
    for key in keys:
        if key in attrs and attrs[key] is not None:
            return attrs[key]
    return default


def _true(value: Any) -> bool:
    return value is True or (isinstance(value, str) and value.strip().lower() in {"true", "yes", "1"})


def _false(value: Any) -> bool:
    return value is False or (isinstance(value, str) and value.strip().lower() in {"false", "no", "0"})


def _label(value: Any) -> str:
    text = scrub_text(str(value)) or ""
    return "".join(c if c.isprintable() else " " for c in text)[:100]


def _op(sp: TraceSpan) -> str:
    if sp.kind == "tool":
        return "tool:" + _label(sp.tool_name or sp.name)
    if sp.kind == "llm":
        return "model:" + _label(sp.model or sp.name)
    return sp.kind + ":" + _label(sp.name)


def _number(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        n = float(value)
    except (ValueError, TypeError, OverflowError):
        return None
    return n if math.isfinite(n) else None


def _duration(sp: TraceSpan) -> float | None:
    n = _number(sp.effective_duration_ms())
    return n if n is not None and n >= 0 else None


def _end(sp: TraceSpan) -> float | None:
    end = _number(sp.end_ms)
    if end is not None:
        return end
    start, dur = _number(sp.start_ms), _duration(sp)
    return start + dur if start is not None and dur is not None else None


def _list(value: Any) -> list[str]:
    if value is None or isinstance(value, bool):
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value if isinstance(v, (str, int)) and not isinstance(v, bool) and str(v)]
    if isinstance(value, (str, int)) and str(value).strip():
        return [str(value)]
    return []


def _deps(sp: TraceSpan) -> list[str]:
    return _list(_attr(sp, "depends_on", "agent.depends_on", "tool.depends_on"))


def classify_failure(sp: TraceSpan) -> str:
    explicit = _attr(sp, "error.root_cause", "root_cause")
    texts = [explicit, sp.error_message, _attr(sp, "error.type", "exception.type"), _attr(sp, "error.message")]
    for text in texts:
        if text is None:
            continue
        for name, pattern in _CLASSES:
            if pattern.search(str(text)[:4000]):
                return name
    code = _number(_attr(sp, "http.response.status_code", "http.status_code"))
    return _STATUS.get(int(code), "other") if code is not None else "other"


def _normalize(text: str) -> str:
    text = text[:4000].lower()
    text = re.sub(r"https?://[^\s]+", "<url>", text)
    text = re.sub(r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", "<id>", text)
    text = re.sub(r"\b[0-9a-f]{12,}\b", "<id>", text)
    text = re.sub(r"'[^']*'|\"[^\"]*\"", "<value>", text)
    text = re.sub(r"\d+(?:\.\d+)?", "<n>", text)
    return " ".join(text.split())


def _percentile(values: list[float], p: float) -> float:
    ordered = sorted(values)
    return ordered[max(0, math.ceil(p * len(ordered)) - 1)]


def _candidate(path: Path, root: Path) -> bool:
    if path.suffix.lower() not in _TEXT | _BINARY:
        return False
    if root.is_dir():
        if is_fixture_path(path, root):
            return False
        name = path.name.lower()
        if name in {"package.json", "package-lock.json", "npm-shrinkwrap.json", "composer.json", "tsconfig.json"}:
            return False
        if name.endswith(".schema.json"):
            return False
        rel = path.relative_to(root)
        if any(part.startswith(".") for part in rel.parts[:-1]):
            return False
    return True


def _load(root: Path, result: ScanResult) -> list[Trace]:
    if not root.exists():
        result.errors.append(f"Target does not exist: {root}")
        return []
    if root.is_symlink():
        return []
    direct = root.is_file()
    all_spans: list[TraceSpan] = []
    seen: set[tuple[str, str]] = set()
    for path in iter_files(root):
        if path.is_symlink() or not _candidate(path, root):
            continue
        rel = rel_target(path, root)
        try:
            info = path.stat()
            if not path.is_file():
                continue
            if info.st_size > MAX_TEXT_BYTES:
                if direct:
                    result.errors.append(f"{rel}: trajectory input exceeds the file size limit")
                continue
            with path.open("rb") as handle:
                raw = handle.read(MAX_TEXT_BYTES + 1)
            if len(raw) > MAX_TEXT_BYTES:
                if direct:
                    result.errors.append(f"{rel}: trajectory input exceeds the file size limit")
                continue
            if raw[:2] == b"\x1f\x8b":
                if direct:
                    result.errors.append(f"{rel}: compressed trajectory input is not supported; decompress it first")
                continue
            if not direct and path.suffix.lower() in _TEXT and not any(m in raw for m in _MARKERS):
                continue
            _, spans = parse_file(path)
        except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, RecursionError, OverflowError):
            if direct:
                result.errors.append(f"{rel}: invalid or unreadable trajectory input")
            continue
        if not any(sp.kind in {"tool", "llm"} for sp in spans):
            continue
        result.files_scanned += 1
        local_seen: set[tuple[str, str]] = set()
        for sp in spans:
            sp.source_file = str(path)
            if str(sp.trace_id) in {"", "unknown-trace"}:
                sp.trace_id = f"unidentified:{rel}:{sp.trace_id}"
            key = (str(sp.trace_id), str(sp.span_id))
            if key in seen and str(sp.span_id) != "unknown-span":
                continue
            local_seen.add(key)
            all_spans.append(sp)
        seen.update(local_seen)
    return group_spans_into_traces(all_spans)


def _storms(trace: Trace, existing: list[Any], config: AuditConfig) -> set[int]:
    reported = {
        str(f.evidence.get("operation", ""))
        for f in existing if f.rule_id == "TRC007"
    }
    if not reported:
        return set()
    covered: set[int] = set()
    run: list[TraceSpan] = []
    previous = ""

    def flush() -> None:
        if len(run) >= config.retry_storm_threshold and previous in reported:
            covered.update(id(sp) for sp in run)

    for sp in trace.spans:
        if sp.kind not in {"tool", "llm"}:
            continue
        label = f"tool:{sp.tool_name or sp.name}" if sp.kind == "tool" else f"llm:{sp.model or sp.name}"
        if sp.status == "error":
            if label != previous:
                flush()
                run = []
                previous = label
            run.append(sp)
        else:
            flush()
            run = []
            previous = ""
    flush()
    return covered


def _fallback_targets(sp: TraceSpan) -> list[str]:
    if _false(_attr(sp, "fallback.enabled", "fallback_enabled")):
        return []
    value = _attr(sp, *_FALLBACK_KEYS)
    if isinstance(value, dict):
        if _false(value.get("enabled")):
            return []
        for key in ("target", "model", "tool", "targets"):
            if key in value:
                return _list(value[key])
        return []
    return _list(value)


def _handled(sp: TraceSpan) -> bool:
    for key in _HANDLED:
        if _true(_attr(sp, key)):
            return True
    action = str(_attr(sp, "error.action", "error_action", default="")).lower()
    return action in {"handled", "recovered", "fallback", "suppressed", "sanitized", "redacted"}


def _ancestors(sp: TraceSpan, by_id: dict[str, TraceSpan]) -> list[TraceSpan]:
    out: list[TraceSpan] = []
    seen = {str(sp.span_id)}
    parent = sp.parent_id
    while parent is not None and str(parent) in by_id and str(parent) not in seen:
        seen.add(str(parent))
        item = by_id[str(parent)]
        out.append(item)
        parent = item.parent_id
    return out


def _parallel_group(sp: TraceSpan) -> str | None:
    if sp.kind != "tool" or sp.status == "error" or _duration(sp) is None:
        return None
    if _false(_attr(sp, "parallelizable", "tool.parallelizable", "agent.parallelizable")):
        return None
    if _true(_attr(sp, "sequential", "tool.sequential", "tool.side_effects", "agent.sequential")):
        return None
    group = _attr(sp, "parallel_group", "agent.parallel_group", "tool.parallel_group", "gen_ai.tool.parallel_group")
    if isinstance(group, (str, int)) and not isinstance(group, bool) and str(group):
        return "explicit:" + str(group)
    if _true(_attr(sp, "parallelizable", "tool.parallelizable", "agent.parallelizable")):
        return "parallelizable"
    name = str(sp.tool_name or sp.name)
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower()
    words = [w for w in re.split(r"[^a-z0-9]+", name) if w]
    if words and words[0] in _READ_VERBS and not (set(words) & _WRITE_WORDS) and sp.parent_id:
        return "read-only"
    return None


def _exclusive(children: dict[int, list[TraceSpan]], sp: TraceSpan) -> float:
    dur = _duration(sp) or 0.0
    descendants: list[TraceSpan] = []
    stack = list(children.get(id(sp), []))
    seen = {id(sp)}
    while stack:
        child = stack.pop()
        if id(child) in seen:
            continue
        seen.add(id(child))
        if child.kind in {"tool", "llm"}:
            descendants.append(child)
        else:
            stack.extend(children.get(id(child), []))
    if not descendants:
        return dur
    start, end = _number(sp.start_ms), _end(sp)
    intervals: list[tuple[float, float]] = []
    untimed = 0.0
    for child in descendants:
        cs, ce = _number(child.start_ms), _end(child)
        if start is not None and end is not None and cs is not None and ce is not None:
            lo, hi = max(start, cs), min(end, ce)
            if hi > lo:
                intervals.append((lo, hi))
        else:
            untimed += _duration(child) or 0.0
    covered = 0.0
    last: float | None = None
    for lo, hi in sorted(intervals):
        if last is None or lo > last:
            covered += hi - lo
            last = hi
        elif hi > last:
            covered += hi - last
            last = hi
    return max(0.0, dur - covered - untimed)


def _critical_path(spans: list[TraceSpan], by_id: dict[str, TraceSpan]) -> dict[str, Any]:
    """Longest path through explicitly recorded dependencies between operation spans."""
    memo: dict[int, tuple[float, int | None]] = {}
    for root in spans:
        if root.kind not in {"tool", "llm"} or id(root) in memo:
            continue
        stack: list[tuple[TraceSpan, bool]] = [(root, False)]
        active: set[int] = set()
        while stack:
            sp, done = stack.pop()
            if id(sp) in memo:
                continue
            deps = [by_id[d] for d in _deps(sp) if d in by_id and by_id[d].kind in {"tool", "llm"}]
            if not done:
                if id(sp) in active:
                    continue
                active.add(id(sp))
                stack.append((sp, True))
                for dep in deps:
                    if id(dep) not in memo and id(dep) not in active:
                        stack.append((dep, False))
            else:
                best = 0.0
                prev = None
                for dep in deps:
                    if id(dep) in memo and memo[id(dep)][0] >= best:
                        best = memo[id(dep)][0]
                        prev = id(dep)
                memo[id(sp)] = (best + (_duration(sp) or 0.0), prev)
                active.discard(id(sp))
    if not memo:
        return {"declared_dependency_path_ms": None, "operations": []}
    objects = {id(sp): sp for sp in spans}
    current: int | None = max(memo, key=lambda k: memo[k][0])
    total = memo[current][0] if current is not None else 0.0
    path: list[str] = []
    while current is not None:
        path.append(_op(objects[current]))
        current = memo[current][1]
    has_deps = any(_deps(sp) for sp in spans if sp.kind in {"tool", "llm"})
    return {
        "declared_dependency_path_ms": round(total, 2) if has_deps else None,
        "operations": list(reversed(path))[:20] if has_deps else [],
    }


def analyze(target: str | Path) -> tuple[ScanResult, dict[str, Any]]:
    """Return findings and a summary that omits prompts, tool payloads, and raw error text."""
    root = Path(target)
    result = ScanResult(subcommand="trajectory-analysis", target=str(target), scanners_run=["trajectory_analysis"])
    traces = _load(root, result)
    config = AuditConfig()
    limit = config.max_span_latency_ms

    operations: dict[str, dict[str, Any]] = {}
    failures: dict[tuple[str, str], dict[str, Any]] = {}
    feedback: dict[str, list[tuple[TraceSpan, str]]] = defaultdict(list)
    fallbacks: dict[tuple[str, str], list[tuple[TraceSpan, str]]] = defaultdict(list)
    existing_counts: Counter[str] = Counter()
    trace_rows: list[dict[str, Any]] = []
    total_savings = 0.0
    analyzed = 0

    # Files connected by fragments of the same trace form one recording.
    parent_files: dict[str, str] = {}

    def recording(file: str) -> str:
        parent_files.setdefault(file, file)
        while parent_files[file] != file:
            parent_files[file] = parent_files[parent_files[file]]
            file = parent_files[file]
        return file

    for loaded in traces:
        files = list(dict.fromkeys(str(sp.source_file) for sp in loaded.spans))
        for file in files:
            recording(file)
        for file in files[1:]:
            left, right = recording(files[0]), recording(file)
            if left != right:
                parent_files[right] = left

    timing: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    failure_groups: dict[tuple[str, str, str], dict[str, Any]] = {}

    def emit(rule: str, sp: TraceSpan, trace_id: str, message: str, metadata: dict[str, Any]) -> None:
        meta = {"trace_id": _label(trace_id), **metadata}
        result.findings.append(make_finding(
            rule, rel_target(Path(sp.source_file), root), message,
            line=sp.source_line or 1, metadata=meta,
        ))

    for trace in traces:
        if not trace.spans:
            continue
        try:
            existing = evaluate_traces([trace], config)
        except (ValueError, TypeError, KeyError, AttributeError, IndexError, RecursionError, OverflowError):
            result.errors.append(f"{rel_target(Path(trace.spans[0].source_file), root)}: unable to analyze trajectory")
            continue
        analyzed += 1
        storm = _storms(trace, existing, config)
        outlier_ids = {str(f.span_id) for f in existing if f.rule_id == "TRC010"}
        unhandled_ids = {str(f.span_id) for f in existing if f.rule_id == "TRC014"}
        for f in existing:
            mapped = {"TRC007": "TRC015", "TRC010": "TRC017", "TRC014": "TRC021"}.get(f.rule_id)
            if mapped:
                existing_counts[mapped] += 1

        by_id = {str(sp.span_id): sp for sp in trace.spans}
        children: dict[int, list[TraceSpan]] = defaultdict(list)
        for sp in trace.spans:
            if sp.parent_id is not None and str(sp.parent_id) in by_id:
                parent = by_id[str(sp.parent_id)]
                if parent is not sp:
                    children[id(parent)].append(sp)

        ops = [sp for sp in trace.spans if sp.kind in {"tool", "llm"}]
        trace_savings = 0.0

        for sp in ops:
            op = _op(sp)
            row = operations.setdefault(op, {
                "operation": op, "calls": 0, "errors": 0, "exclusive_ms": 0.0,
                "durations": [], "anchor": sp, "trace": trace.trace_id,
            })
            row["calls"] += 1
            if sp.status == "error":
                row["errors"] += 1
            dur = _duration(sp)
            if dur is not None and dur <= limit and str(sp.span_id) not in outlier_ids:
                exclusive = _exclusive(children, sp)
                row["exclusive_ms"] += exclusive
                row["durations"].append(dur)
                group = recording(str(sp.source_file))
                local = timing[group].setdefault(op, {
                    "operation": op, "exclusive_ms": 0.0, "calls": 0,
                    "anchor": sp, "trace": trace.trace_id,
                })
                local["exclusive_ms"] += exclusive
                local["calls"] += 1

        # Group consecutive independent tool calls into serial runs.
        runs: list[list[TraceSpan]] = []
        current: list[TraceSpan] = []
        current_key: tuple[Any, ...] | None = None

        def flush_run(destination: list[list[TraceSpan]] = runs) -> None:
            nonlocal current
            if len(current) >= 2:
                destination.append(current)
            current = []

        for sp in ops:
            group = _parallel_group(sp)
            if group is None:
                flush_run()
                current_key = None
                continue
            key = (sp.parent_id, group)
            if current:
                previous = current[-1]
                ps, pe = _number(sp.start_ms), _end(previous)
                se = _end(sp)
                ids = {str(item.span_id) for item in current}
                split = key != current_key or ps is None or pe is None or se is None
                if not split and ps is not None and pe is not None:
                    split = ps < pe or ps - pe > 10000
                if set(_deps(sp)) & ids:
                    split = True
                if group == "read-only":
                    if sp.parent_id is None or str(sp.parent_id) not in by_id:
                        split = True
                    if any(_op(item) == _op(sp) for item in current):
                        split = True
                args = str(sp.tool_arguments or sp.input_text or "")[:8000]
                for item in current[-8:]:
                    output = str(item.tool_output or item.output_text or "")
                    if len(output) >= 4 and output[:8000] in args:
                        split = True
                        break
                if split:
                    flush_run()
            if group == "read-only" and (sp.parent_id is None or str(sp.parent_id) not in by_id):
                continue
            if _number(sp.start_ms) is None or _end(sp) is None:
                continue
            current.append(sp)
            current_key = key
        flush_run()

        useful: list[dict[str, Any]] = []
        first: TraceSpan | None = None
        for run in runs:
            durations = [_duration(sp) or 0.0 for sp in run]
            savings = sum(durations) - max(durations)
            if savings >= 1000:
                trace_savings += savings
                first = first or run[0]
                useful.append({
                    "operations": [_op(sp) for sp in run[:10]],
                    "calls": len(run),
                    "recorded_ms": round(sum(durations), 2),
                    "parallel_ms": round(max(durations), 2),
                    "estimated_savings_ms": round(savings, 2),
                    "basis": "read-only name heuristic" if _parallel_group(run[0]) == "read-only" else "declared parallel execution",
                })
        total_savings += trace_savings
        if first is not None:
            heuristic = any(u["basis"] == "read-only name heuristic" for u in useful)
            suffix = " Some candidates are based on read-only tool names; verify independence before changing execution." if heuristic else ""
            emit("TRJ001", first, trace.trace_id,
                 f"Independent tool calls ran serially; parallel execution could save an estimated {trace_savings:.0f} ms.{suffix}",
                 {"estimated_savings_ms": round(trace_savings, 2), "groups": useful[:10]})

        # Failures propagated to a containing span are attributed to the deeper failure.
        propagated: set[int] = set()
        for sp in trace.spans:
            if sp.status == "error" and sp.kind in {"tool", "llm"}:
                for parent in _ancestors(sp, by_id):
                    if parent.status == "error":
                        propagated.add(id(parent))

        for sp in ops:
            if sp.status != "error" or id(sp) in propagated:
                continue
            cause = sp
            seen_causes = {id(sp)}
            while True:
                ref = _attr(cause, "caused_by", "error.caused_by", "agent.caused_by")
                nxt = by_id.get(str(ref)) if ref is not None else None
                if nxt is None or nxt.status != "error" or id(nxt) in seen_causes:
                    break
                seen_causes.add(id(nxt))
                cause = nxt
            category = classify_failure(cause)
            if category == "cancelled":
                continue
            explicit = _attr(cause, "error.root_cause", "root_cause", "agent.dependency", "error.service")
            if explicit is not None:
                normalized = _normalize(str(explicit))
                basis = "declared root cause"
            else:
                normalized = _normalize(str(cause.error_message or _attr(cause, "error.type", default="error")))
                basis = "normalized error"
            digest = hashlib.sha256((category + "\0" + normalized).encode("utf-8", "replace")).hexdigest()[:12]
            key2 = (category, digest)
            item = failures.setdefault(key2, {
                "class": category, "group": digest, "basis": basis,
                "count": 0, "retry_storm_failures": 0, "operations": Counter(),
                "traces": set(), "eligible": [],
            })
            item["count"] += 1
            item["operations"][_op(sp)] += 1
            item["traces"].add(trace.trace_id)
            if id(sp) in storm or id(cause) in storm:
                item["retry_storm_failures"] += 1
            else:
                item["eligible"].append((sp, trace.trace_id))
                group = recording(str(sp.source_file))
                local_failure = failure_groups.setdefault((group, category, digest), {
                    "class": category, "group": digest, "basis": basis, "eligible": [],
                })
                local_failure["eligible"].append((sp, trace.trace_id))

        # Precompute the next LLM index and fallback positions to keep traversal bounded.
        next_llm: list[int | None] = [None] * (len(trace.spans) + 1)
        for i in range(len(trace.spans) - 1, -1, -1):
            next_llm[i] = i if trace.spans[i].kind == "llm" else next_llm[i + 1]

        positions_by_name: dict[tuple[str, str], list[int]] = defaultdict(list)
        positions_by_link: dict[str, list[int]] = defaultdict(list)
        indices_by_op: dict[str, list[int]] = defaultdict(list)
        for i, other in enumerate(trace.spans):
            if other.kind == "tool":
                positions_by_name[("tool", str(other.tool_name or other.name))].append(i)
            elif other.kind == "llm":
                positions_by_name[("model", str(other.model or other.name))].append(i)
            linked = _attr(other, "fallback.for", "fallback_for", "fallback.of", "fallback_of")
            if linked is not None:
                positions_by_link[str(linked)].append(i)
            if other.kind in {"tool", "llm"} and other.status != "error":
                indices_by_op[_op(other)].append(i)

        def after(indices: list[int], i: int) -> bool:
            return bisect.bisect_right(indices, i) < len(indices)

        last_operation = max((i for i, sp in enumerate(trace.spans) if sp.kind in {"tool", "llm"}), default=-1)
        for i, sp in enumerate(trace.spans):
            if sp.kind not in {"tool", "llm"} or sp.status != "error":
                continue
            category = classify_failure(sp)
            if category == "cancelled":
                continue
            ancestors = _ancestors(sp, by_id)
            handled = _handled(sp) or any(_handled(p) for p in ancestors)
            targets = _fallback_targets(sp)

            triggered = handled or after(positions_by_link.get(str(sp.span_id), []), i)
            if not triggered:
                for name in targets:
                    if name != str(sp.tool_name if sp.kind == "tool" else sp.model) and (
                        after(positions_by_name.get(("tool", name), []), i) or after(positions_by_name.get(("model", name), []), i)
                    ):
                        triggered = True
                        break

            end = _end(sp)
            if targets and not triggered and id(sp) not in storm:
                allowed = _list(_attr(sp, "fallback.on", "fallback_on"))
                if isinstance(_attr(sp, "fallback.on", "fallback_on"), str):
                    raw_allowed = str(_attr(sp, "fallback.on", "fallback_on"))
                    allowed = [part.strip() for part in raw_allowed.split(",") if part.strip()]
                applicable = not allowed or category in allowed or "all" in allowed or "*" in allowed
                recovered = after(indices_by_op.get(_op(sp), []), i)
                completed = i < last_operation
                if not completed and end is not None:
                    completed = any(
                        _end(parent) is not None and (_end(parent) or 0) >= end
                        for parent in ancestors
                    )
                if applicable and not recovered and completed:
                    fallbacks[(_op(sp), ", ".join(_label(t) for t in targets[:5]))].append((sp, trace.trace_id))

            if sp.kind != "tool" or handled or triggered or id(sp) in storm:
                continue
            if str(sp.span_id) in unhandled_ids:
                continue
            j = next_llm[i + 1]
            if j is None:
                continue
            model = trace.spans[j]
            if _handled(model):
                continue
            ms = _number(model.start_ms)
            if end is not None and ms is not None and ms < end:
                continue
            forwarded = _true(_attr(sp, "tool.error_forwarded", "error.forwarded", "error_forwarded"))
            if not forwarded:
                model_input = str(model.input_text or "")
                for text in (sp.error_message, sp.tool_output):
                    if text and len(str(text)) >= 6 and str(text).lower() not in {
                        "span error", "exception", "unknown error", "error",
                    } and str(text) in model_input:
                        forwarded = True
                        break
            if forwarded:
                feedback[_op(sp)].append((sp, trace.trace_id))

        if len(trace_rows) < 20:
            row_cp = _critical_path(trace.spans, by_id)
            trace_rows.append({
                "trace_id": _label(trace.trace_id),
                "file": rel_target(Path(trace.spans[0].source_file), root),
                "wall_ms": round(trace.duration_ms, 2) if _number(trace.duration_ms) is not None else None,
                "estimated_parallel_savings_ms": round(trace_savings, 2),
                **row_cp,
            })

    total_time = sum(row["exclusive_ms"] for row in operations.values())
    for grouped_operations in timing.values():
        recording_time = sum(row["exclusive_ms"] for row in grouped_operations.values())
        if recording_time <= 0:
            continue
        candidates = [
            row for row in grouped_operations.values()
            if row["calls"] >= 3 and row["exclusive_ms"] >= 5000
            and row["exclusive_ms"] / recording_time >= 0.60
        ]
        if candidates:
            top = max(candidates, key=lambda row: row["exclusive_ms"])
            share = top["exclusive_ms"] / recording_time
            emit("TRJ002", top["anchor"], top["trace"],
                 f"{top['operation']} accounts for {top['exclusive_ms']:.0f} ms ({share:.0%}) of cumulative tool and model time across {top['calls']} calls.",
                 {"operation": top["operation"], "exclusive_ms": round(top["exclusive_ms"], 2),
                  "share": round(share, 4), "calls": top["calls"]})

    for item in failure_groups.values():
        eligible = item["eligible"]
        if item["class"] == "other" or len(eligible) < 3:
            continue
        sp, tid = eligible[0]
        ops_count = Counter(_op(s) for s, _ in eligible)
        names = ", ".join(name for name, _ in ops_count.most_common(5))
        emit("TRJ003", sp, tid,
             f"{len(eligible)} failures classified as {item['class']} share a root-cause group ({item['group']}) across {names}.",
             {"failure_class": item["class"], "group": item["group"], "basis": item["basis"],
              "count": len(eligible), "operations": dict(ops_count)})

    for op, entries in feedback.items():
        sp, tid = entries[0]
        emit("TRJ004", sp, tid,
             f"{op} returned errors to a model {len(entries)} time(s) without a recorded handling or recovery step.",
             {"operation": op, "count": len(entries), "traces": len({t for _, t in entries})})

    operation_rows: list[dict[str, Any]] = []
    for op, row in operations.items():
        values = row["durations"]
        p50 = statistics.median(values) if values else None
        p95 = _percentile(values, 0.95) if values else None
        if len(values) >= 8 and p50 is not None and p95 is not None and p50 > 0:
            threshold = max(2000.0, 3.0 * p50)
            tail = [v for v in values if v >= threshold]
            if p95 >= threshold and len(tail) >= 2:
                emit("TRJ005", row["anchor"], row["trace"],
                     f"{op} has a long latency tail: p50 {p50:.0f} ms, p95 {p95:.0f} ms, with {len(tail)} of {len(values)} calls at or above {threshold:.0f} ms.",
                     {"operation": op, "p50_ms": round(p50, 2), "p95_ms": round(p95, 2),
                      "tail_calls": len(tail), "calls": len(values)})
        operation_rows.append({
            "operation": op, "calls": row["calls"], "errors": row["errors"],
            "exclusive_ms": round(row["exclusive_ms"], 2),
            "share": round(row["exclusive_ms"] / total_time, 4) if total_time else 0.0,
            "p50_ms": round(p50, 2) if p50 is not None else None,
            "p95_ms": round(p95, 2) if p95 is not None else None,
        })

    for (op, fallback), entries in fallbacks.items():
        sp, tid = entries[0]
        emit("TRJ006", sp, tid,
             f"Configured fallback ({fallback}) did not trigger after {len(entries)} failure(s) of {op}.",
             {"operation": op, "fallback": fallback, "count": len(entries)})

    result.findings = deduplicate_findings(result.findings)
    result.findings.sort(key=lambda f: (f.target, f.line, f.rule_id, f.message))
    operation_rows.sort(key=lambda row: (-row["exclusive_ms"], row["operation"]))
    failure_rows = []
    class_counts: Counter[str] = Counter()
    for item in failures.values():
        class_counts[item["class"]] += item["count"]
        failure_rows.append({
            "class": item["class"], "group": item["group"], "basis": item["basis"],
            "count": item["count"], "retry_storm_failures": item["retry_storm_failures"],
            "operations": dict(item["operations"]), "traces": len(item["traces"]),
        })
    failure_rows.sort(key=lambda row: (-row["count"], row["class"], row["group"]))
    summary = {
        "files_scanned": result.files_scanned,
        "traces": analyzed,
        "failure_count": sum(class_counts.values()),
        "failure_classes": dict(sorted(class_counts.items())),
        "failure_groups": failure_rows[:20],
        "operations": operation_rows[:20],
        "estimated_parallel_savings_ms": round(total_savings, 2),
        "existing_trace_findings": {
            rule: existing_counts.get(rule, 0) for rule in ("TRC015", "TRC017", "TRC021")
        },
        "trajectories": trace_rows,
        "findings": [f.to_dict() for f in result.findings],
        "errors": list(result.errors),
    }
    return result, summary


def scan_trajectory_analysis(target: str | Path) -> ScanResult:
    """Audit recorded agent trajectories for latency and failure modes."""
    return analyze(target)[0]


def format_summary(summary: dict[str, Any]) -> str:
    lines = [
        f"Trajectory analysis: {summary['traces']} trace(s) in {summary['files_scanned']} file(s).",
        f"Estimated savings from parallel tool calls: {summary['estimated_parallel_savings_ms']:.0f} ms.",
        "Time by tool and model (excluding latency outliers covered by TRC017):",
    ]
    for row in summary["operations"][:10]:
        timing = f", p50 {row['p50_ms']:.0f} ms, p95 {row['p95_ms']:.0f} ms" if row["p50_ms"] is not None else ""
        lines.append(f"  {row['operation']}: {row['calls']} call(s), {row['errors']} error(s), {row['exclusive_ms']:.0f} ms{timing}")
    if not summary["operations"]:
        lines.append("  none")
    classes = ", ".join(f"{name}={count}" for name, count in summary["failure_classes"].items()) or "none"
    lines.append(f"Failures: {summary['failure_count']} ({classes}).")
    for row in summary["failure_groups"][:10]:
        ops = ", ".join(f"{name}={count}" for name, count in row["operations"].items())
        lines.append(f"  {row['class']} [{row['group']}]: {row['count']} failure(s); {ops}")
    existing = summary["existing_trace_findings"]
    lines.append(
        "Existing trace checks: "
        f"TRC015 retry storms={existing['TRC015']}, "
        f"TRC017 latency outliers={existing['TRC017']}, "
        f"TRC021 unhandled trace errors={existing['TRC021']}."
    )
    for row in summary["trajectories"][:10]:
        if row["declared_dependency_path_ms"] is not None:
            lines.append(f"  Trace {row['trace_id']}: declared dependency path {row['declared_dependency_path_ms']:.0f} ms ({' -> '.join(row['operations'])}).")
    lines.append(f"Trajectory findings: {len(summary['findings'])}.")
    for finding in summary["findings"][:20]:
        lines.append(f"  {finding['rule_id']} {finding['target']}:{finding['line']} {finding['message']}")
    if len(summary["findings"]) > 20:
        lines.append(f"  ... {len(summary['findings']) - 20} more; use --format json for all findings.")
    return "\n".join(lines)


def add_parser(sub: Any) -> None:
    description = (
        "Summarize latency and failure modes in recorded agent trajectories offline (TRJ001-TRJ006). "
        "Prints an informational report and exits 0, or 2 if the input cannot be analyzed."
    )
    parser = sub.add_parser("trajectory-report", help=description, description=description)
    parser.add_argument("path", nargs="?", default=".", metavar="PATH", help="Trace file or directory (default: current directory).")
    parser.add_argument("-f", "--format", choices=("text", "json"), default="text", help="Output format (default: text).")


def run(args: argparse.Namespace) -> int:
    result, summary = analyze(args.path)
    if args.format == "json":
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        print(format_summary(summary))
    for error in result.errors:
        if args.format != "json":
            print(f"Error: {error}", file=sys.stderr)
    return 2 if result.errors else 0
