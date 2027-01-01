"""Context-aware precision analysis for optimization findings."""

from __future__ import annotations

import ast
import posixpath
import re
from pathlib import PurePosixPath
from typing import Any

from remmap.models import Finding, Severity
from remmap.scanners.scan_cache import walk_python

_TEST_DIRS = {"test", "tests", "__tests__", "tests_integ", "testing", "test_utils", "fixtures", "__fixtures__", "testdata", "e2e", "integration_tests", "integration-tests"}
_EXAMPLE_DIRS = {"example", "examples", "sample", "samples", "docs", "docs_src", "doc", "cookbook", "benchmarks"}


def nonproduction_context(rel: str) -> str | None:
    p = PurePosixPath(rel.replace("\\", "/").lower())
    parts = p.parts[:-1]
    name = p.name
    if (
        any(x in _TEST_DIRS for x in parts)
        or name.startswith("test_")
        or name in ("conftest.py", "tests.py", "test.py")
        or re.search(r"(?:[._-](?:test|tests|spec))\.[^.]+$", name)
    ):
        return "test"
    if any(x in _EXAMPLE_DIRS for x in parts):
        return "example"
    return None


def zero_savings(f: Finding, kind: str, note: str, severity: Severity | None = None) -> None:
    f.metadata["estimated_tokens_saved_per_turn"] = 0
    f.metadata["estimated_reclaimable_tokens"] = 0
    f.metadata["estimated_monthly_savings_note"] = note
    f.metadata["savings_kind"] = kind
    if severity is not None:
        f.severity = severity


def expr_key(n: ast.AST | None) -> str:
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        base = expr_key(n.value)
        return f"{base}.{n.attr}" if base else ""
    return ""


def _root(s: str) -> str:
    return s.split(".", 1)[0]


GRAPH_FACTORIES = {
    "StateGraph", "MessageGraph", "Graph", "CompiledStateGraph", "CompiledGraph",
    "Pregel", "create_react_agent", "create_deep_agent", "create_agent",
    "create_supervisor", "create_swarm",
}
TOOL_FACTORIES = {"tool", "Tool", "StructuredTool", "function_tool", "ToolNode", "BaseTool"}
AUTOGEN_TYPES = {"Agent", "AssistantAgent", "ConversableAgent", "UserProxyAgent", "UserAgent"}


class PythonContext:
    def __init__(self, tree: ast.Module):
        self.tree = tree
        self.imports: dict[str, str] = {}
        self.wildcards: list[str] = []
        self.bindings: dict[str, list[ast.AST]] = {}
        self.annotations: dict[str, list[ast.AST]] = {}
        self.definitions: dict[str, ast.AST] = {}
        self.parents: dict[ast.AST, ast.AST] = {}
        self.mutations: dict[str, list[ast.AST]] = {}
        self._rag_cache: dict[int, bool] = {}
        for parent in walk_python(tree):
            for child in ast.iter_child_nodes(parent):
                self.parents[child] = parent
            n = parent
            if isinstance(n, ast.Import):
                for a in n.names:
                    if a.asname:
                        self.imports[a.asname] = a.name
                    else:
                        first = a.name.split(".")[0]
                        self.imports[first] = first
            elif isinstance(n, ast.ImportFrom):
                module = ("." * n.level) + (n.module or "")
                for a in n.names:
                    if a.name == "*":
                        self.wildcards.append(module)
                    else:
                        sep = "" if not module or module.endswith(".") else "."
                        self.imports[a.asname or a.name] = module + sep + a.name
            elif isinstance(n, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                self.definitions[n.name] = n
            elif isinstance(n, ast.Assign):
                for t in n.targets:
                    self._bind(t, n.value)
            elif isinstance(n, ast.AnnAssign):
                k = expr_key(n.target)
                if k:
                    self.annotations.setdefault(k, []).append(n.annotation)
                if n.value is not None:
                    self._bind(n.target, n.value)
            elif isinstance(n, ast.arg):
                if n.annotation is not None:
                    self.annotations.setdefault(n.arg, []).append(n.annotation)
            elif isinstance(n, ast.NamedExpr):
                self._bind(n.target, n.value)
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("update", "setdefault", "__setitem__"):
                k = expr_key(n.func.value)
                if k:
                    self.mutations.setdefault(k, []).extend([
                        *n.args, *[kw.value for kw in n.keywords],
                        *[ast.Constant(value=kw.arg) for kw in n.keywords if kw.arg],
                    ])

    def _bind(self, target: ast.AST, value: ast.AST) -> None:
        k = expr_key(target)
        if k:
            self.bindings.setdefault(k, []).append(value)
        elif isinstance(target, ast.Subscript):
            k = expr_key(target.value)
            if k:
                self.mutations.setdefault(k, []).extend([target.slice, value])

    def symbol(self, n: ast.AST | None) -> str:
        k = expr_key(n)
        if not k:
            return ""
        root, dot, rest = k.partition(".")
        if root in self.imports:
            return self.imports[root] + dot + rest
        if root in self.definitions:
            return "<local>." + k
        return ""

    def status(self, n: ast.AST) -> str:
        s = self.symbol(n)
        if s.startswith("<local>."):
            return "local"
        if s:
            return "import"
        root = expr_key(n).split(".")[0]
        if root and (root in self.bindings or root in self.annotations):
            return "assigned"
        return "unknown"

    @staticmethod
    def _pick(kinds: list[str]) -> str:
        for preferred in ("graph", "autogen", "tool", "other"):
            if preferred in kinds:
                return preferred
        return "unknown"

    def infer(self, n: ast.AST | None, seen: frozenset[str] = frozenset(), depth: int = 0) -> str:
        """Classify an expression as graph, tool, autogen, other, or unknown."""
        if n is None or depth > 15:
            return "unknown"
        if depth > 0:
            self._infer_steps -= 1
            if self._infer_steps < 0:
                return "unknown"
            return self._infer(n, seen, depth)
        if not hasattr(self, "_infer_cache"):
            self._infer_cache: dict[int, str] = {}
        if id(n) in self._infer_cache:
            return self._infer_cache[id(n)]
        self._infer_steps = 2000
        result = self._infer(n, seen, depth)
        self._infer_cache[id(n)] = result
        return result

    def _infer(self, n: ast.AST, seen: frozenset[str], depth: int) -> str:
        d1 = depth + 1
        if isinstance(n, ast.Await):
            return self.infer(n.value, seen, d1)
        if isinstance(n, (ast.Name, ast.Attribute)):
            k = expr_key(n)
            if not k or k in seen:
                return "unknown"
            seen = seen | {k}
            if k in self.annotations or k in self.bindings:
                kinds = [self.infer(a, seen, d1) for a in self.annotations.get(k, [])]
                kinds += [self.infer(v, seen, d1) for v in self.bindings.get(k, [])]
                picked = self._pick(kinds)
                if picked != "unknown":
                    return picked
            if k in self.definitions:
                d = self.definitions[k]
                if isinstance(d, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for dec in d.decorator_list:
                        target = dec.func if isinstance(dec, ast.Call) else dec
                        ds = self.symbol(target) or expr_key(target)
                        if ds.split(".")[-1] in ("tool", "function_tool"):
                            return "tool"
                    return "other"
                if isinstance(d, ast.ClassDef):
                    return self._class_kind(d, seen, d1)
            s = self.symbol(n)
            return self._symbol_kind(s) if s else "unknown"
        if isinstance(n, ast.Call):
            s = self.symbol(n.func)
            if s and not s.startswith("<local>."):
                return self._symbol_kind(s)
            if isinstance(n.func, ast.Attribute):
                if n.func.attr in ("compile", "with_config", "with_retry", "with_fallbacks", "with_listeners", "copy", "bind"):
                    return self.infer(n.func.value, seen, d1)
                if n.func.attr in ("from_function", "from_defaults"):
                    bs = self.symbol(n.func.value)
                    if bs:
                        return self._symbol_kind(bs)
                return "unknown"
            if isinstance(n.func, ast.Name):
                d = self.definitions.get(n.func.id)
                if isinstance(d, ast.ClassDef):
                    return self._class_kind(d, seen, d1)
                if isinstance(d, (ast.FunctionDef, ast.AsyncFunctionDef)) and d.returns is not None:
                    return self.infer(d.returns, seen, d1)
                if n.func.id in self.bindings and n.func.id not in seen:
                    return self.infer(self.bindings[n.func.id][-1], seen | {n.func.id}, d1)
                if any(w.startswith("langgraph") for w in self.wildcards) and n.func.id in GRAPH_FACTORIES:
                    return "graph"
            return "unknown"
        if isinstance(n, ast.Subscript):
            vals = [self.infer(n.value, seen, d1)]
            if isinstance(n.slice, ast.Tuple):
                vals += [self.infer(e, seen, d1) for e in n.slice.elts]
            else:
                vals.append(self.infer(n.slice, seen, d1))
            return self._pick(vals)
        if isinstance(n, ast.Constant):
            if isinstance(n.value, str):
                text = n.value.strip()
                if text and re.fullmatch(r"[A-Za-z_][\w.]*", text):
                    parts = text.split(".")
                    annotation: ast.expr = ast.Name(id=parts[0], ctx=ast.Load())
                    for part in parts[1:]:
                        annotation = ast.Attribute(value=annotation, attr=part, ctx=ast.Load())
                    kind = self.infer(annotation, seen, d1)
                    if kind != "unknown":
                        return kind
            return "unknown" if n.value is None else "other"
        if isinstance(n, ast.IfExp):
            return self._pick([self.infer(n.body, seen, d1), self.infer(n.orelse, seen, d1)])
        if isinstance(n, ast.BoolOp):
            return self._pick([self.infer(v, seen, d1) for v in n.values])
        if isinstance(n, ast.BinOp):
            return self._pick([self.infer(n.left, seen, d1), self.infer(n.right, seen, d1)])
        if isinstance(n, (ast.List, ast.Dict, ast.Tuple, ast.Set)):
            return "other"
        return "unknown"

    def _class_kind(self, d: ast.ClassDef, seen: frozenset[str], depth: int) -> str:
        for b in d.bases:
            k = self.infer(b, seen, depth + 1)
            if k in ("graph", "autogen", "tool"):
                return k
        return "other"

    def _symbol_kind(self, s: str) -> str:
        parts = s.split(".")
        root, last = parts[0], parts[-1]
        framework = root in (
            "langchain", "langchain_classic", "langgraph", "agents", "mcp", "fastmcp",
            "crewai", "autogen", "ag2", "deepagents",
        ) or root.startswith("langchain_")
        if last in TOOL_FACTORIES and framework:
            return "tool"
        if root in ("langgraph", "langgraph_supervisor", "langgraph_swarm", "deepagents"):
            return "graph" if last in GRAPH_FACTORIES or last.startswith("Compiled") else (
                "other" if last[:1].isupper() else "unknown"
            )
        if root in ("langchain", "langchain_classic") and last in GRAPH_FACTORIES:
            return "graph"
        if root in ("autogen", "ag2", "autogen_agentchat") and last in AUTOGEN_TYPES:
            return "autogen"
        if last in GRAPH_FACTORIES and s.startswith("."):
            return "graph"
        if last[:1].isupper():
            return "other"
        return "unknown"

    def contains(self, n: ast.AST | None, names: set[str], seen: set[int] | None = None, depth: int = 0) -> bool:
        if n is None:
            return False
        name_key = frozenset(names)
        if not hasattr(self, "_contains_cache"):
            self._contains_cache: dict[frozenset[str], dict[int, bool]] = {}
            self._file_markers: set[str] = set()
            for item in walk_python(self.tree):
                if isinstance(item, ast.Constant) and isinstance(item.value, str):
                    self._file_markers.add(item.value)
                elif isinstance(item, ast.keyword) and item.arg:
                    self._file_markers.add(item.arg)
        if self._file_markers.isdisjoint(names):
            return False
        cache = self._contains_cache.setdefault(name_key, {})
        if id(n) in cache:
            return cache[id(n)]

        stack: list[tuple[ast.AST, int]] = [(n, depth)]
        visited: set[int] = set()
        cutoff = False
        while stack:
            cur, level = stack.pop()
            ident = id(cur)
            if ident in visited:
                continue
            known = cache.get(ident)
            if known is True:
                cache[id(n)] = True
                return True
            if known is False:
                continue
            if level > 30:
                cutoff = True
                continue
            visited.add(ident)
            if isinstance(cur, ast.Constant) and isinstance(cur.value, str) and cur.value in names:
                cache[id(n)] = True
                return True
            if isinstance(cur, ast.keyword) and cur.arg in names:
                cache[id(n)] = True
                return True
            if isinstance(cur, (ast.Name, ast.Attribute)):
                k = expr_key(cur)
                if k:
                    children = [*self.bindings.get(k, []), *self.mutations.get(k, [])]
                    stack.extend((child, level + 1) for child in reversed(children))
                    continue
            stack.extend((child, level + 1) for child in reversed(list(ast.iter_child_nodes(cur))))
        cache[id(n)] = False
        if not cutoff:
            for ident in visited:
                cache.setdefault(ident, False)
        return False

    def receiver_limited(self, receiver: ast.AST, seen: set[str] | None = None, depth: int = 0) -> bool:
        if not hasattr(self, "_receiver_cache"):
            self._receiver_cache: dict[int, bool] = {}
        if depth == 0 and seen is None:
            if id(receiver) in self._receiver_cache:
                return self._receiver_cache[id(receiver)]
            result = self._receiver_limited(receiver, set(), 0, set())
            self._receiver_cache[id(receiver)] = result
            return result
        return self._receiver_limited(receiver, set() if seen is None else seen, depth, set())

    def _receiver_limited(self, receiver: ast.AST, seen: set[str], depth: int, visited: set[int]) -> bool:
        if depth > 20 or id(receiver) in visited:
            return False
        visited.add(id(receiver))
        if isinstance(receiver, (ast.Name, ast.Attribute)):
            k = expr_key(receiver)
            if not k or k in seen:
                return False
            seen.add(k)
            if any(self.contains(v, {"recursion_limit"}) for v in self.mutations.get(k, [])):
                return True
            return any(self._receiver_limited(v, seen, depth + 1, visited) for v in self.bindings.get(k, []))
        if isinstance(receiver, ast.Call):
            if any(kw.arg == "recursion_limit" for kw in receiver.keywords):
                return True
            if any(self.contains(a, {"recursion_limit"}) for a in [*receiver.args, *[kw.value for kw in receiver.keywords]]):
                return True
            if isinstance(receiver.func, ast.Attribute):
                return self._receiver_limited(receiver.func.value, seen, depth + 1, visited)
        if isinstance(receiver, ast.Await):
            if id(receiver.value) in visited:
                return False
            return self._receiver_limited(receiver.value, seen, depth + 1, visited)
        return False

    def scope(self, n: ast.AST) -> ast.AST:
        cur = n
        while cur in self.parents:
            cur = self.parents[cur]
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module)):
                return cur
        return self.tree


def _kw(call: ast.Call, *names: str) -> bool:
    return any(k.arg is None or k.arg in names for k in call.keywords)


def agent_loop_specs(ctx: PythonContext, node: ast.Call) -> list[dict[str, Any]]:
    """Return runtime-cap analysis for one Python call."""
    func = node.func
    chain = expr_key(func)
    status = ctx.status(func)
    symbol = ctx.symbol(func)
    name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ""
    actual = symbol.split(".")[-1] if status == "import" else name
    root = _root(symbol)
    display = chain or name
    legacy = not ctx.imports and status == "unknown"

    def spec(framework: str, cap: str, default: int | None, unresolved: bool = False) -> list[dict[str, Any]]:
        label = f"{display}(...)" if name in ("Agent", "AgentExecutor") or actual in ("Agent", "AgentExecutor") else f"{display}(...)"
        return [{"framework": framework, "display": label, "cap": cap, "default": default, "unresolved": unresolved}]

    if actual == "Agent":
        crew = status == "import" and root == "crewai"
        if not crew and status == "unknown":
            crew = "crewai" in ctx.wildcards or (legacy and any(k.arg in ("role", "goal") for k in node.keywords))
        if crew and not _kw(node, "max_iter", "max_iterations"):
            return spec("crewai", "max_iter", 25, legacy)
        return []

    if actual == "AgentExecutor":
        if status == "import":
            ok = root in ("langchain", "langchain_classic", "langchain_experimental") or root.startswith("langchain_")
        else:
            ok = legacy or (status == "unknown" and any(w in ("langchain", "langchain.agents") for w in ctx.wildcards))
        if ok and not _kw(node, "max_iterations"):
            return spec("langchain", "max_iterations", 15, legacy)
        return []

    if not isinstance(func, ast.Attribute):
        return []
    receiver = func.value

    if name in ("run", "run_sync", "run_streamed"):
        rs = ctx.symbol(receiver)
        if rs in ("agents.Runner", "agents.run.Runner") or (legacy and expr_key(receiver) == "Runner"):
            if not _kw(node, "max_turns") and len(node.args) < 4:
                return spec("openai-agents", "max_turns", 10, not rs)
        return []

    if name in ("initiate_chat", "a_initiate_chat"):
        kind = ctx.infer(receiver)
        rk = expr_key(receiver)
        auto = kind == "autogen"
        if not auto and kind == "unknown":
            auto = legacy or (
                any(_root(v) in ("autogen", "ag2", "autogen_agentchat") for v in [*ctx.imports.values(), *ctx.wildcards])
                and rk not in ctx.bindings
            )
        if auto and not _kw(node, "max_turns", "termination_condition"):
            if not ctx.contains(receiver, {"max_consecutive_auto_reply", "termination_condition", "is_termination_msg"}):
                return spec("autogen", "max_turns", None, kind != "autogen")
        return []

    if name in ("invoke", "ainvoke", "stream", "astream"):
        kind = ctx.infer(receiver)
        rk = expr_key(receiver)
        last = rk.split(".")[-1].lower() if rk else ""
        graph_name = any(tok in last for tok in ("graph", "workflow"))
        unresolved = False
        if kind == "unknown" and graph_name:
            s = ctx.symbol(receiver)
            has_langgraph = any(_root(v) in ("langgraph", "deepagents") for v in [*ctx.imports.values(), *ctx.wildcards])
            if legacy:
                unresolved = True
            elif s.startswith("."):
                unresolved = True
            elif has_langgraph and rk not in ctx.bindings and rk not in ctx.annotations:
                # Parameters or attributes without annotations; exclude imports from unrelated modules.
                unresolved = not s or _root(s) in ("langgraph", "deepagents")
        if kind != "graph" and not unresolved:
            return []
        config: list[ast.AST] = [*node.args[1:2], *[kw.value for kw in node.keywords if kw.arg == "config"]]
        if any(kw.arg is None for kw in node.keywords):
            return []
        if any(ctx.contains(c, {"recursion_limit"}) for c in config) or ctx.receiver_limited(receiver):
            return []
        return spec("langgraph", "recursion_limit", 25, unresolved)
    return []


_LLM_MODULES = ("openai", "anthropic", "langchain", "langchain_core", "langchain_openai", "llama_index", "litellm", "ollama", "cohere", "mistralai")
_RETRIEVAL = re.compile(r"(?:search|query|retrieve|retrieval|recall|get_relevant|fetch_docs|vector|semantic|similarity|knowledge)", re.I)
_NON_RAG = re.compile(r"^(?:list|get_all|delete|remove|clear|drop|dump|export|iter_|read|download|upload|write|scroll|assert_)", re.I)
_SPLITTER = re.compile(r"(?:splitter|split_text|split_documents|sentence_?parser|semanticchunker|documentchunker|chunk_documents)$", re.I)


def rag_call_relevant(ctx: PythonContext, call: ast.Call, kind: str) -> bool:
    chain = expr_key(call.func)
    symbol = ctx.symbol(call.func) or chain
    last = symbol.split(".")[-1]
    if kind == "chunk":
        if _SPLITTER.search(last):
            return True
        if isinstance(call.func, ast.Name):
            return any(
                _SPLITTER.search((ctx.symbol(b) or expr_key(b)).split(".")[-1])
                for b in ctx.bindings.get(call.func.id, [])
            )
        return False

    actual_last = chain.split(".")[-1] if chain else last
    if _NON_RAG.search(actual_last) or ".assert_" in chain.lower():
        return False
    if actual_last == "as_retriever" or kind == "search_kwargs":
        return True
    scope = ctx.scope(call)
    key = id(scope)
    if key not in ctx._rag_cache:
        ctx._rag_cache[key] = _scope_feeds_llm(ctx, scope)
    return ctx._rag_cache[key] and bool(_RETRIEVAL.search(chain + " " + symbol))


def _scope_feeds_llm(ctx: PythonContext, scope: ast.AST) -> bool:
    for n in walk_python(scope):
        if not isinstance(n, ast.Call):
            continue
        chain = expr_key(n.func)
        low = chain.lower()
        if low.endswith(("chat.completions.create", "responses.create", "messages.create", "generate_content", "generatecontent")):
            return True
        parts = chain.split(".")
        method = parts[-1]
        receiver = parts[-2] if len(parts) >= 2 else ""
        if method in ("invoke", "ainvoke", "generate", "agenerate", "stream", "astream", "predict", "run", "complete", "chat"):
            if receiver.lower() in ("llm", "model", "chat", "chat_model", "agent", "chain", "rag", "rag_chain", "assistant"):
                return True
            for b in ctx.bindings.get(expr_key(n.func.value) if isinstance(n.func, ast.Attribute) else "", []):
                if isinstance(b, ast.Call):
                    bs = ctx.symbol(b.func)
                    if _root(bs) in _LLM_MODULES or _root(bs).startswith("langchain_"):
                        if bs.split(".")[-1].startswith(("Chat", "OpenAI", "AzureOpenAI", "Anthropic", "Ollama", "LLM", "Agent")):
                            return True
        s = ctx.symbol(n.func)
        if _root(s) in ("openai", "anthropic", "litellm", "ollama", "cohere") and method in ("completion", "acompletion", "chat", "generate"):
            return True
    return False


def config_rag_relevant(rel: str, text: str) -> bool:
    if nonproduction_context(rel) == "test":
        return False
    return bool(re.search(
        r"(?i)(retriev|vector.?store|vector.?db|embedding|\brag\b|splitter|similarity|knowledge.?base|document)",
        rel + "\n" + text,
    ))


def is_citation(paragraph: str) -> bool:
    p = paragraph.strip()
    if re.search(r"(?i)^(?:[-*>\s]*)(?:citations?|cite|references?|bibliography|bibtex)\s*:", p):
        return True
    if re.search(r"(?i)@(?:article|book|inproceedings|misc|software|online|phdthesis|techreport)\s*[{(]", p):
        return True
    if re.match(r"(?i)^(?:please\s+)?(?:always\s+)?(?:cite|if you use)\b", p) and re.search(r"(?i)(cite|citation|bibtex|doi|arxiv|paper)", p):
        return True
    urls = re.findall(r"https?://\S+|\bdoi\s*:\s*\S+", p, re.I)
    if urls and sum(len(u) for u in urls) >= len(p) * 0.35:
        return True
    return bool(re.match(r"^\[\d+\]", p) and re.search(r"(?i)\b(?:19|20)\d{2}\b|arxiv|doi|https?://", p))


def _instruction_home(rel: str) -> tuple[str, str] | None:
    p = PurePosixPath(rel)
    name = p.name.lower()
    parent = str(p.parent)
    if name == "claude.md" and p.parent.name.lower() == ".claude":
        parent = str(p.parent.parent)
    if name == "copilot-instructions.md" and p.parent.name.lower() == ".github":
        parent = str(p.parent.parent)
    families = {
        "agents.md": "agents", "claude.md": "claude",
        ".cursorrules": "cursor", "copilot-instructions.md": "copilot",
    }
    family = families.get(name)
    return (family, parent) if family else None


def _ancestor(a: str, b: str) -> bool:
    return a == "." or a == b or b.startswith(a.rstrip("/") + "/")


def _includes(source: str, target: str, text: str) -> bool:
    base = str(PurePosixPath(source).parent)
    for m in re.finditer(r"(?m)(?:^|\s)@([^\s]+)", text):
        ref = m.group(1).strip("<>()[].,;" + chr(96) + chr(34) + chr(39))
        if posixpath.normpath(posixpath.join(base, ref)) == target:
            return True
    return False


def instructions_coloaded(a: str, b: str, texts: dict[str, str]) -> bool:
    if a == b:
        return True
    if _includes(a, b, texts.get(a, "")) or _includes(b, a, texts.get(b, "")):
        return True
    ha, hb = _instruction_home(a), _instruction_home(b)
    if ha is None or hb is None:
        return False
    fa, da = ha
    fb, db = hb
    if not (_ancestor(da, db) or _ancestor(db, da)):
        return False
    return fa == fb or {fa, fb} == {"agents", "claude"}
