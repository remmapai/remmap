"""Static context for distinguishing payment SDK and merchant code from agent payments."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any

from remmap._python_parse import parse_source as _parse_python_source
from remmap.scanners.common import safe_read_text

try:
    import tomllib
except ImportError:  # Python 3.10
    from remmap import _vendor_tomli as tomllib  # type: ignore[no-redef]


def compact(value: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value).lower())


MANIFESTS = {
    "package.json", "package-lock.json", "npm-shrinkwrap.json", "pyproject.toml",
    "pipfile", "pipfile.lock", "setup.cfg", "cargo.toml", "cargo.lock", "composer.json",
    "composer.lock", "deno.json", "deno.jsonc", "uv.lock", "poetry.lock",
    "pnpm-lock.yaml", "pdm.lock", "environment.yml", "environment.yaml",
    "bower.json", "jsr.json", "jsr.jsonc",
}
DEDICATED = {
    "x402", "x402client", "x402payments", "x402config", "paidtools", "paidtool",
    "paidtoolcalls", "agentpayments", "agentpayment", "paymentclient", "paymentsclient",
    "paymentconfiguration", "paymentconfig",
}


def manifest_configs(data: Any) -> dict[str, Any]:
    """Extract only dedicated payment configuration objects from a dependency manifest."""
    out: dict[str, Any] = {}

    def walk(node: Any, depth: int = 0) -> None:
        if depth > 5 or not isinstance(node, dict):
            return
        for key, value in node.items():
            k = compact(key)
            if k in DEDICATED and isinstance(value, dict):
                out[str(key)] = value
            elif k in {"tool", "remmap", "config", "configuration", "extra", "workspace"}:
                walk(value, depth + 1)

    if isinstance(data, dict):
        walk(data)
        project = data.get("project")
        if isinstance(project, dict):
            for key, value in project.items():
                if compact(key) in DEDICATED and isinstance(value, dict):
                    out[str(key)] = value
    return out


class Context:
    def __init__(self, root: Path):
        self.single = root.is_file()
        self.root = (root.parent if self.single else root).resolve()
        self.cache: dict[tuple[str, str], Any] = {}

    def allowed(self, path: Path) -> bool:
        try:
            if path.is_symlink():
                return False
            resolved = path.resolve()
            return resolved == self.root or self.root in resolved.parents
        except (OSError, RuntimeError):
            return False

    def read(self, path: Path) -> str | None:
        key = ("read", str(path))
        if key not in self.cache:
            self.cache[key] = safe_read_text(path) if self.allowed(path) and path.is_file() else None
        return self.cache[key]

    def tree(self, path: Path) -> ast.Module | None:
        key = ("tree", str(path))
        if key not in self.cache:
            text = self.read(path)
            try:
                self.cache[key] = _parse_python_source(text) if text else None
            except (SyntaxError, ValueError, RecursionError):
                self.cache[key] = None
        return self.cache[key]

    def package(self, path: Path) -> tuple[str, Path] | None:
        parent = path.resolve().parent
        while parent == self.root or self.root in parent.parents:
            key = ("package", str(parent))
            if key not in self.cache:
                found = None
                for name in ("package.json", "pyproject.toml"):
                    text = self.read(parent / name)
                    if text is None:
                        continue
                    try:
                        data = json.loads(text) if name == "package.json" else tomllib.loads(text)
                    except (ValueError, RecursionError):
                        continue
                    if not isinstance(data, dict):
                        continue
                    if name == "package.json":
                        pkg = data.get("name")
                    else:
                        project = data.get("project", {})
                        pkg = project.get("name") if isinstance(project, dict) else None
                    if isinstance(pkg, str):
                        found = (pkg, parent)
                        break
                self.cache[key] = found
            if self.cache[key] is not None:
                return self.cache[key]
            if parent == self.root:
                break
            parent = parent.parent
        return None

    def sdk(self, path: Path | None) -> bool:
        if path is None:
            return False
        pkg = self.package(path)
        if not pkg:
            return False
        name, parent = pkg
        lowered = name.lower()
        known = lowered in {
            "x402", "x402-fetch", "x402-axios", "x402-express", "x402-hono", "x402-next",
        } or bool(re.fullmatch(r"@x402/[a-z0-9]+", lowered))
        if lowered == "@x402/paywall" or not known:
            return False
        try:
            parts = {p.lower() for p in path.resolve().relative_to(parent).parts[:-1]}
        except ValueError:
            return False
        return not (parts & {"examples", "example", "e2e", "scripts", "demo", "demos", "paywall"})


SCHEME_CLIENT = re.compile(r"\bSchemeNetworkClient(?:V1)?\b|\bPaymentSchemeClient\b|\bClientPaymentScheme\b")
SCHEME_SERVER = re.compile(
    r"\bSchemeNetwork(?:Server|Facilitator)(?:V1)?\b|\bPaymentScheme(?:Server|Facilitator)\b"
)
SERVER_INSTANCE = re.compile(
    r"\b(?:x402ResourceServer(?:Sync)?|x402Facilitator(?:Sync)?|HTTPFacilitatorClient(?:Sync)?)\s*\("
)
MERCHANT_FACTORY = re.compile(
    r"(?:create|make|build)(?:payment|paidtool|x402payment)(?:wrapper|handler)(?:sync|async)?"
    r"|(?:create|make)(?:resource)?serverpayment(?:wrapper|handler)"
    r"|(?:paymentmiddleware|x402paymentmiddleware|paymentreceivermiddleware)"
)
PAID_TOOL = re.compile(r"(?:call|invoke|execute|use|pay)paidtool")
CLIENT_TYPE = re.compile(
    r"\b(?:x402Client|x402ClientSync|x402ClientBase|x402ClientBaseSync|x402HTTPClient|"
    r"x402HTTPClientSync|x402HTTPClientBase|PaymentClient)\b"
)
DISABLING = re.compile(
    r"(?:set_?spend_?controls|setSpendControls)\s*\(\s*(?:false|null|none)\b|"
    r"(?:spend_?controls|spendControls)[\"']?\s*[:=]\s*(?:false|null|none)\b",
    re.IGNORECASE,
)
MODEL_SOURCE = re.compile(
    r"tooloutput|toolresult|toolresponse|toolcontent|mcpoutput|mcpresult|mcpresponse|"
    r"modeloutput|modelresponse|llmoutput|llmresponse|completion|assistantmessage|"
    r"untrusted|webcontent|pagecontent|externalcontent|retrievedcontent"
)


def legacy_module(module: str) -> bool:
    m = module.lower()
    return (
        bool(re.match(r"x402-(?:fetch|axios|express|hono|next)(?:/|$)", m))
        or bool(re.search(r"(?:^|[./])legacy(?:[./]|$)", m))
        or m == "x402.clients"
        or m.startswith("x402.clients.")
    )


def js_imports(text: str) -> dict[str, tuple[str, str]]:
    """Map local JavaScript binding names to (module, exported name)."""
    out: dict[str, tuple[str, str]] = {}

    def named(body: str, module: str) -> None:
        for item in body.split(","):
            item = item.strip()
            if item.startswith("type "):
                item = item[5:].strip()
            bits = re.split(r"\s+as\s+|\s*:\s*", item)
            if not bits or not bits[0]:
                continue
            original = bits[0].strip()
            local = bits[1].strip() if len(bits) > 1 else original
            if re.fullmatch(r"[A-Za-z_$][\w$]*", local):
                out[local] = (module, original)

    for m in re.finditer(
        r"""import\s+(?:type\s+)?(?:([\w$]+)\s*,?\s*)?(?:\{([^}]*)\}|\*\s+as\s+([\w$]+))?\s*from\s*['"]([^'"]+)['"]""",
        text,
    ):
        default, names, star, module = m.groups()
        if default:
            out[default] = (module, "default")
        if names:
            named(names, module)
        if star:
            out[star] = (module, "*")
    for m in re.finditer(
        r"""(?:const|let|var)\s+(?:\{([^}]*)\}|([\w$]+))\s*=\s*(?:await\s+)?(?:require|import)\s*\(\s*['"]([^'"]+)['"]\s*\)""",
        text,
    ):
        names, whole, module = m.groups()
        if names:
            named(names, module)
        if whole:
            out[whole] = (module, "*")
    return out


def split_args(text: str) -> list[str]:
    out: list[str] = []
    stack = 0
    start = 0
    i = 0
    while i < len(text):
        c = text[i]
        if c in "\"'":
            q = c
            i += 1
            while i < len(text) and text[i] != q:
                i += 2 if text[i] == "\\" else 1
        elif c in "([{":
            stack += 1
        elif c in ")]}":
            stack -= 1
        elif c == "," and stack == 0:
            out.append(text[start:i].strip())
            start = i + 1
        i += 1
    tail = text[start:].strip()
    if tail:
        out.append(tail)
    return out


def end_balanced(text: str, start: int) -> int:
    pairs = {"(": ")", "[": "]", "{": "}"}
    if start >= len(text) or text[start] not in pairs:
        return start
    stack: list[str] = []
    i = start
    while i < len(text):
        c = text[i]
        if c in pairs:
            stack.append(pairs[c])
        elif stack and c == stack[-1]:
            stack.pop()
            if not stack:
                return i + 1
        i += 1
    return len(text)


def js_classes(code: str) -> list[tuple[str, int, int]]:
    out = []
    for m in re.finditer(r"\bclass\s+[\w$]+([^{};]{0,300})\{", code):
        start = m.end() - 1
        out.append((m.group(0), start, end_balanced(code, start)))
    return out


def money_ok(value: Any) -> bool:
    from remmap.scanners.agent_payments import _cap_ok

    if isinstance(value, str) and value.strip().startswith("$"):
        value = value.strip()[1:]
    return _cap_ok(value)


UNKNOWN = "<runtime>"


def evaluate_spend(configs: list[Any]) -> tuple[bool, bool]:
    """Return whether the current client has a spending cap and an asset restriction."""
    cap = True
    assets = True
    for config in configs:
        if config is False or config is None:
            return False, False
        if isinstance(config, dict):
            d = {compact(k): v for k, v in config.items()}
            if "<spread>" in config or "<unknown>" in config:
                cap = False
                assets = False
            if "maxamountperpayment" in d and not money_ok(d["maxamountperpayment"]):
                cap = False
            extra = d.get("allowedassets")
            if extra is True:
                cap = False
                assets = False
            elif isinstance(extra, list):
                for item in extra:
                    if not isinstance(item, dict):
                        cap = False
                        assets = False
                        continue
                    asset = {compact(k): v for k, v in item.items()}
                    if "maxamountperpayment" not in asset or not money_ok(asset["maxamountperpayment"]):
                        cap = False
                    asset_name = asset.get("asset")
                    if not asset_name or asset_name in ("*", "all", "any"):
                        assets = False
                    if asset.get("network") in ("*", "*:*", "all", "any"):
                        assets = False
            elif extra not in (None, False):
                cap = False
                assets = False
        else:
            # An unresolved override cannot establish that defaults remain active.
            cap = False
            assets = False
    return cap, assets


def parse_js_config(expr: str, variables: dict[str, str], depth: int = 0) -> Any:
    expr = expr.strip()
    if depth > 12:
        return UNKNOWN
    if expr in {"false", "False"}:
        return False
    if expr in {"true", "True"}:
        return True
    if expr in {"null", "None", "undefined"}:
        return None
    if re.fullmatch(r"\d+(?:\.\d+)?n?", expr):
        return float(expr.rstrip("n"))
    if len(expr) >= 2 and expr[0] in "\"'" and expr[-1] == expr[0]:
        return expr[1:-1]
    if re.fullmatch(r"[A-Za-z_$][\w$]*", expr) and expr in variables:
        rest = dict(variables)
        value = rest.pop(expr)
        return parse_js_config(value, rest, depth + 1)
    if expr.startswith("{") and expr.endswith("}"):
        out: dict[str, Any] = {}
        for part in split_args(expr[1:-1]):
            if part.startswith("..."):
                out["<spread>"] = UNKNOWN
                continue
            m = re.match(r"""(?:(['"])(.*?)\1|([A-Za-z_$][\w$]*))\s*:\s*([\s\S]*)""", part)
            if m:
                key = m.group(2) if m.group(1) else m.group(3)
                out[key] = parse_js_config(m.group(4), variables, depth + 1)
            elif re.fullmatch(r"[A-Za-z_$][\w$]*", part) and part in variables:
                out[part] = parse_js_config(part, variables, depth + 1)
            else:
                out["<unknown>"] = UNKNOWN
        return out
    if expr.startswith("[") and expr.endswith("]"):
        return [parse_js_config(p, variables, depth + 1) for p in split_args(expr[1:-1])]
    return UNKNOWN


def py_config(node: ast.AST | None, variables: dict[str, ast.AST], depth: int = 0) -> Any:
    if node is None or depth > 12:
        return UNKNOWN
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name) and node.id in variables:
        rest = dict(variables)
        target = rest.pop(node.id)
        return py_config(target, rest, depth + 1)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [py_config(x, variables, depth + 1) for x in node.elts]
    if isinstance(node, ast.Dict):
        out: dict[str, Any] = {}
        for k, v in zip(node.keys, node.values):
            if isinstance(k, ast.Constant) and isinstance(k.value, str):
                out[k.value] = py_config(v, variables, depth + 1)
            else:
                out["<spread>"] = UNKNOWN
        return out
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and compact(node.func.id) in {
        "dict", "spendcontrols", "spendcontrolasset",
    }:
        out = {}
        if node.args:
            first = py_config(node.args[0], variables, depth + 1)
            if isinstance(first, dict):
                out.update(first)
            else:
                out["<spread>"] = UNKNOWN
        for kw in node.keywords:
            out[kw.arg or "<spread>"] = py_config(kw.value, variables, depth + 1)
        return out
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        value = py_config(node.operand, variables, depth + 1)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return -value
    return UNKNOWN


def network_ok(value: Any) -> bool:
    if isinstance(value, (list, tuple)):
        return bool(value) and all(network_ok(v) for v in value)
    if isinstance(value, str):
        return value.strip().lower() not in {"", "*", "*:*", "all", "any", ".*"}
    return value is not None and value is not False


def register_helper(name: str) -> bool:
    k = compact(name)
    return bool(re.fullmatch(
        r"register(?:exact|upto|authcapture|batchsettlement|batch|clearing)[a-z0-9]*", k
    )) and not k.endswith(("server", "facilitator"))


def secret_boundary(name: str) -> bool:
    """Constructors whose objects retain a signing secret without returning it."""
    k = compact(name)
    if re.search(r"export|expose|reveal|extract|serialize|dump|encode|decode", k):
        return False
    return bool(re.fullmatch(
        r"privatekeytoaccount|mnemonictoaccount|fromkey|fromprivatekey|frommnemonic|"
        r"fromseed|frombytes|fromsecretkey|createsigner|toclient\w*signer|"
        r"create\w*x402\w*client|x402\w*client(?:sync)?|"
        r"(?:exact|upto|batchsettlement|authcapture|clearing)\w*scheme|"
        r"\w+signer|localaccount|registerexact\w*",
        k,
    ))


def py_name(node: ast.AST | None) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
        return node.slice.value
    return ""


def py_bindings(ctx: Context, path: Path, tree: ast.Module) -> dict[str, tuple[Path, str | None]]:
    key = ("bindings", str(path))
    if key in ctx.cache:
        return ctx.cache[key]
    out: dict[str, tuple[Path, str | None]] = {}

    def resolve(base: Path, module: str) -> Path | None:
        p = base.joinpath(*module.split(".")) if module else base
        candidates = [p / "__init__.py"]
        if module:
            candidates.insert(0, p.with_name(p.name + ".py"))
        for candidate in candidates:
            if candidate.resolve() != path.resolve() and ctx.allowed(candidate) and candidate.is_file():
                return candidate
        return None

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found = resolve(path.parent, alias.name)
                if found:
                    out[alias.asname or alias.name] = (found, None)
        elif isinstance(node, ast.ImportFrom):
            base = path.parent
            for _ in range(max(0, node.level - 1)):
                base = base.parent
            if not ctx.allowed(base):
                continue
            module = node.module or ""
            for alias in node.names:
                local = alias.asname or alias.name
                sub = ".".join(x for x in (module, alias.name) if x)
                submodule = resolve(base, sub) if sub else None
                if submodule:
                    out[local] = (submodule, None)
                    continue
                found = resolve(base, module) if module or node.level else None
                if found:
                    out[local] = (found, alias.name)
    ctx.cache[key] = out
    return out


def py_target(call: ast.Call, bindings: dict[str, tuple[Path, str | None]]) -> tuple[Path, str] | None:
    def dotted(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            prefix = dotted(node.value)
            return prefix + "." + node.attr if prefix else ""
        return ""

    f = call.func
    if isinstance(f, ast.Name):
        b = bindings.get(f.id)
        if b and b[1]:
            return b[0], b[1]
    elif isinstance(f, ast.Attribute):
        b = bindings.get(dotted(f.value))
        if b and b[1] is None:
            return b[0], f.attr
    return None


def imported_controls(
    ctx: Context, path: Path, tree: ast.Module, calls: list[ast.Call], depth: int = 0,
    visited: frozenset[tuple[str, str]] = frozenset(),
) -> list[tuple[str, Any]]:
    from remmap.scanners import agent_payments as ap

    bindings = py_bindings(ctx, path, tree)
    result: list[tuple[str, Any]] = []
    processed: set[tuple[str, str]] = set()
    for call in calls:
        target = py_target(call, bindings)
        if not target:
            continue
        module_path, function_name = target
        token = (str(module_path), function_name)
        if token in visited or token in processed:
            continue
        processed.add(token)
        other = ctx.tree(module_path)
        if other is None:
            continue
        functions: dict[str, ast.AST] = {
            n.name: n for n in ast.walk(other) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        entry = functions.get(function_name)
        if entry is None:
            continue
        seen: set[ast.AST] = set()
        nodes: list[ast.AST] = []
        queue = [entry]
        while queue:
            fn = queue.pop()
            if fn in seen:
                continue
            seen.add(fn)
            for n in ast.walk(fn):
                nodes.append(n)
                if isinstance(n, ast.Call):
                    helper = functions.get(py_name(n.func))
                    if helper is not None and (
                        isinstance(n.func, ast.Name)
                        or (isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name)
                            and n.func.value.id in {"self", "cls"})
                    ):
                        queue.append(helper)

        enforced = any(
            isinstance(n, (ast.Raise, ast.Assert))
            or (isinstance(n, ast.Return) and isinstance(n.value, ast.Constant) and n.value.value is False)
            for n in nodes
        )
        gate_name = bool(re.search(
            r"authori[sz]e|validat|verify|enforce|check|approve|guard|policy|payment|pay|fetch|purchase|buy",
            function_name, re.IGNORECASE,
        ))
        found: list[tuple[int, str, Any]] = []
        if enforced and gate_name:
            loaded = {n.id for n in nodes if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
            module_nodes: list[ast.AST] = []
            for stmt in other.body:
                if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                    targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                    if any(py_name(t) in loaded for t in targets):
                        module_nodes.extend(ast.walk(stmt))

            for n in module_nodes + nodes:
                line = getattr(n, "lineno", 0)
                if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
                    targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                    for t in targets:
                        key = py_name(t)
                        if key and ap._control(key):
                            found.append((line, key, ap._py_value(n.value)))
                elif isinstance(n, ast.Dict):
                    for k, v in zip(n.keys, n.values):
                        if isinstance(k, ast.Constant) and isinstance(k.value, str) and ap._control(k.value):
                            found.append((line, k.value, ap._py_value(v)))
                elif isinstance(n, ast.Call):
                    key = py_name(n.func)
                    if compact(key) in {"get", "getenv", "pop", "setdefault"} and n.args:
                        first = n.args[0]
                        if isinstance(first, ast.Constant) and isinstance(first.value, str) and ap._control(first.value):
                            found.append((line, first.value, UNKNOWN))
                    for kw in n.keywords:
                        if kw.arg and ap._control(kw.arg):
                            found.append((line, kw.arg, ap._py_value(kw.value)))
                elif isinstance(n, ast.Subscript):
                    key = py_name(n)
                    if key and ap._control(key):
                        found.append((line, key, UNKNOWN))
                elif isinstance(n, ast.Attribute) and isinstance(n.ctx, ast.Load) and ap._control(n.attr):
                    found.append((line, n.attr, UNKNOWN))
                elif isinstance(n, ast.Compare) and isinstance(n.left, ast.Constant) and isinstance(n.left.value, str):
                    if ap._CAP.fullmatch(ap._n(n.left.value)):
                        found.append((line, n.left.value, UNKNOWN))
                elif isinstance(n, ast.For) and isinstance(n.iter, (ast.Tuple, ast.List)):
                    for item in n.iter.elts:
                        if isinstance(item, ast.Constant) and isinstance(item.value, str) and ap._control(item.value):
                            found.append((line, item.value, UNKNOWN))

        controls: list[tuple[str, Any]] = []
        for _, key, value in sorted(found, key=lambda x: x[0]):
            same = [i for i, (k, _) in enumerate(controls) if ap._n(k) == ap._n(key)]
            if same and value == UNKNOWN:
                continue
            if same and controls[same[-1]][1] == UNKNOWN:
                controls[same[-1]] = (key, value)
                continue
            controls.append((key, value))
        result.extend(controls)

        # A directly imported payment flow may call its own authorization module.
        if depth == 0 and ap._is_payment_call(function_name, True, True):
            nested = [
                n for n in nodes if isinstance(n, ast.Call)
                and re.search(r"authori[sz]e|enforce|validat|verify|guard|policy", py_name(n.func), re.I)
            ]
            result.extend(imported_controls(ctx, module_path, other, nested, depth + 1, visited | {token}))
    return result


def dotted(node: ast.AST | None) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = dotted(node.value)
        return prefix + "." + node.attr if prefix else ""
    return ""


def py_root(node: ast.AST) -> ast.AST:
    while isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        k = compact(node.func.attr)
        if k in {"register", "registerv1", "setspendcontrols", "registerpolicy", "registerextension"}:
            node = node.func.value
        else:
            break
    return node


def py_sources(tree: ast.Module) -> dict[str, str]:
    out: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            module = "." * node.level + (node.module or "")
            for alias in node.names:
                out[alias.asname or alias.name] = module
        elif isinstance(node, ast.Import):
            for alias in node.names:
                out[alias.asname or alias.name.split(".")[0]] = alias.name
    return out


def source_of(call: ast.Call, sources: dict[str, str]) -> str:
    if isinstance(call.func, ast.Name):
        return sources.get(call.func.id, "")
    if isinstance(call.func, ast.Attribute):
        return sources.get(dotted(call.func.value).split(".")[0], "")
    return ""


def py_current(module: str) -> bool:
    return bool(re.match(r"x402(?:\.|$)", module)) and not legacy_module(module)




SECRET_EXPORT = re.compile(
    r"export.*|serialize.*|dump.*|tobytes|tojson|"
    r"getprivatekey|getsecretkey|getsecret|reveal.*|extract.*|bytes"
)
