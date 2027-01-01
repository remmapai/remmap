"""JavaScript and TypeScript payment context analysis."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from remmap.scanners import _payment_context as pc


def receiver(code: str, offset: int) -> str:
    """Return the receiver immediately preceding a method call."""
    i = offset - 1
    while i >= 0 and code[i].isspace():
        i -= 1
    if i < 0 or code[i] != ".":
        return ""
    i -= 1
    if i >= 0 and code[i] == "?":
        i -= 1
    while i >= 0 and code[i].isspace():
        i -= 1
    end = i + 1
    # Follow a chain back to its initial identifier or constructor.
    while i >= 0:
        if code[i] in ")]}":
            pairs = {")": "(", "]": "[", "}": "{"}
            stack = [pairs[code[i]]]
            i -= 1
            while i >= 0 and stack:
                c = code[i]
                if c in ")]}":
                    stack.append(pairs[c])
                elif c == stack[-1]:
                    stack.pop()
                i -= 1
            while i >= 0 and code[i].isspace():
                i -= 1
        while i >= 0 and (code[i].isalnum() or code[i] in "_$"):
            i -= 1
        start = i + 1
        prefix = code[max(0, start - 4):start]
        if prefix == "new ":
            start -= 4
            i -= 4
        j = i
        while j >= 0 and code[j].isspace():
            j -= 1
        if j >= 0 and code[j] == ".":
            i = j - 1
            if i >= 0 and code[i] == "?":
                i -= 1
            while i >= 0 and code[i].isspace():
                i -= 1
            continue
        return code[start:end].strip()
    return code[0:end].strip()


def functions(code: str) -> list[tuple[str, str, int, int]]:
    """Approximate named function and method bodies: (name, parameters, start, end)."""
    out: list[tuple[str, str, int, int]] = []
    pattern = re.compile(
        r"(?:\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)?"
        r"|(?:^|[\n;{}])\s*(?:(?:export|default|public|private|protected|static|async|override)\s+)*"
        r"([A-Za-z_$][\w$]*)\s*)"
        r"(?:<[^<>;{}]{0,150}>)?\s*\("
    )
    seen: set[int] = set()
    for m in pattern.finditer(code):
        name = m.group(1) or m.group(2) or ""
        if name in {"if", "for", "while", "switch", "catch", "with", "return"}:
            continue
        opening = m.end() - 1
        if opening in seen:
            continue
        seen.add(opening)
        close = pc.end_balanced(code, opening)
        params = code[opening + 1:close - 1]
        rest = close
        limit = min(len(code), close + 300)
        # Optional return annotation, followed by a function body.
        while rest < limit and code[rest].isspace():
            rest += 1
        if rest < len(code) and code[rest] == ":":
            brace = code.find("{", rest, limit)
            if brace < 0:
                continue
            annotation = code[rest + 1:brace]
            if any(c in annotation for c in ";=") and "=>" not in annotation:
                continue
            rest = brace
        elif code.startswith("=>", rest):
            rest += 2
        is_function = "function" in code[m.start():opening]
        if not is_function:
            # Method definitions are distinct from ordinary calls followed by a block.
            prefix = code[max(0, m.start()):opening]
            if not re.match(
                r"(?:^|[\n;{}])\s*(?:(?:export|default|public|private|protected|static|async|override)\s+)*"
                r"[A-Za-z_$][\w$]*\s*(?:<[^<>;{}]{0,150}>)?\s*$", prefix
            ):
                continue
        if rest < len(code) and code[rest] == "{":
            out.append((name, params, rest, pc.end_balanced(code, rest)))

    arrow = re.compile(
        r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?"
        r"(?:\(([^()]*)\)|([A-Za-z_$][\w$]*))\s*(?::[^=;{}]+)?=>\s*\{"
    )
    for m in arrow.finditer(code):
        start = m.end() - 1
        out.append((m.group(1), m.group(2) or m.group(3) or "", start, pc.end_balanced(code, start)))
    return sorted(out, key=lambda x: (x[2], -x[3]))


class JSContext:
    def __init__(self, a: Any, clean: str, code: str, relative: Path,
                 calls: list[tuple[str, int, str]], fields: list[tuple[str, str, int]]):
        self.a = a
        self.clean = clean
        self.code = code
        self.relative = relative
        self.calls = calls
        self.fields = fields
        self.imports = pc.js_imports(clean)
        self.classes = pc.js_classes(code)
        self.sdk = a.sdk_package()
        self.disabled = bool(pc.DISABLING.search(clean))
        self._functions: list[tuple[str, str, int, int]] | None = None
        self.variables: dict[str, str] = {}
        for key, expr, _ in fields:
            self.variables.setdefault(key, expr)
        self.recipient_flows: set[int] = set()
        self.merchant_factories = {
            local for local, (mod, original) in self.imports.items()
            if (mod.startswith("@x402/") or mod.startswith("x402"))
            and pc.MERCHANT_FACTORY.fullmatch(pc.compact(original))
        }
        self.merchants: set[str] = set()
        if self.merchant_factories:
            for _ in range(5):
                before = len(self.merchants)
                for key, expr, _ in fields:
                    m = re.match(r"(?:await\s+)?([A-Za-z_$][\w$]*)\b", expr)
                    if not m:
                        continue
                    first = m.group(1)
                    remainder = expr[m.end():].lstrip()
                    if (first in self.merchant_factories or first in self.merchants) and (
                        remainder.startswith("(") or (not remainder and first in self.merchants)
                    ):
                        self.merchants.add(key)
                if len(self.merchants) == before:
                    break

    @property
    def funcs(self) -> list[tuple[str, str, int, int]]:
        if self._functions is None:
            self._functions = functions(self.code)
        return self._functions

    def binding(self, offset: int, name: str) -> tuple[str, str]:
        m = re.match(r"[A-Za-z_$][\w$]*", self.code[offset:offset + 200])
        local = m.group(0) if m else name
        if local in self.imports:
            return self.imports[local]
        recv = receiver(self.code, offset)
        if recv in self.imports and self.imports[recv][1] == "*":
            return self.imports[recv][0], name
        return "", name

    def role(self, offset: int) -> str:
        matching = [c for c in self.classes if c[1] <= offset < c[2]]
        for header, _, _ in reversed(matching):
            if pc.SCHEME_SERVER.search(header):
                return "server"
            if pc.SCHEME_CLIENT.search(header):
                return "scheme"
        dirs = {p.lower() for p in self.relative.parts[:-1]}
        if self.sdk:
            return "server" if dirs & {"server", "servers", "facilitator", "facilitators"} else "scheme"
        if dirs & {"facilitator", "facilitators"} and "x402" in self.clean.lower():
            return "server"
        return "application"

    def incoming(self, name: str, offset: int, args: str) -> bool:
        local_match = re.match(r"[A-Za-z_$][\w$]*", self.code[offset:offset + 200])
        local = local_match.group(0) if local_match else name
        if local in self.merchants:
            return True
        if not pc.PAID_TOOL.fullmatch(pc.compact(name)):
            return False
        arguments = pc.split_args(args)
        if any(arg in self.merchants for arg in arguments):
            return True
        if self.merchant_factories:
            for fname, params, start, end in self.funcs:
                if fname == local:
                    body = self.code[start:end]
                    if re.search(r"\b(?:createPaymentPayload|createPaymentHeader|makePayment|sendPayment)\s*\(", body):
                        return False
                    if any(re.search(r"\b" + re.escape(v) + r"\s*\(", body) for v in self.merchants):
                        return True
        return False

    def reusable(self, name: str, offset: int, args: str) -> bool:
        if self.disabled:
            return False
        if self.sdk or self.role(offset) in {"scheme", "server"} and any(
            start <= offset < end and (pc.SCHEME_CLIENT.search(h) or pc.SCHEME_SERVER.search(h))
            for h, start, end in self.classes
        ):
            return True
        recv = receiver(self.code, offset)
        arguments = pc.split_args(args)
        for _, params, start, end in self.funcs:
            if not (start <= offset < end):
                continue
            supplied = set()
            for param in pc.split_args(params):
                m = re.match(r"\s*([A-Za-z_$][\w$]*)\??\s*:\s*(.+)", param, re.S)
                if m and pc.CLIENT_TYPE.search(m.group(2)):
                    supplied.add(m.group(1))
            if not supplied:
                continue
            if recv in supplied:
                return True
            if pc.compact(name) in {
                "x402httpclient", "x402httpclientsync", "wrapfetchwithpayment",
                "wrapfetchwithpaymentfromhttp", "wrapwithpayment", "x402fetch",
            } and any(arg in supplied for arg in arguments):
                return True
        return False

    def filter(self, name: str, offset: int, args: str) -> bool:
        return self.incoming(name, offset, args) or self.reusable(name, offset, args)

    def defaults(self, selected: list[tuple[str, int, str]]) -> dict[str, Any] | None:
        results = [self.default_for(c, selected) for c in selected]
        if not results or any(r is None for r in results):
            # Preserve findings for independent payments that do not inherit SDK defaults.
            return None
        values = [r for r in results if r is not None]
        return dict(
            cap=all(r.get("cap", False) for r in values),
            assets=all(r.get("assets", False) for r in values),
            network=all(r.get("network", False) for r in values),
            override=any(r.get("override", False) for r in values),
        )

    def default_for(self, call: tuple[str, int, str], selected: list[tuple[str, int, str]]) -> dict[str, Any] | None:
        name, offset, args = call
        k = pc.compact(name)
        module, original = self.binding(offset, name)
        if pc.legacy_module(module):
            if module.split("/")[0] == "x402-fetch" and pc.compact(original) == "wrapfetchwithpayment":
                arguments = pc.split_args(args)
                if len(arguments) >= 2 and not any(arg.startswith("...") for arg in arguments):
                    cap = True
                    if len(arguments) >= 3 and arguments[2] not in {"undefined", "void 0"}:
                        value = arguments[2].strip()
                        if re.search(
                            r"^(?:false|null|0|-|Infinity|Number\.POSITIVE_INFINITY|"
                            r"Number\.MAX_SAFE_INTEGER)", value, re.I
                        ) or re.search(r"unlimited|unbounded", value, re.I):
                            cap = False
                    return dict(cap=cap, assets=False, network=False, override=not cap)
            return None

        constructors = []
        for n, off, arg in self.calls:
            mod, orig = self.binding(off, n)
            if pc.compact(orig) in {"x402client", "x402clientsync"} and mod.startswith("@x402/"):
                constructors.append((n, off, arg))
        if not constructors:
            return None

        allowed = {
            "x402client", "x402clientsync", "x402httpclient", "x402fetch",
            "wrapfetchwithpayment", "wrapfetchwithpaymentfromhttp", "wrapwithpayment",
            "createpaymentpayload", "createpaymentheader",
        }
        if k not in allowed:
            return None
        recv = receiver(self.code, offset)
        if not recv and module and not module.startswith("@x402/"):
            return None

        constructor_names = {
            re.match(r"[A-Za-z_$][\w$]*", self.code[off:off + 200]).group(0)  # type: ignore[union-attr]
            for _, off, _ in constructors
        }
        clients: set[str] = set()
        for key, expr, _ in self.fields:
            for cname in constructor_names:
                if re.match(r"(?:await\s+)?(?:new\s+)?" + re.escape(cname) + r"\b", expr):
                    clients.add(key)
        for _ in range(3):
            for key, expr, _ in self.fields:
                if expr.strip() in clients:
                    clients.add(key)

        def is_client(expr: str) -> bool:
            expr = expr.strip()
            if expr in clients or (expr.startswith("this.") and expr[5:] in clients):
                return True
            return any(
                re.match(r"(?:new\s+)?" + re.escape(cname) + r"\s*\(", expr)
                for cname in constructor_names
            )

        registered = False
        network = True
        configs: list[Any] = []
        for n, off, arg in self.calls:
            nk = pc.compact(n)
            rcv = receiver(self.code, off)
            if nk in {"register", "registerv1"} and is_client(rcv):
                parts = pc.split_args(arg)
                if len(parts) >= 2:
                    registered = True
                    value = pc.parse_js_config(parts[0], self.variables)
                    if not pc.network_ok(value):
                        network = False
            elif nk == "setspendcontrols" and is_client(rcv):
                configs.append(pc.parse_js_config(arg, self.variables))
            elif pc.register_helper(n):
                mod, _ = self.binding(off, n)
                parts = pc.split_args(arg)
                if mod.startswith("@x402/") and parts and is_client(parts[0]):
                    registered = True
                    for part in parts[1:]:
                        if part.startswith("{"):
                            value = pc.parse_js_config(part, self.variables)
                            if isinstance(value, dict):
                                for key, v in value.items():
                                    if pc.compact(key) in {"network", "networks"} and not pc.network_ok(v):
                                        network = False

        # Only spend-control properties passed as configuration are relevant.
        for key, expr, off in self.fields:
            if pc.compact(key) == "spendcontrols":
                configs.append(pc.parse_js_config(expr, self.variables))

        if not registered:
            return None

        if not any(off == offset for _, off, _ in constructors):
            arguments = pc.split_args(args)
            derived = set()
            for key, expr, _ in self.fields:
                m = re.match(r"(?:new\s+)?[A-Za-z_$][\w$.]*\s*\(([\s\S]*)\)", expr)
                if m and any(is_client(arg) for arg in pc.split_args(m.group(1))):
                    derived.add(key)
            candidates = arguments + ([recv] if recv else [])
            if not any(is_client(c) or c in derived for c in candidates):
                return None

        cap, assets = pc.evaluate_spend(configs)
        return dict(cap=cap, assets=assets, network=network, override=bool(configs))

    def imported_controls(self) -> list[tuple[str, Any]]:
        from remmap.scanners import agent_payments as ap

        a = self.a
        if a.context is None or a.path is None:
            return []
        out: list[tuple[str, Any]] = []
        for name, off, _ in self.calls:
            local = re.match(r"[A-Za-z_$][\w$]*", self.code[off:off + 200])
            if not local:
                continue
            binding = self.imports.get(local.group(0))
            function = ""
            if binding and binding[1] != "*":
                module, function = binding
            else:
                rcv = receiver(self.code, off)
                binding = self.imports.get(rcv)
                if not binding or binding[1] not in {"*", "default"}:
                    continue
                module, function = binding[0], local.group(0)
            if not module.startswith(("./", "../")):
                continue
            if not re.search(r"authori[sz]e|enforce|validat|verify|guard|policy", function, re.I):
                continue
            base = a.path.parent / module
            candidates = [base]
            candidates += [Path(str(base) + ext) for ext in (".ts", ".js", ".mjs", ".cjs", ".tsx", ".jsx")]
            if base.suffix in {".js", ".mjs"}:
                candidates.append(base.with_suffix(".ts" if base.suffix == ".js" else ".mts"))
            candidates += [base / "index.ts", base / "index.js"]
            for candidate in candidates:
                if candidate.suffix not in _JS_SUFFIXES:
                    continue
                text = a.context.read(candidate)
                if text is None:
                    continue
                other = ap._js_clean(text)
                masked = mask(other)
                for fname, _, start, end in functions(masked):
                    if fname != function and not (
                        # include exported default functions only by explicit name
                        False
                    ):
                        continue
                    body = other[start:end]
                    if not re.search(r"\bthrow\b|\breturn\s+false\b", body):
                        continue
                    for m in re.finditer(r"\b([A-Za-z_$][\w$]*)\b", body):
                        key = m.group(1)
                        if ap._control(key):
                            assignment = re.match(r"\s*[:=]\s*([^,;\n}]+)", body[m.end():m.end() + 300])
                            value = ap._js_value(assignment.group(1)) if assignment else pc.UNKNOWN
                            if value == pc.UNKNOWN and any(ap._n(k) == ap._n(key) for k, _ in out):
                                continue
                            out.append((key, value))
                break
        return out

    def flow(self, line: int) -> int:
        lines = self.code.splitlines(keepends=True)
        if not hasattr(self, "_starts"):
            self._starts = [0]
            for text in lines:
                self._starts.append(self._starts[-1] + len(text))
        starts = self._starts
        offset = starts[min(max(line - 1, 0), len(starts) - 1)]
        # Use the containing named function or method; module-level assignments share one flow.
        containing = [
            (start, end) for _, _, start, end in self.funcs
            if start < starts[min(line, len(starts) - 1)] and offset < end
        ]
        if containing:
            return min(containing, key=lambda x: x[1] - x[0])[0]
        return 0

    def recipient(self, line: int, expr: str = "") -> bool:
        if not hasattr(self, "_starts"):
            self.flow(1)
        starts = self._starts
        offset = starts[min(max(line - 1, 0), len(starts) - 1)]
        # A line may begin before the opening brace of its function.
        source_lines = self.code.splitlines()
        source = source_lines[line - 1] if 0 < line <= len(source_lines) else ""
        if source.strip():
            offset += len(source) - len(source.lstrip())
            if "{" in source:
                brace = source.find("{")
                if any(start == offset + brace for _, _, start, _ in self.funcs):
                    offset += brace
        role = self.role(offset)
        if role == "server":
            return False
        if role == "scheme" and not self.model_origin(expr):
            return False
        flow = self.flow(line)
        if flow in self.recipient_flows:
            return False
        self.recipient_flows.add(flow)
        return True

    def model_origin(self, expr: str) -> bool:
        pending = re.findall(r"[A-Za-z_$][\w$]*", expr)
        seen: set[str] = set()
        while pending:
            name = pending.pop()
            if name in seen:
                continue
            seen.add(name)
            if pc.MODEL_SOURCE.search(pc.compact(name)):
                return True
            if name in self.variables:
                pending.extend(re.findall(r"[A-Za-z_$][\w$]*", self.variables[name]))
        return False


_JS_SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}


def mask(text: str) -> str:
    out = list(text)
    i = 0
    quotes = "\"'" + chr(96)
    while i < len(text):
        if text[i] in quotes:
            q = text[i]
            start = i
            i += 1
            while i < len(text):
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == q:
                    i += 1
                    break
                i += 1
            for j in range(start, min(i, len(text))):
                if out[j] != "\n":
                    out[j] = " "
        else:
            i += 1
    return "".join(out)


def strip_secret_constructors(expr: str) -> tuple[str, str]:
    """Remove signer/client constructor expressions and return their original contents."""
    masked = mask(expr)
    removed: list[str] = []
    out: list[str] = []
    last = 0
    for m in re.finditer(r"\b([A-Za-z_$][\w$]*)\s*\(", masked):
        if m.start() < last or not pc.secret_boundary(m.group(1)):
            continue
        opening = m.end() - 1
        end = pc.end_balanced(masked, opening)
        out.append(expr[last:m.start()])
        out.append(" ")
        removed.append(expr[opening:end])
        last = end
    out.append(expr[last:])
    contents = ",".join(item[1:-1] if len(item) >= 2 else "" for item in removed)
    return "".join(out), "(" + contents + ")" if removed else ""
