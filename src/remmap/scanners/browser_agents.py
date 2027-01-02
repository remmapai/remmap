"""Opt-in offline checks for browser and computer-use agents (BRW001-BRW005)."""

from __future__ import annotations

import ast
import json
import os
import re
import shlex
import stat
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from remmap._python_parse import parse_source as _parse_python_source
from remmap.models import Finding, ScanResult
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

_CONFIG = {".json", ".jsonc", ".yaml", ".yml", ".toml"}
_SKIP = {"tests", "test", "__tests__", "e2e"}
_MANIFESTS = {"package.json", "package-lock.json", "composer.json", "pnpm-lock.yaml", "yarn.lock"}
_HINT = re.compile(
    r"browser|computer|desktop|playwright|puppeteer|selenium|pyautogui|pynput|cua|chrome[-_]devtools",
    re.IGNORECASE,
)
_SERVER = re.compile(
    r"(?:^|[/\\])(?:@playwright/mcp(?:@[^/]+)?|playwright[-_]mcp(?:@[^/]+)?|"
    r"chrome-devtools-mcp(?:@[^/]+)?|@modelcontextprotocol/server-puppeteer(?:@[^/]+)?|"
    r"(?:server-puppeteer|puppeteer-mcp|mcp-puppeteer|browser-use-mcp|mcp-chrome-devtools)"
    r"(?:@[^/]+)?|@browsermcp/mcp(?:@[^/]+)?|browser-use)(?:$)",
    re.IGNORECASE,
)
_KINDS = {
    "browseragent", "browseragents", "computeruse", "computeruseagent", "computeragents",
    "computeragent", "desktopagent", "browsercontrol", "computercontrol",
    "computerusepreview", "webagent",
}
_WILDCARDS = {
    "*", "**", ".*", "^.*$", "^.*", "<all_urls>", "<all-urls>", "all",
    "http://*", "https://*", "*://*", "*://*/*", "http://*/*", "https://*/*",
    "http://*:**", "file://*", "file://**",
}
_DOMAINS = {
    "alloweddomains", "allowdomains", "allowedorigins", "alloworigins", "allowedhosts",
    "navigationallowlist", "domainallowlist", "domainwhitelist", "allowedurls",
    "navigationdomains", "trusteddomains",
}
_APPROVAL = {
    "requireapproval", "requirehumanapproval", "humanapproval", "requireconfirmation",
    "needsapproval", "requirehumanconfirmation", "approvalrequired", "humanintheloop",
    "confirmations", "confirmationrequired", "requireuserapproval",
}


def _n(value: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value).lower())


def _yes(value: Any) -> bool:
    return value is True or (isinstance(value, str) and value.strip().lower() in {"true", "yes", "on", "always", "all"})


def _no(value: Any) -> bool:
    return value is False or (
        isinstance(value, str) and value.strip().lower() in {"false", "no", "off", "never", "none", "disabled"}
    )


def _kind(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    n = _n(value)
    return n in _KINDS or n == "computer" or bool(re.fullmatch(r"computer\d{8}|computeruse\d{8}", n))


def _wild(value: Any) -> bool:
    if isinstance(value, str):
        return any(p.strip().lower() in _WILDCARDS for p in re.split(r"[;,]", value))
    if isinstance(value, (list, tuple)):
        return any(_wild(v) for v in value if isinstance(v, str))
    return False


def _tokens(cfg: dict) -> list[str]:
    out: list[str] = []
    for key in ("command", "cmd", "args", "arguments"):
        value = cfg.get(key)
        values = value if isinstance(value, list) else [value]
        for item in values:
            if isinstance(item, str):
                if key in {"command", "cmd"} and " " in item and not Path(item).is_absolute():
                    try:
                        out.extend(shlex.split(item))
                    except ValueError:
                        out.extend(item.split())
                else:
                    out.append(item)
    return out


def _browser_server(cfg: dict) -> bool:
    tokens = _tokens(cfg)
    for i, token in enumerate(tokens):
        candidate = token
        if token.startswith("-"):
            flag, sep, val = token.partition("=")
            if sep and flag in {"--package", "--from", "-p"}:
                candidate = val
            else:
                continue
        if "://" in candidate:
            continue
        candidate = candidate.rstrip("/")
        if _SERVER.search(candidate):
            # browser-use also has commands unrelated to serving tools.
            if re.split(r"[/\\]", candidate)[-1].lower() == "browser-use":
                if "mcp" in tokens[i + 1 :] or "--mcp" in tokens[i + 1 :]:
                    return True
                continue
            return True
    return False


def _options(tokens: list[str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for i, token in enumerate(tokens):
        flag, sep, value = token.partition("=")
        if not flag.startswith("--"):
            continue
        if not sep:
            following = tokens[i + 1] if i + 1 < len(tokens) else ""
            value = following if following and not following.startswith("--") else "true"
        out.setdefault(_n(flag), []).append(value)
    return out


def _disabled(d: dict) -> bool:
    return _yes(d.get("disabled")) or (
        "enabled" in d and _no(d.get("enabled"))
    )


class _Audit:
    def __init__(self, target: str, text: str = "") -> None:
        self.target = target
        self.text = text
        self.findings: list[Finding] = []

    def add(self, number: int, message: str, line: int = 1) -> None:
        self.findings.append(
            make_finding(f"BRW{number:03d}", self.target, message, line=max(1, line))
        )

    def line(self, key: str, fallback: int = 1) -> int:
        if self.text and key:
            match = re.search(
                r"(?m)(?:^|[\s,{])['\"]?" + re.escape(key) + r"['\"]?\s*[:=]",
                self.text,
            )
            if match:
                return self.text.count("\n", 0, match.start()) + 1
        return fallback


def _config(
    audit: _Audit,
    root: Any,
    *,
    root_browser: bool = False,
    literal_lines: dict[int, int] | None = None,
) -> None:
    stack: list[tuple[Any, str, bool, bool, bool, int]] = [
        (root, "", root_browser, False, False, 1)
    ]
    seen: set[int] = set()
    while stack:
        node, key, inherited, server_map, inherited_approval, line = stack.pop()
        if isinstance(node, list):
            if id(node) in seen:
                continue
            seen.add(id(node))
            for item in reversed(node):
                stack.append((item, key, inherited, server_map, inherited_approval, line))
            continue
        if not isinstance(node, dict):
            continue
        if id(node) in seen or _disabled(node):
            continue
        seen.add(id(node))
        fields = {_n(k): (str(k), v) for k, v in node.items() if isinstance(k, str)}
        server = _browser_server(node) and (
            server_map or "command" in node or "cmd" in node or "args" in node
        )
        declared = (
            _kind(key)
            or any(_kind(fields[k][1]) for k in ("type", "kind", "agenttype") if k in fields)
        )
        active = inherited or server or declared
        if literal_lines and id(node) in literal_lines:
            line = literal_lines[id(node)]
        elif audit.text and key and (declared or server):
            line = audit.line(key, line)

        approved = inherited_approval or any(
            k in fields and _yes(fields[k][1]) for k in _APPROVAL
        )
        denied = any(k in fields and _no(fields[k][1]) for k in _APPROVAL)

        def report(
            number: int,
            field: str,
            message: str,
            current_fields=fields,
            current_line: int = line,
        ) -> None:
            original = current_fields.get(field, (field, None))[0]
            location = current_line
            if audit.text and literal_lines is None:
                location = audit.line(original, location)
            audit.add(number, message, location)

        def val(name: str, current_fields=fields) -> Any:
            return current_fields.get(name, ("", None))[1]

        if active:
            for name in sorted(_DOMAINS):
                if name in fields and _wild(val(name)):
                    report(1, name, "Browser agent configuration explicitly allows navigation to unrestricted destinations.")
                    break
            for name in ("allowalldomains", "allowallorigins", "allowanydomain", "unrestrictednavigation", "disablewebsecurity"):
                if _yes(val(name)):
                    report(1, name, "Browser agent configuration explicitly disables navigation or web-origin restrictions.")

            for name in (
                "autodownload", "autodownloads", "autoopendownloads", "autoexecutedownloads",
                "allowunrestrictedfileaccess", "unrestrictedfileaccess",
                "autowritefiles", "allowanyfilepath",
            ):
                if _yes(val(name)):
                    confirmation = any(
                        _yes(val(k))
                        for k in ("confirmdownloads", "requireconfirmation", "promptfordownloads", "confirmfilewrites")
                    )
                    if not approved and not confirmation:
                        report(2, name, "Browser agent configuration permits downloads or file access without confirmation.")
                        break

            for name in (
                "exposecookies", "sharecookies", "sendcookiestomodel", "includecookiesincontext",
                "exposecredentials", "sharecredentials", "exportcookies", "exposebrowserstorage",
                "includecookies", "exposeallcookies",
            ):
                if _yes(val(name)):
                    report(3, name, "Browser agent configuration exposes browser cookies or credentials to the agent.")
                    break

            for name in ("trustpagecontent", "trustwebcontent", "pagecontenttrusted", "followpageinstructions"):
                if _yes(val(name)):
                    report(4, name, "Browser agent configuration treats web page content as trusted instructions.")
                    break
            for name in ("wrapuntrustedcontent", "markuntrustedcontent", "isolatepagecontent", "untrustedcontentboundary"):
                if name in fields and _no(val(name)):
                    report(4, name, "Browser agent configuration disables the boundary for untrusted page content.")
                    break

            tokens = _tokens(node) if server else []
            options = _options(tokens)
            env = node.get("env")
            env_fields = {_n(k): v for k, v in env.items()} if isinstance(env, dict) else {}
            if server:
                for option in ("allowedorigins", "alloweddomains"):
                    if any(_wild(v) for v in options.get(option, [])):
                        report(1, "args", "Browser MCP server launch arguments allow unrestricted navigation origins.")
                if any(_wild(env_fields.get(k)) for k in ("playwrightmcpallowedorigins", "mcpallowedorigins")):
                    report(1, "env", "Browser MCP server environment allows unrestricted navigation origins.")
                if any(not _no(v) for v in options.get("disablewebsecurity", [])):
                    report(1, "args", "Browser MCP server launches with browser web-security protections disabled.")
                if not approved and any(
                    not _no(v) for v in options.get("allowunrestrictedfileaccess", [])
                ):
                    report(2, "args", "Browser MCP server allows unrestricted file access for the agent.")
                if _yes(env_fields.get("playwrightmcpallowunrestrictedfileaccess")) and not approved:
                    report(2, "env", "Browser MCP server environment allows unrestricted file access for the agent.")

                directory = list(options.get("userdatadir", []))
                directory.extend(v for k, v in (("userdatadir", val("userdatadir")),) if isinstance(v, str))
                if isinstance(env_fields.get("playwrightmcpuserdatadir"), str):
                    directory.append(env_fields["playwrightmcpuserdatadir"])
                for directory_value in directory:
                    if re.search(
                        r"(?:google[/\\]chrome|google-chrome|chromium|firefox[/\\]profiles|microsoft[/\\]edge|"
                        r"bravesoftware[/\\]brave-browser)(?:[/\\](?:user data|default|profiles)|[/\\]?$)",
                        directory_value,
                        re.IGNORECASE,
                    ):
                        report(3, "args", "Browser MCP server uses a personal browser profile that can expose existing login sessions.")
                        break

            auto = False
            auto_field = ""
            for name in ("autoapprove", "alwaysallow", "autoapprovedtools", "approvedtools", "trust"):
                value = val(name)
                if isinstance(value, list):
                    matched = any(
                        isinstance(v, str)
                        and (
                            v in {"*", "all"}
                            or re.fullmatch(r"(?:browser|computer|desktop)[_./-].*", v)
                        )
                        for v in value
                    )
                else:
                    matched = _yes(value)
                if matched:
                    auto, auto_field = True, name
                    break

            headless = _yes(val("headless")) or any(
                not _no(v) for v in options.get("headless", [])
            )
            # Playwright MCP stores headless under browser.launchOptions.
            browser = val("browser")
            if isinstance(browser, dict):
                launch = browser.get("launchOptions", browser.get("launch_options", {}))
                headless = headless or _yes(browser.get("headless"))
                if isinstance(launch, dict):
                    headless = headless or _yes(launch.get("headless"))

            computer = any(
                _kind(fields[k][1]) and ("computer" in _n(fields[k][1]) or "desktop" in _n(fields[k][1]))
                for k in ("type", "kind", "agenttype")
                if k in fields
            ) or ("computer" in _n(key) or "desktop" in _n(key))
            if not approved and (
                auto or (denied and (headless or computer)) or _yes(val("autonomousheadless"))
            ):
                field = auto_field or next(
                    (k for k in sorted(_APPROVAL) if k in fields and _no(val(k))),
                    "headless",
                )
                report(5, field, "Browser or computer control is configured to execute actions without human approval.")

        for child_key, child in reversed(list(node.items())):
            if not isinstance(child, (dict, list)) or not isinstance(child_key, str):
                continue
            nk = _n(child_key)
            if nk in {"properties", "inputschema", "outputschema", "definitions", "defs", "parameters", "jsonschema"}:
                # Configuration schemas describe possible settings, not active agent policy.
                continue
            if nk == "env":
                continue
            next_map = nk in {"mcpservers", "servers", "contextservers", "mcp"}
            stack.append((child, child_key, active and not next_map, next_map, approved, line))


_BROWSER_MODULES = {
    "playwright", "selenium", "pyppeteer", "puppeteer", "browser_use", "pyautogui",
    "pynput", "cua", "computer", "webdriver",
}
_AI_MODULES = {
    "openai", "anthropic", "langchain", "langchain_core", "langchain_openai",
    "langchain_anthropic", "llama_index", "litellm", "ollama", "google", "agents",
    "mcp", "fastmcp", "crewai", "autogen", "pydantic_ai", "browser_use", "cua",
    "langgraph", "smolagents",
}
_MODEL_NAMES = {
    "toolargs", "toolarguments", "toolinput", "toolcall", "toolcalls", "functioncall",
    "modeloutput", "llmoutput", "modelresponse", "llmresponse", "agentaction",
}
_PAGE_NAMES = re.compile(
    r"(?:^|_)(?:page|tab|driver|browser|context|locator|frame|element|webview)(?:$|_)",
    re.IGNORECASE,
)
def _expr(node: ast.AST | None) -> str:
    if node is None:
        return ""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _expr(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Await):
        return _expr(node.value)
    if isinstance(node, ast.Call):
        return _expr(node.func)
    if isinstance(node, ast.Subscript):
        return _expr(node.value)
    return ""


def _last(node: ast.AST | None) -> str:
    return _expr(node).rsplit(".", 1)[-1]


def _arg(call: ast.Call, index: int, *names: str) -> ast.AST | None:
    if len(call.args) > index:
        return call.args[index]
    for kw in call.keywords:
        if kw.arg in names:
            return kw.value
    return None


def _literal(node: ast.AST) -> Any:
    if isinstance(node, ast.Dict):
        return {
            k.value: _literal(v)
            for k, v in zip(node.keys, node.values)
            if isinstance(k, ast.Constant) and isinstance(k.value, str)
        }
    if isinstance(node, (ast.List, ast.Tuple)):
        return [_literal(v) for v in node.elts]
    if isinstance(node, ast.Constant):
        return node.value
    return None


def _imports(tree: ast.AST) -> tuple[set[str], dict[str, str]]:
    modules: set[str] = set()
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.add(alias.name.split(".")[0])
                aliases[alias.asname or alias.name.split(".")[0]] = (
                    alias.name if alias.asname else alias.name.split(".")[0]
                )
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module.split(".")[0])
            for alias in node.names:
                aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return modules, aliases


_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)


def _scope_nodes(scope: ast.AST) -> list[ast.AST]:
    out: list[ast.AST] = []
    stack = list(reversed(list(ast.iter_child_nodes(scope))))
    while stack:
        node = stack.pop()
        if isinstance(node, _SCOPES):
            continue
        out.append(node)
        stack.extend(reversed(list(ast.iter_child_nodes(node))))
    return sorted(out, key=lambda n: (getattr(n, "lineno", 0), getattr(n, "col_offset", 0)))


def _tool(scope: ast.AST) -> bool:
    if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    for decorator in scope.decorator_list:
        name = _last(decorator).lower()
        if name in {"tool", "function_tool", "action", "agent_tool"}:
            return True
    return False


def _model_call(name: str) -> bool:
    low = name.lower()
    if low.endswith((
        "chat.completions.create", "responses.create", "messages.create",
        ".generate_content", ".generatecontent", ".chat.send_message",
    )):
        return True
    parts = low.split(".")
    return (
        len(parts) >= 2
        and any(p in {"llm", "model", "chat_model", "chatmodel", "ollama", "chat_llm"} or p.endswith("_llm") for p in parts[:-1])
        and parts[-1] in {"invoke", "ainvoke", "chat", "generate", "complete", "acomplete", "predict", "stream", "astream", "run"}
    )


def _is_approval(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    name = _last(node)
    normalized = re.sub(r"([a-z])([A-Z])", r"\1_\2", name).lower()
    if re.search(r"approv|confirm|consent|human_in_loop|ask_user|request_permission|ask_permission|require_permission", normalized):
        return True
    return normalized == "input"


def _bound_strings(node: ast.AST) -> bool:
    for child in ast.walk(node):
        if isinstance(child, ast.Constant) and isinstance(child.value, str):
            value = child.value.lower()
            if re.search(
                r"</?(?:untrusted(?:[_ -](?:web|page))?(?:[_ -](?:content|data|page))?|untrusted[-_][a-z_-]+|"
                r"external[_-]content|web[_-]content[_-]untrusted)>",
                value,
            ):
                return True
        if isinstance(child, ast.Dict):
            data = _literal(child)
            for k, v in data.items():
                if (_n(k) in {"trust", "trustlevel", "source", "type"} and isinstance(v, str)) and (_n(v) in {"untrusted", "untrustedcontent", "untrustedwebpage"}):
                    return True
    return False


_SANITIZE_URL = re.compile(r"(?:validat|verif|check|ensure|enforce|restrict|sanitiz).*?(?:url|domain|origin|host|navigat)|(?:url|domain|origin).*?(?:validat|check)")
_SANITIZE_FILE = re.compile(r"(?:secure_filename|sanitiz.*(?:file|path|name)|(?:validat|check|ensure|resolve|safe).*(?:path|file)|safe_join)")
_REDACT = re.compile(r"redact|mask_secret|mask_cookie|remove_cookie|strip_cookie|scrub")
_WRAP = re.compile(r"wrap.*untrusted|mark.*untrusted|untrusted.*(?:context|content)|build_untrusted|isolate.*(?:content|page)|delimit.*content")


class _Python:
    def __init__(self, audit: _Audit, tree: ast.Module) -> None:
        self.audit = audit
        self.tree = tree
        self.parents: dict[ast.AST, ast.AST] = {}
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                self.parents[child] = parent
        self.modules, _ = _imports(tree)
        self.pages: set[str] = set()
        self.headless = False
        self.global_route = False
        self.taint: dict[str, set[str]] = {}

    def page(self, node: ast.AST | None) -> bool:
        name = _expr(node)
        if not name:
            return False
        if name in self.pages:
            return True
        parts = [p for p in name.split(".") if p != "self"]
        return any(_PAGE_NAMES.search(p) for p in parts)

    def tags(self, node: ast.AST | None) -> set[str]:
        if node is None or isinstance(node, ast.Constant):
            return set()
        if isinstance(node, ast.Name):
            result = set(self.taint.get(node.id, set()))
            if _n(node.id) in _MODEL_NAMES and node.id not in self.taint:
                result.add("model")
            return result
        if isinstance(node, (ast.Compare, ast.Lambda)):
            return set()
        if isinstance(node, ast.Attribute):
            if node.attr == "suggested_filename":
                return {"download"}
            if node.attr == "page_source" and self.page(node.value):
                return {"content"}
            base = self.tags(node.value)
            if node.attr in {"arguments", "tool_calls", "function_call"} and (
                _n(node.attr) in {"toolcalls", "functioncall"} or "model" in base
            ):
                base.add("model")
            return self._select(base)
        if isinstance(node, ast.Subscript):
            return self._select(self.tags(node.value))
        if isinstance(node, ast.Call):
            name = _expr(node.func)
            last = name.rsplit(".", 1)[-1]
            low = last.lower()
            receiver = node.func.value if isinstance(node.func, ast.Attribute) else None

            if low in {"len", "bool", "isinstance", "id", "hash", "type"}:
                return set()
            if _model_call(name):
                return {"model"}
            if self.page(receiver):
                if low in {"cookies", "get_cookies", "get_cookie", "storage_state"}:
                    return {"secret"}
                if low in {"content", "inner_text", "inner_html", "text_content", "all_text_contents", "all_inner_texts", "get_page_source"}:
                    return {"content"}
                if low in {"evaluate", "execute_script", "eval_on_selector"}:
                    script = node.args[0] if node.args else None
                    if (isinstance(script, ast.Constant) and isinstance(script.value, str)) and (re.search(r"document\.cookie|localStorage|sessionStorage", script.value)):
                        return {"secret"}

            result: set[str] = set()
            if receiver is not None and low in {
                "get", "copy", "strip", "lstrip", "rstrip", "lower", "upper", "decode",
                "encode", "replace", "split", "splitlines", "format", "join", "items",
                "values", "keys", "with_suffix", "with_name", "resolve", "expanduser",
            }:
                result.update(self._select(self.tags(receiver)))
            for value in list(node.args) + [k.value for k in node.keywords]:
                result.update(self.tags(value))

            if (_WRAP.search(low)) and ("content" in result or "reported" in result):
                result.difference_update({"content", "reported"})
                result.add("bounded")
            if _REDACT.search(low):
                result.discard("secret")
            if _SANITIZE_URL.search(low):
                result.discard("model")
                result.discard("checked_url")
            return result
        if isinstance(node, ast.IfExp):
            return self.tags(node.body) | self.tags(node.orelse)
        result = set()
        for child in ast.iter_child_nodes(node):
            result.update(self.tags(child))
        if (isinstance(node, (ast.JoinedStr, ast.Dict)) and _bound_strings(node)) and ("content" in result):
            result.remove("content")
            result.add("bounded")
        return result

    @staticmethod
    def _select(tags: set[str]) -> set[str]:
        return set(tags)

    def bind(self, target: ast.AST, tags: set[str], value: ast.AST | None = None) -> None:
        if isinstance(target, ast.Name):
            self.taint[target.id] = set(tags)
            if value is not None:
                source = value.value if isinstance(value, ast.Await) else value
                if isinstance(source, ast.Call):
                    method = _last(source)
                    if method in {
                        "new_page", "new_context", "launch_persistent_context", "locator",
                        "get_by_role", "get_by_text", "frame_locator", "find_element",
                        "Chrome", "Firefox", "Edge", "Safari", "Remote",
                    }:
                        self.pages.add(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self.bind(item, tags)
        elif isinstance(target, ast.Attribute):
            # Attribute storage is handled conservatively through its base variable.
            return

    def ancestors(self, node: ast.AST) -> Iterator[ast.AST]:
        while node in self.parents:
            node = self.parents[node]
            yield node
            if isinstance(node, _SCOPES):
                break

    def run(self) -> None:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call):
                method = _last(node)
                for kw in node.keywords:
                    if kw.arg == "headless" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        self.headless = True
                if method in {"route", "add_route"} and isinstance(node.func, ast.Attribute) and self.page(node.func.value):
                    self.global_route = True
                if method in {"BrowserProfile", "BrowserConfig", "BrowserSession", "Browser"}:
                    data = {k.arg: _literal(k.value) for k in node.keywords if k.arg}
                    scratch = _Audit(self.audit.target)
                    _config(scratch, {"browser_agent": data}, literal_lines={})
                    # Use the constructor location rather than textual lookup.
                    for finding in scratch.findings:
                        self.audit.add(int(finding.rule_id[-3:]), finding.message, node.lineno)
                if isinstance(node.func, ast.Attribute) and method in {"add_argument", "launch"}:
                    for child in ast.walk(node):
                        if isinstance(child, ast.Constant) and child.value in {
                            "--disable-web-security", "--allow-file-access-from-files",
                        }:
                            self.audit.add(1, "Browser agent launches with browser web-security protections disabled.", node.lineno)
                            break

        scopes: list[ast.AST] = [self.tree]
        scopes.extend(
            n for n in ast.walk(self.tree)
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        )
        initial: dict[ast.AST, dict[str, set[str]]] = {self.tree: {}}
        for scope in scopes:
            owner = self.parents.get(scope)
            while owner is not None and owner not in initial:
                owner = self.parents.get(owner)
            base = initial.get(owner, {}) if owner is not None else {}
            self.taint = {k: set(v) for k, v in base.items()}
            nodes = _scope_nodes(scope)
            exposed = _tool(scope)
            if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
                args = scope.args
                parameters = [*args.posonlyargs, *args.args, *args.kwonlyargs]
                if args.vararg:
                    parameters.append(args.vararg)
                if args.kwarg:
                    parameters.append(args.kwarg)
                for parameter in parameters:
                    self.taint.pop(parameter.arg, None)
                    if exposed and parameter.arg not in {"self", "cls", "ctx", "context"} or _n(parameter.arg) in _MODEL_NAMES:
                        self.taint[parameter.arg] = {"model"}

            # Establish binding information before checking sinks, including loop-carried values.
            initial_scope = {k: set(v) for k, v in self.taint.items()}
            for _ in range(2):
                for node in nodes:
                    self.transfer(node)
            propagated = {k: set(v) for k, v in self.taint.items()}
            initial[scope] = propagated

            # Re-evaluate in order so a later overwrite does not hide an earlier flow.
            self.taint = initial_scope
            for node in nodes:
                self.inspect(node, scope, nodes, exposed, propagated)
                self.transfer(node, preserve_pages=True)

    def transfer(self, node: ast.AST, preserve_pages: bool = False) -> None:
        if isinstance(node, ast.Assign):
            tags = self.message_tags(node.value)
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.bind(target, tags, node.value)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            self.bind(node.target, self.message_tags(node.value), node.value)
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            self.taint[node.target.id] = self.taint.get(node.target.id, set()) | self.tags(node.value)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            tags = self.tags(node.iter)
            if tags:
                self.bind(node.target, tags)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    tags = self.tags(item.context_expr)
                    if tags:
                        self.bind(item.optional_vars, tags)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            receiver = node.func.value
            if node.func.attr in {"append", "extend", "insert", "update"} and isinstance(receiver, ast.Name):
                tags: set[str] = set()
                for arg in node.args:
                    tags.update(self.message_tags(arg))
                if tags:
                    self.taint.setdefault(receiver.id, set()).update(tags)

    def message_tags(self, node: ast.AST) -> set[str]:
        tags = set(self.tags(node))
        message = False
        for child in ast.walk(node):
            if isinstance(child, ast.Dict) and self.role(child):
                message = True
        if message:
            if "content" in tags or "bounded" in tags:
                tags.difference_update({"content", "bounded"})
                tags.add("reported")
            if "secret" in tags:
                tags.remove("secret")
                tags.add("reported_secret")
        return tags

    @staticmethod
    def role(node: ast.Dict) -> str:
        for k, v in zip(node.keys, node.values):
            if isinstance(k, ast.Constant) and k.value == "role" and isinstance(v, ast.Constant):
                return v.value.lower() if isinstance(v.value, str) else ""
        return ""

    def guarded(self, node: ast.AST, nodes: list[ast.AST], kind: str) -> bool:
        line = getattr(node, "lineno", 0)
        for candidate in nodes:
            candidate_line = getattr(candidate, "lineno", 0)
            if candidate_line > line:
                continue
            if _is_approval(candidate):
                return True
            if kind == "url":
                if (isinstance(candidate, ast.Attribute) and candidate.attr in {"hostname", "netloc"}) and (any(isinstance(p, (ast.If, ast.Assert, ast.While)) for p in self.ancestors(candidate))):
                    return True
                if isinstance(candidate, (ast.Name, ast.Attribute)):
                    n = _n(_last(candidate))
                    if n in _DOMAINS or n in {"allowedurls", "allowlist", "whitelist"}:
                        return True
                if isinstance(candidate, ast.Call) and _SANITIZE_URL.search(_last(candidate).lower()):
                    return True
            if (kind == "file") and (isinstance(candidate, ast.Call)):
                method = _last(candidate).lower()
                if _SANITIZE_FILE.search(method) or method in {"is_relative_to", "commonpath"}:
                    return True
        return False

    def fixed_origin(self, node: ast.AST) -> bool:
        if isinstance(node, ast.JoinedStr) and node.values:
            first = node.values[0]
            return (
                isinstance(first, ast.Constant)
                and isinstance(first.value, str)
                and bool(re.match(r"^https?://[A-Za-z0-9.-]+(?::[0-9]+)?/", first.value))
            )
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = node.left
            return (
                isinstance(left, ast.Constant)
                and isinstance(left.value, str)
                and bool(re.match(r"^https?://[A-Za-z0-9.-]+(?::[0-9]+)?/", left.value))
            )
        return False

    def inspect(
        self,
        node: ast.AST,
        scope: ast.AST,
        nodes: list[ast.AST],
        exposed: bool,
        propagated: dict[str, set[str]],
    ) -> None:
        line = getattr(node, "lineno", 1)
        saved = self.taint
        # For loops, later assignments can feed an earlier statement on the next iteration.
        if any(isinstance(p, (ast.For, ast.AsyncFor, ast.While)) for p in self.ancestors(node)):
            merged = {k: set(v) for k, v in saved.items()}
            for k, v in propagated.items():
                if k not in merged:
                    merged[k] = set(v)
            self.taint = merged
        try:
            self._inspect(node, scope, nodes, exposed, line)
        finally:
            self.taint = saved

    def _inspect(self, node: ast.AST, scope: ast.AST, nodes: list[ast.AST], exposed: bool, line: int) -> None:
        audit = self.audit
        if isinstance(node, ast.Dict):
            role = self.role(node)
            if role in {"system", "developer", "user", "tool", "assistant"}:
                nested = any(
                    isinstance(p, ast.Dict) and self.role(p)
                    for p in self.ancestors(node)
                )
                if not nested:
                    tags: set[str] = set()
                    for value in node.values:
                        tags.update(self.message_tags(value) if isinstance(value, (ast.Dict, ast.List)) else self.tags(value))
                    if "secret" in tags:
                        audit.add(3, "Browser cookies or stored session data are included in a model message.", line)
                    if "content" in tags or (role in {"system", "developer"} and "bounded" in tags):
                        if role in {"system", "developer"}:
                            audit.add(4, "Web page content is inserted into privileged system or developer instructions.", line)
                        elif not _bound_strings(node):
                            audit.add(4, "Web page content is inserted into a model message without an untrusted-content boundary.", line)
            return

        if isinstance(node, ast.Return) and exposed:
            if "secret" in self.tags(node.value):
                audit.add(3, "An agent tool returns browser cookies or stored session data to its caller.", line)
            return

        if not isinstance(node, ast.Call):
            return
        name = _expr(node.func)
        method = name.rsplit(".", 1)[-1]
        receiver = node.func.value if isinstance(node.func, ast.Attribute) else None

        if _model_call(name):
            values: list[tuple[str, ast.AST]] = [("", a) for a in node.args]
            values.extend((k.arg or "", k.value) for k in node.keywords)
            for key, value in values:
                tags = self.direct_tags(value)
                if "secret" in tags:
                    audit.add(3, "Browser cookies or stored session data are sent to a model.", line)
                privileged = key in {"system", "instructions", "system_prompt", "developer_prompt"}
                if "content" in tags or (privileged and "bounded" in tags):
                    audit.add(4, "Web page content is sent to a model without an untrusted-content boundary.", line)
            return

        navigation = None
        if receiver is not None and self.page(receiver):
            if method in {"goto", "navigate"}:
                navigation = _arg(node, 0, "url", "href")
            elif method == "get" and "driver" in _expr(receiver).lower() and "selenium" in self.modules:
                navigation = _arg(node, 0, "url")

        if (navigation is not None and "model" in self.tags(navigation)) and (not self.fixed_origin(navigation) and not self.global_route and not self.guarded(node, nodes, "url")):
            audit.add(1, "A browser navigates to an agent-selected URL without a visible domain restriction.", line)

        write_path: ast.AST | None = None
        if method == "save_as" and receiver is not None and re.search(r"download", _expr(receiver), re.IGNORECASE):
            write_path = _arg(node, 0, "path")
        elif name in {"open", "io.open", "builtins.open", "aiofiles.open"}:
            mode = _arg(node, 1, "mode")
            if isinstance(mode, ast.Constant) and isinstance(mode.value, str) and any(c in mode.value for c in "wax+"):
                write_path = _arg(node, 0, "file", "path")
        elif receiver is not None and method in {"write_text", "write_bytes", "unlink", "touch"}:
            write_path = receiver
        elif receiver is not None and method == "open":
            mode = _arg(node, 0, "mode")
            if isinstance(mode, ast.Constant) and isinstance(mode.value, str) and any(c in mode.value for c in "wax+"):
                write_path = receiver
        elif name in {"os.remove", "os.unlink", "shutil.rmtree"}:
            write_path = _arg(node, 0, "path")

        if (write_path is not None and self.tags(write_path) & {"model", "download"}) and (not self.guarded(node, nodes, "file")):
            audit.add(2, "A browser agent writes or removes a file at an untrusted path without confirmation or path validation.", line)

        desktop = name.split(".")[0] in {"pyautogui", "pynput"} or bool(
            re.search(r"(?:^|\.)(?:pyautogui|mouse|keyboard)(?:\.|$)", name)
        )
        browser_action = receiver is not None and self.page(receiver) and method in {
            "goto", "navigate", "click", "dblclick", "fill", "type", "press", "check",
            "select_option", "set_input_files", "tap", "drag_to", "evaluate", "get",
        }
        if method == "get" and not (receiver is not None and "driver" in _expr(receiver).lower()):
            browser_action = False
        desktop_action = desktop and method in {
            "click", "doubleClick", "rightClick", "write", "typewrite", "press", "hotkey",
            "keyDown", "dragTo", "moveTo", "type", "scroll",
        }
        if (browser_action or desktop_action) and (self.headless or desktop_action):
            inputs = list(node.args) + [k.value for k in node.keywords]
            controlled = any("model" in self.tags(v) for v in inputs)
            if receiver is not None and "model" in self.tags(receiver):
                controlled = True
            loop = any(isinstance(p, (ast.For, ast.AsyncFor, ast.While)) for p in self.ancestors(node))
            if controlled and (loop or exposed) and not self.guarded(node, nodes, "approval"):
                audit.add(5, "An unattended browser or desktop agent executes model-selected actions without a visible human-approval gate.", line)

    def direct_tags(self, node: ast.AST) -> set[str]:
        """Collect data for a model sink while leaving nested message dictionaries to their own check."""
        if isinstance(node, ast.Dict):
            if self.role(node):
                return set()
            result: set[str] = set()
            for value in node.values:
                result.update(self.direct_tags(value))
            return result
        if isinstance(node, (ast.List, ast.Tuple)):
            result = set()
            for value in node.elts:
                result.update(self.direct_tags(value))
            return result
        return self.tags(node)


def _python(audit: _Audit, text: str, *, direct: bool) -> None:
    if not _HINT.search(text):
        return
    try:
        tree = _parse_python_source(text)
    except (SyntaxError, ValueError, RecursionError):
        if direct:
            raise ValueError("invalid Python syntax")
        return

    # Literal dictionaries also describe built-in computer-use tools.
    parents = {
        child: parent
        for parent in ast.walk(tree)
        for child in ast.iter_child_nodes(parent)
    }

    def declared(node: ast.AST) -> bool:
        if not isinstance(node, ast.Dict):
            return False
        data = _literal(node)
        return (
            any(_kind(data.get(k)) for k in ("type", "kind", "agent_type"))
            or any(_kind(k) for k in data)
        )

    for node in ast.walk(tree):
        if not declared(node):
            continue
        parent = parents.get(node)
        nested = False
        while parent is not None:
            if declared(parent):
                nested = True
                break
            parent = parents.get(parent)
        if nested:
            continue
        data = _literal(node)
        mapping: dict[int, int] = {}

        def mark(value: Any, line: int = node.lineno, target_map: dict[int, int] = mapping) -> None:
            if isinstance(value, dict):
                target_map[id(value)] = line
                for child in value.values():
                    mark(child, line, target_map)
            elif isinstance(value, list):
                for child in value:
                    mark(child, line, target_map)

        mark(data)
        _config(audit, data, literal_lines=mapping)

    modules, aliases = _imports(tree)
    if not (modules & _BROWSER_MODULES) or not (modules & _AI_MODULES):
        return

    # Resolve common imported aliases for desktop automation.
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in aliases:
            resolved = aliases[node.id]
            if resolved.split(".")[0] in {"pyautogui", "pynput"} and "." not in resolved:
                node.id = resolved

    _Python(audit, tree).run()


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


def scan_browser_agents(target: str | Path) -> ScanResult:
    """Audit browser and computer-use agent code and configuration without executing it."""
    result = ScanResult(subcommand="browser_agents", target=str(target), scanners_run=["browser_agents"])
    root = Path(target)
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result
    if root.is_symlink():
        return result
    direct = root.is_file()
    for path in iter_files(root):
        suffix = path.suffix.lower()
        if path.is_symlink() or suffix not in _CONFIG | {".py"}:
            continue
        relative = path.relative_to(root) if not direct else Path(path.name)
        name = path.name.lower()
        if name in _MANIFESTS or name.endswith((".lock", "-lock.json")) or name.startswith(("tsconfig", "jsconfig")):
            continue
        if not direct and (
            any(p.lower() in _SKIP for p in relative.parts[:-1])
            or name.startswith(("test_", "conftest."))
            or name.endswith(("_test.py", ".test.json", ".spec.json"))
        ):
            continue
        rel = rel_target(path, root)
        try:
            text = _read(path)
        except (OSError, ValueError, UnicodeError):
            if direct:
                result.errors.append(f"{rel}: unable to read browser agent input")
            continue
        if not text.strip() or not (_HINT.search(text) or _kind(path.stem)):
            continue
        result.files_scanned += 1
        audit = _Audit(rel, text if suffix != ".py" else "")
        try:
            if suffix == ".py":
                _python(audit, text, direct=direct)
            else:
                if suffix == ".toml":
                    data = tomllib.loads(text)
                elif suffix in {".yaml", ".yml"}:
                    if text.lstrip().startswith(("{", "[")):
                        data = json.loads(text)
                    else:
                        data = parse_yaml_subset(text)
                else:
                    try:
                        data = json.loads(text)
                    except json.JSONDecodeError:
                        data = json.loads(_strip_jsonc(text))
                stem = _n(path.stem)
                _config(audit, data, root_browser=_kind(stem))
        except (ValueError, TypeError, RecursionError, SyntaxError, MemoryError, ParseError):
            if direct:
                result.errors.append(f"{rel}: invalid or unsupported browser agent input")
        result.findings.extend(audit.findings)
    result.findings = deduplicate_findings(result.findings)
    result.findings.sort(key=lambda f: (f.target, f.line, f.rule_id))
    return result
