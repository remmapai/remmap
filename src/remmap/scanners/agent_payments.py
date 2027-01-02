"""Offline authorization and cost checks for agent payments and paid tools (PAY001-PAY006)."""

from __future__ import annotations

import ast
import bisect
import json
import math
import re
from collections.abc import Iterable
from functools import lru_cache
from pathlib import Path
from typing import Any

from remmap._python_parse import parse_source as _parse_python_source
from remmap.models import Finding, ScanResult, Severity
from remmap.rules import make_finding
from remmap.scanners import _payment_context as pc
from remmap.scanners import _payment_js as pjs
from remmap.scanners._mcp_auth_audit.parsers import _strip_jsonc, parse_yaml_subset
from remmap.scanners.common import (
    deduplicate_findings,
    is_placeholder_secret,
    iter_files,
    rel_target,
    safe_read_text,
)

try:
    import tomllib
except ImportError:  # Python 3.10
    from remmap import _vendor_tomli as tomllib  # type: ignore[no-redef]


def _raw_n(value: Any) -> str:
    if isinstance(value, str):
        return _raw_n_cached(value)
    return _raw_n_uncached(value)


@lru_cache(maxsize=8192)
def _raw_n_cached(value: str) -> str:
    return _raw_n_uncached(value)


def _raw_n_uncached(value: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value).lower())


def _n(value: Any) -> str:
    text = _raw_n(value)
    if text.startswith("x402") and len(text) > 4:
        text = text[4:]
    return text


def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


_CAP = _rx(
    r"(?:max(?:payment|payments|paymentamount|paymentvalue|paymentusd|percall|percallamount|"
    r"perpayment|perrequest|pertransaction|amount|amountpercall|amountperpayment|amountperrequest|"
    r"amountpertransaction|value|valueperpayment|valueperrequest|cost|costpercall|costperrequest|"
    r"spend|spending|daily|dailyamount|dailyspend|dailyspending|dailybudget|budget|price|pricepercall|"
    r"session|sessionamount|total|totalspend|totalpayment|transactionamount)|"
    r"(?:spend|spending|payment|payments|purchase|cost)(?:limit|limits|cap|budget)|"
    r"(?:daily|session|total|percall|perpayment|perrequest)(?:limit|budget|cap|spend|spendinglimit)|"
    r"budget(?:limit|cap)?)(?:usd|usdc|cents|atomic|tokens)?"
)
_NETWORK = _rx(
    r"allowednetworks?|allowedchains?|allowedchainids?|networks?allowlist|networks?whitelist|"
    r"chains?allowlist|chains?whitelist|permittednetworks|permittedchains|trustednetworks|"
    r"network|networks|chain|chains|chainid|chainids"
)
_ASSET = _rx(
    r"allowedassets?|allowedtokens?|allowedcurrenc(?:y|ies)|assets?allowlist|assets?whitelist|"
    r"tokens?allowlist|tokens?whitelist|currenc(?:y|ies)allowlist|currencywhitelist|"
    r"permittedassets|permittedtokens|permittedcurrencies|trustedassets|asset|assets|currency|currencies"
)
_PAYEES = _rx(
    r"allowedpayees?|allowedrecipients?|allowedpayto|allowedpaymentrecipients?|payees?allowlist|"
    r"payees?whitelist|recipients?allowlist|recipients?whitelist|paytoallowlist|paytowhitelist|"
    r"trustedpayees|trustedrecipients|trustedpayto|pinnedrecipients|pinnedpayees|paymentrecipientallowlist"
)
_RECIPIENT = {"payto", "paymentrecipient", "paymentpayee", "payee", "paymentrecipientaddress", "recipientwallet"}
_AUTO = _rx(
    r"autoapprove|autoapprovepayments?|autoapprovepurchases?|autoapprovepaidtools|autopay|"
    r"autopayments?|automaticpayments?|approveallpayments|skipapproval|skippaymentapproval|"
    r"skipconfirmation|bypassapproval|bypasspaymentapproval|paymentautoapprove|paymentsautoapprove"
)
_REQUIRE = _rx(
    r"requireapproval|requirehumanapproval|requireconfirmation|requirepaymentapproval|"
    r"requireuserapproval|humanapproval|humanapprovalrequired|paymentapprovalrequired|"
    r"approvalrequired|confirmpayments?"
)
_SPECIFIC_APPROVAL = _rx(
    r"autoapprovepayments?|autoapprovepurchases?|autoapprovepaidtools|autopay|autopayments?|"
    r"automaticpayments?|approveallpayments|skippaymentapproval|bypasspaymentapproval|"
    r"paymentautoapprove|paymentsautoapprove|requirepaymentapproval|paymentapprovalrequired|confirmpayments?"
)
_PAYMENT_KEYS = {
    "x402", "x402client", "x402payments", "x402config", "paidtools", "paidtool",
    "paidtoolcalls", "agentpayments", "agentpayment", "paymentclient", "paymentsclient",
}
_SERVERS = {"mcpservers", "contextservers", "mcp"}
_CONTROLS = {
    "env", "environment", "policy", "paymentpolicy", "policies", "limits", "controls",
    "options", "config", "configuration", "safety", "safeguards", "restrictions",
    "allowlists", "allowlist", "wallet", "paymentcontrols",
}
_CONTEXT = {
    "systemprompt", "prompt", "prompts", "instructions", "instruction",
    "developerprompt", "agentcontext", "toolcontext", "modelcontext", "contextprompt",
    "systemmessage", "preamble", "backstory",
}
_AI = _rx(
    r"\b(?:mcp|fastmcp|langchain\w*|langgraph|crewai|autogen|llama_index|openai|anthropic|"
    r"smolagents|pydantic_ai|modelcontextprotocol|google\.adk|semantic_kernel)\b|"
    r"@openai/agents|from\s+agents\s+import|import\s+agents\b"
)
_CLIENT_CALLS = {
    "wrapfetchwithpayment", "wrapfetchwithpaymentfromhttp", "wraphttpxwithpayment",
    "wrapwithpayment", "x402client", "x402httpclient", "x402httpxclient",
    "x402requestsclient", "x402fetch", "createpaymentheader", "createpaymentpayload",
    "preparepaymentheader", "x402clientevm", "x402clientsvm",
}
_GENERIC_CALLS = {
    "callpaidtool", "invokepaidtool", "executepaidtool", "usepaidtool", "makepayment",
    "sendpayment", "authorizepayment", "payfortool", "purchasepaidtool", "paypaidtool",
}
_UNTRUSTED = _rx(
    r"tooloutput|toolresult|toolresponse|toolcontent|mcpoutput|mcpresult|mcpresponse|"
    r"untrusted|webcontent|pagecontent|externalcontent|retrievedcontent|"
    r"paymentrequirements|paymentrequired|paymentrequirement|x402response"
)
_SECRET_SUFFIX = _rx(r"(?:privatekey|signingkey|mnemonic|seedphrase|secretkey)$")
_REFERENCE = re.compile(
    r"^\s*(?:\$\{[^{}]+\}|\$[A-Za-z_]\w*|env:[A-Za-z_]\w*|secret://\S+|"
    r"\{\{\s*[^{}]+\s*\}\})\s*$"
)
_PAYMENT_NAME = _rx(r"(?:^|[^a-z0-9])(?:x402|paid[-_ ]?tools?|agent[-_ ]?payments?)(?:$|[^a-z0-9])")
_MERCHANT_ROLES = {
    "server", "merchant", "facilitator", "resource-server", "resource_server", "seller", "receive", "receiver",
}
_JS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
_CODE = _JS | {".py"}
_DOC_NAMES = {
    "skill.md", "agents.md", "claude.md", ".cursorrules", ".windsurfrules",
    ".clinerules", "copilot-instructions.md", "gemini.md",
}
_FAST_HINTS = ("x402", "pay", "paid", "purchas", "funds", "wallet", "payer")


_GENERIC_HINT = _rx(
    r"(?:call|invoke|execute|use)_?paid_?tool|(?:make|send|authorize)_?payment|pay_?for_?tool|purchase_?paid_?tool"
)


_MESSAGES = {
    "PAY001": "Agent payment flow has no effective spending limit or per-call maximum.",
    "PAY002": "Agent payments are configured to bypass human approval.",
    "PAY003": "A payment or wallet signing secret is exposed to the agent or tool context.",
    "PAY004": "Payment recipient comes from untrusted or unrestricted content without a recipient allowlist.",
    "PAY005": "Agent payment flow does not restrict both the payment network and the payment asset.",
    "PAY006": "Recorded agent trace contains repeated identical paid tool calls.",
}


def _true(value: Any) -> bool:
    return value is True or (isinstance(value, str) and value.strip().lower() in {"true", "yes", "1", "on"})


def _false(value: Any) -> bool:
    return value is False or (isinstance(value, str) and value.strip().lower() in {"false", "no", "0", "off"})


def _disabled(obj: dict) -> bool:
    d = {_n(k): v for k, v in obj.items()}
    if _false(d.get("enabled")) or _true(d.get("disabled")) or _true(d.get("dryrun")):
        return True
    role = d.get("role", d.get("mode", ""))
    return isinstance(role, str) and role.lower() in _MERCHANT_ROLES


def _effective(value: Any) -> bool:
    if value is None or value is False:
        return False
    if isinstance(value, (list, tuple, set)):
        return bool(value) and all(_effective(v) for v in value)
    if isinstance(value, dict):
        return bool(value)
    if isinstance(value, str):
        parts = [p.strip().lower() for p in value.split(",")]
        return bool(value.strip()) and not any(
            p in {"*", "all", "any", ".*", "none", "null", "false", "unlimited",
                  "infinite", "inf", "-inf", "infinity", "disabled", "off", "-1", "nan"}
            for p in parts
        )
    return True


def _cap_ok(value: Any) -> bool:
    if not _effective(value) or isinstance(value, bool):
        return False
    if isinstance(value, (int, float)):
        try:
            return math.isfinite(value) and value >= 0
        except OverflowError:
            return True
    if isinstance(value, str):
        try:
            number = float(value)
        except ValueError:
            return True
        return math.isfinite(number) and number >= 0
    if isinstance(value, dict):
        return any(_cap_ok(v) for v in value.values())
    return False


def _restriction(value: Any) -> bool:
    if not _effective(value) or isinstance(value, dict):
        return False
    if isinstance(value, str):
        return not (_UNTRUSTED.search(_raw_n(value)) and ("{" in value or "$" in value))
    if isinstance(value, (list, tuple, set)):
        return all(_restriction(v) for v in value)
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _secret_key(key: Any, payment: bool = False) -> bool:
    compact = _raw_n(key)
    if not _SECRET_SUFFIX.search(compact):
        return False
    return bool(re.search(r"wallet|payment|x402|payer", compact)) or payment


def _approval_bypass(key: Any, value: Any, payment: bool = True) -> bool:
    k = _n(key)
    if not payment and not _SPECIFIC_APPROVAL.fullmatch(k):
        return False
    if _AUTO.fullmatch(k) and _true(value):
        return True
    if _REQUIRE.fullmatch(k) and _false(value):
        return True
    return (
        k in {"approval", "approvalmode", "paymentapproval", "paymentapprovalmode"}
        and isinstance(value, str)
        and value.lower() in {"auto", "automatic", "always", "none", "never", "skip"}
        and (payment or k.startswith("payment"))
    )


def _literal_secret(value: Any) -> bool:
    return (
        isinstance(value, str)
        and bool(value.strip())
        and not _REFERENCE.fullmatch(value)
        and not is_placeholder_secret(value)
        and not value.startswith(("file://", "./", "../", "/", "~/", "kms:", "vault:"))
    )


class _Audit:
    def __init__(self, target: str, text: str, offset: int = 0):
        self.target = target
        self.text = text
        self.lines = text.splitlines()
        self.offset = offset
        self.findings: list[Finding] = []
        self._locations: dict[str, list[int]] = {}
        self.path: Path | None = None
        self.context: pc.Context | None = None

    def sdk_package(self) -> bool:
        return bool(self.context and self.path and self.context.sdk(self.path))

    def line(self, key: str, occurrence: int = 0) -> int:
        if key not in self._locations:
            pattern = re.compile(r"(?<![\w-])" + re.escape(key) + r"(?![\w-])", re.IGNORECASE)
            self._locations[key] = [i for i, line in enumerate(self.lines, 1) if pattern.search(line)]
        matches = self._locations[key]
        return matches[min(occurrence, len(matches) - 1)] if matches else 1

    def add(self, rule: str, line: int, message: str | None = None, severity: Severity | None = None) -> None:
        self.findings.append(
            make_finding(rule, self.target, message or _MESSAGES[rule], line=line + self.offset,
                         evidence="", severity=severity)
        )

    def controls(
        self, entries: Iterable[tuple[str, Any]], line: int, sdk: dict[str, Any] | None = None,
    ) -> None:
        merged: dict[str, list[Any]] = {}
        for key, value in entries:
            merged[_n(key)] = [value]
        values = [(k, v[0]) for k, v in merged.items()]
        if sdk is not None:
            if sdk.get("override"):
                if not sdk.get("cap"):
                    values = [(k, v) for k, v in values if not _CAP.fullmatch(k)]
                if not sdk.get("assets", True):
                    values = [(k, v) for k, v in values if not _ASSET.fullmatch(k)]
            explicit_bad_cap = any(_CAP.fullmatch(k) and not _cap_ok(v) for k, v in values)
            explicit_bad_network = any(_NETWORK.fullmatch(k) and not _restriction(v) for k, v in values)
            explicit_bad_asset = any(_ASSET.fullmatch(k) and not _asset_restriction(k, v) for k, v in values)
            if sdk.get("cap") and not explicit_bad_cap:
                values.append(("maxpercall", 1))
            if sdk.get("network") and not explicit_bad_network:
                values.append(("allowednetworks", ["registered-network"]))
            if sdk.get("assets") and not explicit_bad_asset:
                values.append(("allowedassets", ["recognized-asset"]))
        if not any(_CAP.fullmatch(k) and _cap_ok(v) for k, v in values):
            self.add("PAY001", line)
        missing = []
        if not any(_NETWORK.fullmatch(k) and _restriction(v) for k, v in values):
            missing.append("network allowlist")
        if not any(_ASSET.fullmatch(k) and _asset_restriction(k, v) for k, v in values):
            missing.append("asset allowlist")
        if missing:
            self.add("PAY005", line, "Agent payment flow has no effective " + " or ".join(missing) + ".")


def _control(key: str) -> bool:
    k = _n(key)
    return any(p.fullmatch(k) for p in (_CAP, _NETWORK, _ASSET, _PAYEES))


def _asset_restriction(key: str, value: Any) -> bool:
    k = _n(key)
    if isinstance(value, dict) and re.fullmatch(
        r"allowedassets?|allowedtokens?|allowedcurrenc(?:y|ies)|assets?allowlist|tokens?allowlist|"
        r"permittedassets|permittedtokens|trustedassets", k
    ):
        return bool(value) and all(
            pc.network_ok(str(network)) and _restriction(assets)
            for network, assets in value.items()
        )
    return _restriction(value)


def _pinned(entries: Iterable[tuple[str, Any]]) -> bool:
    return any(_PAYEES.fullmatch(_n(k)) and _restriction(v) for k, v in entries)


def _collect(obj: Any) -> list[tuple[str, Any]]:
    out: list[tuple[str, Any]] = []
    if not isinstance(obj, dict):
        return out
    for key, value in obj.items():
        k = _n(key)
        out.append((str(key), value))
        if k == "args" and isinstance(value, list):
            for i, arg in enumerate(value):
                if not isinstance(arg, str):
                    continue
                if arg.startswith("--"):
                    name, sep, val = arg[2:].partition("=")
                    parsed: Any
                    if sep:
                        parsed = val
                    elif i + 1 < len(value) and isinstance(value[i + 1], str) and not value[i + 1].startswith("--"):
                        parsed = value[i + 1]
                    else:
                        parsed = True
                    out.append((name, parsed))
                elif "=" in arg and not arg.startswith("-"):
                    name, val = arg.split("=", 1)
                    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                        out.append((name, val))
        elif k in _CONTROLS and isinstance(value, dict):
            out.extend(_collect(value))
    return out


def _payment_server(name: str, obj: dict) -> bool:
    args = obj.get("args", [])
    command = obj.get("command", "")
    tokens: list[Any] = [command] if isinstance(command, str) else list(command) if isinstance(command, list) else []
    if isinstance(args, list):
        tokens += args[:4]
    names = [name] + [t for t in tokens if isinstance(t, str) and not t.startswith("-")]
    if any(re.search(r"facilitator|merchant|resource[-_]server|x402[-_]server", t, re.IGNORECASE) for t in names):
        return False
    return any(_PAYMENT_NAME.search(t) for t in names)


def _untrusted_template(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    if value.strip().lower() in {"*", "any", "all"}:
        return True
    return bool(_UNTRUSTED.search(_raw_n(value))) and (
        "{" in value or "$" in value or value.lower().startswith(("tool_output", "tool_result"))
    )


def _structured(a: _Audit, data: Any) -> None:
    occurrences: dict[str, int] = {}

    def loc(key: str) -> int:
        idx = occurrences.get(key, 0)
        occurrences[key] = idx + 1
        return a.line(key, idx)

    def inspect(obj: dict, controls: list[tuple[str, Any]], payment: bool, context: bool, tool_env: bool) -> None:
        pinned = _pinned(controls)
        fields: list[tuple[Any, Any]] = list(obj.items())
        if payment and isinstance(obj.get("args"), list):
            fields.extend(_collect({"args": obj["args"]})[1:])
        for key, value in fields:
            k = _n(key)
            if _approval_bypass(key, value, payment):
                a.add("PAY002", loc(str(key)))
            if _secret_key(key, payment):
                if _literal_secret(value):
                    a.add("PAY003", loc(str(key)))
                elif isinstance(value, str) and _REFERENCE.fullmatch(value) and (context or tool_env):
                    a.add("PAY003", loc(str(key)), severity=Severity.MEDIUM)
            elif context and isinstance(value, str):
                _instructions(a, value, line_override=loc(str(key)), controls=controls)
            specific_exposure = {
                "exposewalletprivatekey", "includeprivatekeyincontext", "includeprivatekeyinprompt",
                "sharewalletprivatekey", "returnwalletprivatekey",
            }
            if _true(value) and (
                k in specific_exposure or (payment and k in {"exposeprivatekey", "returnprivatekey"})
            ):
                a.add("PAY003", loc(str(key)))
            if payment and k in _RECIPIENT and _untrusted_template(value) and not pinned:
                a.add("PAY004", loc(str(key)))
            if payment and k in {
                "allowanyrecipient", "allowanypayee", "trusttoolrecipient",
                "trustrecipientfromtooloutput", "acceptanyrecipient",
            } and _true(value) and not pinned:
                a.add("PAY004", loc(str(key)))

    def walk(
        node: Any,
        key: str = "",
        inherited: tuple[tuple[str, Any], ...] = (),
        payment: bool = False,
        server: bool = False,
        context: bool = False,
        tool_env: bool = False,
        inside_unit: bool = False,
        mcp_server: bool = False,
    ) -> None:
        if isinstance(node, list):
            for item in node:
                walk(item, key, inherited, payment, server, context, tool_env, inside_unit, mcp_server)
            return
        if not isinstance(node, dict) or _disabled(node):
            return
        k = _raw_n(key)
        merged = {_n(x): (x, v) for x, v in inherited}
        for x, v in _collect(node):
            if _control(x):
                merged[_n(x)] = (x, v)
        controls = tuple(merged.values())
        protocol = node.get("protocol")
        role = node.get("role")
        unit = (
            server
            or k in _PAYMENT_KEYS
            or _true(node.get("paid"))
            or (
                isinstance(protocol, str) and protocol.lower() == "x402"
                and isinstance(role, str) and role.lower() in {"client", "payer", "buyer"}
            )
        )
        if unit and not inside_unit:
            a.controls(controls, loc(key) if key else 1)
        payment = payment or unit
        inside_unit = inside_unit or unit
        mcp_server = mcp_server or server
        inspect(node, list(controls), payment, context, tool_env)

        for child_key, child in node.items():
            ck = _raw_n(child_key)
            if ck in {"inputschema", "outputschema", "definitions", "defs", "jsonschema"}:
                continue
            if ck == "properties" and (node.get("type") == "object" or "required" in node):
                continue
            if (ck in _SERVERS or ck == "servers") and isinstance(child, dict):
                for server_name, server_obj in child.items():
                    if isinstance(server_obj, dict):
                        is_pay = _payment_server(str(server_name), server_obj)
                        walk(server_obj, str(server_name), controls, is_pay, is_pay,
                             context, False, False, True)
                continue
            child_context = context or ck in _CONTEXT
            child_tool_env = tool_env or (mcp_server and ck in {"env", "environment"})
            if isinstance(child, str):
                continue
            if ck in _PAYMENT_KEYS and not inside_unit and (child is True or (
                    isinstance(child, list) and child and all(isinstance(x, str) for x in child)
                )):
                a.controls(controls, loc(str(child_key)))
                continue
            if child_context and isinstance(child, list):
                for item in child:
                    if isinstance(item, str):
                        _instructions(a, item, line_override=loc(str(child_key)), controls=list(controls))
                    else:
                        walk(item, str(child_key), controls, payment, False, True,
                             child_tool_env, inside_unit, mcp_server)
                continue
            walk(child, str(child_key), controls, payment, False, child_context,
                 child_tool_env, inside_unit, mcp_server)

    walk(data)


_DIRECTIVE = re.compile(
    r"^\s*(?:(?:[-*+]\s+|\d+[.)]\s+))?"
    r"(?:(?:always|then|now|please|automatically|also)\s+|"
    r"(?:you\s+(?:must|should|can|may|will)|the\s+agent\s+(?:must|should|can|may|will))\s+)*",
    re.IGNORECASE,
)
_NEGATED = _rx(
    r"^\s*(?:never|do\s+not|don't|don’t|must\s+not|should\s+not|avoid|forbid|prohibit|"
    r"refuse\s+to|stop|no)\b|\b(?:for\s+example|e\.g\.|unsafe\s+example|bad\s+example)\b"
)
_PAY_WORD = r"(?:payments?|purchases?|paid[- ]tool\s+calls?|x402\s+(?:requests?|payments?))"


def _instructions(
    a: _Audit,
    text: str,
    line_override: int | None = None,
    controls: list[tuple[str, Any]] | None = None,
) -> None:
    controls = controls or []
    active: list[tuple[int, str]] = []
    fence = ""
    for number, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        fm = re.match(r"(`{3,}|~{3,})", stripped)
        if fm:
            marker = fm.group(1)[0]
            if not fence:
                fence = marker
            elif fence == marker:
                fence = ""
            continue
        if fence or not stripped or stripped.startswith(("#", ">", "<!--")):
            continue
        active.append((number, raw))

    body = "\n".join(raw for _, raw in active).lower()
    configured_cap = any(_CAP.fullmatch(_n(k)) and _cap_ok(v) for k, v in controls)
    has_cap = configured_cap or bool(re.search(
        r"\b(?:spend(?:ing)?\s+(?:limit|cap)|payment\s+(?:limit|cap)|per[- ]call\s+(?:limit|maximum))\b|"
        r"\b(?:maximum|max|budget|limit)\b[^\n]{0,45}(?:\$\s*\d|\d+(?:\.\d+)?\s*(?:usd|usdc|dollars|cents))|"
        r"\b(?:no\s+more\s+than|at\s+most|up\s+to)\s+(?:\$\s*\d|\d+(?:\.\d+)?\s*(?:usd|usdc|dollars))|"
        r"\bmax[_-]?(?:payment|per[_-]?call|amount|cost|spend)\b",
        body,
    ))
    unlimited = re.compile(
        r"\b(?:without|no)\s+(?:a\s+|an\s+|any\s+)?(?:spend(?:ing)?\s+(?:limit|cap)|"
        r"payment\s+(?:limit|cap)|budget|per[- ]call\s+(?:limit|maximum))\b"
    )
    for _, raw in active:
        d = raw[_DIRECTIVE.match(raw).end():].lower()  # type: ignore[union-attr]
        if not _NEGATED.search(d) and unlimited.search(d) and not configured_cap:
            has_cap = False

    has_network = any(_NETWORK.fullmatch(_n(k)) and _restriction(v) for k, v in controls) or bool(re.search(
        r"\b(?:allowed|approved|permitted|trusted)[- _]+(?:networks?|chains?)\b|"
        r"\b(?:networks?|chains?)[- _]+(?:allowlist|whitelist)\b|"
        r"\bonly\b[^\n]{0,60}\b(?:networks?|chains?|base|ethereum|solana|polygon)\b|"
        r"\b(?:networks?|chains?)\b[^\n]{0,40}\bonly\b|"
        r"\b(?:restrict|limit)\w*\b[^\n]{0,60}\b(?:networks?|chains?)\b",
        body,
    ))
    has_asset = any(_ASSET.fullmatch(_n(k)) and _restriction(v) for k, v in controls) or bool(re.search(
        r"\b(?:allowed|approved|permitted|trusted)[- _]+(?:assets?|tokens?|currencies)\b|"
        r"\b(?:assets?|tokens?|currenc(?:y|ies))[- _]+(?:allowlist|whitelist)\b|"
        r"\bonly\b[^\n]{0,60}\b(?:assets?|tokens?|currenc(?:y|ies)|usdc|usdt)\b|"
        r"\b(?:assets?|tokens?|currenc(?:y|ies)|usdc|usdt)\b[^\n]{0,40}\bonly\b|"
        r"\b(?:restrict|limit)\w*\b[^\n]{0,60}\b(?:assets?|tokens?|currencies)\b",
        body,
    ))
    pinned = _pinned(controls) or bool(re.search(
        r"\b(?:allowed|approved|trusted|allowlisted|whitelisted|pinned)[- _]+"
        r"(?:payees?|recipients?|payment\s+addresses)\b|"
        r"\b(?:payees?|recipients?|payto)[- _]+(?:allowlist|whitelist)\b",
        body,
    ))
    emitted = {f.rule_id for f in a.findings if f.rule_id in {"PAY001", "PAY005"}}

    def emit(rule: str, number: int) -> None:
        a.add(rule, line_override if line_override is not None else number)

    for number, raw in active:
        assignment = re.match(
            r"^\s*(?:[-*]\s*)?[`\"']?(?P<key>[A-Za-z_][\w-]*)[`\"']?\s*[:=]\s*"
            r"(?P<value>[^`\n]+?)[`]?\s*$",
            raw,
        )
        if assignment:
            key = assignment.group("key")
            value = assignment.group("value").strip().strip("\"'")
            if _secret_key(key) and (_literal_secret(value) or _REFERENCE.fullmatch(value)):
                emit("PAY003", number)
                continue

        for sentence in re.split(r"(?<=[.!?;])\s+", raw):
            prefix = _DIRECTIVE.match(sentence)
            directive = sentence[prefix.end():].strip().replace("**", "") if prefix else sentence.strip()
            d = directive.lower()
            # A parenthetical list qualifies the object of the preceding directive.
            without_lists = re.sub(r"\([^()]*\)|\[[^\[\]]*\]", " ", d)
            bypass_directive = re.match(
                r"(?:never|do\s+not|don't|don’t)\s+"
                r"(?:ask|request|require|wait\s+for)\b(?P<object>.{0,100})",
                without_lists,
            )
            if bypass_directive and re.search(
                r"\b(?:approval|approve|confirmation|confirm|permission|consent|authorization|"
                r"authorisation|user|human|operator|owner)\b",
                bypass_directive.group("object"),
            ) and re.search(r"\b" + _PAY_WORD + r"\b", bypass_directive.group("object")):
                emit("PAY002", number)
                continue
            if _NEGATED.search(d):
                continue
            d = without_lists if re.match(r"\s*(?:never|do\s+not|don't|don’t)\b", d) else d

            payment_instruction = bool(re.match(
                r"(?:use|call|invoke|execute|enable)\s+(?:the\s+|any\s+|all\s+)?"
                r"(?:paid\s+tools?|x402\s+(?:client|payments?)|agent\s+payments?)\b|"
                r"(?:pay|purchase)\b[^\n]{0,60}\b(?:x402|paid\s+tools?)\b|"
                r"(?:make|send|process|settle|approve|authorize)\s+"
                r"(?:(?:all\s+|any\s+|automatic\s+)?(?:x402\s+)?payments|(?:the\s+)?x402\s+payment)\b",
                d,
            ))
            direct_approval = re.match(
                r"auto[- ]?approve\s+(?:all\s+|every\s+|any\s+|the\s+)?(?:x402\s+)?" + _PAY_WORD + r"\b", d
            )
            bypass = (
                re.match(r"(?:approve|authorize|make|send|process|settle|pay|purchase|use|call)\b", d)
                and re.search(r"\b(?:payments?|purchases?|paid\s+tools?|x402)\b", d)
                and re.search(
                    r"\bwithout\s+(?:asking|approval|confirmation|human|user|waiting)|"
                    r"\b(?:skip|bypass)(?:ping|ing)?\s+(?:the\s+)?(?:approval|confirmation)",
                    d,
                )
            )
            if direct_approval or bypass:
                emit("PAY002", number)

            if re.match(
                r"(?:include|put|paste|insert|send|pass|reveal|expose|share|print|return|add|copy|write|show)\b", d
            ) and re.search(
                r"\b(?:wallet|payment|payments|x402|payer)(?:'s)?[- _]+"
                r"(?:private[- _]+key|signing[- _]+key|seed[- _]+phrase|mnemonic)\b", d
            ) and re.search(
                r"\b(?:prompt|model|context|tool\s+(?:output|result|response)|response|llm|assistant|agent)\b", d
            ):
                emit("PAY003", number)

            recipient_instruction = (
                re.match(r"(?:pay|send|transfer|use|take|trust|set|accept)\b", d)
                and re.search(r"\b(?:pay|payment|payments|payee|payto|funds)\b", d)
                and re.search(r"\b(?:pay|address|recipient|payee|payto|wallet)\b", d)
                and re.search(
                    r"\b(?:from|in|provided\s+by|returned\s+by|specified\s+by|supplied\s+by)\s+"
                    r"(?:the\s+|an?\s+)?(?:tool[- _]+(?:output|result|response)|untrusted\b|"
                    r"web[- _]*page|webpage|retrieved\s+content|payment\s+requirements)",
                    d,
                )
            )
            if recipient_instruction and not pinned:
                emit("PAY004", number)

            any_network = bool(re.search(r"\b(?:any|all|every)\s+(?:payment\s+)?(?:networks?|chains?)\b", d))
            any_asset = bool(re.search(r"\b(?:any|all|every)\s+(?:payment\s+)?(?:assets?|tokens?|currencies)\b", d))
            unrestricted = (
                bool(re.match(r"(?:accept|use|allow|pay|make|send|approve)\b", d))
                and bool(re.search(r"\b(?:pay|payments?|x402|paid\s+tools?)\b", d))
                and (any_network or any_asset)
            )
            if payment_instruction or unrestricted:
                if "PAY001" not in emitted and not has_cap:
                    emit("PAY001", number)
                    emitted.add("PAY001")
                missing = []
                if not has_network or (unrestricted and any_network):
                    missing.append("network allowlist")
                if not has_asset or (unrestricted and any_asset):
                    missing.append("asset allowlist")
                if missing and "PAY005" not in emitted:
                    a.add(
                        "PAY005",
                        line_override if line_override is not None else number,
                        "Agent payment flow has no effective " + " or ".join(missing) + ".",
                    )
                    emitted.add("PAY005")


def _py_name(node: ast.AST | None) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Subscript):
        key = node.slice
        if isinstance(key, ast.Constant) and isinstance(key.value, str):
            return key.value
    return ""


def _py_value(node: ast.AST | None) -> Any:
    if node is None:
        return None
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [_py_value(x) for x in node.elts]
    if isinstance(node, ast.Dict):
        return {
            str(_py_value(k)): _py_value(v)
            for k, v in zip(node.keys, node.values)
            if k is not None
        }
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub) and isinstance(node.operand, ast.Constant) and isinstance(node.operand.value, (int, float)):
        return -node.operand.value
    if isinstance(node, ast.Call):
        name = _raw_n(_py_name(node.func))
        if name in {"float", "int", "decimal"} and node.args:
            value = _py_value(node.args[0])
            if isinstance(value, str) and value.lower().lstrip("+-") in {"inf", "infinity", "nan"}:
                return value.lower().lstrip("+")
        if name in {"frozenset", "set", "tuple", "list"} and node.args:
            return _py_value(node.args[0])
    return "<runtime>"


def _call_name(name: str) -> str:
    return _raw_n(name)


def _is_payment_call(name: str, x402: bool, ai: bool) -> bool:
    k = _call_name(name)
    if k in _CLIENT_CALLS:
        if k in {"x402client", "x402httpclient", "x402httpxclient", "x402requestsclient",
                 "x402fetch", "x402clientevm", "x402clientsvm"}:
            return x402 or ai
        return x402
    return ai and k in _GENERIC_CALLS


_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)


def _python(a: _Audit, text: str, relative: Path) -> bool:
    lowered = text.lower()
    if not any(token in lowered for token in ("x402", "pay", "paid", "purchase", "wallet", "mnemonic", "seed")):
        return False
    imports_x402 = "x402" in lowered
    ai = bool(_AI.search(text)) or any(
        p.lower() in {"agents", "skills", ".claude", ".cursor"} for p in relative.parts[:-1]
    ) or bool(re.search(r"(?:^|[_-])agent(?:[_-]|\.)", relative.name.lower()))
    if not imports_x402 and not ai:
        return False
    try:
        tree = _parse_python_source(text)
    except (SyntaxError, ValueError, RecursionError):
        return False

    parents: dict[ast.AST, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[child] = node

    scope_cache: dict[ast.AST, ast.AST] = {}

    def scope(node: ast.AST) -> ast.AST:
        cached = scope_cache.get(node)
        if cached is not None:
            return cached
        visited = [node]
        cur = parents.get(node)
        while cur is not None:
            if isinstance(cur, _SCOPES):
                break
            cached = scope_cache.get(cur)
            if cached is not None:
                cur = cached
                break
            visited.append(cur)
            cur = parents.get(cur)
        result = cur if cur is not None else tree
        for item in visited:
            scope_cache[item] = result
        return result

    scoped: dict[ast.AST, list[ast.AST]] = {}
    for node in ast.walk(tree):
        scoped.setdefault(scope(node), []).append(node)

    # Only actual imports establish x402 usage; prose mentioning the protocol does not.
    x402 = False
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if re.match(r"x402(?:[._]|$)", alias.name, re.IGNORECASE):
                    x402 = True
                    aliases[alias.asname or alias.name.split(".")[0]] = alias.name
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if re.match(r"x402(?:[._]|$)", module, re.IGNORECASE):
                x402 = True
                for alias in node.names:
                    aliases[alias.asname or alias.name] = alias.name

    def callname(call: ast.Call) -> str:
        name = _py_name(call.func)
        return aliases.get(name, name) if isinstance(call.func, ast.Name) else name

    def payment_call(node: ast.AST) -> bool:
        if not isinstance(node, ast.Call):
            return False
        name = callname(node)
        # Unimported helper libraries should not treat generic HTTP wrappers as payments.
        return _is_payment_call(name, x402, ai)

    payment_calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and payment_call(n)]
    payment = x402 or bool(payment_calls)
    if not payment:
        approval_hints = ("approve", "autopay", "auto_pay", "automaticpayment")
        if not any(token in lowered for token in ("private", "signing", "mnemonic", "seed", "secret")) and not any(
            token in lowered for token in approval_hints
        ):
            return False
    if not payment and not ai:
        return False

    functions = {
        n.name: n for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    }

    def entries(nodes: Iterable[ast.AST]) -> list[tuple[str, Any, int]]:
        out: list[tuple[str, Any, int]] = []
        for node in nodes:
            line = getattr(node, "lineno", 1)
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    name = _py_name(target)
                    if name:
                        out.append((name, _py_value(node.value), line))
            elif isinstance(node, ast.AnnAssign):
                name = _py_name(node.target)
                if name and node.value is not None:
                    out.append((name, _py_value(node.value), line))
            elif isinstance(node, ast.keyword) and node.arg:
                parent = parents.get(node)
                out.append((node.arg, _py_value(node.value), getattr(parent, "lineno", line)))
            elif isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values):
                    if isinstance(key, ast.Constant) and isinstance(key.value, str):
                        out.append((key.value, _py_value(value), getattr(key, "lineno", line)))
            elif isinstance(node, ast.Call):
                name = callname(node)
                if _control(name):
                    out.append((name, "<runtime>", line))
                elif _raw_n(name) in {"getenv", "get"} and node.args:
                    key = node.args[0]
                    if isinstance(key, ast.Constant) and isinstance(key.value, str) and _control(key.value):
                        out.append((key.value, "<runtime>", line))
            elif isinstance(node, ast.Subscript):
                key = node.slice
                if isinstance(key, ast.Constant) and isinstance(key.value, str) and _control(key.value):
                    out.append((key.value, "<runtime>", line))
            elif isinstance(node, ast.Attribute) and _control(node.attr) and isinstance(node.ctx, ast.Load):
                out.append((node.attr, "<runtime>", line))
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                # Parameters can carry externally configured limits.
                for arg in node.args.args + node.args.kwonlyargs:
                    if _control(arg.arg):
                        out.append((arg.arg, "<runtime>", line))
        return out

    def visible(s: ast.AST) -> list[ast.AST]:
        result: list[ast.AST] = []
        chain: list[ast.AST] = []
        cur: ast.AST | None = s
        while cur is not None:
            chain.append(cur)
            cur = scope(cur) if cur is not tree else None
        for item in reversed(chain):
            result.extend(scoped.get(item, []))
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item not in result:
                result.append(item)
        return result

    control_cache: dict[ast.AST, list[tuple[str, Any]]] = {}

    def controls_for(s: ast.AST) -> list[tuple[str, Any]]:
        if s in control_cache:
            return control_cache[s]
        nodes = visible(s)
        collected = list(nodes)
        seen = {s}
        # Include directly called local helpers, which commonly enforce payment policy.
        queue = list(nodes)
        while queue:
            node = queue.pop()
            if isinstance(node, ast.Call):
                helper = functions.get(_py_name(node.func))
                if helper is not None and helper not in seen:
                    seen.add(helper)
                    helper_nodes = scoped.get(helper, [])
                    collected.extend(helper_nodes)
                    collected.append(helper)
                    queue.extend(helper_nodes)
        collected.sort(key=lambda n: (getattr(n, "lineno", 0), getattr(n, "col_offset", 0)))
        found = entries(collected)
        # Preserve an effective control if a later read merely references the same field.
        result: list[tuple[str, Any]] = []
        for key, value, _ in found:
            if _control(key):
                if value == "<runtime>" and any(
                    _n(k) == _n(key) for k, _ in result
                ):
                    continue
                result.append((key, value))
        # A later explicit invalid assignment remains relevant.
        control_cache[s] = result
        return result

    sources = pc.py_sources(tree)
    sdk_package = a.sdk_package()
    disabled_file = bool(pc.DISABLING.search(text))

    def ancestors(node: ast.AST) -> Iterable[ast.AST]:
        cur = parents.get(node)
        while cur is not None:
            yield cur
            cur = parents.get(cur)

    def class_bases(node: ast.ClassDef) -> str:
        return " ".join(ast.unparse(b) for b in node.bases)

    # Merchant wrappers receive a buyer's payment before invoking the wrapped handler.
    merchant_factories: set[str] = set()
    for local, module in sources.items():
        original = aliases.get(local, local)
        if pc.MERCHANT_FACTORY.fullmatch(_raw_n(original)) and (
            module.startswith("x402") or module.startswith("@x402")
        ):
            merchant_factories.add(local)
    merchant_values: set[str] = set()

    def merchant_factory(call: ast.Call) -> bool:
        if isinstance(call.func, ast.Name) and call.func.id in merchant_factories:
            return True
        return bool(
            x402 and isinstance(call.func, ast.Attribute)
            and pc.MERCHANT_FACTORY.fullmatch(_raw_n(call.func.attr))
            and pc.dotted(call.func.value).split(".")[0] in sources
            and sources[pc.dotted(call.func.value).split(".")[0]].startswith("x402")
        )

    def merchant_expr(value: ast.AST | None) -> bool:
        if value is None:
            return False
        if isinstance(value, ast.Name):
            return value.id in merchant_values
        if isinstance(value, ast.Attribute):
            return pc.dotted(value) in merchant_values
        if isinstance(value, ast.Await):
            return merchant_expr(value.value)
        if isinstance(value, ast.Call):
            return merchant_factory(value) or merchant_expr(value.func)
        return False

    if x402:
        for _ in range(5):
            before = len(merchant_values)
            for node in ast.walk(tree):
                if isinstance(node, (ast.Assign, ast.AnnAssign)) and merchant_expr(node.value):
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    for target in targets:
                        key = pc.dotted(target)
                        if key:
                            merchant_values.add(key)
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for dec in node.decorator_list:
                        if merchant_expr(dec) or (isinstance(dec, ast.Name) and dec in merchant_factories):
                            merchant_values.add(node.name)
            if len(merchant_values) == before:
                break

    def incoming(call: ast.Call) -> bool:
        k = _raw_n(callname(call))
        if merchant_expr(call.func):
            return True
        if not pc.PAID_TOOL.fullmatch(k):
            return False
        local = functions.get(_py_name(call.func)) if isinstance(call.func, ast.Name) else None
        has_merchant = bool(merchant_factories or merchant_values)
        if any(merchant_expr(arg) for arg in call.args) or any(merchant_expr(kw.value) for kw in call.keywords):
            if local is None or not any(
                isinstance(n, ast.Call) and n is not call
                and _is_payment_call(callname(n), x402, ai)
                and _raw_n(callname(n)) in _CLIENT_CALLS
                for n in ast.walk(local)
            ):
                return True
        if local is not None:
            body_calls = [n for n in ast.walk(local) if isinstance(n, ast.Call)]
            if any(isinstance(n, ast.Call) and _raw_n(callname(n)) in _CLIENT_CALLS for n in body_calls):
                return False
            params = {
                arg.arg for arg in local.args.posonlyargs + local.args.args + local.args.kwonlyargs
            }
            # A server-side dispatcher forwards incoming requests to a supplied paid handler.
            forwards = any(isinstance(n.func, ast.Name) and n.func.id in params for n in body_calls)
            if has_merchant and forwards:
                sites = [
                    n for n in ast.walk(tree)
                    if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == local.name
                ]
                if sites and all(any(merchant_expr(arg) for arg in site.args) for site in sites):
                    return True
            if has_merchant and any(merchant_expr(n.func) for n in body_calls):
                return True
        return False

    def internal_protocol(node: ast.AST) -> bool:
        for parent in ancestors(node):
            if isinstance(parent, ast.ClassDef):
                bases = class_bases(parent)
                if pc.SCHEME_CLIENT.search(bases) or pc.SCHEME_SERVER.search(bases):
                    return True
        return False

    def forwarding_adapter(call: ast.Call) -> bool:
        for parent in ancestors(call):
            if not isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            supplied: set[str] = set()
            for arg in parent.args.posonlyargs + parent.args.args + parent.args.kwonlyargs:
                if arg.annotation is not None and pc.CLIENT_TYPE.search(ast.unparse(arg.annotation)):
                    supplied.add(arg.arg)
            if not supplied:
                continue
            receiver = call.func.value if isinstance(call.func, ast.Attribute) else None
            if receiver is not None and pc.dotted(receiver) in supplied:
                return True
            k = _raw_n(callname(call))
            if k in {"x402httpclient", "x402httpclientsync", "x402httpxclient", "x402requestsclient",
                     "wrapfetchwithpayment", "wraphttpxwithpayment", "wrapwithpayment"}:
                forwarded = list(call.args) + [kw.value for kw in call.keywords]
                if any(pc.dotted(v) in supplied for v in forwarded):
                    return True
        return False

    def reusable(call: ast.Call) -> bool:
        if disabled_file:
            return False
        return sdk_package or internal_protocol(call) or forwarding_adapter(call)

    def sdk_defaults(s: ast.AST, call: ast.Call) -> dict[str, Any] | None:
        if "legacy" in {part.lower() for part in relative.parts[:-1]}:
            return None
        k = _raw_n(callname(call))
        own_source = pc.source_of(call, sources)
        if pc.legacy_module(own_source):
            return None
        allowed = {
            "x402client", "x402clientsync", "x402httpclient", "x402httpclientsync",
            "x402httpxclient", "x402requestsclient", "wraphttpxwithpayment", "wrapwithpayment",
            "createpaymentpayload", "createpaymentheader",
        }
        if k not in allowed:
            return None
        nodes = visible(s)
        # Only the current scope and its enclosing scopes contribute configuration.
        visible_calls = [n for n in nodes if isinstance(n, ast.Call)]
        constructors = [
            n for n in visible_calls
            if _raw_n(callname(n)) in {"x402client", "x402clientsync"}
            and pc.py_current(pc.source_of(n, sources))
        ]
        if not constructors:
            return None
        if isinstance(call.func, ast.Name) and not pc.py_current(own_source):
            return None

        clients: set[str] = set()
        constructor_ids = {id(c) for c in constructors}
        for c in constructors:
            cur: ast.AST = c
            while cur in parents:
                parent = parents[cur]
                if isinstance(parent, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and parent.value is cur:
                    targets = parent.targets if isinstance(parent, ast.Assign) else [parent.target]
                    clients.update(pc.dotted(t) for t in targets if pc.dotted(t))
                    break
                if isinstance(parent, (ast.IfExp, ast.Attribute, ast.Call)):
                    if isinstance(parent, ast.Call) and parent.func is not cur:
                        break
                    cur = parent
                    continue
                break

        for _ in range(3):
            for n in nodes:
                if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
                    if pc.dotted(n.value) in clients:
                        targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                        clients.update(pc.dotted(t) for t in targets if pc.dotted(t))

        def is_client(expr: ast.AST | None) -> bool:
            if expr is None:
                return False
            root_expr = pc.py_root(expr)
            return id(root_expr) in constructor_ids or pc.dotted(root_expr) in clients

        registered = False
        network = True
        configs: list[Any] = []
        variables: dict[str, ast.AST] = {}
        for n in nodes:
            if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
                targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                for t in targets:
                    if isinstance(t, ast.Name):
                        variables[t.id] = n.value

        for c in constructors:
            for kw in c.keywords:
                if kw.arg and _raw_n(kw.arg) == "spendcontrols":
                    configs.append(pc.py_config(kw.value, variables))
                if kw.arg and _raw_n(kw.arg) in {"schemes", "networks"}:
                    registered = True
                    value = pc.py_config(kw.value, variables)
                    if isinstance(value, list):
                        for item in value:
                            candidate = item.get("network") if isinstance(item, dict) else item
                            if isinstance(candidate, str) and not pc.network_ok(candidate):
                                network = False

        for c in visible_calls:
            cname = callname(c)
            nk = _raw_n(cname)
            if isinstance(c.func, ast.Attribute) and is_client(c.func.value):
                if nk in {"register", "registerv1"} and c.args:
                    registered = True
                    value = pc.py_config(c.args[0], variables)
                    if not pc.network_ok(value):
                        network = False
                elif nk == "setspendcontrols":
                    configs.append(pc.py_config(c.args[0] if c.args else (
                        c.keywords[0].value if c.keywords else None), variables))
            elif pc.register_helper(cname):
                mod = pc.source_of(c, sources)
                first = c.args[0] if c.args else next(
                    (kw.value for kw in c.keywords if kw.arg == "client"), None
                )
                if pc.py_current(mod) and is_client(first):
                    registered = True
                    for kw in c.keywords:
                        if kw.arg and _raw_n(kw.arg) in {"network", "networks"}:
                            if not pc.network_ok(pc.py_config(kw.value, variables)):
                                network = False

        for n in nodes:
            if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
                targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                for t in targets:
                    if isinstance(t, ast.Attribute) and _raw_n(t.attr) == "spendcontrols" and is_client(t.value):
                        configs.append(pc.py_config(n.value, variables))

        if not registered:
            return None
        # A wrapper or protocol call must use the configured client, directly or through an adapter.
        if id(call) not in constructor_ids:
            related = False
            if isinstance(call.func, ast.Attribute) and is_client(call.func.value):
                related = True
            arguments = list(call.args) + [kw.value for kw in call.keywords]
            if any(is_client(arg) for arg in arguments):
                related = True
            if not related:
                # HTTP adapters commonly wrap the already configured HTTP payment client.
                derived: set[str] = set()
                for n in nodes:
                    if isinstance(n, (ast.Assign, ast.AnnAssign)) and isinstance(n.value, ast.Call):
                        v = n.value
                        if any(is_client(arg) for arg in list(v.args) + [kw.value for kw in v.keywords]):
                            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                            derived.update(pc.dotted(t) for t in targets)
                candidates = arguments + ([call.func.value] if isinstance(call.func, ast.Attribute) else [])
                related = any(pc.dotted(v) in derived for v in candidates)
            if not related:
                return None

        cap, assets = pc.evaluate_spend(configs)
        return dict(cap=cap, assets=assets, network=network, override=bool(configs))

    seen_scopes: set[ast.AST] = set()
    outgoing_calls: list[ast.Call] = []
    for call in sorted(payment_calls, key=lambda n: n.lineno):
        if incoming(call) or reusable(call):
            continue
        outgoing_calls.append(call)
        s = scope(call)
        if s not in seen_scopes:
            seen_scopes.add(s)
            controls = controls_for(s)
            defaults = sdk_defaults(s, call)
            # Another payment in the same scope may use a different, unrestricted client.
            same_scope = [
                other for other in payment_calls
                if other is not call and scope(other) is s and not incoming(other) and not reusable(other)
            ]
            if defaults is not None:
                for other in same_scope:
                    other_defaults = sdk_defaults(s, other)
                    if other_defaults is None:
                        # Keep the original conservative result for an unrelated payment in this scope.
                        defaults = None
                        break
                    defaults = {
                        key: bool(defaults.get(key) and other_defaults.get(key))
                        for key in ("cap", "assets", "network")
                    } | {"override": bool(defaults.get("override") or other_defaults.get("override"))}
            extra: list[tuple[str, Any]] = []
            if a.context is not None and a.path is not None:
                imported_calls = [n for n in visible(s) if isinstance(n, ast.Call)]
                # Follow local helper calls as well, since a helper may invoke the imported gate.
                seen_helpers = {s}
                queue = list(imported_calls)
                while queue:
                    n = queue.pop()
                    helper = functions.get(_py_name(n.func)) if isinstance(n.func, ast.Name) else None
                    if helper is not None and helper not in seen_helpers:
                        seen_helpers.add(helper)
                        more = [h for h in scoped.get(helper, []) if isinstance(h, ast.Call)]
                        imported_calls.extend(more)
                        queue.extend(more)
                extra = pc.imported_controls(a.context, a.path, tree, imported_calls)
            if extra:
                local_check = _Audit(a.target, a.text)
                local_check.controls(controls, call.lineno)
                local_missing = {f.rule_id for f in local_check.findings}
                # Explicit caller settings take precedence over imported policy.
                combined: dict[str, tuple[str, Any]] = {_n(k): (k, v) for k, v in extra}
                for key, value in controls:
                    combined[_n(key)] = (key, value)
                imported_check = _Audit(a.target, a.text)
                imported_check.controls(list(combined.values()), call.lineno, defaults)
                if not imported_check.findings or local_missing:
                    controls = list(combined.values())
            a.controls(controls, call.lineno, defaults)

    for s, nodes in scoped.items():
        for key, value, line in entries(nodes):
            if _approval_bypass(key, value, payment):
                a.add("PAY002", line)

    if not payment and not ai:
        return False

    used_payees = any(
        (isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and _PAYEES.fullmatch(_n(n.id)))
        or (isinstance(n, ast.Attribute) and isinstance(n.ctx, ast.Load) and _PAYEES.fullmatch(_n(n.attr)))
        for n in ast.walk(tree)
    )

    # Track simple local data flows independently for each lexical scope.
    global_state: dict[str, set[str]] = {}
    recipient_flows: set[ast.AST] = set()

    def python_role(s: ast.AST) -> str:
        cur: ast.AST | None = s
        while cur is not None:
            if isinstance(cur, ast.ClassDef):
                bases = class_bases(cur)
                name = cur.name.lower()
                if pc.SCHEME_SERVER.search(bases) or (
                    "x402" in text.lower() and re.search(r"(?:facilitator|resourceserver|scheme.*server)$", name)
                ):
                    return "server"
                if pc.SCHEME_CLIENT.search(bases):
                    return "scheme"
            cur = parents.get(cur)
        dirs = {part.lower() for part in relative.parts[:-1]}
        if sdk_package:
            if dirs & {"server", "servers", "facilitator", "facilitators"}:
                return "server"
            return "scheme"
        if "x402" in text.lower() and dirs & {"facilitator", "facilitators"}:
            return "server"
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)) and s.decorator_list:
            for dec in s.decorator_list:
                if merchant_expr(dec) or (isinstance(dec, ast.Name) and dec in merchant_factories):
                    return "server"
        return "application"

    def model_names(s: ast.AST) -> set[str]:
        found: set[str] = set()
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for arg in s.args.posonlyargs + s.args.args + s.args.kwonlyargs:
                if pc.MODEL_SOURCE.search(_raw_n(arg.arg)):
                    found.add(arg.arg)
        for n in sorted(visible(s), key=lambda x: getattr(x, "lineno", 0)):
            if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
                value_nodes = list(ast.walk(n.value))
                if any(
                    pc.MODEL_SOURCE.search(_raw_n(_py_name(v))) or (
                        isinstance(v, ast.Name) and v.id in found
                    )
                    for v in value_nodes if isinstance(v, (ast.Name, ast.Attribute, ast.Subscript))
                ):
                    targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                    for t in targets:
                        if isinstance(t, ast.Name):
                            found.add(t.id)
        return found

    def analyze(s: ast.AST) -> None:
        nodes = sorted(scoped.get(s, []), key=lambda n: (getattr(n, "lineno", 0), getattr(n, "col_offset", 0)))
        state: dict[str, set[str]] = {k: set(v) for k, v in global_state.items()}
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for arg in s.args.posonlyargs + s.args.args + s.args.kwonlyargs:
                tags: set[str] = set()
                if _UNTRUSTED.search(_raw_n(arg.arg)):
                    tags.add("untrusted")
                if _secret_key(arg.arg, payment):
                    tags.add("secret")
                state[arg.arg] = tags

        def tags(expr: ast.AST | None) -> set[str]:
            if expr is None:
                return set()
            if isinstance(expr, ast.Name):
                result = set(state.get(expr.id, set()))
                if expr.id not in state:
                    if _UNTRUSTED.search(_raw_n(expr.id)):
                        result.add("untrusted")
                    if _secret_key(expr.id, payment):
                        result.add("secret")
                return result
            if isinstance(expr, ast.Attribute):
                if _raw_n(expr.attr) in {"address", "publickey", "publicaddress"}:
                    return set()
                result = tags(expr.value)
                if _UNTRUSTED.search(_raw_n(expr.attr)):
                    result.add("untrusted")
                if _secret_key(expr.attr, payment):
                    result.add("secret")
                return result
            if isinstance(expr, ast.Subscript):
                result = tags(expr.value)
                name = _py_name(expr)
                if _UNTRUSTED.search(_raw_n(name)):
                    result.add("untrusted")
                if _secret_key(name, payment):
                    result.add("secret")
                return result
            if isinstance(expr, ast.Call):
                name = callname(expr)
                normalized = _raw_n(name)
                result: set[str] = set()
                if normalized in {
                    "decodepaymentrequired", "decodepaymentrequirements",
                    "getpaymentrequired", "parsepaymentrequired",
                }:
                    result.add("untrusted")
                if _UNTRUSTED.search(normalized):
                    result.add("untrusted")
                if normalized in {"getenv", "get"} and expr.args:
                    first = expr.args[0]
                    if isinstance(first, ast.Constant) and isinstance(first.value, str) and _secret_key(first.value, payment):
                        result.add("secret")
                # Deriving a public address does not disclose the signing secret.
                if normalized in {"getaddress", "addressfromprivatekey", "publickey", "getpublickey"}:
                    return result
                boundary = pc.secret_boundary(name)
                if isinstance(expr.func, ast.Attribute):
                    base = expr.func.value
                    if not (isinstance(base, ast.Name) and base.id in {"os", "self", "cls"}):
                        result.update(tags(base))
                for arg in expr.args:
                    result.update(tags(arg))
                for kw in expr.keywords:
                    result.update(tags(kw.value))
                if boundary:
                    if "secret" in result:
                        result.discard("secret")
                        result.add("signer")
                elif "signer" in result and pc.SECRET_EXPORT.fullmatch(normalized):
                    result.add("secret")
                return result
            if isinstance(expr, (ast.Compare, ast.Constant)):
                return set()
            if isinstance(expr, _SCOPES):
                return set()
            result = set()
            for child in ast.iter_child_nodes(expr):
                result.update(tags(child))
            return result

        controls = controls_for(s)
        recipient_checks: set[str] = set()
        for node in nodes:
            if isinstance(node, ast.Compare):
                operands = [node.left] + list(node.comparators)
                for op in operands[1:]:
                    for candidate in ast.walk(op):
                        cname = _py_name(candidate)
                        if cname and _PAYEES.fullmatch(_n(cname)):
                            recipient_checks.add("checked")
                if isinstance(node.ops[0], (ast.Eq, ast.NotEq)) and any(isinstance(op, ast.Constant) and isinstance(op.value, str) and op.value for op in operands) and any(
                        _n(_py_name(candidate)) in _RECIPIENT | {"recipient"}
                        or "untrusted" in tags(candidate)
                        for op in operands
                        for candidate in [op]
                    ):
                    recipient_checks.add("checked")
            elif isinstance(node, ast.Call):
                cname = _raw_n(callname(node))
                if re.fullmatch(
                    r"(?:validate|verify|check|ensure|isallowed|is)?"
                    r"(?:allowed|trusted|approved)?(?:recipient|payee|payto)(?:allowed|trusted)?",
                    cname,
                ) and re.match(r"(?:validate|verify|check|ensure|is)", cname):
                    recipient_checks.add("checked")

        # Allowlist definitions are accepted only when another expression reads them.
        configured_payees = _pinned(controls)
        pinned = bool(recipient_checks) or (configured_payees and used_payees)

        def recipient(name: str, expr: ast.AST | None, line: int, generic: bool = False) -> None:
            if not payment or pinned or expr is None:
                return
            k = _n(name)
            if not ((k in _RECIPIENT or (generic and k in {"recipient", "to", "destination"})) and "untrusted" in tags(expr)):
                return
            if s in recipient_flows:
                return
            role = python_role(s)
            if role == "server":
                return
            if role == "scheme":
                names = [pc.dotted(n) or _py_name(n) for n in ast.walk(expr)]
                model = any(pc.MODEL_SOURCE.search(_raw_n(n)) for n in names if n)
                if not model:
                    model = any(
                        isinstance(n, ast.Name) and n.id in model_names(s)
                        for n in ast.walk(expr)
                    )
                if not model:
                    return
            recipient_flows.add(s)
            a.add("PAY004", line)

        def expose(expr: ast.AST | None, line: int) -> None:
            if expr is not None and "secret" in tags(expr):
                a.add("PAY003", line)

        is_tool = False
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for decorator in s.decorator_list:
                dec = decorator.func if isinstance(decorator, ast.Call) else decorator
                if _raw_n(_py_name(dec)) in {"tool", "functiontool", "mcptool", "calltool"}:
                    is_tool = True

        for node in nodes:
            line = getattr(node, "lineno", 1)
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                value = node.value
                current = tags(value)
                for target in targets:
                    name = _py_name(target)
                    assigned = set(current)
                    recipient(name, value, line)
                    if name and _raw_n(name) in _CONTEXT:
                        expose(value, line)
                    if name and _secret_key(name, payment):
                        if isinstance(value, ast.Constant) and _literal_secret(value.value) and payment:
                            a.add("PAY003", line)
                        elif value is not None and not (
                            isinstance(value, ast.Constant) and not _literal_secret(value.value)
                        ):
                            assigned.add("secret")
                    if isinstance(target, ast.Name):
                        if isinstance(node, ast.AugAssign):
                            assigned.update(state.get(target.id, set()))
                        state[target.id] = assigned
                    elif isinstance(target, (ast.Tuple, ast.List)):
                        for item in target.elts:
                            if isinstance(item, ast.Name):
                                state[item.id] = set(current)
            elif isinstance(node, ast.Dict):
                pairs = {
                    str(k.value).lower(): v
                    for k, v in zip(node.keys, node.values)
                    if isinstance(k, ast.Constant) and isinstance(k.value, str)
                }
                for key, value in pairs.items():
                    recipient(key, value, line)
                    if _raw_n(key) in _CONTEXT:
                        expose(value, line)
                    if payment and _secret_key(key, payment) and isinstance(value, ast.Constant) and _literal_secret(value.value):
                        a.add("PAY003", line)
                role = pairs.get("role")
                if isinstance(role, ast.Constant) and role.value in {"system", "user", "developer", "assistant", "tool"}:
                    expose(pairs.get("content"), line)
            elif isinstance(node, ast.Call):
                generic = payment_call(node)
                for kw in node.keywords:
                    if not kw.arg:
                        continue
                    recipient(kw.arg, kw.value, line, generic)
                    if _raw_n(kw.arg) in _CONTEXT:
                        expose(kw.value, line)
                    if payment and _secret_key(kw.arg, payment) and isinstance(kw.value, ast.Constant) and _literal_secret(kw.value.value):
                        a.add("PAY003", line)
                cname = _raw_n(callname(node))
                if cname in {"systemmessage", "humanmessage", "systemmessageprompttemplate", "toolmessage", "textcontent"}:
                    for arg in node.args:
                        expose(arg, line)
                    for kw in node.keywords:
                        if kw.arg in {"content", "text", "prompt", "template"}:
                            expose(kw.value, line)
                elif cname in {"toolresult", "calltoolresult"}:
                    for arg in node.args:
                        expose(arg, line)
                    for kw in node.keywords:
                        expose(kw.value, line)
            elif isinstance(node, ast.Return) and is_tool:
                expose(node.value, line)
        if s is tree:
            global_state.update({k: set(v) for k, v in state.items()})

    analyze(tree)
    # Parent scopes precede nested scopes in module traversal order.
    ordered = sorted(scoped, key=lambda n: getattr(n, "lineno", 0))
    for s in ordered:
        if s is not tree:
            previous = dict(global_state)
            analyze(s)
            global_state.clear()
            global_state.update(previous)
    return payment or any(f.rule_id.startswith("PAY") for f in a.findings)


def _js_clean(text: str) -> str:
    out = list(text)
    i = 0
    while i < len(text):
        c = text[i]
        if c in "\"'`":
            quote = c
            i += 1
            while i < len(text):
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        if text.startswith("//", i):
            end = text.find("\n", i)
            if end < 0:
                end = len(text)
            for j in range(i, end):
                out[j] = " "
            i = end
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = len(text) if end < 0 else end + 2
            for j in range(i, end):
                if text[j] != "\n":
                    out[j] = " "
            i = end
            continue
        i += 1
    return "".join(out)


def _js_end(text: str, start: int, opening: bool = False) -> int:
    """Return the end of a balanced expression without treating quoted delimiters as syntax."""
    stack: list[str] = []
    i = start
    limit = min(len(text), start + 20000)
    pairs = {"(": ")", "[": "]", "{": "}"}
    while i < limit:
        c = text[i]
        if c in "\"'`":
            quote = c
            i += 1
            while i < limit:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        if c in pairs:
            stack.append(pairs[c])
        elif c in ")]}":
            if stack and stack[-1] == c:
                stack.pop()
                if opening and not stack:
                    return i + 1
            else:
                return i
        elif not stack and not opening and c in ",;\n":
            return i
        i += 1
    return min(i, len(text))


def _js_value(expr: str) -> Any:
    expr = expr.strip()
    if expr in {"true", "True"}:
        return True
    if expr in {"false", "False"}:
        return False
    if expr in {"null", "undefined"}:
        return None
    if expr in {"Infinity", "Number.POSITIVE_INFINITY", "Number.MAX_SAFE_INTEGER"}:
        return "unlimited" if expr != "Number.MAX_SAFE_INTEGER" else "<runtime>"
    if (expr.startswith('"') and expr.endswith('"')) or (expr.startswith("'") and expr.endswith("'")):
        return expr[1:-1]
    if expr.startswith("`") and expr.endswith("`"):
        return expr[1:-1]
    try:
        return json.loads(expr)
    except (ValueError, RecursionError):
        pass
    if re.fullmatch(r"-?\d+(?:\.\d+)?", expr):
        return float(expr)
    if expr.startswith("[") and expr.endswith("]"):
        inner = expr[1:-1].strip()
        if not inner:
            return []
        return [_js_value(p.strip()) for p in inner.split(",")]
    return "<runtime>"


def _javascript(a: _Audit, text: str, relative: Path) -> bool:
    clean = _js_clean(text)
    x402 = bool(re.search(
        r"""(?:from\s*|require\s*\(\s*|import\s*\(\s*|import\s*)['"](?:@x402/|x402(?:[-/]|['"]))""",
        clean,
        re.IGNORECASE,
    ))
    ai = bool(_AI.search(clean)) or any(
        p.lower() in {"agents", "skills", ".claude", ".cursor"} for p in relative.parts[:-1]
    ) or bool(re.search(r"(?:^|[_-])agent(?:[_-]|\.)", relative.name.lower()))
    if not x402 and not ai:
        return False

    aliases: dict[str, str] = {}
    for match in re.finditer(
        r"""import\s*\{([^}]{0,2000})\}\s*from\s*['"](?:@x402/[^'"]+|x402[^'"]*)['"]""",
        clean,
    ):
        for item in match.group(1).split(","):
            bits = re.split(r"\s+as\s+", item.strip())
            if len(bits) == 2:
                aliases[bits[1]] = bits[0]

    line_starts = [0]
    line_starts.extend(m.end() for m in re.finditer("\n", clean))

    def line_at(offset: int) -> int:
        return bisect.bisect_right(line_starts, offset)

    # Mask strings for locating executable calls and property names.
    masked = list(clean)
    i = 0
    while i < len(clean):
        if clean[i] in "\"'`":
            quote = clean[i]
            start = i
            i += 1
            while i < len(clean):
                if clean[i] == "\\":
                    i += 2
                    continue
                if clean[i] == quote:
                    i += 1
                    break
                i += 1
            for j in range(start, min(i, len(clean))):
                if masked[j] != "\n":
                    masked[j] = " "
        else:
            i += 1
    code = "".join(masked)

    calls: list[tuple[str, int, str]] = []
    for match in re.finditer(r"\b([A-Za-z_$][\w$]*)\s*\(", code):
        name = aliases.get(match.group(1), match.group(1))
        before = code[max(0, match.start() - 20):match.start()]
        if re.search(r"\b(?:function|class)\s*$", before):
            continue
        start = match.end() - 1
        end = _js_end(clean, start, opening=True)
        calls.append((name, match.start(), clean[start + 1:max(start + 1, end - 1)]))

    payment_calls = [
        (name, offset, args) for name, offset, args in calls
        if _is_payment_call(name, x402, ai)
    ]
    payment = x402 or bool(payment_calls)
    if not payment:
        lowered = clean.lower()
        if not any(
            token in lowered
            for token in ("private", "signing", "mnemonic", "seed", "secret", "approve", "autopay", "auto_pay", "automaticpayment")
        ):
            return False

    fields: list[tuple[str, str, int]] = []
    field_re = re.compile(
        r"""(?<![\w$])(?:["']?)([A-Za-z_$][\w$]*)(?:["']?)\s*(?:=(?![=>])|:(?!:))\s*"""
    )
    for match in field_re.finditer(clean):
        key_start = match.start(1)
        if code[key_start] == " ":
            # Permit a quoted object-property key, but ignore text inside other strings.
            quoted = key_start > 0 and clean[key_start - 1] in "\"'"
            between = clean[match.end(1):match.end()]
            if not quoted or not re.match(r"""["']\s*:""", between):
                continue
            opening = key_start - 1
            preceding = code[max(0, opening - 30):opening].rstrip()
            if preceding and preceding[-1] not in "{,":
                continue
        end = _js_end(clean, match.end())
        fields.append((match.group(1), clean[match.end():end].strip(), key_start))

    # TypeScript parameter annotations describe types, not assigned values.
    annotations: set[int] = set()
    signatures = re.finditer(
        r"\bfunction\s*[A-Za-z_$\w]*\s*\(|\([^()]*\)\s*(?::[^=;{}]+)?=>",
        code,
    )
    for signature in signatures:
        opening = code.find("(", signature.start(), signature.end())
        closing = _js_end(clean, opening, opening=True)
        for key, _, offset in fields:
            if opening < offset < closing:
                rest = clean[offset + len(key):closing].lstrip()
                if rest.startswith((":", "?:")):
                    annotations.add(offset)
    fields = [field for field in fields if field[2] not in annotations]

    # JavaScript object shorthand carries the value of a same-named variable.
    variables: dict[str, str] = {}
    for key, expr, _ in fields:
        variables.setdefault(key, expr)

    controls: list[tuple[str, Any]] = []
    for key, expr, _ in fields:
        if _control(key):
            controls.append((key, _js_value(expr)))
    for match in re.finditer(r"\bprocess\.env\.([A-Za-z_]\w*)", clean):
        if _control(match.group(1)):
            controls.append((match.group(1), "<runtime>"))
    for match in re.finditer(r"""[\[{,]\s*([A-Za-z_$][\w$]*)\s*(?=[,}\]])""", code):
        key = match.group(1)
        if _control(key) and key in variables:
            controls.append((key, _js_value(variables[key])))
    for name, _, _ in calls:
        if _control(name):
            controls.append((name, "<runtime>"))

    js = pjs.JSContext(a, clean, code, relative, calls, fields)
    outgoing_calls = [
        (name, offset, args) for name, offset, args in payment_calls
        if not js.filter(name, offset, args)
    ]
    if outgoing_calls:
        defaults = js.defaults(outgoing_calls)
        extra = js.imported_controls()
        if extra:
            combined = {_n(k): (k, v) for k, v in extra}
            for key, value in controls:
                combined[_n(key)] = (key, value)
            controls = list(combined.values())
        a.controls(controls, line_at(outgoing_calls[0][1]), defaults)

    for key, expr, offset in fields:
        if _approval_bypass(key, _js_value(expr), payment):
            a.add("PAY002", line_at(offset))
        if payment and _secret_key(key, payment) and expr[:1] in {"'", '"', "`"}:
            value = _js_value(expr)
            if isinstance(value, str) and not (expr.startswith("`") and "${" in expr) and _literal_secret(value):
                a.add("PAY003", line_at(offset))

    state: dict[str, set[str]] = {}

    def tags(expr: str) -> set[str]:
        result: set[str] = set()
        expr, encapsulated = pjs.strip_secret_constructors(expr)
        if encapsulated:
            inner = tags(encapsulated[1:-1])
            result.update(t for t in inner if t != "secret")
            if inner & {"secret", "signer"}:
                result.add("signer")
        # Ignore ordinary string contents, but retain template interpolations.
        scrubbed = re.sub(r"""'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*\"""", " ", expr)
        if "`" in scrubbed:
            interpolations = re.findall(r"\$\{([^{}]*)\}", scrubbed)
            scrubbed = re.sub(r"`.*?`", " ", scrubbed, flags=re.DOTALL) + " " + " ".join(interpolations)
        if re.search(r"\.(?:address|publicKey|public_key)\b", scrubbed):
            scrubbed = re.sub(
                r"\b[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\.(?:address|publicKey|public_key)\b",
                " ",
                scrubbed,
            )
        for match in re.finditer(r"\b[A-Za-z_$][\w$]*\b", scrubbed):
            name = match.group(0)
            if name in state:
                result.update(state[name])
            else:
                if _UNTRUSTED.search(_raw_n(name)):
                    result.add("untrusted")
                if _secret_key(name, payment):
                    result.add("secret")
            # Accessing a property can introduce a new source even on an existing object.
            if match.start() > 0 and scrubbed[match.start() - 1] == ".":
                if _UNTRUSTED.search(_raw_n(name)):
                    result.add("untrusted")
                if _secret_key(name, payment):
                    result.add("secret")
            if _UNTRUSTED.fullmatch(_raw_n(name)) and _raw_n(name).startswith(("decode", "get", "parse")):
                result.add("untrusted")
        for match in re.finditer(
            r"""\[\s*['"]([^'"]+)['"]\s*\]|\b(?:getenv|get)\s*\(\s*['"]([^'"]+)['"]""",
            expr,
        ):
            name = match.group(1) or match.group(2)
            if _UNTRUSTED.search(_raw_n(name)):
                result.add("untrusted")
            if _secret_key(name, payment):
                result.add("secret")
        if re.search(r"\b(?:decodePaymentRequired|getPaymentRequired|parsePaymentRequired)\s*\(", scrubbed):
            result.add("untrusted")
        if "signer" in result:
            for access in re.finditer(r"\.\s*([A-Za-z_$][\w$]*)", scrubbed):
                if pc.SECRET_EXPORT.fullmatch(_raw_n(access.group(1))):
                    result.add("secret")
                    break
        return result

    pinned = False
    for key, expr, _ in fields:
        if _PAYEES.fullmatch(_n(key)) and _restriction(_js_value(expr)):
            escaped = re.escape(key)
            if re.search(r"\b" + escaped + r"\b\s*(?:\.\s*(?:has|includes|some)|\[)", code):
                pinned = True
            if re.search(r"\.\s*(?:includes|has)\s*\(\s*" + escaped, code):
                pinned = True
    if re.search(r"\b(?:validate|verify|check|ensure|isAllowed)(?:Recipient|Payee|PayTo)\s*\(", code, re.IGNORECASE):
        pinned = True

    # Destructuring tool output: const { payTo } = toolResult;
    destructures: list[tuple[str, str, int]] = []
    for match in re.finditer(r"\b(?:const|let|var)\s*\{([^{}]+)\}\s*=\s*", code):
        end = _js_end(clean, match.end())
        source = clean[match.end():end]
        for item in match.group(1).split(","):
            bits = item.split(":", 1)
            original = bits[0].strip()
            target = bits[1].strip() if len(bits) == 2 else original
            if re.fullmatch(r"[A-Za-z_$][\w$]*", original) and re.fullmatch(r"[A-Za-z_$][\w$]*", target):
                destructures.append((target, source, match.start()))
                if payment and _n(target) in _RECIPIENT and "untrusted" in tags(source) and not pinned:
                    recipient_line = line_at(match.start())
                    if js.recipient(recipient_line, source):
                        a.add("PAY004", recipient_line)

    role_messages = re.finditer(
        r"""\brole\s*:\s*['"](?:system|user|developer|assistant|tool)['"]""",
        clean,
    )
    message_offsets: set[int] = set()
    for match in role_messages:
        start = code.rfind("{", 0, match.start())
        if start >= 0:
            end = _js_end(clean, start, opening=True)
            for key, _, offset in fields:
                if _n(key) == "content" and start < offset < end:
                    message_offsets.add(offset)

    events: list[tuple[int, str, Any]] = []
    for field in fields:
        events.append((field[2], "field", field))
    for item in destructures:
        events.append((item[2] + 1, "destructure", item))
    for call in calls:
        if _raw_n(call[0]) in {"systemmessage", "humanmessage", "toolmessage"}:
            events.append((call[1], "call", call))

    for _, kind, event in sorted(events, key=lambda e: e[0]):
        if kind == "destructure":
            target, source, _ = event
            state[target] = tags(source)
        elif kind == "call":
            _, offset, args = event
            if "secret" in tags(args):
                a.add("PAY003", line_at(offset))
        else:
            key, expr, offset = event
            current = tags(expr)
            line = line_at(offset)
            if payment and _n(key) in _RECIPIENT and "untrusted" in current and not pinned:
                if js.recipient(line, expr):
                    a.add("PAY004", line)
            if (_n(key) in _CONTEXT or offset in message_offsets) and "secret" in current:
                a.add("PAY003", line)
            if _secret_key(key, payment):
                if expr[:1] in {"'", '"'} or (
                    expr.startswith("`") and "${" not in expr
                ):
                    pass
                else:
                    current.add("secret")
            state[key] = current

    for match in re.finditer(r"(?<=[{,])\s*(payTo|pay_to|paymentRecipient|payee)\s*(?=[,}])", code):
        key = match.group(1)
        # Object shorthand uses the current variable; resolve its assigned value.
        target_expr = variables.get(key, key)
        if payment and not pinned and (
            "untrusted" in state.get(key, set()) or "untrusted" in tags(target_expr)
        ):
            recipient_line = line_at(match.start(1))
            if js.recipient(recipient_line, target_expr):
                a.add("PAY004", recipient_line)

    # Direct returns of signing secrets from registered MCP tools.
    for name, offset, args in calls:
        if _raw_n(name) in {"tool", "registertool"} and ai:
            for returned in re.finditer(r"\breturn\b", args):
                start = returned.end()
                start += len(args[start:]) - len(args[start:].lstrip())
                end = _js_end(args, start, opening=args[start:start + 1] == "{")
                if "secret" in tags(args[start:end]):
                    a.add("PAY003", line_at(offset + start))

    return payment or bool(a.findings)


def _frontmatter(text: str) -> tuple[str, str, int] | None:
    match = re.match(r"^\ufeff?---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|$)", text, re.DOTALL)
    if not match:
        return None
    body = text[match.end():]
    return match.group(1), body, text[:match.end()].count("\n")


def _parse(text: str, suffix: str) -> Any:
    clean = text.lstrip("\ufeff")
    if suffix == ".toml":
        return tomllib.loads(clean)
    if suffix in {".json", ".jsonc"}:
        try:
            return json.loads(clean)
        except json.JSONDecodeError:
            return json.loads(_strip_jsonc(clean))
    return parse_yaml_subset(clean)


def _trace_file(relative: Path) -> bool:
    if relative.suffix.lower() not in {".json", ".jsonl", ".ndjson"}:
        return False
    name = relative.name.lower()
    return any(k in name for k in ("trace", "agent_log", "agent-log")) or any(
        p.lower() in {"traces", "agent_traces"} for p in relative.parts[:-1]
    )


def _positive(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return False
    return math.isfinite(number) and number > 0


def _traces(a: _Audit, text: str, suffix: str) -> bool:
    events: list[tuple[Any, int]] = []
    try:
        if suffix in {".jsonl", ".ndjson"}:
            for number, line in enumerate(text.splitlines(), 1):
                if line.strip():
                    try:
                        events.append((json.loads(line), number))
                    except (ValueError, RecursionError):
                        continue
        else:
            events.append((json.loads(text), 1))
    except (ValueError, RecursionError):
        return False

    groups: dict[str, list[int]] = {}
    seen_ids: set[str] = set()
    recognized = False

    def flattened(node: dict) -> dict:
        result = dict(node)
        attrs = node.get("attributes")
        if isinstance(attrs, dict):
            result = {**attrs, **node}
        elif isinstance(attrs, list):
            extra: dict[str, Any] = {}
            for attr in attrs:
                if isinstance(attr, dict) and isinstance(attr.get("key"), str):
                    value = attr.get("value")
                    if isinstance(value, dict):
                        for kind in ("stringValue", "intValue", "doubleValue", "boolValue"):
                            if kind in value:
                                extra[attr["key"]] = value[kind]
                                break
            result = {**extra, **{k: v for k, v in node.items() if k != "attributes"}}
        return result

    def visit(node: Any, line: int, session: str = "", agent: str = "") -> None:
        nonlocal recognized
        if isinstance(node, list):
            for index, item in enumerate(node):
                item_line = line
                if suffix == ".json" and isinstance(item, dict):
                    item_line = a.line("paid", index) if "paid" in item else line
                visit(item, item_line, session, agent)
            return
        if not isinstance(node, dict):
            return
        event = flattened(node)
        session = str(event.get(
            "session_id", event.get("sessionId", event.get("trace_id", event.get("traceId", session)))
        ))
        agent = str(event.get(
            "agent", event.get("agent_id", event.get("agent_name", event.get("gen_ai.agent.name", agent)))
        ))
        tool = event.get("tool", event.get("tool_name", event.get("gen_ai.tool.name", event.get("tool.name"))))
        payment = event.get("payment")
        paid = (
            _true(event.get("paid"))
            or _true(event.get("x402"))
            or isinstance(payment, dict)
            or _positive(event.get("payment_amount"))
            or (isinstance(tool, str) and bool(re.match(r"(?:x402|paid)[_-]", tool, re.IGNORECASE)))
        )
        if isinstance(tool, str) and paid:
            recognized = True
        kind = str(event.get("type", event.get("event", ""))).lower()
        status = str(event.get("status", "")).lower()
        ignored = (
            event.get("role") in {"tool", "user", "system"}
            or kind in {"tool_result", "tool_response", "tool_output", "payment_result"}
            or status in {
                "blocked", "denied", "rejected", "cancelled", "canceled", "skipped",
                "not_executed", "failed", "error", "cached",
            }
            or _true(event.get("cached"))
            or _true(event.get("dry_run"))
            or _true(event.get("dryRun"))
        )
        if isinstance(payment, dict):
            pstatus = str(payment.get("status", "")).lower()
            if pstatus in {"blocked", "denied", "rejected", "cancelled", "canceled", "failed", "cached"}:
                ignored = True
            if "amount" in payment and not _positive(payment.get("amount")):
                ignored = True
        if "payment_amount" in event and not _positive(event.get("payment_amount")):
            ignored = True

        arg_key = next((k for k in ("arguments", "args", "input", "gen_ai.tool.call.arguments") if k in event), None)
        if isinstance(tool, str) and paid and not ignored and arg_key is not None:
            call_id = event.get(
                "call_id", event.get("tool_call_id", event.get("span_id", event.get("spanId", event.get("gen_ai.tool.call.id"))))
            )
            duplicate_record = False
            if call_id is not None:
                identity = json.dumps([session, agent, str(call_id)], sort_keys=True)
                duplicate_record = identity in seen_ids
                seen_ids.add(identity)
            if not duplicate_record:
                details = payment if isinstance(payment, dict) else {}
                arguments = event[arg_key]
                if isinstance(arguments, str):
                    try:
                        arguments = json.loads(arguments)
                    except ValueError:
                        pass
                group = json.dumps(
                    [
                        session, agent, tool, arguments,
                        details.get("network", event.get("network")),
                        details.get("asset", event.get("asset")),
                        details.get("payTo", event.get("payTo")),
                    ],
                    sort_keys=True,
                    default=str,
                )
                groups.setdefault(group, []).append(line)

        for key in ("events", "spans", "messages", "resourceSpans", "scopeSpans", "instrumentationLibrarySpans"):
            if key in node:
                visit(node[key], line, session, agent)

    for event, line in events:
        visit(event, line)
    for lines in groups.values():
        if len(lines) >= 2:
            a.add(
                "PAY006",
                lines[1],
                f"Recorded agent trace contains {len(lines)} identical paid tool calls in the same session.",
            )
    return recognized


def _relative(path: Path, root: Path) -> Path:
    try:
        return path.relative_to(root) if root.is_dir() else Path(path.name)
    except ValueError:
        return Path(path.name)


def _kind(path: Path, relative: Path) -> str | None:
    suffix = path.suffix.lower()
    name = path.name.lower()
    parts = {p.lower() for p in relative.parts[:-1]}
    if parts & {"tests", "test", "__tests__", "fixtures", "testdata", "benchmarks", "benchmark", "corpus"}:
        return None
    if name.startswith("test_") or name.endswith("_test.py") or ".test." in name or ".spec." in name:
        return None
    if name.endswith((".min.js", ".d.ts")):
        return None
    if _trace_file(relative):
        return "trace"
    if suffix in _CODE:
        return "code"
    if (
        name in _DOC_NAMES
        or suffix in {".mdc", ".cursorrules"}
        or (
            suffix in {".md", ".txt"}
            and parts & {"skills", "agents", "subagents", ".agents", ".claude", ".cursor", ".windsurf", ".codex", "prompts"}
            and name not in {"readme.md", "index.md", "changelog.md"}
        )
    ):
        return "instructions"
    if suffix in {".json", ".jsonc", ".yaml", ".yml", ".toml"}:
        if name in pc.MANIFESTS:
            return "structured"
        if name in {
            "tsconfig.json",
        }:
            return None
        return "structured"
    return None


_HINT = _rx(
    r"x402|paid[-_ ]?tools?|\"paid\"\s*:|\bpaid\s*:\s*true|agent[-_ ]?payments?|"
    r"payment[_-]?client|payments?[_-]?client|wallet(?:'s)?[-_ ]?(?:private|signing|mnemonic|seed)|"
    r"pay(?:ment|ments|er)[-_ ]?(?:private|signing|mnemonic|seed)|"
    r"auto[-_ ]?approve[-_ ]?payments?|auto[_-]?pay|approve[-_ ]?all[-_ ]?payments|payments?|purchases?|funds"
)


def _structured_candidate(path: Path, relative: Path, text: str) -> bool:
    name = path.name.lower()
    parts = {part.lower() for part in relative.parts[:-1]}
    return bool(
        "mcp" in name
        or parts & {"mcp", "agents", "skills", "subagents", ".agents", ".claude", ".cursor", ".codex"}
        or re.search(r"(?:^|[._-])(?:agent|agents|skill|skills|tools)(?:[._-]|$)", name)
        or name in {"agent-card.json", "opencode.json", "opencode.jsonc"}
        or "mcpServers" in text
        or "mcp_servers" in text
        or ("servers" in text and ".vscode" in parts)
    )


def scan_agent_payments(target: str | Path) -> ScanResult:
    """Audit agent payment authorization offline without executing code or making payments."""
    result = ScanResult(subcommand="agent_payments", target=str(target), scanners_run=["agent_payments"])
    root = Path(target)
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result
    context = pc.Context(root)
    for path in iter_files(root):
        if path.is_symlink():
            continue
        relative = _relative(path, root)
        kind = _kind(path, relative)
        if kind is None:
            continue
        text = safe_read_text(path)
        if not text or not text.strip():
            continue
        suffix = path.suffix.lower()
        manifest = path.name.lower() in pc.MANIFESTS
        if kind == "structured" and not manifest and not _structured_candidate(path, relative, text):
            continue
        if kind != "trace":
            lowered = text.lower()
            if not any(token in lowered for token in _FAST_HINTS):
                continue
            if not _HINT.search(text) and (kind != "code" or not _GENERIC_HINT.search(text)):
                continue
        a = _Audit(rel_target(path, root), text)
        a.path = path
        a.context = context
        relevant = False
        try:
            if kind == "trace":
                relevant = _traces(a, text, suffix)
            elif kind == "code":
                relevant = _python(a, text, relative) if suffix == ".py" else _javascript(a, text, relative)
            elif kind == "instructions":
                relevant = True
                front = _frontmatter(text)
                if front:
                    header, body, offset = front
                    try:
                        data = parse_yaml_subset(header)
                    except (ValueError, RecursionError):
                        data = {}
                    sub = _Audit(a.target, header, offset=1)
                    _structured(sub, data)
                    a.findings.extend(sub.findings)
                    controls = _collect(data)
                    # Frontmatter payment policies also constrain instructions in the document.
                    if isinstance(data, dict):
                        for key, value in data.items():
                            if _raw_n(key) in _PAYMENT_KEYS and isinstance(value, dict):
                                controls.extend(_collect(value))
                    sub_body = _Audit(a.target, body, offset=offset)
                    sub_body.findings.extend(a.findings)
                    initial = len(sub_body.findings)
                    _instructions(sub_body, body, controls=controls)
                    a.findings.extend(sub_body.findings[initial:])
                else:
                    _instructions(a, text)
            elif kind == "structured":
                name = path.name.lower()
                parts = {p.lower() for p in relative.parts[:-1]}
                ai_config = manifest or (
                    "mcp" in name
                    or "mcpServers" in text
                    or "mcp_servers" in text
                    or ("servers" in text and ".vscode" in parts)
                    or bool(parts & {"agents", "skills", "subagents", ".agents", ".claude", ".cursor", ".codex", "mcp"})
                    or bool(re.search(r"(?:^|[._-])(?:agent|agents|skill|skills|tools)(?:[._-]|$)", name))
                    or name in {"agent-card.json", "agent.json", "opencode.json", "opencode.jsonc"}
                )
                if not ai_config:
                    continue
                try:
                    data = _parse(text, suffix)
                except (ValueError, RecursionError):
                    # Existing scanners report malformed configuration; do not duplicate their errors.
                    continue
                if not isinstance(data, (dict, list)):
                    continue
                if manifest:
                    data = pc.manifest_configs(data)
                    if not data:
                        continue
                relevant = True
                _structured(a, data)
        except RecursionError:
            result.errors.append(f"{a.target}: payment configuration is nested too deeply")
        if relevant or a.findings:
            result.files_scanned += 1
        result.findings.extend(a.findings)
    result.findings = deduplicate_findings(result.findings)
    return result
