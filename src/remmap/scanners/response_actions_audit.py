"""Opt-in offline audit of agent runtime response controls (GRD011-GRD013)."""

from __future__ import annotations

import fnmatch
import json
import math
import os
import re
import stat
from pathlib import Path
from typing import Any

from remmap.middleware.response_actions import normalize_response_actions
from remmap.models import Finding, ScanResult
from remmap.rules import make_finding
from remmap.scanners._mcp_auth_audit.parsers import _strip_jsonc, parse_yaml_subset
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


def _set(words: str) -> set[str]:
    return {_n(w) for w in words.split()}


_KILL = _set(
    "kill_switch kill_switch_file kill_switch_env kill_switch_enabled emergency_stop "
    "emergency_stop_file emergency_stop_env emergency_halt halt_file halt_env agent_kill_switch"
)
_BREAKER = _set(
    "circuit_breaker circuit_breaker_enabled failure_threshold max_failures "
    "max_consecutive_errors max_consecutive_failures max_tool_errors max_tool_calls "
    "max_calls max_calls_per_minute max_tool_calls_per_minute tool_call_limit "
    "rate_limit max_iterations max_turns max_steps tool_rate_limit"
)
_APPROVAL = _set(
    "require_approval requires_approval approval_required require_human_approval "
    "human_approval human_approval_required require_confirmation requires_confirmation "
    "confirmation_required approval_tools require_approval_tools approval_required_tools "
    "require_approval_for interrupt_on ask_tools"
)
_DENY = _set(
    "deny_tools denied_tools disabled_tools disallowed_tools deny exclude_tools"
)
_CONTAINERS = _set(
    "response_actions safety security guardrails controls safeguards runtime policy "
    "defaults permissions permission settings"
)
_TOOL_KEYS = (
    "tools",
    "allowtools",
    "allowedtools",
    "enabledtools",
    "autotools",
    "autoapprove",
    "alwaysallow",
)
_SERVERS = _set("mcp_servers context_servers mcp")
_AGENT_FILE = re.compile(
    r"^(?:\.?agents?(?:[-_.](?:config|settings|policy|definition))?|"
    r"agent[-_]?guard|guard[-_]?policy|remmap[-_]?policy|\.?remmap)$",
    re.IGNORECASE,
)
_DESTRUCTIVE = {
    "delete",
    "remove",
    "drop",
    "destroy",
    "purge",
    "wipe",
    "truncate",
    "erase",
    "uninstall",
    "terminate",
    "revoke",
    "overwrite",
    "format",
}
_EXECUTION = {
    "bash",
    "shell",
    "sh",
    "zsh",
    "powershell",
    "pwsh",
    "terminal",
    "exec",
    "execute",
    "runcommand",
}
_PAYMENT = {"pay", "payment", "payments", "transfer", "purchase", "refund"}
_READONLY_FIRST = {
    "list",
    "get",
    "read",
    "search",
    "describe",
    "show",
    "view",
    "fetch",
    "inspect",
    "find",
    "query",
    "check",
    "count",
    "lookup",
}


def _obj(data: dict[str, Any]) -> dict[str, Any]:
    return {_n(k): v for k, v in data.items()}


def _disabled(data: dict[str, Any]) -> bool:
    d = _obj(data)
    return (
        d.get("disabled") is True
        or d.get("enabled") is False
        or d.get("active") is False
    )


def _positive(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, (int, float)):
        try:
            return math.isfinite(value) and value > 0
        except OverflowError:
            return False
    return False


def _effective(value: Any, kind: str) -> bool:
    if value is True:
        return True
    if value is None or value is False:
        return False
    if kind == "breaker" and _positive(value):
        return True
    if isinstance(value, str):
        return value.strip().lower() not in {
            "",
            "0",
            "false",
            "off",
            "no",
            "none",
            "null",
            "disabled",
            "disable",
            "unlimited",
            "never",
            "auto",
            "automatic",
        }
    if isinstance(value, dict):
        d = _obj(value)
        if not d or _disabled(value):
            return False
        if str(d.get("mode", "")).lower() in {"audit", "observe", "disabled", "off"}:
            return False
        if kind == "kill":
            return (
                any(
                    _effective(d[k], "kill")
                    for k in (
                        "file",
                        "env",
                        "path",
                        "signal",
                        "endpoint",
                        "url",
                        "environmentvariable",
                    )
                    if k in d
                )
                or d.get("enabled") is True
            )
        limits = {
            "failurethreshold",
            "maxcalls",
            "threshold",
            "limit",
            "maxfailures",
            "maxconsecutiveerrors",
            "maxconsecutivefailures",
            "calls",
            "requests",
            "maxrequests",
            "maxtimes",
            "count",
            "rate",
            "perminute",
        }
        if any(k in d for k in limits):
            return any(_positive(d[k]) for k in limits if k in d)
        return d.get("enabled") is True
    return False


def _tokens(name: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return [t for t in re.split(r"[^a-z0-9]+", spaced.lower()) if t]


def _destructive(name: str, tool: dict[str, Any]) -> bool:
    d = _obj(tool)
    annotations = d.get("annotations")
    a = _obj(annotations) if isinstance(annotations, dict) else {}
    hint = a.get("destructivehint", d.get("destructivehint"))
    if hint is True:
        return True
    if a.get("readonlyhint", d.get("readonlyhint")) is True:
        return False
    if name.strip() in {"*", "**", "*:*"} or (name.strip().endswith(":*")):
        return True
    # MCP tool names and server-qualified names use separators before the action.
    base = name.strip()
    if base.startswith("mcp__"):
        base = base.split("__")[-1]
    elif ":" in base:
        base = base.rsplit(":", 1)[-1]
    elif "." in base:
        base = base.rsplit(".", 1)[-1]
    tokens = _tokens(base)
    if not tokens or tokens[0] in _READONLY_FIRST:
        return False
    if hint is False:
        # An explicit non-destructive annotation does not make unrestricted shell access safe.
        return bool(set(tokens) & _EXECUTION)
    if set(tokens) & (_DESTRUCTIVE | _EXECUTION | _PAYMENT):
        return True
    joined = "_".join(tokens)
    return joined in {
        "run_command",
        "run_commands",
        "run_script",
        "command_runner",
    } or (
        tokens[0] == "run"
        and any(t in {"command", "commands", "script", "code"} for t in tokens[1:])
    )


def _patterns(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [v for v in value if isinstance(v, str)]
    return []


def _matches(name: str, patterns: list[str], server: str | None = None) -> bool:
    candidates = [name.strip().lower()]
    if server:
        candidates.append(f"{server}:{name}".strip().lower())
    return any(
        fnmatch.fnmatchcase(c, p.strip().lower())
        for p in patterns
        if p.strip()
        for c in candidates
    )


def _tools(d: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    out: list[tuple[str, dict[str, Any]]] = []

    def add(value: Any) -> None:
        if isinstance(value, str):
            out.append((value, {}))
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, str):
                    out.append((item, {}))
                elif isinstance(item, dict) and not _disabled(item):
                    item_d = _obj(item)
                    function = item_d.get("function")
                    if isinstance(function, dict):
                        fd = _obj(function)
                        name = fd.get("name")
                        if isinstance(name, str):
                            out.append((name, {**item_d, **fd}))
                        continue
                    name = item_d.get("name", item_d.get("id"))
                    if isinstance(name, str):
                        out.append((name, item_d))
        elif isinstance(value, dict):
            for name, item in value.items():
                if item is False or item is None:
                    continue
                if isinstance(item, str) and item.lower() in {
                    "deny",
                    "denied",
                    "disabled",
                    "off",
                    "block",
                }:
                    continue
                if isinstance(item, dict) and _disabled(item):
                    continue
                out.append((str(name), _obj(item) if isinstance(item, dict) else {}))
                if isinstance(item, str) and item.lower() == "ask":
                    out[-1][1]["requireapproval"] = True

    for key in _TOOL_KEYS:
        if key in d:
            add(d[key])
    permissions = d.get("permissions")
    if isinstance(permissions, dict):
        add(_obj(permissions).get("allow"))
    permission = d.get("permission")
    if isinstance(permission, dict):
        add(permission)
    elif isinstance(permission, str) and permission.lower() == "allow":
        add("*")
    unique: dict[str, dict[str, Any]] = {}
    for name, tool in out:
        if name.strip():
            unique[name] = {**unique.get(name, {}), **tool}
    return list(unique.items())


def _controls(obj: dict[str, Any], inherited: dict[str, Any]) -> dict[str, Any]:
    result = {
        "kill": inherited.get("kill", False),
        "breaker": inherited.get("breaker", False),
        "approval_all": inherited.get("approval_all", False),
        "approvals": list(inherited.get("approvals", [])),
        "denied": list(inherited.get("denied", [])),
    }

    def apply(data: dict[str, Any], depth: int = 0) -> None:
        if depth > 8:
            return
        d = _obj(data)
        kill_values: list[bool] = []
        breaker_values: list[bool] = []
        for key, value in d.items():
            if key in _KILL:
                kind_ok = _effective(value, "kill")
                if key.endswith(("file", "env")) and value is True:
                    kind_ok = False
                kill_values.append(kind_ok)
            elif key in _BREAKER:
                breaker_values.append(_effective(value, "breaker"))
            elif key in _APPROVAL or key == "ask":
                if value is True or (
                    isinstance(value, str)
                    and value.lower()
                    in {
                        "always",
                        "required",
                        "require",
                        "true",
                        "ask",
                    }
                ):
                    result["approval_all"] = True
                elif isinstance(value, (list, str)):
                    patterns = _patterns(value)
                    result["approvals"].extend(
                        p
                        for p in patterns
                        if p.strip().lower()
                        not in {"", "false", "none", "never", "off", "disabled"}
                    )
                elif isinstance(value, dict):
                    if _disabled(value):
                        result["approval_all"] = False
                        result["approvals"] = []
                    else:
                        vd = _obj(value)
                        if "tools" in vd:
                            result["approvals"].extend(_patterns(vd["tools"]))
                        else:
                            for name, setting in value.items():
                                if isinstance(setting, dict):
                                    actions = _obj(setting).get(
                                        "alloweddecisions",
                                        _obj(setting).get("allowed_decisions"),
                                    )
                                    if not _disabled(setting) and actions != []:
                                        result["approvals"].append(str(name))
                                elif setting is True:
                                    result["approvals"].append(str(name))
                elif value is False or value is None:
                    result["approval_all"] = False
                    result["approvals"] = []
            elif key in _DENY:
                result["denied"].extend(_patterns(value))
        if kill_values:
            result["kill"] = any(kill_values)
        if breaker_values:
            result["breaker"] = any(breaker_values)

        mode = str(d.get("mode", "")).lower()
        if mode in {"audit", "observe", "disabled", "off"}:
            # RemMap response actions enforce independently; generic controls in audit mode do not.
            result["denied"] = list(inherited.get("denied", []))

        for key in _CONTAINERS:
            if key not in d:
                continue
            child = d[key]
            if isinstance(child, dict):
                if _disabled(child):
                    declared = set(_obj(child))
                    if key == "responseactions":
                        result.update(
                            kill=False, breaker=False, approval_all=False, approvals=[]
                        )
                    else:
                        if declared & _KILL:
                            result["kill"] = False
                        if declared & _BREAKER:
                            result["breaker"] = False
                        if declared & _APPROVAL:
                            result["approval_all"] = False
                            result["approvals"] = []
                    continue
                nested = dict(child)
                nd = _obj(nested)
                if key == "permissions" or key == "permission":
                    for k in ("deny", "ask"):
                        if k in nd:
                            if k == "deny":
                                result["denied"].extend(_patterns(nd[k]))
                            else:
                                result["approvals"].extend(_patterns(nd[k]))
                    continue
                if key == "responseactions":
                    # Native configuration must be valid to count as an active control.
                    try:
                        native = normalize_response_actions(child)
                    except (ValueError, TypeError):
                        result.update(
                            kill=False, breaker=False, approval_all=False, approvals=[]
                        )
                        continue
                    if native is not None:
                        apply(child, depth + 1)
                    else:
                        result.update(
                            kill=False, breaker=False, approval_all=False, approvals=[]
                        )
                    continue
                if str(nd.get("mode", "")).lower() in {"disabled", "off"}:
                    result.update(
                        kill=False, breaker=False, approval_all=False, approvals=[]
                    )
                    continue
                apply(child, depth + 1)
            elif (child is False or child is None) and key == "responseactions":
                result.update(
                    kill=False, breaker=False, approval_all=False, approvals=[]
                )

    apply(obj)
    return result


def _read(path: Path) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("not a regular file")
        if info.st_size > MAX_TEXT_BYTES:
            raise ValueError("file exceeds size limit")
        raw = handle.read(MAX_TEXT_BYTES + 1)
    if len(raw) > MAX_TEXT_BYTES:
        raise ValueError("file exceeds size limit")
    return raw.decode("utf-8-sig")


def _parse(path: Path, text: str) -> Any:
    suffix = path.suffix.lower()
    if suffix == ".toml":
        return tomllib.loads(text)
    if suffix in {".yaml", ".yml"}:
        if text.lstrip().startswith(("{", "[")):
            return json.loads(text)
        return parse_yaml_subset(text)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return json.loads(_strip_jsonc(text))


def _known(path: Path, relative: Path) -> bool:
    name = path.name.lower()
    parts = [p.lower() for p in relative.parts[:-1]]
    if _AGENT_FILE.fullmatch(path.stem) or name in {
        ".mcp.json",
        "mcp.json",
        "mcp_config.json",
        "claude_desktop_config.json",
        "opencode.json",
        "opencode.jsonc",
        ".opencode.json",
    }:
        return True
    if name in {
        "settings.json",
        "settings.local.json",
        "config.toml",
        "cli.json",
        "cli-config.json",
    }:
        return bool(
            set(parts[-1:])
            & {".claude", ".codex", ".gemini", ".cursor", ".vscode", ".opencode"}
        )
    return bool(parts and parts[-1] in {".agents", "agents"})


def _client_settings(path: Path, relative: Path) -> bool:
    name = path.name.lower()
    parts = {p.lower() for p in relative.parts[:-1]}
    if name in {"opencode.json", "opencode.jsonc", ".opencode.json"}:
        return True
    if parts & {".zed", ".kiro", ".opencode"} and name not in {
        "mcp.json",
        ".mcp.json",
        "mcp_config.json",
    }:
        return True
    if name in {
        "settings.json",
        "settings.local.json",
        "config.toml",
        "cli.json",
        "cli-config.json",
    }:
        return bool(parts & {".claude", ".codex", ".gemini", ".cursor", ".vscode"})
    return False


class _Audit:
    def __init__(self, path: Path, root: Path, target: str, text: str) -> None:
        self.path = path
        self.root = root
        self.target = target
        self.text = text
        self.lines = text.splitlines()
        self.findings: list[Finding] = []
        self.relevant = False
        self.seen: set[int] = set()

    def line(self, obj: dict[str, Any], fallback: int = 1) -> int:
        for key in (
            "tools",
            "allow_tools",
            "allowed_tools",
            "allowedTools",
            "autoApprove",
            "alwaysAllow",
            "permissions",
            "permission",
            "enabled_tools",
        ):
            if key in obj:
                for i, line in enumerate(self.lines, 1):
                    if i >= fallback and re.search(
                        r"(?:^|[\s,{])[\"']?" + re.escape(key) + r"[\"']?\s*[:=]", line
                    ):
                        return i
        return fallback

    def add(self, rule: str, message: str, line: int) -> None:
        self.findings.append(make_finding(rule, self.target, message, line=line))

    def proxy_controls(
        self, obj: dict[str, Any], controls: dict[str, Any]
    ) -> dict[str, Any]:
        d = _obj(obj)
        command = d.get("command")
        args = d.get("args")
        if isinstance(command, list) and all(isinstance(x, str) for x in command):
            words = list(command)
            if isinstance(args, list) and all(isinstance(x, str) for x in args):
                words.extend(args)
        elif (
            isinstance(command, str)
            and isinstance(args, list)
            and all(isinstance(x, str) for x in args)
        ):
            words = [command, *args]
        else:
            return controls
        if not words:
            return controls
        executable = re.split(r"[/\\]", words[0])[-1].lower()
        if executable in {"remmap", "remmap.exe"}:
            start = 1
        elif (
            executable.startswith("python")
            and len(words) >= 3
            and words[1:3] == ["-m", "remmap"]
        ):
            start = 3
        else:
            return controls
        if words[start : start + 2] != ["middleware", "proxy"]:
            return controls
        options: dict[str, str] = {}
        i = start + 2
        while i < len(words):
            word = words[i]
            if word == "--":
                break
            if word.startswith("--"):
                if "=" in word:
                    key, value = word.split("=", 1)
                    options[key] = value
                elif i + 1 < len(words):
                    options[word] = words[i + 1]
                    i += 1
            i += 1
        policy_name = options.get("--policy")
        if not policy_name:
            return controls
        boundary = (
            self.root.resolve() if self.root.is_dir() else self.path.parent.resolve()
        )
        candidate = Path(policy_name)
        if not candidate.is_absolute():
            candidate = self.path.parent / candidate
        try:
            resolved = candidate.resolve()
            resolved.relative_to(boundary)
            if candidate.is_symlink():
                return controls
            data = _parse(resolved, _read(resolved))
            if not isinstance(data, dict):
                return controls
            if "agents" in data:
                agents = data["agents"]
                data = (
                    agents.get(options.get("--agent", ""))
                    if isinstance(agents, dict)
                    else None
                )
            if isinstance(data, dict) and isinstance(data.get("runtime"), dict):
                data = data["runtime"]
            if not isinstance(data, dict):
                return controls
            mode = options.get("--mode", data.get("mode", "enforce"))
            if mode != "enforce":
                data = {**data, "mode": "audit", "deny_tools": []}
                native = dict(controls)
                response = data.get("response_actions")
                if response is not None:
                    return _controls({"response_actions": response}, native)
                return native
            return _controls(data, controls)
        except (OSError, ValueError, TypeError, RecursionError):
            return controls

    def check(
        self,
        obj: dict[str, Any],
        inherited: dict[str, Any],
        label: str,
        *,
        server: str | None = None,
        line: int = 1,
    ) -> None:
        if _disabled(obj):
            return
        d = _obj(obj)
        controls = self.proxy_controls(obj, _controls(obj, inherited))
        tools = _tools(d)
        if tools:
            self.relevant = True
        dangerous: list[tuple[str, dict[str, Any]]] = []
        for name, tool in tools:
            if not _destructive(name, tool):
                continue
            if any(p.strip() in {"*", "**"} for p in controls["denied"]):
                continue
            if _matches(name, controls["denied"], server):
                continue
            dangerous.append((name, tool))
        if not dangerous:
            return
        position = self.line(obj, line)
        if not controls["kill"]:
            self.add(
                "GRD011",
                f"{label} grants destructive or command-execution tools without an enabled kill switch.",
                position,
            )
        if not controls["breaker"]:
            self.add(
                "GRD012",
                f"{label} grants destructive or command-execution tools without an enabled circuit breaker or execution limit.",
                position,
            )
        missing = []
        for name, tool in dangerous:
            approved = controls["approval_all"] or _matches(
                name, controls["approvals"], server
            )
            local = False
            explicit_false = False
            for key in _APPROVAL:
                if key in tool:
                    value = tool[key]
                    if value is True or (
                        isinstance(value, str)
                        and value.lower()
                        in {
                            "always",
                            "required",
                            "require",
                            "true",
                            "ask",
                        }
                    ):
                        local = True
                    elif value is False:
                        explicit_false = True
            # Automatic approval overrides a generic approval default, but not a native
            # RemMap approval list, which is enforced before every matching call.
            native = d.get("responseactions")
            native_ok = False
            try:
                native_cfg = (
                    normalize_response_actions(native) if native is not None else None
                )
                native_ok = bool(
                    native_cfg
                    and _matches(name, native_cfg.get("approval_tools", []), server)
                )
            except (ValueError, TypeError):
                native_ok = False
            inherited_native = _matches(
                name, inherited.get("native_approvals", []), server
            )
            auto = False
            if not (native_ok or inherited_native):
                for key in ("autoapprove", "alwaysallow"):
                    if _matches(name, _patterns(d.get(key)), server):
                        auto = True
            if explicit_false:
                approved = native_ok or inherited_native
            elif auto and not local:
                approved = False
            elif local:
                approved = True
            if not approved:
                missing.append(name)
        if missing:
            # Avoid copying arbitrary configuration values into reports.
            count = len(missing)
            noun = "tool" if count == 1 else "tools"
            self.add(
                "GRD013",
                f"{label} has {count} destructive or command-execution {noun} without a required approval gate.",
                position,
            )

    def inherited(self, obj: dict[str, Any], parent: dict[str, Any]) -> dict[str, Any]:
        result = self.proxy_controls(obj, _controls(obj, parent))
        native = list(parent.get("native_approvals", []))
        d = _obj(obj)
        if "responseactions" in d:
            native = []
            try:
                cfg = normalize_response_actions(d["responseactions"])
                if cfg:
                    native = list(cfg.get("approval_tools", []))
            except (ValueError, TypeError):
                pass
        result["native_approvals"] = native
        return result

    def collection(
        self, value: Any, inherited: dict[str, Any], kind: str, line: int
    ) -> None:
        if isinstance(value, list):
            items = [
                (str(i + 1), item, (f"{kind} {i + 1}", line))
                for i, item in enumerate(value)
            ]
        elif isinstance(value, dict):
            items = []
            for i, (name, item) in enumerate(value.items(), 1):
                position = line
                pattern = re.compile(
                    r"(?:^|[\s,{])[\"']?" + re.escape(str(name)) + r"[\"']?\s*[:=]"
                )
                for number, text in enumerate(self.lines, 1):
                    if number >= line and pattern.search(text):
                        position = number
                        break
                items.append((str(name), item, (f"{kind} {i}", position)))
        else:
            return
        for name, item, (label, item_line) in items:
            if not isinstance(item, dict) or _disabled(item):
                continue
            self.check(
                item,
                inherited,
                label,
                server=name if kind == "MCP server" else None,
                line=item_line,
            )
            child = self.inherited(item, inherited)
            self.seen.add(id(item))
            self.visit_children(item, child, line)

    def visit_children(
        self, obj: dict[str, Any], inherited: dict[str, Any], line: int
    ) -> None:
        d = _obj(obj)
        for key in ("agents", "subagents", "profiles"):
            if key in d:
                self.collection(d[key], inherited, "Agent", line)
        if isinstance(d.get("agent"), dict):
            agent = d["agent"]
            tool_permissions = _obj(agent).get("toolpermissions")
            if isinstance(tool_permissions, dict):
                self.permission_settings(agent, tool_permissions, inherited, line)
                agent = {}
            # OpenCode stores a mapping of named agents under "agent".
            if _tools(_obj(agent)) or any(
                k in _obj(agent)
                for k in ("model", "instructions", "prompt", "systemprompt")
            ):
                self.check(agent, inherited, "Agent", line=line)
                self.visit_children(agent, self.inherited(agent, inherited), line)
            else:
                self.collection(agent, inherited, "Agent", line)
        for key in _SERVERS:
            if key in d and isinstance(d[key], (dict, list)):
                value = d[key]
                if (
                    key == "mcp"
                    and isinstance(value, dict)
                    and isinstance(_obj(value).get("servers"), dict)
                ):
                    value = _obj(value)["servers"]
                self.collection(value, inherited, "MCP server", line)
        if self.path.name.lower() == "mcp.json" and isinstance(d.get("servers"), dict):
            self.collection(d["servers"], inherited, "MCP server", line)

    def permission_settings(
        self,
        agent: dict[str, Any],
        permissions: dict[str, Any],
        inherited: dict[str, Any],
        line: int,
    ) -> None:
        p = _obj(permissions)
        tools = p.get("tools")
        if not isinstance(tools, dict):
            return
        declared = []
        for name, setting in tools.items():
            if not isinstance(setting, dict):
                continue
            mode = setting.get("default", p.get("default"))
            declared.append(
                {
                    "name": str(name),
                    "require_approval": mode == "confirm",
                }
            )
        if declared:
            self.check({**agent, "tools": declared}, inherited, "Agent", line=line)

    def run(self, data: Any, known: bool) -> None:
        if isinstance(data, list):
            # A list of tool definitions is meaningful only in a recognized agent file.
            if (
                known
                and data
                and all(
                    isinstance(item, dict) and isinstance(item.get("name"), str)
                    for item in data
                )
            ):
                self.check({"tools": data}, {}, "Agent")
            return
        if not isinstance(data, dict) or _disabled(data):
            return
        d = _obj(data)
        kind = str(d.get("kind", d.get("type", ""))).lower()
        agent_marker = (
            known
            or kind in {"agent", "ai-agent", "ai_agent", "mcp-server"}
            or ("responseactions" in d)
            or (
                any(k in d for k in ("systemprompt", "agentinstructions", "agentname"))
                and bool(_tools(d))
            )
            or (
                str(d.get("mode", "")).lower() in {"audit", "enforce"}
                and any(k in d for k in ("allowtools", "denytools"))
            )
        )
        standalone_tools = kind in {"tool", "mcp-tool"} and isinstance(
            d.get("name"), str
        )
        if standalone_tools:
            self.check({"name": d["name"], "tools": [data]}, {}, "Agent tool")
        elif agent_marker:
            self.check(data, {}, "Agent")
        controls = self.inherited(data, {})
        self.visit_children(data, controls, 1)
        runtime = d.get("runtime")
        if isinstance(runtime, dict) and set(d) == {"runtime"}:
            self.check(runtime, {}, "Agent policy")
        defaults = d.get("defaults")
        if isinstance(defaults, dict) and _tools(_obj(defaults)):
            combined = dict(defaults)
            self.check(
                combined,
                _controls({k: v for k, v in data.items() if _n(k) != "defaults"}, {}),
                "Default agent",
            )


def scan_response_actions(target: str | Path) -> ScanResult:
    """Audit declared agent and MCP configurations without executing or changing them."""
    result = ScanResult(
        subcommand="response_actions",
        target=str(target),
        scanners_run=["response_actions"],
    )
    root = Path(target)
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result
    for path in iter_files(root):
        if path.is_symlink() or path.suffix.lower() not in {
            ".json",
            ".jsonc",
            ".yaml",
            ".yml",
            ".toml",
        }:
            continue
        try:
            relative = path.relative_to(root) if root.is_dir() else Path(path.name)
        except ValueError:
            relative = Path(path.name)
        known = _known(path, relative)
        direct = root.is_file()
        if not direct and any(
            p.lower()
            in {
                "tests",
                "test",
                "__tests__",
                "docs",
                "documentation",
                "benchmarks",
                "templates",
                "template",
            }
            for p in relative.parts[:-1]
        ):
            continue
        if not direct and _client_settings(path, relative):
            continue
        if path.name.lower() in {
            "package.json",
            "package-lock.json",
            "tsconfig.json",
            "composer.json",
            "pnpm-lock.yaml",
            "uv.lock",
        }:
            continue
        audit = _Audit(path, root, rel_target(path, root), "")
        try:
            text = _read(path)
        except (OSError, ValueError, UnicodeError):
            if known or direct:
                result.errors.append(
                    f"{audit.target}: unable to read configuration as UTF-8 or file exceeds size limit"
                )
            continue
        if not text.strip():
            continue
        if not (known or direct) and not re.search(
            r"(?i)agent|mcp|contextservers|response[_-]?actions|allow[_-]?tools", text
        ):
            continue
        audit = _Audit(path, root, audit.target, text)
        try:
            data = _parse(path, text)
            audit.run(data, known or direct)
        except (ValueError, TypeError, RecursionError):
            # Files discovered only because they reside in a generic agents/
            # directory may be application data. Canonical agent and MCP files,
            # and files explicitly selected by the user, still report errors.
            generic = (
                not direct
                and not _AGENT_FILE.fullmatch(path.stem)
                and path.name.lower() not in {
                    ".mcp.json", "mcp.json", "mcp_config.json",
                    "claude_desktop_config.json", "opencode.json",
                    "opencode.jsonc", ".opencode.json",
                }
            )
            if (known or direct) and not generic:
                result.errors.append(
                    f"{audit.target}: invalid or excessively nested agent configuration"
                )
        if audit.relevant:
            result.files_scanned += 1
        result.findings.extend(audit.findings)
    result.findings = sorted(
        deduplicate_findings(result.findings),
        key=lambda f: (f.target, f.line, f.rule_id),
    )
    return result
