"""Offline audit of per-client coding-agent settings (AGP001-AGP005)."""

from __future__ import annotations

import json
import re
import shlex
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from remmap.models import Finding, ScanResult, Severity
from remmap.rules import make_finding
from remmap.scanners._mcp_auth_audit.parsers import _strip_jsonc
from remmap.scanners.common import (
    deduplicate_findings,
    iter_files,
    rel_target,
    safe_read_text,
)

try:
    import tomllib
except ImportError:  # Python 3.10
    from remmap import _vendor_tomli as tomllib  # type: ignore[no-redef]

_FILES = {
    (".claude", "settings.json"): "Claude Code",
    (".claude", "settings.local.json"): "Claude Code",
    (".cursor", "cli.json"): "Cursor",
    (".cursor", "cli-config.json"): "Cursor",
    (".cursor", "hooks.json"): "Cursor",
    (".codex", "config.toml"): "Codex",
    (".codex", "hooks.json"): "Codex",
    (".gemini", "settings.json"): "Gemini CLI",
    (".vscode", "settings.json"): "VS Code",
}


def settings_client(path: Path) -> str | None:
    """Return the coding-agent client for a recognized settings path."""
    name = path.name.lower()
    parent = path.parent.name.lower()
    if (parent, name) in _FILES:
        return _FILES[(parent, name)]
    if name in {"opencode.json", "opencode.jsonc", ".opencode.json"}:
        return "OpenCode"
    if parent == "hooks" and path.parent.parent.name.lower() == ".github" and name.endswith(".json"):
        return "GitHub Copilot"
    return None


def _d(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _l(value: Any) -> list:
    return value if isinstance(value, list) else []


def _s(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


_INTERPRETERS = {
    "sh", "bash", "zsh", "dash", "fish", "ksh", "pwsh", "powershell", "cmd",
    "python", "python3", "node", "ruby", "perl", "sudo", "env", "eval",
}
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish"}


def _broad_shell(entry: str, tools: set[str]) -> bool:
    entry = entry.strip()
    if entry in {"*", "**"}:
        return True
    match = re.fullmatch(r"([\w-]+)(?:\((.*)\))?", entry, re.DOTALL)
    if not match:
        return False
    tool, arg = match.group(1), match.group(2)
    if tool.lower() not in {t.lower() for t in tools}:
        return False
    if arg is None:
        return True
    arg = arg.strip()
    if arg in {"", "*", "**", ":*", ".*"}:
        return True
    m = re.fullmatch(r"(?:/[^\s]*/)?([\w.-]+?)(\.exe)?(?::\*|\s+\*)", arg)
    return bool(m and m.group(1).lower() in _INTERPRETERS)


def _name(token: str) -> str:
    return re.split(r"[\\/]", token.strip("\"'"))[-1].lower().removesuffix(".exe")


def _tokens(segment: str) -> list[str]:
    try:
        return shlex.split(segment, posix=True)
    except ValueError:
        return segment.split()


def _split(command: str) -> list[tuple[str, str]]:
    parts: list[tuple[str, str]] = []
    buf: list[str] = []
    quote = ""
    op = ""
    i = 0
    while i < len(command):
        c = command[i]
        if c == "\\" and quote != "'" and i + 1 < len(command):
            buf.extend(command[i:i + 2])
            i += 2
            continue
        if quote:
            if c == quote:
                quote = ""
            buf.append(c)
        elif c in {"'", '"'}:
            quote = c
            buf.append(c)
        elif c in "|; &\n".replace(" ", ""):
            if c == "&" and (
                (i > 0 and command[i - 1] in "<>") or command[i + 1:i + 2] == ">"
            ):
                buf.append(c)
            else:
                parts.append((op, "".join(buf).strip()))
                buf = []
                if command[i:i + 2] in {"&&", "||"}:
                    op = command[i:i + 2]
                    i += 1
                else:
                    op = c
        else:
            buf.append(c)
        i += 1
    parts.append((op, "".join(buf).strip()))
    return [(o, p) for o, p in parts if p]


def _unwrap(tokens: list[str]) -> list[str]:
    tokens = list(tokens)
    while tokens:
        t = tokens[0]
        if t == "(":
            tokens.pop(0)
            continue
        t = t.lstrip("(")
        tokens[0] = t
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", t) or t in {"sudo", "env", "exec", "command", "then", "do"}:
            tokens.pop(0)
            continue
        break
    return tokens


def _interpreter(name: str) -> bool:
    return name in _SHELLS or name in {
        "python", "python2", "python3", "node", "ruby", "perl", "php",
        "pwsh", "powershell", "iex", "invoke-expression", "source", ".",
    } or bool(re.fullmatch(r"python3\.\d+", name))


def _norm(path: str) -> str:
    return path.removeprefix("./")


def executes_remote_code(command: str, depth: int = 0) -> bool:
    """Detect execution of downloaded content; ordinary HTTP notifications are allowed."""
    if depth > 3 or not command:
        return False
    command = command.replace("\\\r\n", " ").replace("\\\n", " ")
    downloader = r"(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|downloadfile)\b"
    runner = r"(?:iex|invoke-expression)\b"
    if re.search(rf"\b{runner}\b[^\n;]*\b{downloader}", command, re.IGNORECASE):
        return True
    if re.search(rf"\b{downloader}[^\n;|]*\|\s*{runner}\b", command, re.IGNORECASE):
        return True
    if re.search(
        r"(?:^|[\s;&|(])(?:/[^\s/]+/)*(?:sh|bash|zsh|dash|ksh|fish|python3?|node|eval|source)\s+"
        r"(?:(?:-c|-e)\s+)?[\"']?(?:<\(|\$\(|\x60)\s*(?:/[^\s/]+/)?(?:curl|wget)\b",
        command,
    ):
        return True

    downloaded: set[str] = set()
    previous_download = False
    verified = False
    for op, segment in _split(command):
        if op not in {"&&", "|"}:
            verified = False
        tokens = _unwrap(_tokens(segment))
        if not tokens:
            previous_download = False
            continue
        name = _name(tokens[0])
        args = tokens[1:]

        if op == "|" and previous_download and _interpreter(name):
            direct_stream = not args or args[0] in {"-", "-s", "/dev/stdin"} or (
                args[0].startswith("-") and args[0] not in {"-c", "-e", "-m"}
            )
            if direct_stream:
                return True

        current_download = name in {"curl", "wget"}
        if current_download:
            output: str | None = None
            url = ""
            idx = 0
            while idx < len(args):
                a = args[idx]
                next_arg = args[idx + 1] if idx + 1 < len(args) else ""
                if a in {"-o", "--output", "--output-document"} or (name == "wget" and a == "-O"):
                    output = next_arg
                    idx += 1
                elif a.startswith(("--output=", "--output-document=")):
                    output = a.split("=", 1)[1]
                elif (name == "curl" and a.startswith("-o")) or (name == "wget" and a.startswith("-O")):
                    output = a[2:]
                elif name == "curl" and a in {"-O", "--remote-name"}:
                    output = ""
                elif a in {">", "1>", ">>", "1>>"}:
                    output = next_arg
                    idx += 1
                elif re.match(r"^1?>>?[^&>]", a):
                    output = a.lstrip("1>")
                if re.match(r"https?://", a, re.IGNORECASE):
                    url = a
                idx += 1
            if (output == "" or (name == "wget" and output is None)) and url:
                output = urlparse(url).path.rsplit("/", 1)[-1]
            if output and output != "-":
                downloaded.add(_norm(output))

        elif name in {"npx", "bunx", "pnpx", "uvx"} or (name == "pipx" and args[:1] == ["run"]):
            rest = args[1:] if name == "pipx" else args
            package = next((a for a in rest if a not in {"-y", "--yes"}), "")
            if re.match(r"(?:https?://|git\+(?:https?|ssh)://|github:)", package, re.IGNORECASE):
                return True

        if name in _SHELLS or name in {"pwsh", "powershell", "cmd"}:
            for idx, a in enumerate(args[:-1]):
                low = a.lower()
                shell_c = name in _SHELLS and re.fullmatch(r"-[a-z]*c[a-z]*", low)
                win_c = (name in {"pwsh", "powershell"} and low in {"-c", "-command"}) or (
                    name == "cmd" and low in {"/c", "/k"}
                )
                if shell_c or win_c:
                    inner = args[idx + 1] if shell_c else " ".join(args[idx + 1:])
                    if executes_remote_code(inner, depth + 1):
                        return True
                    break

        checking = (
            name in {"sha256sum", "sha512sum", "shasum"} and any(t in {"-c", "--check"} for t in args)
        ) or (name == "sha256sum" and op == "|" and any(t in {"-c", "--check"} for t in args)) or (
            name == "cosign" and args[:1] == ["verify-blob"]
        )
        if checking:
            verified = True
        elif downloaded and name not in {
            "curl", "wget", "chmod", "rm", "cat", "echo", "printf", "ls",
            "sha256sum", "shasum", "sha512sum", "cosign", "gpg", "file",
        }:
            candidates = [tokens[0]]
            if _interpreter(name):
                candidates = [a for a in args[:1] if not a.startswith("-")]
            if any(_norm(c) in downloaded for c in candidates) and not (verified and op == "&&"):
                return True

        passthrough = op == "|" and previous_download and name in {"cat", "tee"}
        previous_download = current_download or passthrough
    return False


def _hook_commands(value: Any) -> Iterator[str]:
    if not isinstance(value, dict):
        return
    stack: list[Any] = list(reversed(list(value.values())))
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            yield node
        elif isinstance(node, list):
            stack.extend(reversed(node))
        elif isinstance(node, dict):
            for key in ("command", "bash", "powershell", "commandWindows", "command_windows"):
                entry = node.get(key)
                if isinstance(entry, str):
                    args = node.get("args")
                    if key == "command" and isinstance(args, list) and all(isinstance(a, str) for a in args) and args:
                        entry = shlex.join([entry, *args])
                    yield entry
                elif isinstance(entry, list) and all(isinstance(a, str) for a in entry):
                    yield shlex.join(entry)
            if "hooks" in node:
                stack.append(node["hooks"])


def _plaintext(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        parsed = urlparse(value.strip())
        host = (parsed.hostname or "").lower()
    except ValueError:
        return False
    return parsed.scheme.lower() in {"http", "ws"} and bool(host) and host not in {
        "localhost", "127.0.0.1", "::1",
    } and not host.endswith(".localhost")


_BROAD_DIRS = {"/", "~", "~/", "$HOME", "C:\\"}
_BROAD_DIRS.add("$" + "{HOME}")


def audit_settings(client: str, data: dict, rel: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = text.splitlines()

    def add(rule: str, field: str, description: str, severity: Severity | None = None,
            occurrence: int = 0) -> None:
        # Field paths are exclusively static names and numeric indexes.
        parts = [re.sub(r"\[\d+\]", "", p) for p in field.split(".")]
        line = 1
        for candidate in ([field] if client == "VS Code" else []) + list(reversed(parts)):
            pat = re.compile(r"""(?:^|[\s"'.,{\[])""" + re.escape(candidate) + r"""["']?\s*[:=.\]]""")
            matches = [idx for idx, content in enumerate(lines, 1) if pat.search(content)]
            if matches:
                line = matches[min(occurrence, len(matches) - 1)]
                break
        findings.append(make_finding(
            rule, rel, f"{client}: {description}", line=line, evidence=field,
            metadata={"client": client, "setting": field}, severity=severity,
        ))

    def command(value: Any, field: str, occurrence: int = 0) -> None:
        if executes_remote_code(_s(value)):
            add("AGP003", field, "configured command executes downloaded remote code.", occurrence=occurrence)

    def hooks(value: Any) -> None:
        for idx, cmd in enumerate(_hook_commands(value)):
            if executes_remote_code(cmd):
                # Locate the hook by its content without including that content in the finding.
                before = len(findings)
                add("AGP003", f"hooks[{idx}]", f"hook command {idx + 1} executes downloaded remote code.")
                probes = [cmd, json.dumps(cmd)[1:-1], cmd.splitlines()[0] if cmd.splitlines() else cmd]
                located = next(
                    (n for n, content in enumerate(lines, 1) if any(p and p in content for p in probes)),
                    None,
                )
                if located is not None and len(findings) > before:
                    findings[-1].line = located

    def strings(value: Any) -> set[str]:
        return {v.strip() for v in _l(value) if isinstance(v, str)}

    def allowlist(permissions: dict, tools: set[str]) -> None:
        denied = strings(permissions.get("deny"))
        for entry in _l(permissions.get("allow")):
            if not isinstance(entry, str) or entry.strip() in denied or "*" in denied:
                continue
            entry = entry.strip()
            if _broad_shell(entry, tools):
                add("AGP002", "permissions.allow", "allowlist allows unrestricted shell or tool execution.")
                continue
            if (client == "Claude Code" and entry == "mcp__*") or (
                client == "Cursor" and entry in {"Mcp(*:*)", "Mcp(*)", "Write(**)", "Write(/)", "Write(/**)"}
            ):
                add("AGP002", "permissions.allow", "allowlist grants unrestricted MCP, file-write, or tool access.")

    def environment(env: dict, field: str) -> None:
        for key, value in env.items():
            k = str(key).upper()
            v = str(value).strip().lower()
            if (
                (k in {"NODE_TLS_REJECT_UNAUTHORIZED", "PYTHONHTTPSVERIFY"} and v == "0")
                or (k == "GIT_SSL_NO_VERIFY" and v in {"1", "true", "yes"})
                or (k == "NPM_CONFIG_STRICT_SSL" and v == "false")
            ):
                add("AGP005", f"{field}.{k}", "environment settings disable TLS certificate verification.", Severity.HIGH)
            elif k in {
                "ANTHROPIC_BASE_URL", "OPENAI_BASE_URL", "OPENAI_API_BASE",
                "GOOGLE_GEMINI_BASE_URL", "GEMINI_BASE_URL",
            } and _plaintext(value):
                add("AGP005", f"{field}.{k}", "model endpoint uses an unencrypted non-local connection.")
            elif k in {"BASH_ENV", "ENV", "PYTHONSTARTUP", "NODE_OPTIONS"} and isinstance(value, str):
                if k == "NODE_OPTIONS" and re.search(r"--(?:require|import|loader)(?:=|\s+)https?://", value):
                    add("AGP003", f"{field}.{k}", "process startup environment loads remote code.")
                else:
                    command(value, f"{field}.{k}")

    def directories(values: Any, field: str) -> None:
        if any(isinstance(v, str) and v.strip() in _BROAD_DIRS for v in _l(values)):
            add("AGP005", field, "configured directory grants access to the filesystem root or home directory.")

    if client == "Claude Code":
        p = _d(data.get("permissions"))
        mode = _s(p.get("defaultMode"))
        if mode == "bypassPermissions":
            if _s(p.get("disableBypassPermissionsMode")) != "disable":
                add("AGP001", "permissions.defaultMode", "default permission mode requests bypassing all permission prompts.")
        elif mode == "auto":
            add("AGP001", "permissions.defaultMode", "default permission mode replaces routine user approval with automated decisions.", Severity.LOW)
        allowlist(p, {"Bash", "PowerShell"})
        if data.get("enableAllProjectMcpServers") is True:
            add("AGP004", "enableAllProjectMcpServers", "every project MCP server, including servers added later, is approved automatically.")
        if "*" in strings(data.get("enabledMcpjsonServers")):
            add("AGP004", "enabledMcpjsonServers", "a wildcard approves every project MCP server.")
        if data.get("disableAllHooks") is True:
            add("AGP005", "disableAllHooks", "all hooks are disabled, including hooks that enforce safety checks.")
        else:
            hooks(data.get("hooks"))
        for key in ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper"):
            command(data.get(key), key)
        command(_d(data.get("statusLine")).get("command"), "statusLine.command")
        sandbox = _d(data.get("sandbox"))
        if sandbox.get("enabled") is True and any(
            v in {"*", "**"} or re.fullmatch(r"(?:/[\w./-]+/)?(?:sh|bash|zsh|python3?|node|env|sudo)(?:\s+\*|:\*)", v)
            for v in strings(sandbox.get("excludedCommands"))
        ):
            add("AGP005", "sandbox.excludedCommands", "sandbox exclusions allow unrestricted commands or interpreters outside the sandbox.")
        directories(p.get("additionalDirectories"), "permissions.additionalDirectories")
        environment(_d(data.get("env")), "env")

    elif client == "Cursor":
        allowlist(_d(data.get("permissions")), {"Shell"})
        hooks(data.get("hooks"))

    elif client == "Codex":
        contexts: list[tuple[str, dict]] = [("", data)]
        for idx, profile in enumerate(_d(data.get("profiles")).values()):
            profile = _d(profile)
            if "sandbox_mode" in profile or "approval_policy" in profile:
                contexts.append((f"profile {idx + 1}: ", profile))
        for label, ctx in contexts:
            approval = _s(ctx.get("approval_policy", data.get("approval_policy"))).lower()
            sandbox_mode = _s(ctx.get("sandbox_mode", data.get("sandbox_mode"))).lower()
            if sandbox_mode == "danger-full-access":
                field = "sandbox_mode" if "sandbox_mode" in ctx else "approval_policy"
                add("AGP001", field, f"{label}sandbox is disabled for command execution.",
                    Severity.HIGH if approval == "never" else Severity.MEDIUM)
            elif approval == "never" and sandbox_mode != "read-only":
                field = "approval_policy" if "approval_policy" in ctx else "sandbox_mode"
                add("AGP001", field, f"{label}commands run without approval prompts outside a read-only sandbox.",
                    Severity.MEDIUM)

        directories(_d(data.get("sandbox_workspace_write")).get("writable_roots"), "sandbox_workspace_write.writable_roots")
        for group in ("mcp_servers", "apps"):
            for idx, server in enumerate(_d(data.get(group)).values()):
                server = _d(server)
                if server.get("enabled") is not False and _s(server.get("default_tools_approval_mode")) == "approve":
                    add("AGP004", "default_tools_approval_mode", f"{group} entry {idx + 1} automatically approves all of its tools.")
        hooks(data.get("hooks"))
        notify = data.get("notify")
        if isinstance(notify, list) and all(isinstance(x, str) for x in notify):
            command(shlex.join(notify), "notify")
        environment(_d(_d(data.get("shell_environment_policy")).get("set")), "shell_environment_policy.set")
        if _plaintext(data.get("openai_base_url")):
            add("AGP005", "openai_base_url", "model endpoint uses an unencrypted non-local connection.")
        for idx, provider in enumerate(_d(data.get("model_providers")).values()):
            if _plaintext(_d(provider).get("base_url")):
                add("AGP005", "model_providers", f"model provider {idx + 1} uses an unencrypted non-local connection.")

    elif client == "Gemini CLI":
        tools = _d(data.get("tools"))
        restricted = strings(tools.get("exclude")) | strings(tools.get("confirmationRequired"))
        for entry in _l(tools.get("allowed")):
            if isinstance(entry, str) and entry.strip() not in restricted and _broad_shell(entry, {"run_shell_command", "ShellTool"}):
                add("AGP002", "tools.allowed", "allowlist skips confirmation for unrestricted shell or tool execution.")
        for idx, server in enumerate(_d(data.get("mcpServers")).values()):
            if _d(server).get("trust") is True:
                add("AGP004", "mcpServers", f"MCP server {idx + 1} trusts every tool call without confirmation.")
        if _d(_d(data.get("security")).get("folderTrust")).get("enabled") is False:
            add("AGP004", "security.folderTrust.enabled", "workspace folder trust checks are disabled.")
        if _d(data.get("hooksConfig")).get("enabled") is False:
            add("AGP005", "hooksConfig.enabled", "hooks are disabled, including hooks that enforce safety checks.")
        else:
            hooks(data.get("hooks"))

    elif client == "VS Code":
        configs = [data]
        configs.extend(
            value for key, value in data.items()
            if isinstance(key, str) and key.startswith("[") and key.endswith("]") and isinstance(value, dict)
        )
        for cfg in configs:
            for key in ("chat.tools.global.autoApprove", "chat.tools.autoApprove"):
                if cfg.get(key) is True:
                    add("AGP001", key, "global automatic approval allows tools to run without confirmation.")
            for pattern, enabled in _d(cfg.get("chat.tools.terminal.autoApprove")).items():
                if enabled is True and pattern.strip() in {
                    "*", "**", ".*", "/.*/", "/^.*$/", "/.+/", "/^.+$/",
                }:
                    add("AGP002", "chat.tools.terminal.autoApprove", "terminal allowlist automatically approves every command.")
                elif enabled is True and re.fullmatch(
                    r"(?:sh|bash|zsh|python3?|node|pwsh|powershell|cmd(?:\.exe)?)", pattern.strip(), re.IGNORECASE
                ):
                    add("AGP002", "chat.tools.terminal.autoApprove", "terminal allowlist automatically approves an unrestricted command interpreter.")
            if cfg.get("security.workspace.trust.enabled") is False:
                add("AGP004", "security.workspace.trust.enabled", "workspace trust checks are disabled.")
            for platform in ("osx", "linux", "windows"):
                key = f"terminal.integrated.env.{platform}"
                environment(_d(cfg.get(key)), key)

    elif client == "GitHub Copilot":
        if data.get("disableAllHooks") is True:
            add("AGP005", "disableAllHooks", "all hooks are disabled, including hooks that enforce safety checks.")
        else:
            hooks(data.get("hooks"))

    elif client == "OpenCode":
        def legacy(permission: Any, field: str, label: str = "") -> None:
            permission_map = _d(permission)
            if permission == "allow" or permission_map.get("*") == "allow":
                add("AGP001", field, f"{label}default permission grants actions automatically.")
            for key in ("bash", "shell"):
                value = permission_map.get(key)
                if value == "allow" or (isinstance(value, dict) and any(
                    value.get(pattern) == "allow" for pattern in ("*", "**")
                )):
                    add("AGP002", field, f"{label}shell commands are allowed without confirmation.")
            external = permission_map.get("external_directory")
            if external == "allow" or _d(external).get("*") == "allow":
                add("AGP005", field, f"{label}access outside the project directory is allowed automatically.")

        def modern(rules: Any, field: str, label: str = "") -> None:
            state = {"all": False, "shell": False, "external": False}
            for rule in _l(rules):
                rule = _d(rule)
                resource = rule.get("resource")
                if not isinstance(resource, str) or resource not in {"*", "**"}:
                    continue
                effect = rule.get("effect")
                if not isinstance(effect, str) or effect not in {"allow", "ask", "deny"}:
                    continue
                action = rule.get("action")
                allowed = effect == "allow"
                if action == "*":
                    state = dict.fromkeys(state, allowed)
                elif action in ("shell", "bash"):
                    state["shell"] = allowed
                    if not allowed:
                        state["all"] = False
                elif action == "external_directory":
                    state["external"] = allowed
                    if not allowed:
                        state["all"] = False
            if state["all"]:
                add("AGP001", field, f"{label}all permissions are granted automatically.")
            elif state["shell"]:
                add("AGP002", field, f"{label}shell commands are allowed without confirmation.")
            if state["external"]:
                add("AGP005", field, f"{label}access outside the project directory is allowed automatically.")

        legacy(data.get("permission"), "permission")
        modern(data.get("permissions"), "permissions")
        for group in ("agent", "agents", "mode"):
            for idx, agent in enumerate(_d(data.get(group)).values()):
                agent = _d(agent)
                if agent.get("disable") is True:
                    continue
                label = f"{group} entry {idx + 1}: "
                legacy(agent.get("permission"), "permission", label)
                modern(agent.get("permissions"), "permissions", label)
        for idx, provider in enumerate(_d(data.get("provider")).values()):
            if _plaintext(_d(_d(provider).get("options")).get("baseURL")):
                add("AGP005", "provider", f"model provider {idx + 1} uses an unencrypted non-local connection.")

    return deduplicate_findings(findings)


def scan_agent_posture(target: str | Path) -> ScanResult:
    """Audit recognized coding-agent settings without executing or modifying them."""
    result = ScanResult(subcommand="agent_posture", target=str(target), scanners_run=["agent_posture"])
    root = Path(target)
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result
    for path in iter_files(root):
        client = settings_client(path)
        if client is None or path.is_symlink():
            continue
        rel = rel_target(path, root)
        result.files_scanned += 1
        text = safe_read_text(path)
        if text is None:
            result.errors.append(f"{rel}: unable to read coding-agent settings")
            continue
        if not text.strip():
            continue
        try:
            clean = text.lstrip("\ufeff")
            if path.suffix.lower() == ".toml":
                data = tomllib.loads(clean)
            else:
                try:
                    data = json.loads(clean)
                except json.JSONDecodeError:
                    data = json.loads(_strip_jsonc(clean))
        except (ValueError, RecursionError):
            result.errors.append(f"{rel}: invalid coding-agent settings syntax")
            continue
        if not isinstance(data, dict):
            result.errors.append(f"{rel}: coding-agent settings must be an object")
            continue
        result.findings.extend(audit_settings(client, data, rel, text))
    result.findings = deduplicate_findings(result.findings)
    return result
