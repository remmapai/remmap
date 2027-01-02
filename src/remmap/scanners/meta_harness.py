"""Opt-in checks for meta-harness deployments and custom harness agents (HRS006-HRS009)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from remmap.models import Finding, Severity
from remmap.rules import make_finding
from remmap.scanners._api_audit.yaml_parser import parse_yaml
from remmap.scanners.common import iter_files, rel_target, safe_read_text

_MARKER = re.compile(
    r"(?i)(?:meta[-_ ]?harness|omnigent|harness[-_ ]?router|unified harness protocol|/v1/harnesses)"
)
_AGENT_HINT = re.compile(r"(?im)^\s*['\"]?(?:harness|harnesses|coding_harness)['\"]?\s*[:=]")
_SKIP = {
    ".git", "test", "tests", "testing", "fixture", "fixtures", "__tests__", "testdata",
    "node_modules", ".github", "reports", "conformance", "i18n", "locales", "locale", "translations", "snapshots",
}
_TRUE = {"true", "1", "yes", "on", "enabled", "enable", "allow", "allowed", "public", "all", "everyone"}
_FALSE = {"false", "0", "no", "off", "disabled", "disable", "none", "null", ""}
_DEFAULT = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*:?-([^}]*)\}$")

_SHARE = (
    "session_sharing", "share_sessions", "sharing_mode", "public_sharing", "allow_sharing",
    "enable_sharing", "shared_sessions", "remote_codrive", "remote_co_drive", "codrive",
    "co_drive", "allow_codrive", "remote_control", "allow_remote_control", "remote_access",
    "allow_remote_access", "session_collaboration", "allow_collaboration", "public_sessions",
)
_POLICY = {
    "policy", "policies", "policy_file", "policy_files", "policy_path", "policies_file",
    "policy_url", "guardrails", "default_policy", "default_policies", "server_policy",
    "server_policies", "agent_policy",
}
_HOST_EXEC = {"host", "caller_process", "host_process", "run_on_host", "host_native"}
_NO_SANDBOX = {"none", "false", "0", "off", "disabled", "disable", "no", "host", "unconfined"}
_SHELL = {"bash", "sh", "zsh", "shell", "terminal", "exec", "execute", "run_shell", "run_command",
          "system_shell", "sys_shell", "powershell", "cmd", "bash(*)", "shell(*)", "shell:*", "bash:*"}
_WILD = {"*", "**", "all", "any", "allow_all", "all_tools", "*.*", "*:*"}


def _norm(key: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(key).strip().lower()).strip("_")


def _val(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        return ",".join(_val(v) for v in value)
    if isinstance(value, dict):
        return ""
    s = str(value).strip().strip("'\"").strip().lower()
    m = _DEFAULT.match(s)
    return m.group(1).strip().lower() if m else s


def _end(key: str, suffixes: tuple[str, ...] | set[str]) -> bool:
    return any(key == s or key.endswith("_" + s) for s in suffixes)


def _env(path: Path) -> bool:
    n = path.name.lower()
    return n == ".env" or n.startswith(".env.") or n.endswith(".env") or ".env." in n


def _candidate(path: Path) -> bool:
    n = path.name.lower()
    if n in {"package.json", "package-lock.json", "openapi.json", "openapi.yaml", "openapi.yml"} or n.endswith(".schema.json"):
        return False
    return path.suffix.lower() in {".yaml", ".yml", ".json", ".toml"} or _env(path) or n.startswith(("dockerfile", "containerfile"))


def _assignments(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith("["):
            continue
        m = re.match(r"^(?:export\s+|ENV\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*[:=]\s*(.*?)\s*$", s)
        if m:
            v = m.group(2)
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
                v = v[1:-1]
            else:
                v = v.split(" #", 1)[0].strip()
            out[m.group(1)] = v
    return out


def _documents(path: Path, text: str) -> list[tuple[dict[str, Any], str, int]]:
    if _env(path) or path.name.lower().startswith(("dockerfile", "containerfile")) or path.suffix.lower() == ".toml":
        return [(_assignments(text), text, 0)]
    chunks: list[tuple[int, list[str]]] = [(0, [])]
    for i, line in enumerate(text.splitlines()):
        if line.strip() == "---" or line.startswith("--- "):
            chunks.append((i + 1, []))
        else:
            chunks[-1][1].append(line)
    docs = []
    for offset, lines in chunks:
        chunk = "\n".join(lines)
        if not chunk.strip():
            continue
        try:
            data = json.loads(chunk) if path.suffix.lower() == ".json" else parse_yaml(chunk)
        except Exception:
            continue
        if isinstance(data, dict):
            if str(data.get("openapi", "")).strip() or "swagger" in data:
                continue
            docs.append((data, chunk, offset))
    return docs


def _is_agent(doc: dict[str, Any]) -> bool:
    ex = doc.get("executor")
    if isinstance(ex, dict):
        cfg = ex.get("config")
        if "harness" in ex or (isinstance(cfg, dict) and "harness" in cfg):
            return True
    if any(k in doc for k in ("harness", "coding_harness")) and any(
        k in doc for k in ("tools", "allowed_tools", "prompt", "instructions", "sandbox", "guardrails", "policies")
    ):
        return True
    hs = doc.get("harnesses")
    return isinstance(hs, (list, dict)) and any(k in doc for k in ("server", "policies", "sandbox", "name", "agents"))


class _Doc:
    def __init__(self, path: Path, rel: str, data: dict[str, Any], text: str, offset: int):
        self.path = path
        self.rel = rel
        self.data = data
        self.text = text
        self.offset = offset
        self.lines = text.splitlines()
        self.items: list[tuple[str, Any, tuple[str, ...]]] = []
        self._walk(data, (), 0)
        self.yaml = path.suffix.lower() in {".yaml", ".yml"}
        self.agent = _is_agent(data)

    def _walk(self, value: Any, path: tuple[str, ...], depth: int) -> None:
        if depth > 30:
            return
        if isinstance(value, dict):
            label = value.get("name") or value.get("key")
            if isinstance(label, str) and "value" in value and len(value) <= 3:
                self.items.append((_norm(label), value.get("value"), path + (_norm(label),)))
                return
            for k, v in value.items():
                nk = _norm(k)
                p = path + (nk,)
                self.items.append((nk, v, p))
                if nk in {"prompt", "instructions", "description"}:
                    continue
                if nk == "data" and self.data.get("kind") == "ConfigMap" and isinstance(v, dict):
                    for subname, sub in v.items():
                        if isinstance(sub, str) and str(subname).endswith((".yaml", ".yml", ".json")):
                            try:
                                nested = parse_yaml(sub)
                            except Exception:
                                continue
                            self._walk(nested, p, depth + 1)
                    continue
                self._walk(v, p, depth + 1)
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, str) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", item):
                    k, _, v = item.partition("=")
                    self.items.append((_norm(k), v, path + (_norm(k),)))
                else:
                    self._walk(item, path, depth + 1)

    def line(self, key: str) -> int:
        pat = re.compile(r"(?i)(?:^|[\s{,\-])['\"]?" + re.escape(key).replace("_", "[-_]") + r"['\"]?\s*[:=]")
        for i, line in enumerate(self.lines, 1):
            if pat.search(line):
                return self.offset + i
        return self.offset + 1


def _auth(doc: _Doc) -> str:
    state = "unknown"
    for k, v, p in doc.items:
        s = _val(v)
        parent = p[-2] if len(p) > 1 else ""
        if isinstance(v, dict) and k in {"auth", "authentication", "oidc", "oauth"}:
            if v.get("enabled") is not None:
                if _val(v.get("enabled")) in _FALSE:
                    return "off"
                state = "on"
            elif v:
                state = "on"
            continue
        if _end(k, ("auth_disabled", "disable_auth", "no_auth", "allow_anonymous", "allow_unauthenticated")):
            if s in _TRUE:
                return "off"
        elif _end(k, ("auth_enabled", "enable_auth", "auth_required", "require_auth", "require_authentication", "authentication_required")) or (
            parent in {"auth", "authentication"} and k in {"enabled", "required"}
        ):
            if s in {"false", "0", "no", "off", "disabled"}:
                return "off"
            if s in _TRUE:
                state = "on"
        elif _end(k, ("auth_provider", "auth_mode", "authentication_mode")) or k in {"auth", "authentication"}:
            if s in {"none", "disabled", "off", "anonymous", "false"}:
                return "off"
            if s and s not in _FALSE:
                state = "on"
        elif _end(k, ("auth_token", "api_token", "access_token", "admin_password", "bearer_token")) and s not in _FALSE:
            state = "on"
    return state


def _public_port(value: Any) -> bool:
    if isinstance(value, dict):
        if "published" not in value:
            return False
        return _val(value.get("host_ip", "")) in {"", "0.0.0.0", "::", "[::]"}
    s = str(value).strip().strip("'\"").split("/")[0]
    m = re.match(r"^\$\{[A-Za-z0-9_]+:-([^}]*)\}:(.+)$", s)
    if m:
        return m.group(1) in {"", "0.0.0.0", "::"}
    if s.startswith("${"):
        return True
    if "$" in s:
        return False
    if s.startswith("["):
        return s.startswith("[::]")
    parts = s.split(":")
    if len(parts) >= 3:
        return parts[0] in {"0.0.0.0", "::"}
    return len(parts) in {1, 2} and all(re.fullmatch(r"\d+(-\d+)?", x) for x in parts)


def _exposure(doc: _Doc) -> str | None:
    services = doc.data.get("services")
    if isinstance(services, dict):
        for name, svc in services.items():
            if not isinstance(svc, dict):
                continue
            identity = " ".join(str(svc.get(k, "")) for k in ("image", "build", "container_name")) + " " + str(name)
            if not _MARKER.search(identity) and len(services) > 1:
                if not _MARKER.search(str(svc.get("environment", ""))):
                    continue
            if _val(svc.get("network_mode")) == "host":
                return "network_mode"
            ports = svc.get("ports") or []
            if isinstance(ports, list) and any(_public_port(port) for port in ports):
                return "ports"
        return None

    kind = str(doc.data.get("kind", ""))
    if kind in {"Ingress", "HTTPRoute", "Route"}:
        return "kind"
    if kind == "Service":
        spec = doc.data.get("spec")
        if isinstance(spec, dict) and str(spec.get("type", "")) in {"LoadBalancer", "NodePort"}:
            return "spec"
    for k, v, _ in doc.items:
        if isinstance(v, (dict, list)):
            continue
        s = _val(v)
        if k in {"host", "bind", "bind_host", "bind_address", "listen", "listen_host", "listen_address"} or _end(
            k, ("bind_host", "bind_address", "listen_host")
        ):
            if s in {"0.0.0.0", "::", "[::]", "*"} or re.match(r"^(?:0\.0\.0\.0|\[::\]):\d+$", s):
                return k
        if _end(k, ("public_url", "external_url", "public_domain")) and s.startswith(("http://", "https://")):
            if not re.match(r"^https?://(?:localhost|127\.|\[::1\])", s):
                return k
        if _end(k, ("enable_tunnel", "public_tunnel", "tunnel_enabled")) and s in _TRUE:
            return k
    return None


def _sharing(doc: _Doc) -> list[str]:
    out = []
    for k, v, _ in doc.items:
        if not _end(k, _SHARE):
            continue
        if isinstance(v, dict):
            enabled = _val(v.get("enabled", v.get("allow", v.get("mode", v.get("visibility", "")))))
            public = _val(v.get("visibility", v.get("access", ""))) in {"public", "all", "everyone"} or _val(v.get("public", "")) == "true"
        else:
            enabled = _val(v)
            public = enabled in {"public", "all", "everyone", "anyone"}
        if enabled in _TRUE or enabled in {"shared", "anyone", "edit", "write", "read", "collaborative"} or public:
            out.append(k)
    return out


def _tool_values(v: Any) -> set[str]:
    if isinstance(v, str):
        return {x.strip().strip("'\"").lower() for x in v.split(",") if x.strip()}
    if isinstance(v, list):
        out: set[str] = set()
        for item in v:
            if isinstance(item, str):
                out.add(item.strip().lower())
            elif isinstance(item, dict):
                for key in ("name", "type", "tool"):
                    if isinstance(item.get(key), str):
                        out.add(item[key].strip().lower())
        return out
    return set()


def _permissive_policy(doc: _Doc) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for k, v, p in doc.items:
        s = _val(v)
        in_policy = any(_end(x, _POLICY) for x in p[:-1])
        if _end(k, ("yolo", "yolo_mode", "auto_approve", "auto_approve_all", "skip_approvals", "skip_approval",
                    "bypass_permissions", "approve_all", "dangerously_skip_permissions")) and s in _TRUE:
            out.append((k, "risky actions run without approval"))
        elif _end(k, ("require_approval", "approval_required", "require_approvals", "approvals_enabled")) and not isinstance(v, (dict, list)) and s in _FALSE:
            out.append((k, "approval for risky actions is disabled"))
        elif _end(k, ("approval_mode", "approval_policy", "permission_mode", "permissions_mode")) and s in {
            "never", "none", "off", "disabled", "auto", "yolo", "bypasspermissions", "bypass", "allow", "allow_all"
        }:
            out.append((k, "risky actions run without approval"))
        elif _end(k, ("policy_unavailable_action",)) and s in {"allow", "ignore", "permit", "continue", "open"}:
            out.append((k, "actions are allowed when the policy service is unavailable"))
        elif _end(k, ("unlimited_spend", "unlimited_budget", "allow_unlimited_spend")) and s in _TRUE:
            out.append((k, "spending is unlimited"))
        elif _end(k, ("max_spend", "spend_limit", "spend_cap", "max_cost", "max_cost_usd", "budget_usd",
                      "cost_limit", "max_budget", "daily_budget", "monthly_budget", "session_budget")):
            if s in {"unlimited", "infinite", "inf", "none", "null", "", "-1", "off", "disabled"}:
                out.append((k, "spending is unlimited"))
        elif in_policy and k in {"default", "default_action", "decision", "action", "effect"} and s in {"allow", "allow_all", "permit"}:
            out.append((k, "the policy allows actions by default"))
        elif not doc.agent and k in {"allowed_tools", "tools", "allow_tools"} and _tool_values(v) & _WILD:
            out.append((k, "all tools are allowed"))
        elif _end(k, ("allow_all_tools", "all_tools_enabled")) and s in _TRUE:
            out.append((k, "all tools are allowed"))
        elif k in {"permissive", "allow_all"} and s in _TRUE and in_policy:
            out.append((k, "the policy allows all actions"))
    return out


def _broad_tools(doc: _Doc) -> list[tuple[str, str]]:
    if not (doc.yaml and doc.agent):
        return []
    out: list[tuple[str, str]] = []
    for k, v, p in doc.items:
        in_tools = any(x in {"tools", "allowed_tools", "allow_tools", "allowedtools", "tool_access"} for x in p[:-1])
        if any(x in {"deny", "denied_tools", "disallowed_tools", "blocked_tools", "exclude"} for x in p[:-1]):
            continue
        if k in {"tools", "allowed_tools", "allowedtools", "allow_tools", "tool_allowlist"} or (
            in_tools and k in {"builtins", "builtin", "allow", "enabled", "include"}
        ):
            vals: set[str]
            if isinstance(v, dict):
                vals = set()
                for child, enabled in v.items():
                    if isinstance(enabled, bool) and not enabled:
                        continue
                    if _val(enabled) in _TRUE or isinstance(enabled, dict):
                        vals.add(str(child).lower())
            else:
                vals = _tool_values(v)
            if vals & _WILD or any(x.endswith(":*") or x.endswith("(*)") for x in vals):
                out.append((k, "the custom agent grants wildcard tools"))
            elif vals & _SHELL:
                out.append((k, "the custom agent grants shell access"))
        elif _end(k, ("allow_shell", "enable_shell", "shell_access", "allow_bash", "enable_terminal")) and _val(v) in _TRUE:
            out.append((k, "the custom agent grants shell access"))
        elif k == "terminals" and isinstance(v, dict):
            for term_name, term in v.items():
                if isinstance(term, dict):
                    cmd = _val(term.get("command", term_name))
                    base = cmd.split()[0].rsplit("/", 1)[-1] if cmd else str(term_name).lower()
                    if base in _SHELL:
                        out.append((k, "the custom agent provides an interactive shell terminal"))
    return out


def _sandbox(doc: _Doc) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for k, v, p in doc.items:
        s = _val(v)
        direct = k == "sandbox" or k.endswith("_sandbox") or k in {
            "sandboxing", "sandbox_mode", "sandbox_type", "sandbox_enabled", "use_sandbox", "enable_sandbox"
        }
        if _end(k, ("no_sandbox", "disable_sandbox", "disable_sandboxing", "sandbox_disabled", "unsandboxed")):
            if s in _TRUE:
                out.append((k, "sandboxing is disabled"))
        elif direct:
            if isinstance(v, dict):
                for field in ("type", "mode", "provider", "backend", "enabled"):
                    if field in v and (v[field] is False or (_val(v[field]) and _val(v[field]) in _NO_SANDBOX)):
                        out.append((k, "sandboxing is disabled or runs on the host"))
                        break
            elif not isinstance(v, list) and (v is False or (s and s in _NO_SANDBOX)):
                out.append((k, "sandboxing is disabled or runs on the host"))
        elif _end(k, ("run_on_host", "host_execution", "execute_on_host", "allow_host_execution")) and s in _TRUE:
            out.append((k, "agent actions run directly on the host"))
        elif k in {"execution", "execution_mode", "execution_environment", "runner_mode", "isolation"} and s in _HOST_EXEC:
            out.append((k, "agent actions run directly on the host"))
        elif k == "os_env" and isinstance(v, dict) and _val(v.get("type", "")) in {"host", "host_native", "run_on_host"}:
            sb = v.get("sandbox")
            if not (isinstance(sb, dict) and _val(sb.get("type", "")) not in _NO_SANDBOX) and not (
                isinstance(sb, str) and _val(sb) and _val(sb) not in _NO_SANDBOX
            ):
                out.append((k, "agent actions run directly on the host"))
        elif k == "os_env" and isinstance(v, dict) and _val(v.get("type", "")) in {"caller_process", "host_process"}:
            # Omitting the sandbox leaves the platform default in force for some harnesses.
            # Only an explicitly empty or disabled sandbox turns that protection off.
            if "sandbox" in v and (v["sandbox"] is None or v["sandbox"] == ""):
                out.append((k, "agent actions run directly on the host"))
    return out


def _refs(doc: _Doc, root: Path) -> tuple[bool, list[str], list[Path]]:
    found = False
    missing: list[str] = []
    paths: list[Path] = []
    base = root if root.is_dir() else root.parent
    for k, v, pth in doc.items:
        if not _end(k, _POLICY):
            continue
        if any(x in {"tools", "tool_groups", "tool_permissions", "features", "capabilities", "permissions"} for x in pth[:-1]):
            continue
        if v is False or v is None or v == "" or (isinstance(v, (list, dict)) and not v):
            missing.append(k)
            continue
        if k == "guardrails" and isinstance(v, dict) and "policies" in v:
            continue
        found = True
        values = v if isinstance(v, list) else [v]
        if _end(k, {"policy_file", "policy_files", "policy_path", "policies_file", "policy"}):
            for item in values:
                if not isinstance(item, str) or not item.lower().endswith((".yaml", ".yml", ".json", ".toml")) or "$" in item:
                    continue
                candidates = [doc.path.parent / item, base / item]
                existing = next((c for c in candidates if c.is_file()), None)
                if existing is not None:
                    paths.append(existing)
                elif not item.startswith("/"):
                    missing.append(k)
    # Older harness-router configurations name policies only in context; treat
    # inline approval and spend controls together as an inline policy.
    return found, list(dict.fromkeys(missing)), paths


def _project_policy(doc: _Doc, root: Path) -> bool:
    base = root if root.is_dir() else root.parent
    directories = [doc.path.parent]
    current = doc.path.parent
    while current != base and base in current.parents:
        current = current.parent
        directories.append(current)
    for directory in directories:
        for stem in ("policy", "policies", "guardrails", "server-policy", "agent-policy", "meta-harness-policy"):
            for ext in (".yaml", ".yml", ".json", ".toml"):
                candidate = directory / (stem + ext)
                if candidate.is_file() and (safe_read_text(candidate) or "").strip():
                    return True
        if directory != doc.path.parent and doc.agent:
            for name in ("config.yaml", "config.yml", "agent.yaml", "agent.yml"):
                candidate = directory / name
                if candidate.is_file():
                    content = safe_read_text(candidate) or ""
                    if re.search(r"(?m)^(?:guardrails|policies|policy|policy_file)\s*:\s*\S+|^(?:guardrails|policies|policy)\s*:", content):
                        return True
    return False


def scan_meta_harness(root: Path) -> tuple[int, list[Finding]]:
    docs: list[_Doc] = []
    files = 0
    for path in iter_files(root):
        if not _candidate(path):
            continue
        if root.is_dir():
            try:
                rel_parts = {p.lower() for p in path.relative_to(root).parts[:-1]}
            except ValueError:
                rel_parts = set()
            if rel_parts & _SKIP:
                continue
        text = safe_read_text(path)
        if not text:
            continue
        file_marker = bool(_MARKER.search(text) or _MARKER.search(path.name))
        if not file_marker and not _AGENT_HINT.search(text):
            continue
        matched = False
        rel = rel_target(path, root)
        for data, chunk, offset in _documents(path, text):
            agent = _is_agent(data)
            if agent or (file_marker and (_MARKER.search(chunk) or _MARKER.search(path.name))):
                docs.append(_Doc(path, rel, data, chunk, offset))
                matched = True
        if matched:
            files += 1

    by_dir: dict[Path, list[_Doc]] = {}
    for d in docs:
        by_dir.setdefault(d.path.parent, []).append(d)

    findings: list[Finding] = []
    missing_deployment_reported: set[Path] = set()

    for d in docs:
        grouped: dict[str, list[tuple[int, str]]] = {}
        severities: dict[str, Severity] = {}

        def add(rule: str, key: str, message: str, severity: Severity | None = None) -> None:
            item = (d.line(key), message)
            if item not in grouped.setdefault(rule, []):
                grouped[rule].append(item)
            if severity is not None:
                severities[rule] = severity

        siblings = [x for x in by_dir[d.path.parent] if not x.agent and x is not d]
        auth = _auth(d)
        if auth == "unknown" and not d.agent:
            states = {_auth(x) for x in siblings}
            auth = "off" if "off" in states else "on" if "on" in states else "unknown"
        exposure = _exposure(d)
        if exposure is None and not d.agent and _env(d.path):
            exposure = next((e for e in (_exposure(x) for x in siblings) if e), None)

        sharing = _sharing(d)
        if sharing:
            if d.agent and auth == "unknown":
                public = any(_end(k, _SHARE) and _val(v) in {"public", "all", "everyone", "anyone"} for k, v, _ in d.items)
                if public or exposure:
                    add("HRS006", sharing[0], "Custom harness agent permits public or remote session sharing; authentication is inherited from the server and should be confirmed.", Severity.MEDIUM)
            elif auth != "on":
                add("HRS006", sharing[0], "Session sharing or remote co-drive is enabled without configured authentication.", Severity.HIGH)
            elif exposure:
                add("HRS006", sharing[0], "Session sharing or remote co-drive is published beyond localhost.", Severity.MEDIUM)

        policy_issues = _permissive_policy(d)
        has_policy, missing, refs = _refs(d, root)
        external_policy = _project_policy(d, root)
        for ref in refs:
            content = safe_read_text(ref)
            if content:
                for data, chunk, offset in _documents(ref, content):
                    rd = _Doc(ref, rel_target(ref, root), data, chunk, offset)
                    for _, msg in _permissive_policy(rd):
                        key = next((k for k, _, _ in d.items if _end(k, _POLICY)), "policy")
                        policy_issues.append((key, msg))

        if missing:
            add("HRS007", missing[0], "Meta-harness configuration disables its policy or refers to a policy file that is missing.")
        elif not has_policy and not external_policy:
            if d.agent:
                add("HRS007", "name", "Custom harness agent has no policy defining approval, spending, or tool limits.")
            else:
                services = d.data.get("services")
                is_primary = (
                    isinstance(services, dict)
                    and any(isinstance(s, dict) and _MARKER.search(str(n) + " " + str(s.get("image", ""))) for n, s in services.items())
                ) or bool(re.search(r"(?i)(meta[-_]?harness|harness[-_]?router)", d.path.name)) or "meta_harness" in {_norm(k) for k in d.data}
                sibling_policy = any(_refs(x, root)[0] for x in siblings)
                overlay = False
                name = d.path.name.lower()
                if isinstance(services, dict) and name.startswith(("docker-compose.", "compose.")) and name not in {"docker-compose.yaml", "docker-compose.yml", "compose.yaml", "compose.yml"}:
                    overlay = any((d.path.parent / n).is_file() for n in ("docker-compose.yaml", "docker-compose.yml", "compose.yaml", "compose.yml"))
                if is_primary and not sibling_policy and not overlay and d.path.parent not in missing_deployment_reported:
                    missing_deployment_reported.add(d.path.parent)
                    first = next(iter(d.data), "services")
                    add("HRS007", _norm(first), "Meta-harness deployment has no policy defining approval, spending, or tool limits.")
        if policy_issues:
            reasons = list(dict.fromkeys(msg for _, msg in policy_issues))
            add("HRS007", policy_issues[0][0], "Meta-harness policy is too permissive: " + "; ".join(reasons) + ".")

        broad = _broad_tools(d)
        if broad:
            reasons = list(dict.fromkeys(msg for _, msg in broad))
            severe = any("wildcard" in msg for msg in reasons)
            message = "; ".join(reasons)
            add("HRS008", broad[0][0], message[0].upper() + message[1:] + ".", Severity.HIGH if severe else Severity.MEDIUM)

        sandbox = _sandbox(d)
        if sandbox:
            preferred = next(((k, m) for k, m in sandbox if "sandbox" in k), sandbox[0])
            key = preferred[0] if preferred[0] != "os_env" else "os_env"
            if preferred[0] not in {k for k, _, _ in d.items} or "sandbox" not in preferred[0]:
                key = "os_env" if any(k == "os_env" for k, _, _ in d.items) else preferred[0]
            add("HRS009", key, "Meta-harness agent sandboxing is disabled or configured to run on the host.")

        for rule, entries in grouped.items():
            entries.sort(key=lambda x: x[0])
            line = entries[0][0]
            messages = list(dict.fromkeys(m for _, m in entries))
            idx = line - d.offset - 1
            evidence = ""
            if 0 <= idx < len(d.lines):
                m = re.match(r"^(?:-\s*)?['\"]?([A-Za-z0-9_.-]+)", d.lines[idx].strip())
                evidence = m.group(1) if m else ""
            metadata = {"occurrence_count": len(entries), "lines": [ln for ln, _ in entries]} if len(entries) > 1 else None
            kwargs: dict[str, Any] = {"line": line, "evidence": evidence, "metadata": metadata}
            if rule in severities:
                kwargs["severity"] = severities[rule]
            findings.append(make_finding(rule, d.rel, " ".join(messages), **kwargs))
    return files, findings
