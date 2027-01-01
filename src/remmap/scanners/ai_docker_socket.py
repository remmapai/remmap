"""Host Docker socket mounts in AI deployment and MCP client configurations (MCP047)."""

from __future__ import annotations

import posixpath
import re
from pathlib import Path
from typing import Any

from remmap.models import Severity
from remmap.rules import RULES, make_finding
from remmap.scanners.common import iter_files, rel_target, safe_read_text
from remmap.scanners.mcp_args import opencode_servers
from remmap.scanners.mcp_container import _launches, _long_mount_source, _volume_source
from remmap.scanners.oauth2_proxy import _SKIP, _DocFile, _ai

RULE = "MCP047"
_AI_EXTRA = re.compile(
    r"(?:^|[^a-z0-9])(?:ai[-_]?agent|agent[-_]?(?:runtime|sandbox|executor|worker)|agents?[-_]runtime|"
    r"code[-_]?(?:execution|interpreter|sandbox|runner)|execution[-_]?sandbox|ai[-_]?sandbox|"
    r"ai[-_]?(?:runtime|service|worker)|openhands|open[-_]?interpreter|autogen|crewai|"
    r"llamaindex|llama[-_]?index|claude[-_]?code|codex|gemini[-_]?cli|devika|swe[-_]?agent|"
    r"e2b|n8n|flowise|ragflow|localai|llamafile|ai)(?=$|[^a-z0-9])", re.I)
_PROXY_NAME = re.compile(r"(?i)(?:docker[-_]?socket[-_]?proxy|socket[-_]?proxy|docker[-_]?proxy)")
_SANDBOX_KEYS = {"sandbox", "sandboxes", "code_execution", "code_execution_sandbox",
                 "code_interpreter", "agentsandbox", "agent_sandbox", "agent_runtime", "agentruntime"}
_MARKER = re.compile(r"(?i)docker(?:\.sock|_engine)")


def _list(v: Any) -> list:
    return v if isinstance(v, list) else []


def _socket(source: Any) -> bool:
    if not isinstance(source, str) or not source.strip():
        return False
    p = source.strip().strip("'\"").replace("\\", "/")
    if p.startswith("/"):
        p = "/" + p.lstrip("/")
    low = posixpath.normpath(p).lower()
    return low.rsplit("/", 1)[-1] == "docker.sock" or low.endswith("/pipe/docker_engine")


def _matches(values: list) -> bool:
    texts = [v for v in values if isinstance(v, str)]
    if any(_PROXY_NAME.search(v) for v in texts):
        return False
    return any(_ai(v) or _AI_EXTRA.search(v) for v in texts)


def _labels(meta: Any) -> list:
    if not isinstance(meta, dict):
        return []
    out = [meta.get("name")]
    labels = meta.get("labels")
    if isinstance(labels, dict):
        out.extend(v for k, v in labels.items() if str(k) in {
            "app", "app.kubernetes.io/name", "app.kubernetes.io/component", "component", "role"})
    return out


def _description(name: Any, obj: dict) -> bool:
    values = [name, obj.get("name"), obj.get("image"), obj.get("container_name")]
    build = obj.get("build")
    if isinstance(build, str):
        values.append(build)
    elif isinstance(build, dict):
        values.extend([build.get("context"), build.get("dockerfile")])
    labels = obj.get("labels")
    if isinstance(labels, dict):
        values += _labels({"labels": labels})
    return _matches(values)


def _volume(v: Any) -> str:
    if isinstance(v, str):
        return _volume_source(v)
    if isinstance(v, dict) and str(v.get("type", "bind")).lower() == "bind":
        s = v.get("source") or v.get("src") or ""
        return s if isinstance(s, str) else ""
    return ""


def _launch_socket(cfg: dict) -> bool:
    for _engine, options in _launches(cfg):
        for flag, value in options:
            if flag == "--volume" and _socket(_volume_source(value)):
                return True
            if flag == "--mount" and _socket(_long_mount_source(value)):
                return True
    return False


def _container_command(obj: dict) -> bool:
    entry = obj.get("entrypoint")
    if entry is not None:
        parts = list(entry) if isinstance(entry, list) else [entry]
        rest = obj.get("command")
        if isinstance(rest, list):
            parts += rest
        elif isinstance(rest, str):
            parts.append(rest)
        return _launch_socket({"command": [str(x) for x in parts]})
    return _launch_socket(obj)


def _compose_socket(svc: dict, doc: dict) -> bool:
    for v in _list(svc.get("volumes")):
        if _socket(_volume(v)):
            return True
        name = v.split(":", 1)[0] if isinstance(v, str) and ":" in v else (
            v.get("source") if isinstance(v, dict) and v.get("type", "volume") == "volume" else None)
        volumes = doc.get("volumes")
        definition = volumes.get(name) if isinstance(volumes, dict) and isinstance(name, str) else None
        if isinstance(definition, dict):
            opts = definition.get("driver_opts")
            if isinstance(opts, dict) and _socket(opts.get("device")):
                return True
    return _container_command(svc)


def analyze(docs: list, path: Path) -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []
    seen: set = set()

    def add(kind: str, name: Any, method: str) -> None:
        key = (kind, str(name), method)
        if key not in seen:
            seen.add(key)
            out.append(key)

    def mcp(name: Any, cfg: Any) -> None:
        if not isinstance(cfg, dict) or cfg.get("disabled") is True or cfg.get("enabled") is False:
            return
        if _launch_socket(cfg):
            add("MCP server", name, "container launch arguments")
        nested = cfg.get("container")
        if isinstance(nested, dict):
            if _container_command(nested) or any(_socket(_volume(v)) for v in _list(nested.get("volumes"))):
                add("MCP server", name, "container configuration")

    for doc in docs:
        stack: list[tuple[Any, tuple, list]] = [(doc, (), [])]
        visited = 0
        while stack and visited < 100000:
            obj, parents, context = stack.pop()
            visited += 1
            if isinstance(obj, list):
                stack.extend((v, parents, context) for v in reversed(obj))
                continue
            if not isinstance(obj, dict):
                continue
            if obj.get("kind") and isinstance(obj.get("metadata"), dict):
                context = _labels(obj["metadata"])
            elif parents and parents[-1] == "template" and isinstance(obj.get("metadata"), dict):
                context = context + _labels(obj["metadata"])

            services = obj.get("services")
            if isinstance(services, dict):
                for name, svc in services.items():
                    if not isinstance(svc, dict) or svc.get("enabled") is False:
                        continue
                    if _description(str(name), svc) and _compose_socket(svc, obj):
                        add("AI service", name, "Docker Compose")

            for key in ("mcpServers", "mcp_servers"):
                group = obj.get(key)
                if isinstance(group, dict):
                    for name, cfg in group.items():
                        mcp(name, cfg)
            if isinstance(obj.get("servers"), dict) and (
                (parents and parents[-1] == "mcp")
                or path.name.lower() in {"mcp.json", ".mcp.json", "mcp_config.json", "mcp_config.template.json"}
            ):
                for name, cfg in obj["servers"].items():
                    mcp(name, cfg)
            for name, cfg in opencode_servers(obj):
                mcp(name, cfg)

            if isinstance(obj.get("containers"), list) or isinstance(obj.get("initContainers"), list):
                sockets = set()
                for v in _list(obj.get("volumes")):
                    if isinstance(v, dict) and isinstance(v.get("hostPath"), dict) and _socket(v["hostPath"].get("path")):
                        sockets.add(str(v.get("name")))
                containers = [c for key in ("containers", "initContainers", "ephemeralContainers")
                              for c in _list(obj.get(key)) if isinstance(c, dict)]
                ai_pod = _matches(context) or any(_description("", c) for c in _list(obj.get("containers")) if isinstance(c, dict))
                for c in containers:
                    own = _description(str(c.get("name") or ""), c)
                    proxy = any(_PROXY_NAME.search(str(c.get(k) or "")) for k in ("name", "image"))
                    # An AI workload's sidecar can expose the socket to the same agent.
                    is_ai = not proxy and (own or ai_pod)
                    if not is_ai:
                        continue
                    name = str(c.get("name") or (context[0] if context else "unknown"))
                    if any(isinstance(vm, dict) and str(vm.get("name")) in sockets for vm in _list(c.get("volumeMounts"))):
                        add("AI container", name, "Kubernetes hostPath")
                    cmd, args = c.get("command"), c.get("args")
                    if isinstance(cmd, list) or isinstance(args, list):
                        parts = [str(x) for x in _list(cmd) + _list(args)]
                        if _launch_socket({"command": parts}):
                            add("AI container", name, "container launch arguments")

            parent = str(parents[-1]).lower() if parents else ""
            grand = str(parents[-2]).lower() if len(parents) > 1 else ""
            if parent in _SANDBOX_KEYS or grand in _SANDBOX_KEYS:
                name = str(obj.get("name") or (parents[-1] if parents else "sandbox"))
                mounts = _list(obj.get("volumes")) + _list(obj.get("mounts"))
                if not _PROXY_NAME.search(name) and (
                    any(_socket(_volume(v)) for v in mounts) or _container_command(obj)
                ):
                    add("Agent runtime or sandbox", name, "sandbox configuration")

            for k, v in reversed(list(obj.items())):
                if isinstance(v, (dict, list)):
                    # Do not reinterpret Compose service lists as nested deployments unnecessarily.
                    stack.append((v, parents + (str(k),), context))
    return out


def _docs(path: Path, text: str) -> list:
    if path.suffix.lower() == ".toml":
        try:
            try:
                import tomllib
            except ImportError:
                from remmap import _vendor_tomli as tomllib
            return [tomllib.loads(text)]
        except (ValueError, RecursionError):
            return []
    f = _DocFile(path, text)
    f.parse({})
    return [d for _, d in f.docs]


def append_docker_socket_findings(result, target: str | Path) -> None:
    root = Path(target)
    if not root.exists():
        return
    paths = [root] if root.is_file() else iter_files(root)
    existing = {(f.rule_id, f.target, f.message) for f in result.findings if f.rule_id == RULE}
    remediation = RULES[RULE].remediation
    for path in paths:
        if path.is_symlink() or path.suffix.lower() not in {".json", ".yaml", ".yml", ".toml"}:
            continue
        if root.is_dir():
            try:
                parts = path.relative_to(root).parts[:-1]
            except ValueError:
                continue
            if any(p.lower() in _SKIP for p in parts):
                continue
        text = safe_read_text(path)
        if not text or not _MARKER.search(text):
            continue
        rel = rel_target(path, root)
        lines = text.splitlines()
        socket_lines = [i for i, line in enumerate(lines, 1)
                        if not line.lstrip().startswith(("#", "//")) and _MARKER.search(line)]
        for kind, name, method in analyze(_docs(path, text), path):
            start = next((i for i, line in enumerate(lines, 1) if name in line), 1)
            line = next((i for i in socket_lines if i >= start), socket_lines[0] if socket_lines else 1)
            message = (
                f"{kind} '{name}' mounts the host Docker socket ({method}). "
                "Access to the Docker daemon gives this workload control of the host, even with a read-only bind mount. "
                + remediation
            )
            key = (RULE, rel, message)
            if key in existing:
                continue
            existing.add(key)
            result.findings.append(make_finding(
                RULE, rel, message, line=line, evidence="host Docker socket",
                severity=Severity.HIGH, metadata={"configuration": method}))
