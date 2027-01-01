"""Opt-in, read-only, local inventory of user-level AI agent clients and extensions."""

from __future__ import annotations

import argparse
import errno
import json
import os
import re
import stat
import sys
import unicodedata
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit

from remmap.models import Finding, Severity

MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_TOTAL_BYTES = 32 * 1024 * 1024
MAX_FILES = 2000
MAX_ENTRIES = 20000
SCANNERS = ("mcp", "skill", "plugins")
REDACTED = "[REDACTED]"

SKILL_ROOTS: tuple[tuple[str, str], ...] = (
    ("claude-code", ".claude/skills"),
    ("cursor", ".cursor/skills"),
    ("windsurf", ".windsurf/skills"),
    ("codex", ".codex/skills"),
    ("gemini-cli", ".gemini/skills"),
    ("github-copilot", ".copilot/skills"),
    ("shared", ".agents/skills"),
    ("shared", ".config/agents/skills"),
)
PLUGIN_ROOTS: tuple[tuple[str, str], ...] = (
    ("claude-code", ".claude/plugins/cache"),
    ("claude-code", ".claude/plugins/local"),
    ("codex", ".codex/plugins/cache"),
    ("cursor", ".cursor/plugins"),
    ("gemini-cli", ".gemini/extensions"),
)
MANIFESTS = (
    ".claude-plugin/plugin.json",
    ".cursor-plugin/plugin.json",
    ".codex-plugin/plugin.json",
    ".antigravity-plugin/plugin.json",
    ".plugin/plugin.json",
)
CLIENT_ROOTS: tuple[tuple[str, str], ...] = (
    ("claude-code", ".claude"),
    ("cursor", ".cursor"),
    ("windsurf", ".codeium/windsurf"),
    ("codex", ".codex"),
    ("gemini-cli", ".gemini"),
    ("github-copilot", ".copilot"),
    ("continue", ".continue"),
    ("kiro", ".kiro"),
)
SKIP_DIRS = {"node_modules", "vendor", "__pycache__", "dist", "build", "sessions", "logs", "projects"}

_SENSITIVE = r"(?:token|secret|passw(?:or)?d|credential|api[_-]?key|apikey|authorization|auth|cookie|private[_-]?key|bearer)"
_SENSITIVE_NAME = re.compile(_SENSITIVE, re.IGNORECASE)
_URL = re.compile(r"""(?i)\b[a-z][a-z0-9+.-]*://[^\s"'<>]+""")
_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)" , re.DOTALL), REDACTED),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+"), r"\1 [REDACTED]"),
    (re.compile(r"""(?i)((?<![\w.-])[\w.-]{0,80}""" + _SENSITIVE + r"""[\w.-]*["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;}&]+)"""), r"\1[REDACTED]"),
    (re.compile(r"(?i)(--?[\w-]*" + _SENSITIVE + r"""[\w-]*)\s+(?:"[^"]*"|'[^']*'|[^\s]+)"""), r"\1 [REDACTED]"),
    (re.compile(r"\b(?:sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,}|xox[baprs]-[A-Za-z0-9-]{8,}|AKIA[A-Z0-9]{12,}|AIza[A-Za-z0-9_-]{20,})"), REDACTED),
    (re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"), REDACTED),
    (re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}\b"), "[REDACTED EMAIL]"),
)


def _origin(value: str) -> str | None:
    try:
        parsed = urlsplit(value)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https", "ws", "wss"} or not parsed.hostname:
            return None
        host = parsed.hostname
        if ":" in host:
            host = f"[{host}]"
        port = parsed.port
        return f"{scheme}://{host}" + (f":{port}" if port is not None else "")
    except ValueError:
        return None


def redact(value: str, home: str | None = None, *, path: bool = False) -> str:
    """Remove credentials, personal identifiers, and terminal control characters."""
    text = value
    if home and home not in {"/", os.sep}:
        text = text.replace(home, "~")
    text = re.sub(r"(?i)(?:/Users/|/home/|[A-Z]:[\\/]Users[\\/])[^/\\\s\"']+", "~", text)
    # Keep only the origin of URLs: paths can also contain credential tokens.
    text = _URL.sub(lambda m: _origin(m.group(0)) or REDACTED, text)
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    def opaque(match: re.Match[str]) -> str:
        token = match.group(0)
        if path:
            return "/".join(opaque_token(part) for part in token.split("/"))
        return opaque_token(token)

    def opaque_token(token: str) -> str:
        if len(token) >= 32 and any(c.isdigit() for c in token) and any(c.isalpha() for c in token):
            return REDACTED
        return token

    text = re.sub(r"(?<![A-Za-z0-9])[A-Za-z0-9_+/=-]{32,}(?![A-Za-z0-9])", opaque, text)
    return "".join(" " if unicodedata.category(c) in {"Cc", "Cf", "Cs", "Zl", "Zp"} else c for c in text)


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def locations() -> dict[str, Any]:
    """Return the fixed list of locations; this function does not inspect the filesystem."""
    from remmap.scanners.agents import _user_file_candidates

    clients: dict[str, str] = {"shared": "Shared agent skills"}
    configs: list[tuple[str, str, bool]] = []
    base = Path("inventory-home")
    for name, path, category, marker in _user_file_candidates(base):
        if category != "mcp":
            continue
        rel = path.relative_to(base).as_posix()
        # Do not inspect any directory primarily used for cloud credentials.
        if rel.startswith(".aws/"):
            continue
        client = _slug(name)
        clients[client] = name
        configs.append((client, rel, marker))
    return {"clients": clients, "configs": configs}


class _Skipped(Exception):
    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(reason)


def _linked(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)


class _Reader:
    def __init__(self, home: Path):
        self.home = home
        self.warnings: list[dict[str, str]] = []
        self.files = 0
        self.total = 0
        self.entries = 0
        self.cache: dict[str, str | None] = {}
        self.dir_fd = (
            os.name == "posix"
            and os.open in os.supports_dir_fd
            and os.stat in os.supports_dir_fd
            and os.scandir in os.supports_fd
            and hasattr(os, "O_NOFOLLOW")
            and hasattr(os, "O_DIRECTORY")
        )

    def warn(self, rel: str, reason: str) -> None:
        item = {"path": "~/" + rel if rel else "~", "reason": reason}
        if item not in self.warnings and len(self.warnings) < 100:
            self.warnings.append(item)

    @staticmethod
    def _parts(rel: str) -> tuple[str, ...]:
        parts = tuple(rel.split("/")) if rel else ()
        if any(p in {"", ".", ".."} or "\\" in p or "\x00" in p for p in parts):
            raise _Skipped("unsafe path")
        return parts

    def _error(self, exc: OSError) -> _Skipped:
        if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
            return _Skipped("symbolic link or non-directory path component")
        return _Skipped("unreadable path")

    @contextmanager
    def _parent(self, parts: tuple[str, ...]) -> Iterator[int | None]:
        fd: int | None = None
        try:
            if self.dir_fd:
                flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                fd = os.open(self.home, flags)
                for part in parts:
                    info = os.stat(part, dir_fd=fd, follow_symlinks=False)
                    if _linked(info):
                        raise _Skipped("symbolic link")
                    if not stat.S_ISDIR(info.st_mode):
                        raise _Skipped("non-directory path component")
                    next_fd = os.open(part, flags, dir_fd=fd)
                    os.close(fd)
                    fd = next_fd
            else:
                current = self.home
                for part in parts:
                    current = current / part
                    info = current.lstat()
                    if _linked(info):
                        raise _Skipped("symbolic link")
                    if not stat.S_ISDIR(info.st_mode):
                        raise _Skipped("non-directory path component")
            yield fd
        finally:
            if fd is not None:
                os.close(fd)

    def info(self, rel: str) -> os.stat_result | None:
        try:
            parts = self._parts(rel)
            with self._parent(parts[:-1]) as fd:
                if fd is not None:
                    info = os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
                else:
                    info = (self.home / Path(*parts)).lstat()
            if _linked(info):
                raise _Skipped("symbolic link")
            return info
        except FileNotFoundError:
            return None
        except _Skipped as exc:
            self.warn(rel, exc.reason)
        except OSError as exc:
            self.warn(rel, self._error(exc).reason)
        return None

    def is_dir(self, rel: str) -> bool:
        info = self.info(rel)
        return info is not None and stat.S_ISDIR(info.st_mode)

    def list_dir(self, rel: str) -> dict[str, os.stat_result]:
        result: dict[str, os.stat_result] = {}
        try:
            parts = self._parts(rel)
            with self._parent(parts) as fd:
                target: Any = fd if fd is not None else self.home / Path(*parts)
                with os.scandir(target) as entries:
                    for entry in entries:
                        self.entries += 1
                        if self.entries > MAX_ENTRIES:
                            self.warn(rel, "directory entry limit reached")
                            break
                        try:
                            info = entry.stat(follow_symlinks=False)
                        except OSError:
                            self.warn(f"{rel}/{entry.name}", "unreadable path")
                            continue
                        result[entry.name] = info
        except FileNotFoundError:
            pass
        except _Skipped as exc:
            self.warn(rel, exc.reason)
        except OSError as exc:
            self.warn(rel, self._error(exc).reason)
        return dict(sorted(result.items()))

    def subdirs(self, rel: str, entries: dict[str, os.stat_result]) -> list[str]:
        out = []
        for name, info in entries.items():
            if name.startswith(".") or name.lower() in SKIP_DIRS:
                continue
            child = f"{rel}/{name}"
            if _linked(info):
                self.warn(child, "symbolic link")
            elif stat.S_ISDIR(info.st_mode):
                out.append(child)
        return out

    def read(self, rel: str) -> str | None:
        if rel in self.cache:
            return self.cache[rel]
        self.cache[rel] = None
        try:
            parts = self._parts(rel)
            with self._parent(parts[:-1]) as parent:
                full = self.home / Path(*parts)
                info = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False) if parent is not None else full.lstat()
                self._check_file(info)
                if self.files >= MAX_FILES or self.total + info.st_size > MAX_TOTAL_BYTES:
                    raise _Skipped("inventory size limit reached")
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
                fd = os.open(parts[-1], flags, dir_fd=parent) if parent is not None else os.open(full, flags)
                with os.fdopen(fd, "rb") as handle:
                    opened = os.fstat(handle.fileno())
                    self._check_file(opened)
                    if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                        raise _Skipped("file changed during inventory")
                    raw = handle.read(MAX_FILE_BYTES + 1)
                if len(raw) > MAX_FILE_BYTES or self.total + len(raw) > MAX_TOTAL_BYTES:
                    raise _Skipped("inventory size limit reached")
                self.files += 1
                self.total += len(raw)
                if b"\x00" in raw:
                    raise _Skipped("binary file")
                text = raw.decode("utf-8-sig")
                self.cache[rel] = text
                return text
        except FileNotFoundError:
            return None
        except UnicodeDecodeError:
            self.warn(rel, "invalid UTF-8")
        except _Skipped as exc:
            self.warn(rel, exc.reason)
        except OSError as exc:
            self.warn(rel, self._error(exc).reason)
        return None

    @staticmethod
    def _check_file(info: os.stat_result) -> None:
        if _linked(info):
            raise _Skipped("symbolic link")
        if not stat.S_ISREG(info.st_mode):
            raise _Skipped("not a regular file")
        if info.st_nlink > 1:
            raise _Skipped("hard link")
        if info.st_size > MAX_FILE_BYTES:
            raise _Skipped("file too large")


def _project_server(cfg: Any) -> dict[str, Any] | None:
    """Keep only fields needed for inventory and checks; discard credential mappings."""
    if not isinstance(cfg, dict):
        return None
    out: dict[str, Any] = {}
    command = cfg.get("command")
    args = cfg.get("args")
    if isinstance(command, dict):
        args = command.get("args", args)
        nested_env = command.get("env")
        out["_env_count"] = len(nested_env) if isinstance(nested_env, dict) else 0
        command = command.get("path")
    arg_list: list[Any] = list(args) if isinstance(args, list) else []
    if isinstance(command, list) and command:
        arg_list = list(command[1:]) + arg_list
        command = command[0]
    if isinstance(command, str):
        out["command"] = redact(command)

    cleaned: list[str] = []
    skip = False
    for arg in arg_list:
        if isinstance(arg, (int, float)) and not isinstance(arg, bool):
            arg = str(arg)
        if not isinstance(arg, str):
            continue
        if skip:
            cleaned.append(REDACTED)
            skip = False
            continue
        if arg.startswith("-") and _SENSITIVE_NAME.search(arg.split("=", 1)[0]):
            if "=" in arg:
                cleaned.append(arg.split("=", 1)[0] + "=" + REDACTED)
            else:
                cleaned.append(arg)
                skip = True
            continue
        cleaned.append(redact(arg))
    if args is not None or cleaned:
        out["args"] = cleaned

    for key in ("url", "serverUrl", "httpUrl", "sseUrl", "endpoint"):
        if isinstance(cfg.get(key), str) and cfg[key]:
            origin = _origin(cfg[key])
            if origin:
                out[key] = redact(origin)
    for key in (
        "disabled", "enabled", "verify_ssl", "tls_verify", "inheritEnv", "inherit_env",
        "passAllEnv", "pass_all_env", "sharedMemory", "shared_memory",
        "crossSessionContext", "cross_session_context", "validate_origin",
        "code_mode", "dynamic_execution",
    ):
        if isinstance(cfg.get(key), bool):
            out[key] = cfg[key]
    for key in ("contextScope", "context_scope"):
        if isinstance(cfg.get(key), str) and cfg[key].lower() in {"global", "all", "shared"}:
            out[key] = cfg[key]
    if isinstance(cfg.get("host"), str):
        out["host"] = redact(cfg["host"])
    cors = cfg.get("cors") or cfg.get("allowed_origins")
    if cors == "*" or (isinstance(cors, list) and "*" in cors):
        out["cors"] = "*"
    oauth = cfg.get("oauth")
    if isinstance(oauth, dict):
        out["oauth"] = {k: oauth[k] for k in ("pkce", "validate_state", "state") if isinstance(oauth.get(k), bool)}
        if isinstance(oauth.get("code_challenge_method"), str) and oauth["code_challenge_method"].upper() == "PLAIN":
            out["oauth"]["code_challenge_method"] = "PLAIN"
    for key in ("autoApprove", "alwaysAllow"):
        value = cfg.get(key)
        if isinstance(value, list):
            out[key] = [redact(x) for x in value if isinstance(x, str)]
    out["_env_count"] = out.get("_env_count", 0) + sum(
        len(cfg[k]) for k in ("env", "environment") if isinstance(cfg.get(k), dict)
    )
    out["_header_count"] = sum(
        len(cfg[k]) for k in ("headers", "http_headers", "httpHeaders") if isinstance(cfg.get(k), dict)
    )
    if cfg.get("env") == "*":
        out["inherit_env"] = True
    return out


def _servers(doc: Any, client: str, *, bare: bool = False) -> dict[str, dict[str, Any]]:
    if not isinstance(doc, dict):
        return {}
    value: Any = None
    keys = ["mcpServers", "mcp_servers", "context_servers", "amp.mcpServers"]
    if client.startswith("vs-code") or client in {"cursor", "github-copilot"}:
        keys.append("servers")
    keys.append("mcp")
    for key in keys:
        if key in doc:
            value = doc[key]
            break
    else:
        if bare and not any(k in doc for k in ("name", "version")):
            value = doc
        elif bare:
            # A bare plugin MCP file may contain a server literally named "name".
            value = {k: v for k, v in doc.items() if isinstance(v, dict)}
    if isinstance(value, dict) and isinstance(value.get("servers"), dict) and "mcp" in doc and value is doc.get("mcp"):
        value = value["servers"]
    result: dict[str, dict[str, Any]] = {}
    if isinstance(value, list):
        for index, item in enumerate(value):
            if isinstance(item, dict):
                projected = _project_server(item)
                if projected is not None:
                    name = str(index)
                    while name in result:
                        name += "_"
                    if isinstance(item.get("name"), str):
                        name = item["name"]
                        suffix = 2
                        original = name
                        while name in result:
                            name = f"{original} ({suffix})"
                            suffix += 1
                    result[name] = projected
    elif isinstance(value, dict):
        for name, cfg in value.items():
            projected = _project_server(cfg)
            if projected is not None:
                result[str(name)] = projected
    return result


def _load(reader: _Reader, rel: str) -> dict[str, Any] | None:
    text = reader.read(rel)
    if text is None:
        return None
    try:
        if rel.endswith(".toml"):
            try:
                import tomllib  # type: ignore[import-not-found]
            except ImportError:
                from remmap import _vendor_tomli as tomllib  # type: ignore[no-redef]
            doc: Any = tomllib.loads(text)
        else:
            doc = json.loads(text)
    except (ValueError, RecursionError):
        reader.warn(rel, "unsupported or invalid configuration format")
        return None
    if not isinstance(doc, dict):
        reader.warn(rel, "configuration root is not an object")
        return None
    return doc


class _Inventory:
    def __init__(self, reader: _Reader, selected: set[str], scanners: tuple[str, ...], names: dict[str, str]):
        self.r = reader
        self.selected = selected
        self.scanners = scanners
        self.names = names
        self.clients: dict[str, dict[str, Any]] = {}
        self.mcp: list[dict[str, Any]] = []
        self.skills: list[dict[str, Any]] = []
        self.plugins: list[dict[str, Any]] = []
        self.findings: list[dict[str, Any]] = []
        self.used: list[str] = []
        self._seen_findings: set[str] = set()
        self._seen_skills: set[str] = set()

    def mark(self, client: str, rel: str) -> None:
        entry = self.clients.setdefault(client, {"id": client, "name": self.names.get(client, client), "sources": []})
        path = "~/" + rel
        if path not in entry["sources"]:
            entry["sources"].append(path)

    def add_findings(self, scanner: str, client: str, findings: list[Finding], targets: dict[str, str], item: str | None = None) -> None:
        from remmap.rules import RULES

        if scanner not in self.used:
            self.used.append(scanner)
        for finding in findings:
            meta = RULES.get(finding.rule_id)
            if meta is None:
                continue
            # Canonical descriptions prevent source text or credentials from reaching output.
            out = {
                "rule_id": finding.rule_id,
                "scanner": scanner,
                "severity": finding.severity.value,
                "title": meta.title,
                "message": meta.description,
                "target": targets.get(finding.target, next(iter(targets.values()), "~")),
                "client": client,
                "item": item,
                "line": 1 if scanner == "mcp" else finding.line,
                "remediation": meta.remediation,
            }
            key = json.dumps(out, sort_keys=True)
            if key not in self._seen_findings:
                self._seen_findings.add(key)
                self.findings.append(out)

    def add_servers(self, client: str, rel: str, servers: dict[str, dict[str, Any]], scope: str) -> None:
        from remmap.scanners.mcp import _audit_mcp_json

        for name, cfg in servers.items():
            url = next((cfg[k] for k in ("url", "serverUrl", "httpUrl", "sseUrl", "endpoint") if cfg.get(k)), None)
            command = cfg.get("command")
            executable = None
            if isinstance(command, str) and command.strip():
                executable = re.split(r"[\\/]", command.split()[0])[-1]
            entry = {
                "client": client,
                "name": name,
                "source": "~/" + rel,
                "scope": scope,
                "transport": "remote" if url else ("stdio" if command else "unknown"),
                "command": executable,
                "endpoint": url,
                "enabled": cfg.get("disabled") is not True and cfg.get("enabled") is not False,
                "env_count": cfg.get("_env_count", 0),
                "header_count": cfg.get("_header_count", 0),
            }
            self.mcp.append(entry)
            if "mcp" in self.scanners:
                scan_cfg = {k: v for k, v in cfg.items() if not k.startswith("_")}
                display = "~/" + rel
                try:
                    findings = _audit_mcp_json({"mcpServers": {name: scan_cfg}}, display, json.dumps({"mcpServers": {name: scan_cfg}}, indent=2))
                except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
                    self.r.warn(rel, "MCP configuration could not be fully checked")
                    findings = []
                self.add_findings("mcp", client, findings, {display: display}, item=name)

    def config(self, client: str, rel: str, marker: bool) -> None:
        info = self.r.info(rel)
        if info is None:
            return
        if rel.endswith((".yaml", ".yml")):
            self.mark(client, rel)
            self.r.warn(rel, "YAML configuration is not read by this inventory")
            return
        doc = _load(self.r, rel)
        if doc is None:
            if not marker:
                self.mark(client, rel)
            return
        if marker and not any(k in doc for k in ("context_servers", "mcp", "mcpServers")):
            return
        self.mark(client, rel)
        self.add_servers(client, rel, _servers(doc, client, bare=client == "continue" and "/mcpServers/" in rel), "user")
        if client == "claude-code" and rel == ".claude.json":
            projects = doc.get("projects")
            if isinstance(projects, dict):
                for project in projects.values():
                    if isinstance(project, dict) and isinstance(project.get("mcpServers"), dict):
                        # Project paths are personal and are never included in the report.
                        self.add_servers(client, rel, _servers({"mcpServers": project["mcpServers"]}, client), "project")

    def add_skill(self, client: str, rel: str, scope: str = "user") -> str | None:
        if rel in self._seen_skills:
            return None
        text = self.r.read(rel)
        if text is None:
            return None
        self._seen_skills.add(rel)
        path = PurePosixPath(rel)
        name = path.parent.name
        self.mark(client, rel)
        self.skills.append({"client": client, "name": name, "source": "~/" + rel, "scope": scope})
        if "skill" in self.scanners:
            from remmap.scanners.skill import scan_skill

            # Use a neutral logical path so local directory names do not influence checks.
            logical = "skills/entry/SKILL.md"
            result = scan_skill(logical, content=text)
            self.add_findings("skill", client, result.findings, {logical: "~/" + rel}, item=name)
        return text

    def skill_tree(self, client: str, rel: str, scope: str = "user", depth: int = 0) -> dict[str, str]:
        found: dict[str, str] = {}
        if self.r.entries > MAX_ENTRIES:
            return found
        entries = self.r.list_dir(rel)
        if "SKILL.md" in entries:
            child = f"{rel}/SKILL.md"
            text = self.add_skill(client, child, scope)
            if text is not None:
                found[child] = text
        for child in self.r.subdirs(rel, entries):
            if depth < 4:
                found.update(self.skill_tree(client, child, scope, depth + 1))
            else:
                self.r.warn(child, "directory depth limit reached")
        return found

    def plugin_tree(self, client: str, rel: str, depth: int = 0) -> None:
        if self.r.entries > MAX_ENTRIES:
            return
        entries = self.r.list_dir(rel)
        manifests: list[str] = []
        for manifest in MANIFESTS:
            directory = manifest.split("/", 1)[0]
            if directory in entries:
                manifests.append(manifest)
        if client == "gemini-cli" and "gemini-extension.json" in entries:
            manifests.append("gemini-extension.json")
        if "plugin.json" in entries:
            manifests.append("plugin.json")
        for manifest in manifests:
            path = f"{rel}/{manifest}"
            doc = _load(self.r, path)
            if doc is None:
                continue
            if manifest == "plugin.json" and not any(k in doc for k in ("skills", "hooks", "mcpServers", "agents", "commands")):
                continue
            self.plugin(client, rel, path, manifest, doc)
            return
        for child in self.r.subdirs(rel, entries):
            if depth < 5:
                self.plugin_tree(client, child, depth + 1)
            else:
                self.r.warn(child, "directory depth limit reached")

    def plugin(self, client: str, rel: str, path: str, manifest: str, doc: dict[str, Any]) -> None:
        self.mark(client, path)
        name = doc.get("name") if isinstance(doc.get("name"), str) and doc.get("name") else PurePosixPath(rel).name
        version = doc.get("version")
        if not isinstance(version, str) or not re.fullmatch(r"v?\d+(?:\.\d+){0,3}(?:[-+][A-Za-z0-9.-]{1,40})?", version):
            version = None

        clean: dict[str, Any] = {"name": name}
        for key in ("skills", "agents", "hooks", "mcpServers", "commands", "rules"):
            value = doc.get(key)
            if isinstance(value, str):
                clean[key] = _clean_reference(value)
            elif isinstance(value, list):
                clean[key] = [_clean_reference(v) for v in value if isinstance(v, str)]
        if isinstance(doc.get("hooks"), dict):
            clean["hooks"] = _clean_hooks(doc["hooks"])

        def scan_copy(servers: dict[str, dict[str, Any]]) -> dict[str, Any]:
            return {n: {k: v for k, v in cfg.items() if not k.startswith("_")} for n, cfg in servers.items()}

        server_docs: list[tuple[str, str, dict[str, dict[str, Any]]]] = []
        if isinstance(doc.get("mcpServers"), dict):
            inline = _servers({"mcpServers": doc["mcpServers"]}, client)
            clean["mcpServers"] = scan_copy(inline)
            server_docs.append((path, manifest, inline))

        for component in ("mcp.json", ".mcp.json"):
            component_path = f"{rel}/{component}"
            if self.r.info(component_path) is not None:
                data = _load(self.r, component_path)
                if data is not None:
                    nested = next(
                        (data[k] for k in ("mcpServers", "mcp_servers", "servers") if isinstance(data.get(k), (dict, list))),
                        None,
                    )
                    if nested is not None:
                        servers = _servers({"mcpServers": nested}, client)
                    else:
                        servers = _servers({"mcpServers": {k: v for k, v in data.items() if isinstance(v, dict)}}, client)
                    server_docs.append((component_path, component, servers))

        files: dict[str, str] = {manifest: json.dumps(clean, indent=2)}
        for _, component, servers in server_docs:
            if component != manifest:
                files[component] = json.dumps({"mcpServers": scan_copy(servers)}, indent=2)

        hook_path = f"{rel}/hooks/hooks.json"
        if self.r.info(hook_path) is not None:
            hooks = _load(self.r, hook_path)
            if hooks is not None:
                hook_doc = hooks.get("hooks", hooks)
                if isinstance(hook_doc, dict):
                    files["hooks/hooks.json"] = json.dumps({"hooks": _clean_hooks(hook_doc)}, indent=2)

        for key in ("hooks", "mcpServers"):
            value = doc.get(key)
            if isinstance(value, str):
                normalized = value.removeprefix("./")
                defaults = {"hooks/hooks.json"} if key == "hooks" else {"mcp.json", ".mcp.json"}
                if normalized not in defaults:
                    self.r.warn(path, f"custom {key} reference is not read; only default plugin component files are included")

        for source, _, servers in server_docs:
            self.add_servers(client, source, servers, "plugin")

        skills_path = f"{rel}/skills"
        skills = self.skill_tree(client, skills_path, "plugin") if self.r.is_dir(skills_path) else {}
        target_map = {manifest: "~/" + path}
        target_map.update({component: "~/" + source for source, component, _ in server_docs})
        if "hooks/hooks.json" in files:
            target_map["hooks/hooks.json"] = "~/" + hook_path
        for source, text in skills.items():
            component = source[len(rel) + 1:]
            files[component] = text
            target_map[component] = "~/" + source

        self.plugins.append({
            "client": client,
            "name": name,
            "version": version,
            "source": "~/" + path,
            "mcp_servers": sum(len(servers) for _, _, servers in server_docs),
            "skills": len(skills),
        })
        if "plugins" in self.scanners:
            from remmap.scanners.plugin_manifest import scan_plugin_content

            try:
                findings = scan_plugin_content(files, manifest)
            except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
                self.r.warn(path, "plugin could not be fully checked")
                findings = []
            self.add_findings("plugins", client, findings, target_map, item=name)


def _clean_reference(value: str) -> str:
    """Retain whether a plugin reference escapes its bundle without retaining credentials."""
    if value.startswith(("/", "~")) or re.match(r"^[A-Za-z]:[\\/]", value) or "://" in value:
        return "~/external-component"
    normalized = value.replace("\\", "/")
    if ".." in normalized.split("/"):
        return "../external-component"
    return redact(value, path=True)


def _clean_hooks(hooks: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for event, items in hooks.items():
        if not isinstance(items, list):
            continue
        cleaned: list[Any] = []
        for item in items:
            if isinstance(item, str):
                cleaned.append(redact(item))
            elif isinstance(item, dict):
                out: dict[str, Any] = {}
                if isinstance(item.get("command"), str):
                    out["command"] = redact(item["command"])
                if isinstance(item.get("hooks"), list):
                    out["hooks"] = [
                        {"command": redact(inner["command"])}
                        for inner in item["hooks"]
                        if isinstance(inner, dict) and isinstance(inner.get("command"), str)
                    ]
                cleaned.append(out)
        result[redact(str(event))] = cleaned
    return result


def discover_inventory(
    home_dir: str | Path | None = None,
    *,
    allow_user_inventory: bool = False,
    clients: list[str] | tuple[str, ...] | None = None,
    scanners: list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Build a local inventory. Requires explicit opt-in before any home-directory access."""
    if allow_user_inventory is not True:
        raise PermissionError("Inventory requires explicit opt-in with --allow-user-inventory.")
    spec = locations()
    names: dict[str, str] = spec["clients"]
    selected = set(clients) if clients else set(names)
    unknown = selected - set(names)
    if unknown:
        raise ValueError("Unknown client. Use 'remmap inventory --list-locations' to see supported clients.")
    chosen = SCANNERS if scanners is None else tuple(dict.fromkeys(scanners))
    if any(s not in SCANNERS for s in chosen):
        raise ValueError("Unknown inventory scanner. Choose from: mcp, skill, plugins.")

    home = Path(home_dir).expanduser() if home_dir is not None else Path.home()
    # The user may place the home directory itself behind a link; links below it are not followed.
    home = home.resolve(strict=True)
    if not home.is_dir():
        raise ValueError("The inventory home must be a directory.")
    reader = _Reader(home)
    inv = _Inventory(reader, selected, chosen, names)

    for client, rel in CLIENT_ROOTS:
        if client in selected and reader.is_dir(rel):
            inv.mark(client, rel)
    for client, rel, marker in spec["configs"]:
        if client in selected:
            inv.config(client, rel, marker)
    if "continue" in selected:
        rel = ".continue/mcpServers"
        if reader.is_dir(rel):
            for name in reader.list_dir(rel):
                if name.endswith((".json", ".yaml", ".yml")) and not name.startswith("."):
                    inv.config("continue", f"{rel}/{name}", False)
    for client, rel in SKILL_ROOTS:
        if client in selected and reader.is_dir(rel):
            inv.skill_tree(client, rel)
    for client, rel in PLUGIN_ROOTS:
        if client in selected and reader.is_dir(rel):
            inv.plugin_tree(client, rel)

    report: dict[str, Any] = {
        "schema_version": 1,
        "command": "inventory",
        "mode": "local-read-only",
        "clients": [inv.clients[k] for k in sorted(inv.clients)],
        "mcp_servers": inv.mcp,
        "skills": inv.skills,
        "plugins": inv.plugins,
        "scanners_selected": list(chosen),
        "scanners_run": inv.used,
        "files_read": reader.files,
        "findings": inv.findings,
        "warnings": reader.warnings,
        "summary": {
            "clients": len(inv.clients),
            "mcp_servers": len(inv.mcp),
            "skills": len(inv.skills),
            "plugins": len(inv.plugins),
            "findings": len(inv.findings),
        },
    }

    def clean(value: Any, path: bool = False) -> Any:
        if isinstance(value, str):
            return redact(value, str(home), path=path)
        if isinstance(value, list):
            return [clean(v, path) for v in value]
        if isinstance(value, dict):
            return {k: clean(v, k in {"source", "sources", "path", "target"}) for k, v in value.items()}
        return value

    return clean(report)


def format_inventory(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        "RemMap local agent inventory (read-only)",
        (f"{summary['clients']} clients, {summary['mcp_servers']} MCP servers, "
        f"{summary['skills']} skills, {summary['plugins']} plugins, {summary['findings']} findings"),
    ]
    for client in report["clients"]:
        lines.append(f"\n{client['name']} [{client['id']}]")
        for label, key in (("MCP", "mcp_servers"), ("Skill", "skills"), ("Plugin", "plugins")):
            for item in report[key]:
                if item["client"] == client["id"]:
                    detail = ""
                    if key == "mcp_servers":
                        detail = f" ({item['transport']}"
                        endpoint = item.get("endpoint") or item.get("command")
                        if endpoint:
                            detail += f": {endpoint}"
                        if not item["enabled"]:
                            detail += ", disabled"
                        detail += ")"
                    lines.append(f"  {label}: {item['name']}{detail} - {item['source']}")
    if report["findings"]:
        lines.append("\nFindings")
        for f in report["findings"]:
            item = f" [{f['item']}]" if f.get("item") else ""
            lines.append(f"  {f['severity'].upper()} {f['rule_id']} {f['title']} - {f['target']}{item}")
    if report["warnings"]:
        lines.append("\nSkipped or partial")
        for warning in report["warnings"]:
            lines.append(f"  {warning['path']}: {warning['reason']}")
    return "\n".join(lines) + "\n"


def add_inventory_parser(sub: Any) -> None:
    p = sub.add_parser(
        "inventory",
        help="Opt-in, read-only local inventory of user-level AI agents, MCP servers, skills, and plugins.",
        description="Inventory known user-level agent locations locally. Requires --allow-user-inventory.",
        allow_abbrev=False,
    )
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--allow-user-inventory", action="store_true", help="Explicitly allow reading known agent configuration locations.")
    mode.add_argument("--list-locations", action="store_true", help="Show supported locations without accessing the home directory.")
    p.add_argument("--home", default=None, help="Inventory this home directory instead of the current user's home.")
    p.add_argument("--client", action="append", default=None, help="Limit inventory to a client ID (repeatable).")
    checks = p.add_mutually_exclusive_group()
    checks.add_argument("--inventory-only", action="store_true", help="Report inventory without running scanners.")
    checks.add_argument("--scanners", nargs="+", choices=SCANNERS, default=None, help="Choose scanners to run (default: mcp skill plugins).")
    p.add_argument("-f", "--format", choices=("text", "json"), default="text")
    p.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "info", "none"), default="none")


def run_inventory_command(args: argparse.Namespace) -> int:
    if args.list_locations:
        spec = locations()
        data = [
            {"client": c, "category": "mcp", "path": "~/" + p}
            for c, p, _ in spec["configs"]
        ]
        data.append({"client": "continue", "category": "mcp", "path": "~/.continue/mcpServers/*.json"})
        data.extend({"client": c, "category": "client", "path": "~/" + p} for c, p in CLIENT_ROOTS)
        data.extend({"client": c, "category": "skill", "path": "~/" + p} for c, p in SKILL_ROOTS)
        data.extend({"client": c, "category": "plugin", "path": "~/" + p} for c, p in PLUGIN_ROOTS)
        if args.format == "json":
            sys.stdout.write(json.dumps({"locations": data}, indent=2) + "\n")
        else:
            for item in data:
                sys.stdout.write(f"{item['client']}\t{item['category']}\t{item['path']}\n")
        return 0
    if not args.allow_user_inventory:
        sys.stderr.write("Inventory is opt-in. Run 'remmap inventory --allow-user-inventory' to read known local agent locations, or 'remmap inventory --list-locations' to preview them.\n")
        return 2
    if args.inventory_only and args.fail_on != "none":
        sys.stderr.write("--fail-on cannot be combined with --inventory-only.\n")
        return 2
    try:
        report = discover_inventory(
            args.home,
            allow_user_inventory=True,
            clients=args.client,
            scanners=[] if args.inventory_only else args.scanners,
        )
    except ValueError as exc:
        sys.stderr.write(f"Inventory error: {redact(str(exc))}\n")
        return 2
    except (OSError, RuntimeError):
        sys.stderr.write("Inventory error: unable to access the selected home directory.\n")
        return 2
    sys.stdout.write(json.dumps(report, indent=2) + "\n" if args.format == "json" else format_inventory(report))
    if args.fail_on != "none":
        threshold = Severity(args.fail_on).rank
        if any(Severity(f["severity"]).rank >= threshold for f in report["findings"]):
            return 1
    return 0
