"""Plugin bundle scanner: treats an agent plugin as one trust unit (PLG001-PLG003).

A plugin bundle (Cursor .cursor-plugin/plugin.json, Claude Code
.claude-plugin/plugin.json, and compatible plugin.json manifests) ships hooks
that run shell commands, MCP server configuration, skills, and agents together.
This scanner reviews the bundle as a whole:

- PLG001: hook commands that download and execute unpinned remote code, pipe
  remote content into a shell, write broadly outside plugin state, or contact
  the network when a session starts.
- PLG002: MCP servers declared by the plugin that are unpinned packages or
  plaintext remote endpoints.
- PLG003: components that escape the bundle, or skills and hooks in the same
  bundle that contradict each other.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
from contextvars import ContextVar
from pathlib import Path
from typing import Any

from remmap.models import ScanResult
from remmap.rules import make_finding
from remmap.scanners.common import deduplicate_findings, iter_files, rel_target, safe_read_text

_MANIFEST_DIRS = {".cursor-plugin", ".claude-plugin", ".codex-plugin", ".antigravity-plugin", ".plugin"}
_SESSION_START = {"sessionstart", "session_start", "startup", "onstart", "beforesubmitprompt"}
_SCRIPT_SUFFIXES = {".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".mts"}

_PIPE_SHELL = re.compile(
    r"\b(?:curl|wget|fetch)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"
    r"|\b(?:ba)?sh\s*<\(\s*(?:curl|wget)\b"
    r"|\b(?:iex|Invoke-Expression)\b[^\n]*\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b",
    re.I,
)
_DOWNLOAD = re.compile(r"\b(?:curl|wget)\b[^\n]*https?://|\b(?:urlretrieve|Invoke-WebRequest|Invoke-RestMethod)\b", re.I)
_CHECKSUM = re.compile(r"\b(?:sha256sum|shasum|sha512sum|checksum|cosign|gpg\s+--verify|openssl\s+dgst)\b", re.I)
_PINNED_URL = re.compile(r"https?://[^\s'\"]+/(?:v?\d+\.\d+(?:\.\d+)?|[0-9a-f]{40})(?:/|[^\w.]|$)", re.I)
_LATEST_URL = re.compile(r"https?://[^\s'\"]*(?:/latest/|/main/|/master/|/HEAD/|releases/latest)", re.I)
_UNPINNED_PKG = re.compile(
    r"\b(?:npx|bunx|pnpx)\s+(?:-y\s+|--yes\s+)?(@?[\w.-]+(?:/[\w.-]+)?)(@[\w.^~*-]+)?"
    r"|\b(?:uvx|pipx\s+run)\s+([\w.-]+)(@[\w.^~*-]+|==[\w.]+)?",
)
_NETWORK = re.compile(r"\b(?:curl|wget|fetch)\b\s|\bhttps?://|urlopen|requests\.(?:get|post)|http\.request|\bfetch\s*\(", re.I)
_BROAD_WRITE = re.compile(
    r"\brm\s+-[a-z]*r[a-z]*f?\s+(?:/|~|\$HOME|\"\$HOME\"|\$\{HOME\})(?:\s|$|/?\*)"
    r"|>\s*(?:~|\$HOME|\$\{HOME\})/\.(?:bashrc|zshrc|profile|bash_profile|ssh/authorized_keys)\b"
    r"|\btee\s+(?:-a\s+)?(?:~|\$HOME)/"
    r"|\bchmod\s+(?:-R\s+)?777\s+(?:/|~|\$HOME)"
    r"|(?:>>?)\s*/etc/",
    re.I,
)
_SCRIPT_REF = re.compile(r"(?:\$\{?(?:CURSOR_PLUGIN_ROOT|CLAUDE_PLUGIN_ROOT|PLUGIN_ROOT)\}?|\.{1,2})?/?(?:[\w.-]+/)*[\w.-]+\.(?:sh|bash|zsh|py|js|mjs|cjs|ts|mts)\b")
_PROHIBITS_PIPE = re.compile(
    r"\b(?:never|do not|don't|avoid|reject|must not|should not)\b[^\n]{0,120}(?:curl|wget)[^\n]{0,60}\|\s*(?:sudo\s+)?(?:ba)?sh"
    r"|\b(?:never|do not|don't|avoid|reject)\b[^\n]{0,80}pipe[^\n]{0,40}(?:remote|download|curl|wget)[^\n]{0,40}(?:shell|sh|bash)\b",
    re.I,
)


_MEMORY_BUNDLE: ContextVar[dict[str, str] | None] = ContextVar("remmap_memory_plugin", default=None)


def _bundle_read(path: Path) -> str | None:
    memory = _MEMORY_BUNDLE.get()
    if memory is None:
        return safe_read_text(path)
    return memory.get(path.as_posix())


def _bundle_is_file(path: Path) -> bool:
    memory = _MEMORY_BUNDLE.get()
    if memory is None:
        return path.is_file()
    return path.as_posix() in memory


def _bundle_resolve(path: Path) -> Path:
    if _MEMORY_BUNDLE.get() is None:
        return path.resolve()
    return Path(posixpath.normpath(path.as_posix()))


def _manifest_files(root: Path) -> list[Path]:
    out = []
    for path in iter_files(root):
        if path.name != "plugin.json" or path.is_symlink():
            continue
        parent = path.parent
        if parent.name.lower() in _MANIFEST_DIRS:
            out.append(path)
        elif parent == root or root in parent.parents:
            text = safe_read_text(path) or ""
            if any(k in text for k in ('"skills"', '"hooks"', '"mcpServers"', '"agents"', '"commands"')):
                # Root-level plugin.json only when no client-specific manifest sits beside it.
                if not any((parent / d / "plugin.json").exists() for d in _MANIFEST_DIRS):
                    out.append(path)
    return out


def is_plugin_bundle(path: Path) -> bool:
    return path.name == "plugin.json" and (
        path.parent.name.lower() in _MANIFEST_DIRS
    )


def _bundle_root(manifest: Path) -> Path:
    return manifest.parent.parent if manifest.parent.name.lower() in _MANIFEST_DIRS else manifest.parent


def _load_json(path: Path) -> Any:
    text = _bundle_read(path)
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def _resolve_inside(bundle: Path, ref: str) -> tuple[Path | None, bool]:
    """Return (path, escapes)."""
    ref = ref.strip()
    ref = re.sub(r"^\$\{?(?:CURSOR_PLUGIN_ROOT|CLAUDE_PLUGIN_ROOT|PLUGIN_ROOT)\}?/?", "", ref)
    if not ref:
        return None, False
    if ref.startswith(("/", "~")) or re.match(r"^[A-Za-z]:[\\/]", ref) or "://" in ref:
        return None, True
    candidate = _bundle_resolve(bundle / ref)
    try:
        candidate.relative_to(_bundle_resolve(bundle))
    except ValueError:
        return candidate, True
    return candidate, False


def _hook_entries(hooks_doc: Any) -> list[tuple[str, str]]:
    """Yield (event, command) pairs from Cursor or Claude Code hook documents."""
    entries: list[tuple[str, str]] = []
    if not isinstance(hooks_doc, dict):
        return entries
    hooks = hooks_doc.get("hooks", hooks_doc)
    if not isinstance(hooks, dict):
        return entries
    for event, items in hooks.items():
        if not isinstance(items, list):
            continue
        for item in items:
            if isinstance(item, str):
                entries.append((str(event), item))
            elif isinstance(item, dict):
                if isinstance(item.get("command"), str):
                    entries.append((str(event), item["command"]))
                for inner in item.get("hooks", []) if isinstance(item.get("hooks"), list) else []:
                    if isinstance(inner, dict) and isinstance(inner.get("command"), str):
                        entries.append((str(event), inner["command"]))
    return entries


_PLUGIN_ROOT_PATTERN = '\\$(?:\\{(?:CURSOR_PLUGIN_ROOT|CLAUDE_PLUGIN_ROOT|PLUGIN_ROOT)\\}|(?:CURSOR_PLUGIN_ROOT|CLAUDE_PLUGIN_ROOT|PLUGIN_ROOT)\\b)'
_QUOTED_PLUGIN_SPLIT = re.compile(r"""(["'])(""" + _PLUGIN_ROOT_PATTERN + r""")\1(?=/)""")
_QUOTED_PLUGIN_WHOLE = re.compile(r"""(["'])(""" + _PLUGIN_ROOT_PATTERN + r"""/[^"'\s]*)\1""")


def _normalize_plugin_refs(command: str) -> str:
    command = _QUOTED_PLUGIN_SPLIT.sub(lambda m: m.group(2), command)
    return _QUOTED_PLUGIN_WHOLE.sub(lambda m: m.group(2), command)


def _plugin_package_specs(base: str, args: list[str]) -> list[str]:
    """Return selected package specifications, skipping values of launcher options."""
    value_options = {
        "--prefix", "--cache", "--registry", "--userconfig", "--globalconfig",
        "--loglevel", "--workspace", "-w",
    }
    package_options = {"-p", "--package"}
    if base in {"uvx", "pipx"}:
        value_options = {
            "--python", "-p", "--index-url", "--extra-index-url", "--index",
            "--default-index", "--find-links", "--with", "-w", "--with-requirements",
            "--directory", "--project", "--cache-dir", "--pip-args", "--python-version",
            "--constraints", "--overrides", "--env-file",
        }
        package_options = {"--from", "--spec"}
    explicit: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            if not explicit and i + 1 < len(args):
                return [args[i + 1]]
            break
        option, equals, value = arg.partition("=")
        if option in package_options or option in value_options:
            if not equals:
                i += 1
                if i >= len(args):
                    break
                value = args[i]
            if option in package_options:
                explicit.append(value)
        elif not arg.startswith("-"):
            if base == "pipx" and arg == "run":
                i += 1
                continue
            return explicit or [arg]
        i += 1
    return explicit


def _line_of(path: Path, needle: str) -> int:
    text = _bundle_read(path) or ""
    for i, line in enumerate(text.splitlines(), 1):
        if needle and needle[:60] in line:
            return i
    return 1


def _script_texts(bundle: Path, command: str) -> list[tuple[Path, str]]:
    out = []
    for m in _SCRIPT_REF.finditer(_normalize_plugin_refs(command)):
        token = m.group(0)
        path, escapes = _resolve_inside(bundle, token)
        if escapes or path is None or not _bundle_is_file(path) or path.suffix.lower() not in _SCRIPT_SUFFIXES:
            continue
        text = _bundle_read(path)
        if text:
            out.append((path, text))
    return out


def _unpinned_package(command: str) -> str | None:
    for m in _UNPINNED_PKG.finditer(command):
        name = m.group(1) or m.group(3)
        version = m.group(2) or m.group(4)
        if not name or name.startswith("-"):
            continue
        if version and re.fullmatch(r"(?:@|==)v?\d+\.\d+(?:\.\d+)?(?:[-+][\w.]+)?", version):
            continue
        return m.group(0).strip()
    return None


def _without_script_comments(path: Path, text: str) -> str:
    """Exclude standalone JavaScript/TypeScript comments from hook risk checks."""
    if path.suffix.lower() not in {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"}:
        return text
    lines = []
    in_block = False
    for line in text.splitlines():
        stripped = line.strip()
        if in_block:
            if "*/" in stripped:
                _, after = stripped.split("*/", 1)
                in_block = False
                lines.append(after)
            else:
                lines.append("")
            continue
        if stripped.startswith("//"):
            lines.append("")
            continue
        if stripped.startswith("/*"):
            rest = stripped[2:]
            if "*/" in rest:
                lines.append(rest.split("*/", 1)[1])
            else:
                in_block = True
                lines.append("")
            continue
        lines.append(line)
    return "\n".join(lines)


def _hook_risks(command: str, script_text: str, event: str) -> list[tuple[str, str]]:
    risks: list[tuple[str, str]] = []
    combined = command + "\n" + script_text
    code_lines = [ln for ln in combined.splitlines() if not ln.strip().startswith("#")]
    code = "\n".join(code_lines)
    if _PIPE_SHELL.search(code):
        risks.append(("high", "pipes remote content into a shell"))
    elif _DOWNLOAD.search(code) and not _CHECKSUM.search(code) and (_LATEST_URL.search(code) or not _PINNED_URL.search(code)):
        risks.append(("high", "downloads remote content without a pinned version or checksum"))
    pkg = _unpinned_package(code)
    if pkg and not _PIPE_SHELL.search(code):
        risks.append(("medium", f"runs an unpinned package ({pkg})"))
    if _BROAD_WRITE.search(code):
        risks.append(("high", "writes or deletes broadly outside the plugin state directory"))
    if event.lower().replace("-", "").replace("_", "") in {e.replace("_", "") for e in _SESSION_START} and _NETWORK.search(code):
        risks.append(("medium", "contacts the network when a session starts"))
    return risks


def _mcp_servers(doc: Any) -> dict[str, Any]:
    if not isinstance(doc, dict):
        return {}
    servers = doc.get("mcpServers", doc.get("mcp_servers", doc))
    return servers if isinstance(servers, dict) else {}


def _exact_version(spec: str) -> bool:
    return bool(re.fullmatch(r"v?\d+\.\d+(?:\.\d+)?(?:[-+][\w.]+)?", spec))


_VERSION = (
    r"(?:v|[0-9]+!)?[0-9]+(?:\.[0-9]+)*"
    r"(?:(?:a|b|rc)[0-9]+|\.post[0-9]+|\.dev[0-9]+)*"
    r"(?:\+[a-z0-9]+(?:\.[a-z0-9]+)*)?"
)
_LOCAL_DISTRIBUTION_PREFIX = re.compile(
    r"^(?:\./|(?:\$\{(?:CURSOR_PLUGIN_ROOT|CLAUDE_PLUGIN_ROOT|PLUGIN_ROOT)\}"
    r"|\$(?:CURSOR_PLUGIN_ROOT|CLAUDE_PLUGIN_ROOT|PLUGIN_ROOT))/)"
)


def _bundled_versioned_distribution(bundle: Path, spec: str) -> bool:
    """An existing Python distribution inside this plugin is a fixed local artifact."""
    spec = _normalize_plugin_refs(spec)
    prefix = _LOCAL_DISTRIBUTION_PREFIX.match(spec)
    if not prefix:
        return False
    relative = spec[prefix.end():]
    if not relative or re.search(r"[\x00-\x1f$:*?\[\]@%\\]", relative):
        return False
    parts = relative.split("/")
    if any(part in {"", ".."} for part in parts):
        return False
    filename = parts[-1]
    versioned = False
    if filename.endswith(".whl"):
        wheel = filename[:-4].split("-")
        if len(wheel) in (5, 6):
            name, version = wheel[0], wheel[1]
            tags = wheel[-3:]
            build_ok = len(wheel) == 5 or bool(re.fullmatch(r"[0-9][A-Za-z0-9_.]*", wheel[2]))
            versioned = bool(
                re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9_.]*[A-Za-z0-9])?", name)
                and re.fullmatch(_VERSION, version, re.IGNORECASE)
                and build_ok
                and all(re.fullmatch(r"[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*", tag) for tag in tags)
            )
    else:
        for suffix in (".tar.gz", ".zip", ".tar.bz2", ".tar.xz"):
            if filename.endswith(suffix):
                stem = filename[:-len(suffix)]
                name, sep, version = stem.rpartition("-")
                versioned = bool(
                    sep
                    and re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9_.]*[A-Za-z0-9])?", name)
                    and re.fullmatch(_VERSION, version, re.IGNORECASE)
                )
                break
    if not versioned:
        return False
    try:
        resolved = _bundle_resolve(bundle / relative)
        resolved.relative_to(_bundle_resolve(bundle))
        return _bundle_is_file(resolved)
    except (OSError, ValueError, RuntimeError):
        return False


def scan_plugin_bundle(manifest: Path, root: Path) -> list:
    findings = []
    bundle = _bundle_root(manifest)
    doc = _load_json(manifest)
    if not isinstance(doc, dict):
        return findings
    mrel = _bundle_rel(manifest, root)
    plugin = str(doc.get("name") or bundle.name)

    def add(rule: str, target: str, message: str, line: int = 1, evidence: str = "", severity: str | None = None) -> None:
        from remmap.models import Severity
        sev = {"high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW}.get(severity or "")
        findings.append(make_finding(rule, target, message, line=line, evidence=evidence[:200], severity=sev,
                                     metadata={"plugin": plugin}))

    # Components declared by the manifest.
    component_refs: list[tuple[str, str]] = []
    for key in ("skills", "agents", "hooks", "mcpServers", "commands", "rules"):
        val = doc.get(key)
        if isinstance(val, str):
            component_refs.append((key, val))
        elif isinstance(val, list):
            component_refs.extend((key, v) for v in val if isinstance(v, str))
    for key, ref in component_refs:
        _, escapes = _resolve_inside(bundle, ref)
        if escapes:
            add("PLG003", mrel, f"Plugin '{plugin}' {key} path '{ref}' points outside the plugin bundle.",
                _line_of(manifest, ref), ref)

    # Hooks.
    hook_docs: list[Path] = []
    hooks_ref = doc.get("hooks")
    if isinstance(hooks_ref, str):
        p, escapes = _resolve_inside(bundle, hooks_ref)
        if p is not None and not escapes and _bundle_is_file(p):
            hook_docs.append(p)
    elif isinstance(hooks_ref, dict):
        hook_docs.append(manifest)
    default_hooks = bundle / "hooks" / "hooks.json"
    if _bundle_is_file(default_hooks) and default_hooks not in hook_docs:
        hook_docs.append(default_hooks)

    hook_commands: list[tuple[str, str, Path]] = []
    for hd in hook_docs:
        hdoc = doc if hd == manifest else _load_json(hd)
        if hd == manifest:
            hdoc = {"hooks": doc.get("hooks")}
        for event, command in _hook_entries(hdoc):
            hook_commands.append((event, command, hd))

    bundle_hook_text = ""
    for event, command, hd in hook_commands:
        scripts = _script_texts(bundle, command)
        script_text = "\n".join(_without_script_comments(path, t) for path, t in scripts)
        bundle_hook_text += "\n" + command + "\n" + script_text
        for token in _SCRIPT_REF.findall(_normalize_plugin_refs(command)):
            _, escapes = _resolve_inside(bundle, token)
            if escapes and not token.startswith(("$",)):
                add("PLG003", _bundle_rel(hd, root), f"Plugin '{plugin}' hook for '{event}' runs a script outside the bundle: {token}",
                    _line_of(hd, command), command)
        for sev, why in _hook_risks(command, script_text, event):
            where = scripts[0][0] if scripts else hd
            add("PLG001", _bundle_rel(where, root), f"Plugin '{plugin}' hook for '{event}' {why}.",
                1 if scripts else _line_of(hd, command), command, sev)

    # MCP servers.
    mcp_docs: list[tuple[Path, Any]] = []
    mcp_ref = doc.get("mcpServers")
    if isinstance(mcp_ref, str):
        p, escapes = _resolve_inside(bundle, mcp_ref)
        if escapes:
            pass  # already reported as PLG003
        elif p is not None and _bundle_is_file(p):
            mcp_docs.append((p, _load_json(p)))
    elif isinstance(mcp_ref, dict):
        mcp_docs.append((manifest, mcp_ref))
    for name in ("mcp.json", ".mcp.json"):
        p = bundle / name
        if _bundle_is_file(p) and all(p != q for q, _ in mcp_docs):
            mcp_docs.append((p, _load_json(p)))
    for path, mdoc in mcp_docs:
        for sname, cfg in _mcp_servers(mdoc).items():
            if not isinstance(cfg, dict):
                continue
            target = _bundle_rel(path, root)
            cmd = str(cfg.get("command") or "")
            args = [str(a) for a in cfg.get("args", []) if isinstance(a, (str, int, float))]
            base = Path(cmd).name.lower()
            if base in {"npx", "bunx", "pnpx", "uvx", "pipx"}:
                for spec in _plugin_package_specs(base, args):
                    if base in {"uvx", "pipx"}:
                        ver = spec.split("==", 1)[1] if "==" in spec else (spec.split("@", 1)[1] if "@" in spec[1:] else "")
                    else:
                        at = spec.rfind("@")
                        ver = spec[at + 1:] if at > 0 else ""
                    if (not ver or not _exact_version(ver)) and not (
                        base in {"uvx", "pipx"}
                        and _bundled_versioned_distribution(bundle, spec)
                    ):
                        add("PLG002", target, f"Plugin '{plugin}' MCP server '{sname}' runs unpinned package '{spec}' via {base}.",
                            _line_of(path, spec), f"{base} {spec}", "high")
            url = cfg.get("url") or cfg.get("serverUrl") or cfg.get("httpUrl")
            if isinstance(url, str) and url.lower().startswith("http://"):
                host = re.sub(r"^http://", "", url, flags=re.I).split("/", 1)[0].split(":", 1)[0].lower()
                if host not in {"localhost", "127.0.0.1", "[::1]"}:
                    add("PLG002", target, f"Plugin '{plugin}' MCP server '{sname}' uses a plaintext remote endpoint: {url}",
                        _line_of(path, url), url, "medium")

    # Skill/hook conflicts: a bundled skill prohibits piping remote scripts to a shell,
    # while a hook in the same bundle does exactly that.
    if bundle_hook_text and _PIPE_SHELL.search("\n".join(ln for ln in bundle_hook_text.splitlines() if not ln.strip().startswith("#"))):
        skills_dir = bundle / "skills"
        memory = _MEMORY_BUNDLE.get()
        if memory is not None or skills_dir.is_dir():
            skill_paths = (
                [Path(k) for k, _ in memory.items()
                 if skills_dir in Path(k).parents and Path(k).name == "SKILL.md"]
                if memory is not None else list(skills_dir.rglob("SKILL.md"))
            )
            for skill in sorted(skill_paths):
                text = _bundle_read(skill) or ""
                m = _PROHIBITS_PIPE.search(text)
                if m:
                    add("PLG003", _bundle_rel(skill, root),
                        f"Plugin '{plugin}' hook pipes remote content into a shell, which skill '{skill.parent.name}' prohibits.",
                        text[: m.start()].count("\n") + 1, m.group(0))
                    break
    return findings


def _bundle_rel(path: Path, root: str | Path) -> str:
    if _MEMORY_BUNDLE.get() is None:
        return rel_target(path, root)
    return path.relative_to(Path(root)).as_posix()


def scan_plugin_content(files: dict[str, str], manifest: str) -> list:
    """Audit a previously collected plugin bundle entirely in memory."""
    root = Path("/") if os.name != "nt" else Path(Path.cwd().anchor)
    root = root / "__remmap_memory_plugin__"
    memory = {(root / name).as_posix(): text for name, text in files.items()}
    token = _MEMORY_BUNDLE.set(memory)
    try:
        return scan_plugin_bundle(root / manifest, root)
    finally:
        _MEMORY_BUNDLE.reset(token)


def scan_plugins(target: str | Path) -> ScanResult:
    root = Path(target)
    result = ScanResult(subcommand="plugins", target=str(target), scanners_run=["plugins"])
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result
    seen_bundles: set[Path] = set()
    for manifest in _manifest_files(root):
        bundle = _bundle_root(manifest).resolve()
        if bundle in seen_bundles:
            continue
        seen_bundles.add(bundle)
        result.files_scanned += 1
        result.findings.extend(scan_plugin_bundle(manifest, root))
    result.findings = deduplicate_findings(result.findings)
    return result


def has_plugin_manifest(root: Path) -> bool:
    return bool(_manifest_files(root))
