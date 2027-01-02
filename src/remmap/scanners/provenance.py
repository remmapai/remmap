"""Opt-in offline provenance checks for MCP servers, skills, and plugins (PRO001-PRO005)."""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import shlex
import stat
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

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


# Independently compiled names of well-known publisher packages and repositories.
KNOWN_PACKAGES: dict[str, tuple[str, ...]] = {
    "npm": (
        "@modelcontextprotocol/server-filesystem",
        "@modelcontextprotocol/server-memory",
        "@modelcontextprotocol/server-everything",
        "@modelcontextprotocol/server-sequential-thinking",
        "@modelcontextprotocol/inspector",
        "@playwright/mcp",
        "@azure/mcp",
        "@notionhq/notion-mcp-server",
        "@stripe/mcp",
        "@upstash/context7-mcp",
        "chrome-devtools-mcp",
        "firecrawl-mcp",
    ),
    "pypi": (
        "mcp-server-fetch",
        "mcp-server-git",
        "mcp-server-time",
        "mcp-server-sqlite",
        "awslabs.core-mcp-server",
        "fastmcp",
    ),
    "git": (
        "modelcontextprotocol/servers",
        "modelcontextprotocol/servers-archived",
        "modelcontextprotocol/inspector",
        "anthropics/skills",
        "anthropics/claude-plugins-official",
        "anthropics/claude-code",
        "github/github-mcp-server",
        "microsoft/playwright-mcp",
    ),
}

_OFFICIAL_REGISTRIES = {
    "npm": {"registry.npmjs.org", "registry.npmjs.com", "registry.yarnpkg.com"},
    "pypi": {"pypi.org", "pypi.python.org", "files.pythonhosted.org"},
    "container": {
        "docker.io", "index.docker.io", "registry-1.docker.io", "ghcr.io", "quay.io",
        "mcr.microsoft.com", "gcr.io", "registry.k8s.io", "public.ecr.aws",
        "registry.gitlab.com",
    },
}
_FORGES = {"github.com", "www.github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "ssh.github.com"}
_DIRECT_DOWNLOADS = {"registry.npmjs.org", "files.pythonhosted.org", "codeload.github.com"}
_SKIP = {
    "tests", "test", "__tests__", "__mocks__", "docs", "doc", "examples", "example",
    "samples", "sample", "vendor", "_vendor", "third_party", "site-packages",
}
_SUFFIXES = {".json", ".jsonc", ".yaml", ".yml", ".toml"}
_PLUGIN_DIRS = {".cursor-plugin", ".claude-plugin", ".codex-plugin", ".antigravity-plugin", ".plugin"}
_HINT = re.compile(r"mcpServers|mcp_servers|context_servers|servers|plugins|skills|marketplaces|source|mcp", re.IGNORECASE)
_COMMIT = re.compile(r"(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})")
_EXACT_NPM = re.compile(r"v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")
_EXACT_PY = re.compile(r"v?\d+(?:\.\d+)*(?:(?:a|b|rc|\.post|\.dev)\d+)*", re.IGNORECASE)
_HEX = {"sha256": 64, "sha384": 96, "sha512": 128}
_HASH_KEYS = {
    "sha256": "sha256", "sha384": "sha384", "sha512": "sha512",
    "integrity": "", "hash": "", "hashes": "", "checksum": "", "checksums": "",
    "computedHash": "sha256", "digest": "",
}
_SIGNATURE_KEYS = (
    "signature", "signatures", "signatureUrl", "signature_url",
    "attestation", "attestations", "attestationUrl", "attestation_url",
    "sigstoreBundle", "sigstore_bundle", "provenanceUrl", "provenance_url",
)
_DOCKER_VALUES = {
    "-e", "--env", "--env-file", "-v", "--volume", "--mount", "-p", "--publish",
    "-w", "--workdir", "-u", "--user", "--name", "--network", "--net", "--entrypoint",
    "--platform", "--pull", "-l", "--label", "--label-file", "--add-host", "--cap-add",
    "--cap-drop", "--security-opt", "--tmpfs", "--device", "--hostname", "-h",
    "--memory", "-m", "--cpus", "--restart", "--log-driver", "--log-opt", "--pid",
    "--ipc", "--ulimit", "--dns", "--volumes-from", "--cidfile", "--group-add",
    "--stop-timeout", "--shm-size", "--userns", "--runtime", "--secret",
}
_RUNNER_VALUES = {
    "--prefix", "--cache", "--userconfig", "--globalconfig", "--registry", "--cwd", "--dir",
    "--python", "--index-url", "--extra-index-url", "--default-index", "--index",
    "--directory", "--project", "--with-requirements", "--filter", "--loglevel",
    "--workspace", "--find-links", "-f", "--cache-dir", "--pip-args", "--python-version",
    "--constraints", "--overrides", "--env-file", "--hash",
}
_REGISTRY_FLAGS = {"--registry", "--index-url", "--extra-index-url", "--default-index", "--index", "--find-links"}
_ENV_REGISTRIES = {
    "npm_config_registry": "npm",
    "yarn_npm_registry_server": "npm",
    "pip_index_url": "pypi",
    "pip_extra_index_url": "pypi",
    "pip_find_links": "pypi",
    "uv_index_url": "pypi",
    "uv_default_index": "pypi",
    "uv_extra_index_url": "pypi",
    "uv_index": "pypi",
}
_HOMOGLYPHS = str.maketrans({
    "\u0430": "a", "\u0441": "c", "\u0435": "e", "\u0456": "i", "\u0458": "j",
    "\u043e": "o", "\u0440": "p", "\u0445": "x", "\u0443": "y", "\u0455": "s",
    "\u03b1": "a", "\u03b5": "e", "\u03bf": "o", "\u03c1": "p", "\u03b9": "i",
    "0": "o", "1": "l",
})


@dataclass
class Source:
    kind: str
    value: str
    name: str = ""
    version: str = ""
    pinned: bool = False
    immutable_hash: bool = False
    registries: list[str] = field(default_factory=list)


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


def _base(command: str) -> str:
    name = re.split(r"[/\\]", command.strip())[-1].lower()
    return re.sub(r"\.(?:exe|cmd|bat)$", "", name)


def _dynamic(value: str) -> bool:
    return any(c in value for c in ("$", "{", "}")) or bool(re.search(r"<[^<>]+>", value))


def _split_url(value: str):
    try:
        return urlsplit(value.removeprefix("git+"))
    except ValueError:
        return urlsplit("")


def _host(value: str) -> str:
    try:
        return (_split_url(value).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _safe(value: Any) -> str:
    """Remove credentials, queries, and control characters from reported configuration."""
    text = str(value)

    def clean(match: re.Match[str]) -> str:
        url = re.sub(r"(://)[^/\s]*@", r"\1", match.group(0))
        return re.sub(r"\?[^\s#]*", "?[redacted]", url)

    text = re.sub(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s]+", clean, text)
    out = []
    for ch in text[:300]:
        if unicodedata.category(ch).startswith("C") or unicodedata.category(ch) in {"Zl", "Zp"}:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return "".join(out)


def _local(value: str) -> bool:
    v = value.strip()
    return (
        not v
        or v in {".", "..", "~"}
        or v.startswith(("./", "../", "/", "~/", "file:", "$" + "{", "workspace:", "link:", ".\\", "..\\"))
        or bool(re.match(r"^[A-Za-z]:[/\\]", v))
    )


def _commit(value: str) -> bool:
    return bool(_COMMIT.fullmatch(value)) and set(value) != {"0"}


def _hash_ok(value: Any, algorithm: str = "") -> bool:
    if isinstance(value, list):
        return bool(value) and all(_hash_ok(v, algorithm) for v in value)
    if isinstance(value, dict):
        if "algorithm" in value and ("value" in value or "digest" in value):
            alg = str(value["algorithm"]).lower().replace("-", "")
            return _hash_ok(value.get("value", value.get("digest")), alg)
        return bool(value) and all(
            str(k).lower().replace("-", "") in _HEX
            and _hash_ok(v, str(k).lower().replace("-", ""))
            for k, v in value.items()
        )
    if not isinstance(value, str) or not value.strip():
        return False
    parts = value.strip().split()
    if len(parts) > 1:
        return all(_hash_ok(p, algorithm) for p in parts)
    v = parts[0]
    declared = re.fullmatch(r"(sha256|sha384|sha512)([:=-])(.+)", v, flags=re.IGNORECASE)
    if declared:
        alg, sep, body = declared.group(1).lower(), declared.group(2), declared.group(3)
        if algorithm and algorithm != alg:
            return False
    else:
        alg, sep, body = algorithm, "", v
    if alg not in _HEX:
        return False
    if re.fullmatch(r"[0-9a-fA-F]{" + str(_HEX[alg]) + "}", body):
        return set(body) != {"0"}
    if sep == "-":
        try:
            decoded = base64.b64decode(body, validate=True)
        except (ValueError, binascii.Error):
            return False
        return len(decoded) * 2 == _HEX[alg] and any(decoded)
    return False


def _reference_ok(value: Any) -> bool:
    if isinstance(value, str):
        return bool(value.strip()) and value.strip().lower() not in {
            "false", "none", "null", "missing", "unsigned", "0"
        }
    if isinstance(value, list):
        return bool(value) and all(_reference_ok(v) for v in value)
    if isinstance(value, dict):
        return bool(value) and any(_reference_ok(v) for v in value.values())
    return False


def _declared_integrity(entries: list[dict[str, Any]]) -> tuple[bool, bool]:
    valid = invalid = False
    for entry in entries:
        bundles = [entry]
        for key in ("provenance", "dist"):
            nested = entry.get(key)
            if isinstance(nested, dict):
                bundles.append(nested)
        for bundle in bundles:
            for key, algorithm in _HASH_KEYS.items():
                if key in bundle:
                    if _hash_ok(bundle[key], algorithm):
                        valid = True
                    else:
                        invalid = True
            for key in _SIGNATURE_KEYS:
                if key in bundle:
                    if _reference_ok(bundle[key]):
                        valid = True
                    else:
                        invalid = True
    return valid, invalid


def _embedded_hash(value: str) -> bool:
    fragment = value.split("#", 1)[1] if "#" in value else ""
    for part in fragment.split("&"):
        m = re.fullmatch(r"(sha256|sha384|sha512)=([0-9a-fA-F]+)", part, flags=re.IGNORECASE)
        if m and _hash_ok(m.group(2), m.group(1).lower()):
            return True
    return False


def _url_commit(value: str) -> bool:
    return any(
        _commit(re.sub(r"\.(?:tar\.gz|zip|tgz)$", "", part))
        for part in re.split(r"[/#@?&=]", value)
    )


def _git_name(value: str) -> str:
    v = value.split("#", 1)[0]
    for prefix in ("github:", "gitlab:", "bitbucket:"):
        if v.startswith(prefix):
            return "/".join(v[len(prefix):].split("/")[:2]).removesuffix(".git")
    m = re.match(r"(?:git\+)?[\w.-]+@([^:/\s]+):([^/\s].*)", v)
    if m and "://" not in v:
        return "/".join(m.group(2).split("/")[:2]).removesuffix(".git")
    return "/".join(_split_url(v).path.strip("/").split("/")[:2]).removesuffix(".git")


def _is_git(value: str) -> bool:
    lower = value.lower()
    if lower.startswith(("git+", "git://", "github:", "gitlab:", "bitbucket:", "ssh://")):
        return True
    if re.match(r"git@[^:]+:", value):
        return True
    if lower.startswith(("https://", "http://")):
        p = _split_url(value)
        path = p.path.lower()
        if _host(value) in _FORGES:
            return not any(x in path for x in ("/releases/", "/archive/", "/raw/")) and not re.search(
                r"\.(?:zip|tgz|tar\.gz|whl|js|md)$", path
            )
        return path.endswith(".git")
    return False


def _distance_one(a: str, b: str) -> bool:
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        return (
            len(diff) == 2 and diff[1] == diff[0] + 1
            and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
        )
    if len(a) > len(b):
        a, b = b, a
    return any(b[:i] + b[i + 1:] == a for i in range(len(b)))


def _norm(value: str, ecosystem: str) -> str:
    n = unicodedata.normalize("NFKC", value).lower()
    return re.sub(r"[-_.]+", "-", n) if ecosystem == "pypi" else n


def _skeleton(value: str) -> str:
    v = unicodedata.normalize("NFKC", value).lower()
    v = "".join(c for c in v if unicodedata.category(c) != "Cf")
    v = v.translate(_HOMOGLYPHS).replace("rn", "m")
    return re.sub(r"[-_./@]", "", v)


def lookalike(name: str, ecosystem: str) -> str | None:
    if not name or len(name) > 200:
        return None
    known = KNOWN_PACKAGES.get(ecosystem, ())
    n = _norm(name, ecosystem)
    normalized = [_norm(k, ecosystem) for k in known]
    if n in normalized:
        return None
    for original, k in zip(known, normalized):
        if _skeleton(n) == _skeleton(k):
            return original
        if len(k) >= 12 and _distance_one(n, k):
            return original
        if ecosystem == "npm" and k.startswith("@"):
            scope, _, tail = k.partition("/")
            if n in {tail, k[1:].replace("/", "-")} and len(tail) >= 15:
                return original
            if n.startswith("@") and "/" in n:
                other_scope, _, other_tail = n.partition("/")
                if other_tail == tail and scope == "@modelcontextprotocol" and len(tail) >= 12 and other_scope != scope:
                    return original
    return None


def _classify(value: str, ecosystem: str = "npm", *, explicit_git: bool = False, ref: str = "") -> Source | None:
    value = value.strip()
    if not value or _local(value):
        return None
    direct = re.match(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)\s*(?:\[[^\]]*\])?\s+@\s+(.+)$", value)
    direct_name = ""
    if direct:
        direct_name, value = direct.group(1), direct.group(2).strip()
        if _local(value):
            return None

    if value.startswith("npm:"):
        value, ecosystem = value[4:], "npm"
    elif value.startswith(("pypi:", "py:")):
        value, ecosystem = value.split(":", 1)[1], "pypi"
    if explicit_git and re.fullmatch(r"[\w.-]+/[\w.-]+(?:#[^\s]+)?", value):
        value = "github:" + value

    if value.startswith(("https://github.com/", "http://github.com/", "https://gitlab.com/")):
        parsed = _split_url(value)
        parts = parsed.path.strip("/").split("/", 4)
        if parsed.hostname in {"github.com", "gitlab.com"}:
            index = 2 if parsed.hostname == "github.com" else 3
            if (
                len(parts) > index + 1
                and (parsed.hostname == "github.com" or parts[2] == "-")
                and parts[index] in {"tree", "blob", "commit"}
            ):
                selector = ref or unquote(parts[index + 1])
                pinned = _commit(selector)
                return Source("git", value, "/".join(parts[:2]), selector, pinned, pinned)

    if explicit_git or _is_git(value):
        fragment = value.split("#", 1)[1] if "#" in value else ""
        selector = ref or unquote(fragment.split("&", 1)[0])
        pinned = _commit(selector)
        return Source("git", value, _git_name(value), selector, pinned, pinned)

    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", value):
        path = unquote(_split_url(value).path)
        embedded = _embedded_hash(value)
        versioned = bool(
            _url_commit(path)
            or re.search(r"/(?:v?\d+\.\d+\.\d+)(?:/|$)", path)
            or re.search(r"[-_]v?\d+\.\d+\.\d+(?:[-_.][A-Za-z0-9]+)*\.(?:tgz|tar\.gz|whl|zip)$", path)
        )
        if re.search(r"/(?:latest|main|master|HEAD)(?:/|$)", path, re.IGNORECASE):
            versioned = _url_commit(path)
        return Source("url", value, direct_name, ref, versioned or _commit(ref) or embedded, embedded)

    if _dynamic(value):
        return None

    if ecosystem == "pypi":
        if value.endswith(".whl") and "/" not in value:
            return None
        # uv accepts package names followed by a direct hash requirement.
        hash_parts = re.split(r"\s+--hash(?:=|\s+)", value)
        value = hash_parts[0].strip()
        hashed = len(hash_parts) > 1 and all(_hash_ok(h.strip()) for h in hash_parts[1:])
        m = re.fullmatch(r"([^\s=<>!~@\[]+)(?:\[[^\]]*\])?\s*(.*)", value)
        if not m:
            return None
        name, rest = m.group(1), m.group(2).strip()
        version = ""
        if rest.startswith("==="):
            version = rest[3:].strip()
        elif rest.startswith("=="):
            version = rest[2:].strip()
        elif rest.startswith("@"):
            version = rest[1:].strip()
        return Source("pypi", value, name, version or rest, bool(_EXACT_PY.fullmatch(version)), hashed)

    if ecosystem == "container":
        if _commit(value) or (value.startswith("sha256:") and _hash_ok(value)):
            return Source("container", value, "", "", True, True)
        before, sep, digest = value.partition("@")
        digest_ok = bool(sep and digest.lower().startswith("sha256:") and _hash_ok(digest))
        colon = before.rfind(":")
        tagged = colon > before.rfind("/")
        tag = before[colon + 1:] if tagged else ""
        name = before[:colon] if tagged else before
        return Source("container", value, name, tag, digest_ok, digest_ok)

    # npm interprets an unscoped owner/repository as a GitHub shorthand.
    if (
        not value.startswith("@")
        and re.fullmatch(r"[\w.-]+/[\w.-]+(?:#[^\s]+)?", value)
        and not value.endswith((".js", ".ts", ".tgz"))
    ):
        selector = ref or (value.split("#", 1)[1] if "#" in value else "")
        pinned = _commit(selector)
        return Source("git", value, _git_name(value), selector, pinned, pinned)

    at = value.find("@", 1)
    name = value if at < 0 else value[:at]
    version = ref or (value[at + 1:] if at >= 0 else "")
    if version.startswith("npm:"):
        return _classify(version[4:], "npm")
    if not re.fullmatch(r"(?:@[^\s/]+/)?[^\s/@]+", name):
        return None
    return Source("npm", value, name, version, bool(_EXACT_NPM.fullmatch(version)))


def _string(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _parse_launch(cfg: dict[str, Any]) -> tuple[str, list[str]]:
    command, args = cfg.get("command"), cfg.get("args", [])
    tokens: list[str] = []
    if isinstance(command, list):
        tokens.extend(str(x) for x in command if isinstance(x, (str, int, float)))
    elif isinstance(command, str) and command.strip():
        command = command.strip()
        if re.search(r"\s", command) and not _local(command):
            try:
                tokens.extend(shlex.split(command))
            except ValueError:
                tokens.append(command)
        else:
            tokens.append(command)
    if isinstance(args, list):
        tokens.extend(str(x) for x in args if isinstance(x, (str, int, float)))
    elif isinstance(args, str) and args:
        try:
            tokens.extend(shlex.split(args))
        except ValueError:
            pass
    return (tokens[0], tokens[1:]) if tokens else ("", [])


def launch_sources(command: str, args: list[str], depth: int = 0) -> tuple[list[Source], list[tuple[str, str]]]:
    """Extract downloaded launcher inputs, excluding arguments passed to the server."""
    if depth > 3 or not command:
        return [], []
    base = _base(command)
    args = list(args)

    if base == "cmd":
        for i, a in enumerate(args):
            if a.lower() in {"/c", "/k", "//c", "//k"} and i + 1 < len(args):
                inner = args[i + 1:]
                if len(inner) == 1 and " " in inner[0]:
                    try:
                        inner = shlex.split(inner[0])
                    except ValueError:
                        return [], []
                if inner:
                    return launch_sources(inner[0], inner[1:], depth + 1)
        return [], []

    if base == "env":
        i = 0
        env_registries: list[tuple[str, str]] = []
        while i < len(args):
            if args[i] in {"-u", "--unset", "-C", "--chdir"}:
                i += 2
            elif re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", args[i]):
                key, _, value = args[i].partition("=")
                env_registries.extend(_environment_registries({key: value}))
                i += 1
            elif args[i].startswith("-"):
                i += 1
            else:
                sources, regs = launch_sources(args[i], args[i + 1:], depth + 1)
                return sources, regs + env_registries
        return [], []

    if base in {"sh", "bash", "zsh", "dash"}:
        for i, a in enumerate(args[:-1]):
            if a in {"-c", "-lc", "-ec"}:
                try:
                    lexer = shlex.shlex(args[i + 1], posix=True, punctuation_chars=";&|")
                    lexer.whitespace_split = True
                    tokens = list(lexer)
                except ValueError:
                    return [], []
                all_sources: list[Source] = []
                all_registries: list[tuple[str, str]] = []
                segment: list[str] = []
                for token in [*tokens, ";"]:
                    if token and all(c in ";&|" for c in token):
                        if segment[:1] == ["exec"]:
                            segment = segment[1:]
                        assignments: dict[str, Any] = {}
                        while segment and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", segment[0]):
                            key, _, value = segment.pop(0).partition("=")
                            assignments[key] = value
                        if segment:
                            s, r = launch_sources(segment[0], segment[1:], depth + 1)
                            all_sources.extend(s)
                            all_registries.extend(r + _environment_registries(assignments))
                        segment = []
                    else:
                        segment.append(token)
                return all_sources, all_registries
        return [], []

    if base in {"docker", "podman", "nerdctl"}:
        if args[:2] == ["container", "run"]:
            rest = args[2:]
        elif args[:1] == ["run"]:
            rest = args[1:]
        else:
            return [], []
        i = 0
        offline = False
        while i < len(rest):
            a = rest[i]
            if a == "--":
                i += 1
                break
            if a == "--pull=never" or (a == "--pull" and i + 1 < len(rest) and rest[i + 1] == "never"):
                offline = True
            if a in _DOCKER_VALUES:
                i += 2
            elif a.startswith("-"):
                i += 1
            else:
                break
        if offline or i >= len(rest):
            return [], []
        src = _classify(rest[i], "container")
        return ([src] if src else []), []

    if base == "deno" and args[:1] == ["run"]:
        for a in args[1:]:
            if a.startswith("-"):
                continue
            if a.startswith(("npm:", "https://", "http://")):
                src = _classify(a)
                return ([src] if src else []), []
            if a.startswith("jsr:"):
                src = _classify(a[4:], "npm")
                return ([src] if src else []), []
            return [], []
        return [], []

    ecosystem = "npm"
    launcher = base
    if base in {"npx", "bunx", "pnpx"}:
        rest = args
    elif base in {"uvx", "pipx"}:
        ecosystem = "pypi"
        rest = args
        if base == "pipx":
            if args[:1] != ["run"]:
                return [], []
            rest = args[1:]
    elif base in {"bun", "pnpm", "yarn", "npm"} and args:
        allowed = {"bun": {"x"}, "pnpm": {"dlx"}, "yarn": {"dlx"}, "npm": {"exec", "x"}}
        if args[0] not in allowed[base]:
            return [], []
        rest = args[1:]
    elif base == "uv" and args[:2] == ["tool", "run"]:
        ecosystem, rest = "pypi", args[2:]
    elif base == "uv" and args[:1] == ["run"]:
        ecosystem, rest, launcher = "pypi", args[1:], "uv run"
    else:
        return [], []

    python = ecosystem == "pypi"
    package_flags = {"--from", "--spec"} if python else {"-p", "--package"}
    valued = package_flags | _RUNNER_VALUES | {"--with", "-w"}
    if python:
        valued.add("-p")
    explicit: list[str] = []
    extra: list[str] = []
    registries: list[tuple[str, str]] = []
    hashes: list[str] = []
    positional = ""
    i = 0
    while i < len(rest):
        a = rest[i]
        if a == "--":
            if i + 1 < len(rest):
                positional = rest[i + 1]
            break
        option, equals, inline = a.partition("=")
        if base == "npm" and option in {"--no", "--offline", "--no-install", "--package-lock-only", "--call", "-c"}:
            return [], []
        if option in valued and a.startswith("-"):
            if equals:
                value = inline
            elif i + 1 < len(rest):
                i += 1
                value = rest[i]
            else:
                break
            if option in package_flags:
                explicit.append(value)
            elif option == "--with" or (python and option == "-w"):
                extra.append(value)
            elif option == "--hash":
                hashes.append(value)
            if option in _REGISTRY_FLAGS:
                registries.append((ecosystem, value))
        elif not a.startswith("-"):
            positional = a
            break
        i += 1

    selected = list(explicit)
    if launcher != "uv run" and not explicit and positional:
        selected.append(positional)
    selected.extend(extra)
    result: list[Source] = []
    for spec in selected:
        src = _classify(spec, ecosystem)
        if src:
            if len(selected) == 1 and hashes and all(_hash_ok(h) for h in hashes):
                src.immutable_hash = True
            result.append(src)
    return result, registries


def _environment_registries(env: dict[str, Any]) -> list[tuple[str, str]]:
    out = []
    for key, value in env.items():
        lower = str(key).lower()
        eco = _ENV_REGISTRIES.get(lower)
        if not eco and re.fullmatch(r"npm_config_@[^:]+:registry", lower):
            eco = "npm"
        if eco and isinstance(value, str):
            values = value.split() if eco == "pypi" else [value]
            out.extend((eco, v) for v in values)
    return out


def _extension_source(entry: Any) -> tuple[Source | None, list[dict[str, Any]]]:
    if isinstance(entry, str):
        v = entry.strip()
        if _local(v) or _dynamic(v):
            return None, []
        if v.startswith(("npm:", "pypi:", "py:")) or _is_git(v) or re.match(r"^(?:https?|ftp)://", v, re.IGNORECASE):
            return _classify(v), []
        return None, []
    if not isinstance(entry, dict):
        return None, []

    source = entry.get("source")
    nested = source if isinstance(source, dict) else entry
    entries = [entry] if nested is entry else [entry, nested]
    value = ""
    kinds = {"github", "gitlab", "bitbucket", "git", "git-subdir", "npm", "pypi", "url", "oci", "docker", "local", "file", "path", "directory", "relative"}
    if isinstance(source, dict):
        kind = _string(source.get("source") or source.get("type") or source.get("sourceType")).lower()
    else:
        kind = _string(entry.get("sourceType") or entry.get("source_type")).lower()
        if not kind and _string(entry.get("type")).lower() in kinds:
            kind = _string(entry.get("type")).lower()
        value = _string(source)
    if kind in {"local", "file", "path", "directory", "relative"}:
        return None, entries
    if not value:
        for key in ("repo", "url", "package", "image", "repository"):
            if _string(nested.get(key)):
                # A plugin's repository link may only describe its upstream project.
                if nested is entry and key == "repository" and not kind:
                    continue
                value = _string(nested[key])
                break
    if not value:
        for key in ("downloadUrl", "download_url", "installUrl", "install_url"):
            if _string(entry.get(key)):
                value = _string(entry[key])
                break
    if not value:
        return None, entries
    if _local(value) or _dynamic(value):
        return None, entries

    sha = ""
    for e in (nested, entry):
        for key in ("sha", "commit", "commitSha", "commit_sha", "revision"):
            if _string(e.get(key)):
                sha = _string(e[key])
                break
        if sha:
            break
    ref = sha or _string(nested.get("ref")) or _string(entry.get("ref")) or _string(nested.get("branch")) or _string(entry.get("branch"))

    if kind in {"github", "gitlab", "bitbucket"} and re.fullmatch(r"[\w.-]+/[\w.-]+(?:#[^\s]+)?", value):
        value = f"{kind}:" + value

    if kind in {"git", "git-subdir", "github", "gitlab", "bitbucket"}:
        src = _classify(value, explicit_git=True, ref=ref)
    elif kind in {"npm", "pypi", "package"}:
        version = _string(nested.get("version")) or _string(entry.get("version"))
        if version:
            value += ("==" if kind == "pypi" else "@") + version
        src = _classify(value, "pypi" if kind == "pypi" else "npm")
    elif kind in {"oci", "docker", "container"}:
        src = _classify(value.removeprefix("oci://"), "container")
    elif kind == "url":
        src = _classify(value, ref=ref)
        if src and src.kind == "url":
            archive = re.search(r"\.(?:zip|tgz|tar\.gz|whl|js|json|md)(?:[?#]|$)", value, re.IGNORECASE)
            if ref or not archive:
                commit = _commit(ref) if ref else _url_commit(_split_url(value).path)
                embedded = _embedded_hash(value)
                src = Source("url", value, _git_name(value), ref, commit or (embedded and not ref), commit or embedded)
    else:
        if (
            _is_git(value)
            or re.match(r"^(?:https?|ftp)://", value, re.IGNORECASE)
            or value.startswith(("npm:", "pypi:", "py:"))
        ):
            src = _classify(value, ref=ref)
        else:
            src = None
    if src:
        for e in entries:
            registry = e.get("registry") or e.get("indexUrl") or e.get("index_url")
            if isinstance(registry, str) and registry:
                src.registries.append(registry)
    return src, entries


def _installation_metadata(entry: dict[str, Any]) -> bool:
    """Distinguish installation declarations from descriptive attribution links."""
    source = entry.get("source")
    if isinstance(source, dict):
        return True
    if any(entry.get(k) for k in (
        "sourceType", "source_type", "downloadUrl", "download_url", "installUrl", "install_url",
    )):
        return True
    value = _string(source)
    if not value:
        return False
    if value.startswith(("git+", "git://", "github:", "gitlab:", "bitbucket:", "npm:", "pypi:", "py:", "git@")):
        return True
    return any(entry.get(k) for k in ("ref", "sha", "commit", "revision"))


def _disabled(cfg: Any) -> bool:
    return isinstance(cfg, dict) and (cfg.get("disabled") is True or cfg.get("enabled") is False)


def _agent_config(path: Path, root: Path) -> bool:
    n = path.name.lower()
    stem = path.stem.lower().lstrip(".")
    if n in {
        "mcp.json", ".mcp.json", "claude_desktop_config.json", "cline_mcp_settings.json",
        "mcp_config.json", ".claude.json", "opencode.json", "opencode.jsonc",
        "plugin.json", "marketplace.json", "plugins.json", "skills.json", "skills-lock.json",
        ".skills.json", "skill.md", "openclaw.json", "gemini-extension.json",
    } or "mcp" in n or n.endswith(".plugin.json"):
        return True
    relevant = path.relative_to(root.parent) if root.is_dir() and (root == path or root in path.parents) else Path(*path.parts[-3:])
    parts = {p.lower() for p in relevant.parts[:-1]}
    if parts & (_PLUGIN_DIRS | {".claude", ".cursor", ".gemini", ".codex", ".agents", ".opencode", ".openclaw"}):
        return stem in {"settings", "settings.local", "config", "plugins", "skills", "agent", "agents"}
    return False


def _norm_target(target: str) -> str:
    t = target.replace("\\", "/")
    while t.startswith("./"):
        t = t[2:]
    return t


class _Audit:
    def __init__(self, root: Path, path: Path, text: str, cache: dict[tuple[str, str], Any]):
        self.root = root
        self.path = path
        self.rel = rel_target(path, root)
        self.text = text
        self.lines = text.splitlines()
        self.cache = cache
        self.findings: list[Finding] = []
        self.seen: set[tuple[str, str]] = set()
        self.allowed: set[str] = set()
        self.recognized = False

    def cached_json(self, path: Path) -> Any:
        key = ("json", str(path.absolute()))
        if key not in self.cache:
            try:
                self.cache[key] = json.loads(_read(path))
            except (OSError, ValueError, RecursionError):
                self.cache[key] = None
        return self.cache[key]

    def parents(self) -> list[Path]:
        current = self.path.absolute().parent
        boundary = self.root.absolute() if self.root.is_dir() else current
        result = []
        while True:
            result.append(current)
            if current == boundary or boundary not in current.parents:
                break
            current = current.parent
        return result

    def emit(self, rule: str, kind: str, name: str, source: Source | None, detail: str) -> None:
        value = source.value if source else ""
        message = f"{kind} '{_safe(name)}' {detail}" + (f": {_safe(value)}" if value else ".")
        key = (rule, message)
        if key in self.seen:
            return
        self.seen.add(key)
        line = 1
        if name:
            for i, text in enumerate(self.lines, 1):
                if name in text:
                    line = i
                    break
        if value:
            for i in range(line - 1, len(self.lines)):
                if value in self.lines[i]:
                    line = i + 1
                    break
        self.findings.append(make_finding(
            rule,
            target=self.rel,
            line=line,
            message=message,
            evidence=f"{_safe(name)}: {_safe(value)}" if value else _safe(name),
            metadata={"component": _safe(name), "component_type": kind, "source": _safe(value)},
        ))

    def package_lock_integrity(self, src: Source) -> bool:
        if src.kind != "npm" or not src.pinned:
            return False
        for parent in self.parents():
            for filename in ("package-lock.json", "npm-shrinkwrap.json"):
                p = parent / filename
                if not p.exists() and not p.is_symlink():
                    continue
                doc = self.cached_json(p)
                if not isinstance(doc, dict):
                    continue
                for section, name in (("packages", "node_modules/" + src.name), ("dependencies", src.name)):
                    mapping = doc.get(section)
                    if not isinstance(mapping, dict):
                        continue
                    item = mapping.get(name)
                    if not isinstance(item, dict) or str(item.get("version", "")) != src.version.removeprefix("v"):
                        continue
                    resolved = item.get("resolved")
                    resolved_is_untrusted = isinstance(resolved, str) and resolved and (
                        _split_url(resolved).scheme != "https" or _host(resolved) not in _OFFICIAL_REGISTRIES["npm"]
                    )
                    if resolved_is_untrusted:
                        continue
                    if _hash_ok(item.get("integrity")):
                        return True
        return False

    def find_lock(self) -> tuple[Path, dict[str, Any] | None] | None:
        from remmap.scanners import mcp_lock

        directories = self.parents()
        if self.root.is_file():
            for parent in list(self.path.absolute().parents)[1:]:
                if (directories[-1] / ".git").exists():
                    break
                directories.append(parent)
        for directory in directories:
            lock = directory / mcp_lock.DEFAULT_LOCKFILE
            if lock.exists() or lock.is_symlink():
                key = ("lock", str(lock))
                if key not in self.cache:
                    try:
                        self.cache[key] = mcp_lock.load_lock(lock)
                    except (mcp_lock.LockError, OSError, ValueError, RecursionError, KeyError, TypeError):
                        self.cache[key] = None
                return lock, self.cache[key]
        return None

    def check_lock(self, name: str, cfg: dict[str, Any], src: Source) -> bool:
        found = self.find_lock()
        if not found:
            return False
        lock, doc = found
        from remmap.scanners.mcp_lock import _resolve, digest

        try:
            relative = self.path.absolute().relative_to(lock.parent.absolute()).as_posix()
        except ValueError:
            return False

        def problem(detail: str) -> bool:
            self.emit("PRO005", "MCP server", name, src, detail)
            return False

        if doc is None:
            return problem("cannot be compared with the MCP tool lockfile because the lockfile is invalid")

        in_scope = relative in doc["files"] or any(
            item["path"] == relative
            or (item["type"] == "directory" and (item["path"] == "." or relative.startswith(item["path"] + "/")))
            for item in doc["inputs"]
        )
        matches = [
            (file, group["tools"])
            for file, groups in doc["files"].items()
            for group in groups
            if group["server"] == name
        ]
        same_file = [m for m in matches if m[0] == relative]
        if same_file:
            matches = same_file

        provenance = cfg.get("provenance")
        linked = _string(provenance.get("mcpServer")) if isinstance(provenance, dict) else ""
        if linked:
            matches = [
                (file, group["tools"])
                for file, groups in doc["files"].items()
                for group in groups
                if group["server"] == linked
            ]
            if not matches:
                return problem("references a server that is not recorded in the MCP tool lockfile")

        tools = cfg.get("tools")
        declared = isinstance(tools, list) and bool(tools) and all(
            isinstance(t, dict) and isinstance(t.get("name"), str) for t in tools
        )
        if not matches:
            if in_scope and declared:
                return problem("declares tools that are not recorded in the MCP tool lockfile")
            return False
        if len(matches) != 1:
            return problem("matches more than one server entry in the MCP tool lockfile")

        file, pinned = matches[0]
        lock_server = linked or name
        try:
            target = _resolve(lock.parent, file)
            current_sets: list[Any] = []
            if file == relative:
                if declared:
                    current_sets.append(tools)
            else:
                content = _read(target)
                if target.suffix.lower() in {".jsonl", ".ndjson"}:
                    docs = [json.loads(line) for line in content.splitlines() if line.strip()]
                else:
                    docs = [json.loads(content)]
                for current_doc in docs:
                    if not isinstance(current_doc, dict):
                        continue
                    for key in ("mcpServers", "mcp_servers", "servers"):
                        mapping = current_doc.get(key)
                        if isinstance(mapping, dict):
                            server = mapping.get(lock_server)
                            if isinstance(server, dict) and "tools" in server:
                                current_sets.append(server["tools"])
                if declared:
                    current_sets.append(tools)
            if not current_sets:
                return problem("has no current tool definitions matching the MCP tool lockfile")
            expected = {tool: entry["sha256"] for tool, entry in pinned.items()}
            for current_tools in current_sets:
                if not isinstance(current_tools, list):
                    raise TypeError('invalid tools')
                current: dict[str, str] = {}
                for tool in current_tools:
                    if not isinstance(tool, dict) or not isinstance(tool.get("name"), str) or tool["name"] in current:
                        raise TypeError('invalid tools')
                    current[tool["name"]] = digest(tool)
                if current != expected:
                    return problem("has tool definitions that differ from the MCP tool lockfile")
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            return problem("has tool definitions that cannot be verified against the MCP tool lockfile")
        return bool(expected)

    def registry(self, kind: str, name: str, registry: str, ecosystem: str) -> bool:
        if _dynamic(registry):
            return False
        if "=" in registry and "://" in registry and registry.find("=") < registry.find("://"):
            registry = registry.split("=", 1)[1]
        p = _split_url(registry)
        host = _host(registry)
        if p.scheme in {"", "file"} and _local(registry):
            return False
        try:
            port = p.port
        except ValueError:
            port = -1
        official = _OFFICIAL_REGISTRIES.get(ecosystem, set())
        if p.scheme.lower() == "https" and (host in self.allowed or (host in official and port in {None, 443})):
            return False
        self.emit( "PRO004", kind, name, Source("", registry), "downloads from an unexpected or insecure package registry")
        return True

    def check(self, kind: str, name: str, entry: dict[str, Any], src: Source,
              extra: list[dict[str, Any]] | None = None,
              registries: list[tuple[str, str]] | None = None) -> None:
        start = len(self.findings)
        if not src.pinned:
            self.emit("PRO001", kind, name, src, "uses an unpinned or mutable source")

        metadata = list(extra or [])
        if all(entry is not m for m in metadata):
            metadata.insert(0, entry)
        valid, invalid = _declared_integrity(metadata)
        registry_list = list(registries or [])
        ecosystem = src.kind if src.kind in {"npm", "pypi"} else "npm"
        registry_list.extend((ecosystem, r) for r in src.registries)
        unusual = False
        for eco, registry in registry_list:
            unusual = self.registry(kind, name, registry, eco) or unusual

        # Tool-definition locks approve tool metadata, not the downloaded package artifact.
        locked = self.check_lock(name, entry, src) if kind == "MCP server" else False

        if invalid:
            self.emit("PRO002", kind, name, src, "declares a malformed or unsupported integrity, signature, or attestation reference")
        elif not (valid or src.immutable_hash or (not unusual and self.package_lock_integrity(src))):
            self.emit("PRO002", kind, name, src, "has no integrity hash, signature, or attestation reference")

        eco = "git" if src.kind in {"git", "url"} else src.kind
        candidate = src.name
        if src.kind == "container":
            eco = "git"
            parts = src.name.split("/")
            candidate = "/".join(parts[-2:]) if len(parts) >= 2 else ""
        similar = lookalike(candidate, eco)
        if similar:
            self.emit("PRO003", kind, name, src, f"uses a name resembling the well-known source '{similar}'")

        if src.kind == "git":
            value = src.value
            if value.startswith(("github:", "gitlab:", "bitbucket:")):
                host = {"github": "github.com", "gitlab": "gitlab.com", "bitbucket": "bitbucket.org"}[value.split(":", 1)[0]]
                scheme = "https"
            elif "://" in value:
                host = _host(value)
                scheme = _split_url(value).scheme.lower()
            elif re.match(r"git@[^:]+:", value):
                host = value.split("@", 1)[1].split(":", 1)[0].lower()
                scheme = "ssh"
            else:
                host, scheme = "github.com", "https"
            if scheme not in {"https", "ssh"} or (host not in _FORGES and host not in self.allowed):
                self.emit("PRO004", kind, name, src, "uses an unexpected or insecure Git source")
        elif src.kind == "url":
            host = _host(src.value)
            scheme = _split_url(src.value).scheme.lower()
            expected_host = host in _FORGES | _DIRECT_DOWNLOADS or host in self.allowed
            if scheme != "https" or (not expected_host and not (valid and src.pinned and not invalid)):
                self.emit("PRO004", kind, name, src, "downloads directly from an unexpected or insecure URL")
        elif src.kind == "container":
            first, slash, _ = src.name.partition("/")
            if slash and ("." in first or ":" in first or first == "localhost"):
                host = first.rsplit(":", 1)[0].lower() if ":" in first else first.lower()
                regional = bool(re.fullmatch(r"[a-z0-9-]+-docker\.pkg\.dev", host))
                if host not in _OFFICIAL_REGISTRIES["container"] and not regional and host not in self.allowed:
                    self.emit("PRO004", kind, name, src, "uses an unexpected container registry")

        if locked:
            for f in self.findings[start:]:
                f.metadata["tool_definitions_locked"] = True

    def server(self, name: str, cfg: Any) -> None:
        if not isinstance(cfg, dict) or _disabled(cfg):
            return
        command, args = _parse_launch(cfg)
        sources, registries = launch_sources(command, args)
        if not sources:
            # Hosted MCP URLs connect to services; only explicit artifact sources are audited.
            if "source" in cfg:
                src, extra = _extension_source(cfg)
                if src:
                    self.check("MCP server", name, cfg, src, extra)
            return
        for src in sources:
            own = list(registries)
            env = cfg.get("env")
            if isinstance(env, dict):
                own.extend(_environment_registries(env))
            own = [
                (eco, value) for eco, value in own
                if src.kind not in {"npm", "pypi"} or eco == src.kind
            ] if src.kind != "container" else []
            registry = cfg.get("registry")
            if isinstance(registry, str) and registry:
                own.append(("pypi" if src.kind == "pypi" else "npm", registry))
            self.check("MCP server", name, cfg, src, registries=own)

    def extension(self, kind: str, name: str, entry: Any) -> None:
        if _disabled(entry):
            return
        src, extra = _extension_source(entry)
        if src:
            self.check(kind, name, entry if isinstance(entry, dict) else {}, src, extra)

    def scan(self, data: Any) -> None:
        if not isinstance(data, dict):
            return
        for key in ("trustedRegistries", "trusted_registries"):
            values = data.get(key)
            if isinstance(values, list):
                for v in values:
                    if isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9.-]+", v):
                        self.allowed.add(v.lower().rstrip("."))

        filename = self.path.name.lower()
        has_mcp = any(isinstance(data.get(k), dict) for k in ("mcpServers", "mcp_servers", "context_servers"))
        extension_context = _agent_config(self.path, self.root) or has_mcp

        if filename == "skill.md":
            self.recognized = True
            name = _string(data.get("name")) or self.path.parent.name
            if _installation_metadata(data):
                self.extension("skill", name, data)
            metadata = data.get("metadata")
            if isinstance(metadata, dict) and ("source" in metadata or "sourceType" in metadata) and _installation_metadata(metadata):
                merged = dict(metadata)
                for key in (*_HASH_KEYS, *_SIGNATURE_KEYS, "provenance"):
                    if key in data and key not in merged:
                        merged[key] = data[key]
                self.extension("skill", name, merged)

        if filename in {"plugin.json", "gemini-extension.json"} and _installation_metadata(data):
            self.recognized = True
            self.extension("plugin", _string(data.get("name")) or "plugin", data)

        stack: list[tuple[Any, int]] = [(data, 0)]
        visited: set[int] = set()
        extension_keys = {
            "plugins": "plugin", "agentPlugins": "plugin", "agent_plugins": "plugin",
            "skills": "skill", "agentSkills": "skill", "agent_skills": "skill",
            "extraKnownMarketplaces": "plugin marketplace", "marketplaces": "plugin marketplace",
        }
        while stack:
            obj, depth = stack.pop()
            if depth > 30 or id(obj) in visited:
                continue
            if isinstance(obj, (dict, list)):
                visited.add(id(obj))
            if isinstance(obj, list):
                stack.extend((item, depth + 1) for item in reversed(obj) if isinstance(item, (dict, list)))
                continue
            if not isinstance(obj, dict):
                continue

            for key, value in obj.items():
                is_server_map = key in {"mcpServers", "mcp_servers", "context_servers"} or (
                    key == "servers" and "mcp" in filename
                )
                if key == "mcp" and isinstance(value, dict):
                    from remmap.scanners.mcp_args import is_opencode_entry

                    servers = [(str(k), v) for k, v in value.items() if is_opencode_entry(v)]
                    nested = value.get("servers")
                    if isinstance(nested, dict):
                        servers.extend((str(k), v) for k, v in nested.items() if is_opencode_entry(v))
                    if servers:
                        self.recognized = True
                        for name, cfg in servers:
                            self.server(name, cfg)
                        continue
                if is_server_map and isinstance(value, dict):
                    self.recognized = True
                    for name, cfg in value.items():
                        self.server(str(name), cfg)
                    continue
                if is_server_map and isinstance(value, list):
                    self.recognized = True
                    for i, cfg in enumerate(value):
                        if isinstance(cfg, dict):
                            self.server(_string(cfg.get("name")) or str(i), cfg)
                    continue

                if key in extension_keys and extension_context:
                    kind = extension_keys[key]
                    items: list[tuple[str, Any]] = []
                    if isinstance(value, dict):
                        items = [(str(k), v) for k, v in value.items()]
                    elif isinstance(value, list):
                        for i, entry in enumerate(value):
                            name = str(i)
                            if isinstance(entry, dict):
                                name = _string(entry.get("name")) or _string(entry.get("id")) or str(i)
                            items.append((name, entry))
                    else:
                        continue
                    self.recognized = True
                    for name, entry in items:
                        self.extension(kind, name, entry)
                        if isinstance(entry, dict):
                            stack.append((entry, depth + 1))
                    continue
                if key in {"env", "headers", "tools", "inputSchema", "properties", "$defs", "definitions", "provenance"}:
                    continue
                if isinstance(value, (dict, list)):
                    stack.append((value, depth + 1))


def _yaml(text: str) -> Any:
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        if text.lstrip().startswith(("{", "[")):
            return json.loads(text)
        return parse_yaml_subset(text)
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError("invalid YAML") from exc


def _parse(path: Path, text: str) -> Any:
    suffix = path.suffix.lower()
    if path.name.lower() == "skill.md":
        match = re.match(r"\A---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|$)", text, re.DOTALL)
        return _yaml(match.group(1)) if match else None
    if suffix == ".toml":
        return tomllib.loads(text)
    if suffix in {".yaml", ".yml"}:
        return _yaml(text)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return json.loads(_strip_jsonc(text))


def _candidate(path: Path, root: Path) -> bool:
    suffix = path.suffix.lower()
    name = path.name.lower()
    if name != "skill.md" and suffix not in _SUFFIXES:
        return False
    if name == "remmap-mcp.lock.json" or name.endswith(".schema.json"):
        return False
    if name.endswith("-lock.json") and name != "skills-lock.json":
        return False
    if name in {
        "package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock",
        "pnpm-lock.yaml", "pyproject.toml", "composer.json", "uv.lock",
    } or name.startswith(("tsconfig", "jsconfig")):
        return False
    if root.is_dir():
        relative = path.relative_to(root)
        if any(p.lower() in _SKIP for p in relative.parts[:-1]):
            return False
        if name.startswith(("test_", "conftest.")) or re.search(r"[._-](?:test|spec|example|sample|template)\.[^.]+$", name):
            return False
    return True


def deduplicate_provenance(findings: list[Finding]) -> list[Finding]:
    """Prefer existing findings that report the same component and issue."""
    existing: dict[str, list[Finding]] = {}
    for f in findings:
        if f.rule_id in {"MCP007", "PLG002", "MMON003", "MMON004", "MMON007"}:
            existing.setdefault(_norm_target(f.target), []).append(f)

    result = []
    for f in findings:
        duplicate = None
        if f.rule_id in {"PRO001", "PRO005"}:
            component = str(f.metadata.get("component", ""))
            for other in existing.get(_norm_target(f.target), []):
                if f.rule_id == "PRO001" and other.rule_id in {"MCP007", "PLG002"}:
                    if (
                        f.metadata.get("component_type") == "MCP server"
                        and f"MCP server '{component}'" in other.message
                        and "plaintext" not in other.message
                    ):
                        source = str(f.metadata.get("source", ""))
                        original_source = _npm_match(source, other)
                        duplicate = other if original_source else None
                        if duplicate is not None:
                            break
                elif f.rule_id == "PRO005" and other.rule_id in {"MMON003", "MMON004", "MMON007"} and (
                    other.metadata.get("server") == component
                    or (other.rule_id == "MMON007" and "cannot be compared" in f.message)
                ):
                    duplicate = other
                    break
        if duplicate is None:
            result.append(f)
        else:
            aliases = list(duplicate.metadata.get("aliases", []))
            if f.rule_id not in aliases:
                aliases.append(f.rule_id)
            duplicate.metadata["aliases"] = aliases
    return result


def _npm_match(source: str, other: Finding) -> bool:
    if not source:
        return True
    return source in other.message or source in other.evidence


def scan_provenance(target: str | Path) -> ScanResult:
    """Audit configured agent extension sources without executing or downloading them."""
    result = ScanResult(subcommand="provenance", target=str(target), scanners_run=["provenance"])
    root = Path(target)
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result
    if root.is_symlink():
        return result
    direct = root.is_file()
    cache: dict[tuple[str, str], Any] = {}
    for path in iter_files(root):
        if path.is_symlink() or not _candidate(path, root):
            continue
        try:
            text = _read(path)
        except (OSError, ValueError, UnicodeError):
            if direct:
                result.errors.append(f"{rel_target(path, root)}: unable to read provenance input")
            continue
        if not text.strip() or (not direct and not _HINT.search(text)):
            continue
        audit = _Audit(root, path, text, cache)
        try:
            audit.scan(_parse(path, text))
        except (ValueError, TypeError, RecursionError, SyntaxError, MemoryError, ParseError):
            if direct:
                result.errors.append(f"{rel_target(path, root)}: invalid or unsupported provenance input")
            continue
        if audit.recognized:
            result.files_scanned += 1
            result.findings.extend(audit.findings)
    result.findings = deduplicate_findings(result.findings)
    result.findings.sort(key=lambda f: (f.target, f.line, f.rule_id))
    return result
