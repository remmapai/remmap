"""Dependency & Package Supply-Chain Security (SCA) Auditor (DEP001 - DEP016).

Offline-first deterministic auditor for package manifests, lockfiles, and registry
configurations across npm/Node, Python, Rust, and Go, with opt-in passive OSV.dev
vulnerability lookups (--live) guarded by strict SSRF protection.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from remmap import __version__
from remmap.models import Finding, ScanResult, Severity
from remmap.rules import make_finding
from remmap.scanners.common import (
    deduplicate_findings,
    is_placeholder_secret,
    iter_files,
    rel_target,
    safe_read_text,
    validate_public_url,
)
from remmap.scanners.site import _SafeRedirectHandler

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # Python 3.10 fallback
    from remmap import _vendor_tomli as tomllib  # type: ignore[no-redef,import-not-found]

DEFAULT_OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
_OSV_BATCH_SIZE = 100
_MAX_OSV_PACKAGES = 500

OsvFetcher = Callable[[str, list[dict[str, Any]]], list[dict[str, Any]]]

_DEPS_EXACT_NAMES = frozenset(
    {
        "package.json",
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        ".npmrc",
        "requirements.txt",
        "pyproject.toml",
        "uv.lock",
        "poetry.lock",
        "setup.py",
        "pip.conf",
        "pip.ini",
        "uv.toml",
        "cargo.toml",
        "cargo.lock",
        "go.mod",
        "go.sum",
    }
)

_REQ_FILE_RE = re.compile(r"^(?:requirements[\w.-]*\.txt|[\w.-]*-requirements\.txt)$", re.IGNORECASE)

_LIFECYCLE_HOOKS = frozenset(
    {"preinstall", "install", "postinstall", "prepare", "preuninstall", "postuninstall"}
)

_DANGEROUS_SCRIPT_RE = re.compile(
    r"(?:"
    r"\b(?:curl|wget)\b"
    r"|\b(?:bash|sh|zsh|dash|powershell|pwsh|cmd\.exe)\s+(?:-c|-Command|/c)\b"
    r"|\|\s*(?:sh|bash|zsh|python3?|node)\b"
    r"|\bbase64\s+(?:-d|--decode)\b"
    r"|\b(?:nc|ncat|netcat)\b"
    r"|\beval\s*\("
    r"|\bnode\s+-e\b.*(?:child_process|http|https|fetch|execSync|spawn)"
    r"|\bpython3?\s+-c\b.*(?:urllib|socket|subprocess|exec|eval|http)"
    r")",
    re.IGNORECASE,
)

_SETUP_PY_DANGER_RE = re.compile(
    r"(?:"
    r"subprocess\.(?:run|Popen|call|check_output|check_call)\s*\("
    r"|os\.(?:system|popen)\s*\("
    r"|urllib\.request\.urlopen\s*\("
    r"|requests\.(?:get|post)\s*\("
    r"|socket\.(?:socket|create_connection)\s*\("
    r"|base64\.b64decode\s*\("
    r")",
    re.IGNORECASE,
)

_PLAIN_HTTP_RE = re.compile(r"http://(?!localhost\b|127\.0\.0\.1\b|\[::1\]|0\.0\.0\.0\b)[^\s\"'<>]+", re.IGNORECASE)
_URL_CRED_RE = re.compile(r"(https?://)([^/\s:@\"']+:[^/\s@\"']+)@([^\s\"'<>]+)", re.IGNORECASE)
_NPMRC_AUTH_RE = re.compile(
    r"^([^#\n]*?(?:_authToken|_auth|:_password)\s*=\s*)([^\s#]+)",
    re.IGNORECASE | re.MULTILINE,
)
_COMMIT_SHA_RE = re.compile(r"[0-9a-f]{40}\b", re.IGNORECASE)
_VCS_SPEC_RE = re.compile(r"(?:git\+https?://|git://|github:|bitbucket:|gitlab:|hg\+|svn\+)", re.IGNORECASE)
_ARCHIVE_URL_RE = re.compile(r"https?://([^\s/\"'<>]+)/[^\s\"'<>]*\.(?:tgz|tar\.gz|whl|zip)(?:[?#][^\s\"'<>]*)?$", re.IGNORECASE)
_OFFICIAL_ARCHIVE_HOSTS = frozenset(
    {
        "registry.npmjs.org",
        "files.pythonhosted.org",
        "pypi.org",
        "crates.io",
        "static.crates.io",
        "proxy.golang.org",
    }
)
_SEMVER_PREFIX_RE = re.compile(r"^[~^=<>!]*\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?")

_POPULAR_PYPI = frozenset(
    {
        "requests",
        "urllib3",
        "cryptography",
        "boto3",
        "botocore",
        "numpy",
        "pandas",
        "scipy",
        "torch",
        "transformers",
        "openai",
        "anthropic",
        "langchain",
        "langgraph",
        "fastmcp",
        "pydantic",
        "fastapi",
        "uvicorn",
        "litellm",
        "aiohttp",
        "httpx",
        "pytest",
        "setuptools",
        "pillow",
        "sqlalchemy",
        "django",
        "flask",
        "celery",
        "gradio",
        "mlflow",
        "tiktoken",
        "chromadb",
        "pyyaml",
        "paramiko",
    }
)

_POPULAR_NPM = frozenset(
    {
        "express",
        "lodash",
        "axios",
        "react",
        "typescript",
        "chalk",
        "commander",
        "dotenv",
        "jsonwebtoken",
        "webpack",
        "eslint",
        "prettier",
        "zod",
        "openai",
        "langchain",
        "semver",
        "minimist",
        "yargs",
        "mongoose",
        "sequelize",
        "prisma",
        "tailwindcss",
        "vite",
        "vitest",
        "jest",
        "nodemon",
        "socket.io",
        "puppeteer",
        "playwright",
    }
)

_TYPOSQUAT_ALLOWLIST = frozenset(
    {
        "request",
        "preact",
        "nuxt",
        "nest",
        "boto",
        "http",
        "httplib",
        "httplib2",
        "urllib",
        "urllib2",
        "flasks",
        "djan",
        "vitepress",
    }
)

_SAFE_FLOORS_PYPI: dict[str, tuple[tuple[int, int, int], str]] = {
    "langchain": ((0, 2, 0), "Legacy langchain <0.2.0 carries multiple prompt/code-injection and SSRF advisories."),
    "langchain-core": ((0, 2, 0), "Legacy langchain-core <0.2.0 carries serialization/injection advisories."),
    "litellm": ((1, 40, 0), "Legacy litellm <1.40.0 carries RCE and SSRF advisories."),
    "torch": ((2, 2, 0), "Legacy PyTorch <2.2.0 carries unsafe deserialization and code-execution advisories."),
    "transformers": ((4, 38, 0), "Legacy transformers <4.38.0 carries unsafe deserialization advisories."),
    "gradio": ((4, 20, 0), "Legacy gradio <4.20.0 carries SSRF and arbitrary file-read advisories."),
    "mlflow": ((2, 11, 0), "Legacy mlflow <2.11.0 carries path-traversal and RCE advisories."),
    "ray": ((2, 10, 0), "Legacy ray <2.10.0 carries dashboard RCE advisories."),
    "mcp": ((1, 2, 0), "Legacy mcp <1.2.0 lacks hardened transport/origin and protocol security fixes."),
    "aiohttp": ((3, 9, 4), "Legacy aiohttp <3.9.4 carries HTTP request smuggling and directory traversal advisories."),
    "cryptography": ((42, 0, 0), "Legacy cryptography <42.0.0 carries OpenSSL/ASN.1 memory-safety advisories."),
    "urllib3": ((2, 0, 7), "Legacy urllib3 <2.0.7 carries Cookie/Authorization header leak advisories on redirect."),
}

_SAFE_FLOORS_NPM: dict[str, tuple[tuple[int, int, int], str]] = {
    "@modelcontextprotocol/sdk": ((1, 2, 0), "Legacy @modelcontextprotocol/sdk <1.2.0 lacks hardened transport/auth fixes."),
    "axios": ((1, 6, 0), "Legacy axios <1.6.0 carries SSRF and CSRF token-leak advisories."),
    "jsonwebtoken": ((9, 0, 0), "Legacy jsonwebtoken <9.0.0 carries key-confusion and RCE advisories."),
    "lodash": ((4, 17, 21), "Legacy lodash <4.17.21 carries prototype-pollution and command-injection advisories."),
    "express": ((4, 19, 2), "Legacy express <4.19.2 carries open-redirect advisories."),
}


@dataclass(frozen=True)
class ResolvedDependency:
    ecosystem: str  # OSV ecosystem: "PyPI", "npm", "crates.io", "Go"
    name: str
    version: str
    target: str
    line: int = 1


def is_deps_file(path: Path, text: str | None = None) -> bool:
    """Return True if path is a supported package manifest, lockfile, or registry config."""
    name = path.name.lower()
    if name in _DEPS_EXACT_NAMES:
        return True
    if _REQ_FILE_RE.match(path.name):
        return True
    return False


def _redact_url_creds(text: str) -> str:
    return _URL_CRED_RE.sub(r"\1[REDACTED]@\3", text)


def _redact_npmrc_line(line: str) -> str:
    return _NPMRC_AUTH_RE.sub(r"\1[REDACTED]", line)


def _normalize_pkg(name: str, ecosystem: str) -> str:
    clean = name.strip().lower()
    if ecosystem == "PyPI":
        clean = re.sub(r"[-_.]+", "-", clean)
    return clean


def _parse_version_tuple(spec: str) -> tuple[int, int, int] | None:
    s = spec.strip()
    if not s or s.startswith(("http://", "https://", "git+", "git://", "file:", "workspace:", "link:")):
        return None
    m = _SEMVER_PREFIX_RE.match(s)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0))


def _is_edit_distance_one(a: str, b: str) -> bool:
    """Return True if a and b differ by exactly one edit (insert, delete, substitute, or adjacent swap)."""
    if a == b:
        return False
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        diffs = [i for i in range(la) if a[i] != b[i]]
        if len(diffs) == 1:
            return True
        if len(diffs) == 2:
            i, j = diffs
            return j == i + 1 and a[i] == b[j] and a[j] == b[i]
        return False
    short, long_s = (a, b) if la < lb else (b, a)
    i = j = 0
    found_diff = False
    while i < len(short) and j < len(long_s):
        if short[i] == long_s[j]:
            i += 1
            j += 1
        elif found_diff:
            return False
        else:
            found_diff = True
            j += 1
    return True


def _check_typosquat(name: str, ecosystem: str) -> str | None:
    """Return the popular target package if name looks like an edit-distance-1 typosquat."""
    norm = _normalize_pkg(name, ecosystem)
    if len(norm) < 4 or norm.startswith("@") or "/" in norm:
        return None
    popular = _POPULAR_PYPI if ecosystem == "PyPI" else _POPULAR_NPM if ecosystem == "npm" else frozenset()
    if norm in popular or norm in _TYPOSQUAT_ALLOWLIST:
        return None
    for target in popular:
        if len(target) < 4:
            continue
        if _is_edit_distance_one(norm, target):
            return target
    return None


def _check_safe_floor(name: str, version_spec: str, ecosystem: str) -> tuple[str, str] | None:
    """Return (min_safe_str, rationale) if an exact/lower-bound version is below known-safe floor."""
    norm = _normalize_pkg(name, ecosystem)
    floors = _SAFE_FLOORS_PYPI if ecosystem == "PyPI" else _SAFE_FLOORS_NPM if ecosystem == "npm" else {}
    if norm not in floors:
        return None
    floor_ver, rationale = floors[norm]
    stripped = version_spec.strip()
    if stripped.startswith((">=", ">")):
        m_lt = re.search(r"<\s*(\d+(?:\.\d+){0,2})", stripped)
        if m_lt:
            cap = _parse_version_tuple(m_lt.group(1))
            if cap and cap <= floor_ver:
                return (".".join(str(x) for x in floor_ver), rationale)
        return None
    parsed = _parse_version_tuple(stripped)
    if parsed and parsed < floor_ver:
        return (".".join(str(x) for x in floor_ver), rationale)
    return None


def _is_internal_parent_package(path: Path, root: Path | None, spec: str, pkg: str) -> bool:
    """Recognize a parent-directory dependency on a named package inside the scanned directory."""
    if root is None or not root.is_dir() or not pkg:
        return False
    value = spec.strip()
    if not value.lower().startswith("file:.."):
        return False
    local = value[5:]
    if not (local == ".." or local.startswith("../")):
        return False
    if any(c in local for c in (chr(92), "?", "#", "%", chr(0), ":")):
        return False
    try:
        boundary = root.resolve(strict=True)
        source = path.resolve(strict=True)
        if not source.is_relative_to(boundary):
            return False
        destination = source.parent
        for part in local.split("/"):
            if part == "..":
                if destination == boundary:
                    return False
                destination = destination.parent
            elif part not in ("", "."):
                destination = destination / part
                if destination.is_symlink():
                    return False
        destination = destination.resolve(strict=True)
        manifest = destination / "package.json"
        if not destination.is_dir() or not destination.is_relative_to(boundary):
            return False
        if manifest.is_symlink() or not manifest.is_file():
            return False
        content = safe_read_text(manifest)
        if content is None:
            return False
        data = json.loads(content)
        return isinstance(data, dict) and data.get("name") == pkg
    except (OSError, ValueError, RuntimeError):
        return False


def _check_url_risks(
    url_val: str,
    target: str,
    line: int,
    findings: list[Finding],
    *,
    pkg_name: str = "",
    internal_local: bool = False,
) -> None:
    """Inspect a dependency or registry URL for credentials, plaintext HTTP, unpinned VCS, or raw tarballs."""
    cred_m = _URL_CRED_RE.search(url_val)
    if cred_m:
        creds = cred_m.group(2)
        if not ("${" in creds or "$(" in creds or is_placeholder_secret(creds)):
            safe_ev = _redact_url_creds(url_val)[:200]
            findings.append(
                make_finding(
                    "DEP014",
                    target,
                    f"Embedded credentials detected in package/registry URL in {target}. Secret value redacted.",
                    line=line,
                    evidence=safe_ev,
                )
            )

    if _PLAIN_HTTP_RE.search(url_val):
        findings.append(
            make_finding(
                "DEP004",
                target,
                f"Plaintext http:// dependency or registry URL found in {target}.",
                line=line,
                evidence=_redact_url_creds(url_val)[:200],
            )
        )

    if _VCS_SPEC_RE.search(url_val) and not _COMMIT_SHA_RE.search(url_val):
        label = f" for '{pkg_name}'" if pkg_name else ""
        findings.append(
            make_finding(
                "DEP005",
                target,
                f"Unpinned VCS/Git dependency{label} lacks a 40-character commit SHA pin.",
                line=line,
                evidence=_redact_url_creds(url_val)[:200],
            )
        )

    arch_m = _ARCHIVE_URL_RE.search(url_val.strip())
    if arch_m:
        host = arch_m.group(1).lower().split("@")[-1].split(":")[0]
        if host not in _OFFICIAL_ARCHIVE_HOSTS and host not in {"localhost", "127.0.0.1"}:
            findings.append(
                make_finding(
                    "DEP011",
                    target,
                    f"Direct remote archive URL from non-official host '{host}' without registry verification.",
                    line=line,
                    evidence=_redact_url_creds(url_val)[:200],
                )
            )

    if url_val.strip().lower().startswith("file:..") and not internal_local:
        findings.append(
            make_finding(
                "DEP011",
                target,
                f"Parent-directory path traversal dependency ('{url_val.strip()[:80]}') escapes workspace boundary.",
                line=line,
                evidence=url_val.strip()[:200],
            )
        )


def _is_published_npm_package_dir(parent: Path, data: dict[str, Any]) -> bool:
    """Return True when parent looks like an unpacked published npm tarball (which never ships lockfiles)."""
    if (parent / ".git").exists():
        return False
    if any(k in data for k in ("_from", "_resolved", "_integrity")):
        return True
    if data.get("workspaces"):
        return False
    has_artifact_entry = bool(data.get("main") or data.get("exports") or data.get("bin") or data.get("files"))
    has_built_dir = any((parent / d).is_dir() for d in ("dist", "build", "lib"))
    if parent.name == "package" and (has_built_dir or has_artifact_entry):
        return True
    if data.get("version") and has_artifact_entry and (parent / "dist").is_dir() and not (parent / "src").is_dir():
        return True
    return False


def _audit_package_json(
    path: Path,
    rel: str,
    text: str,
    findings: list[Finding],
    resolved: list[ResolvedDependency],
    root: Path | None = None,
) -> None:
    try:
        data = json.loads(text)
    except Exception:
        return
    if not isinstance(data, dict):
        return

    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        for hook, cmd in scripts.items():
            if hook in _LIFECYCLE_HOOKS and isinstance(cmd, str) and _DANGEROUS_SCRIPT_RE.search(cmd):
                findings.append(
                    make_finding(
                        "DEP001",
                        rel,
                        f"Lifecycle script '{hook}' executes dangerous shell/network/encoded command.",
                        evidence=f"{hook}: {cmd[:180]}",
                        metadata={"hook": hook},
                    )
                )

    dep_sections = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
    direct_deps: dict[str, str] = {}
    has_runtime_deps = bool(isinstance(data.get("dependencies"), dict) and data.get("dependencies"))

    for sec in dep_sections:
        block = data.get(sec)
        if not isinstance(block, dict):
            continue
        for pkg, spec in block.items():
            if not isinstance(pkg, str) or not isinstance(spec, str):
                continue
            if sec == "dependencies":
                direct_deps[pkg] = spec
            spec_s = spec.strip()

            if spec_s in {"*", "latest", "next", "x", "X", ""}:
                findings.append(
                    make_finding(
                        "DEP003",
                        rel,
                        f"Package '{pkg}' uses floating wildcard version '{spec_s or '<empty>'}'.",
                        evidence=f'"{pkg}": "{spec_s}"',
                        metadata={"package": pkg, "spec": spec_s},
                    )
                )

            _check_url_risks(
                spec_s, rel, 1, findings, pkg_name=pkg,
                internal_local=(
                    spec_s.lower().startswith("file:..")
                    and _is_internal_parent_package(path, root, spec_s, pkg)
                ),
            )

            typo = _check_typosquat(pkg, "npm")
            if typo:
                findings.append(
                    make_finding(
                        "DEP009",
                        rel,
                        f"npm dependency '{pkg}' is edit-distance 1 from popular package '{typo}'.",
                        evidence=f'"{pkg}": "{spec_s}"',
                        metadata={"package": pkg, "suspected_target": typo},
                    )
                )

            floor = _check_safe_floor(pkg, spec_s, "npm")
            if floor:
                min_ver, rationale = floor
                findings.append(
                    make_finding(
                        "DEP013",
                        rel,
                        f"npm dependency '{pkg}' ({spec_s}) is below safe floor {min_ver}: {rationale}",
                        evidence=f'"{pkg}": "{spec_s}"',
                        metadata={"package": pkg, "version": spec_s, "safe_floor": min_ver},
                    )
                )

            if re.match(r"^\d+\.\d+\.\d+", spec_s):
                resolved.append(ResolvedDependency("npm", pkg, spec_s, rel, 1))

    parent = path.parent
    lock_candidates = (
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lock",
        "bun.lockb",
    )
    has_lock = any((parent / lc).exists() for lc in lock_candidates)
    if not has_lock and has_runtime_deps:
        from remmap.scanners.workspace_locks import ancestor_workspace_lock
        has_lock = ancestor_workspace_lock(path, data) is not None
    if has_runtime_deps and not has_lock and not _is_published_npm_package_dir(parent, data):
        findings.append(
            make_finding(
                "DEP008",
                rel,
                f"Manifest '{rel}' declares {len(direct_deps)} runtime dependencies without a lockfile.",
                evidence=f"Missing: {', '.join(lock_candidates[:3])}",
            )
        )

    pkg_lock = parent / "package-lock.json"
    if direct_deps and pkg_lock.exists():
        lock_text = safe_read_text(pkg_lock)
        if lock_text:
            try:
                lock_data = json.loads(lock_text)
                if isinstance(lock_data, dict):
                    packages_map = lock_data.get("packages") or {}
                    deps_map = lock_data.get("dependencies") or {}
                    missing = []
                    for dep_name in direct_deps:
                        in_v2 = f"node_modules/{dep_name}" in packages_map
                        in_v1 = dep_name in deps_map
                        if not in_v2 and not in_v1:
                            missing.append(dep_name)
                    if missing:
                        findings.append(
                            make_finding(
                                "DEP012",
                                rel,
                                f"Manifest-lockfile drift: {len(missing)} direct dependencies missing from package-lock.json ({', '.join(missing[:5])}).",
                                evidence=", ".join(missing[:8]),
                                metadata={"missing_in_lockfile": missing},
                            )
                        )
            except Exception:
                pass


def _audit_package_lock(
    rel: str,
    text: str,
    findings: list[Finding],
    resolved: list[ResolvedDependency],
) -> None:
    try:
        data = json.loads(text)
    except Exception:
        return
    if not isinstance(data, dict):
        return

    lock_ver = data.get("lockfileVersion")
    if isinstance(lock_ver, int) and lock_ver < 2:
        findings.append(
            make_finding(
                "DEP012",
                rel,
                f"Legacy package-lock.json uses lockfileVersion {lock_ver} (< 2).",
                evidence=f'"lockfileVersion": {lock_ver}',
            )
        )

    packages = data.get("packages")
    if isinstance(packages, dict):
        missing_integrity: list[str] = []
        weak_integrity: list[str] = []
        for pkg_key, entry in packages.items():
            if not pkg_key or not isinstance(entry, dict):
                continue
            pkg_name = pkg_key.split("node_modules/")[-1]
            ver = str(entry.get("version") or "").strip()
            res_url = str(entry.get("resolved") or "").strip()
            integ = str(entry.get("integrity") or "").strip()

            if res_url:
                _check_url_risks(res_url, rel, 1, findings, pkg_name=pkg_name)
                if not integ and not entry.get("link"):
                    missing_integrity.append(pkg_name)
            if integ:
                low_integ = integ.lower()
                if low_integ.startswith(("sha1-", "md5-")):
                    weak_integrity.append(f"{pkg_name} ({integ[:12]}...)")

            if pkg_name and ver:
                resolved.append(ResolvedDependency("npm", pkg_name, ver, rel, 1))
                floor = _check_safe_floor(pkg_name, ver, "npm")
                if floor:
                    min_ver, rationale = floor
                    findings.append(
                        make_finding(
                            "DEP013",
                            rel,
                            f"Locked npm package '{pkg_name}@{ver}' is below safe floor {min_ver}: {rationale}",
                            evidence=f"{pkg_name}@{ver}",
                            metadata={"package": pkg_name, "version": ver, "safe_floor": min_ver},
                        )
                    )

        if missing_integrity:
            findings.append(
                make_finding(
                    "DEP006",
                    rel,
                    f"{len(missing_integrity)} resolved packages in {rel} lack cryptographic integrity hashes ({', '.join(missing_integrity[:5])}).",
                    evidence=", ".join(missing_integrity[:8]),
                    metadata={"packages": missing_integrity[:20]},
                )
            )
        if weak_integrity:
            findings.append(
                make_finding(
                    "DEP007",
                    rel,
                    f"{len(weak_integrity)} packages in {rel} use weak SHA-1/MD5 integrity digests ({', '.join(weak_integrity[:5])}).",
                    evidence=", ".join(weak_integrity[:8]),
                )
            )


def _audit_npmrc(rel: str, text: str, findings: list[Finding]) -> None:
    has_auth = False
    unscoped_custom_registry: tuple[int, str] | None = None

    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue

        if re.match(r"^strict-ssl\s*=\s*false\b", line, re.IGNORECASE):
            findings.append(
                make_finding(
                    "DEP010",
                    rel,
                    "TLS certificate verification disabled via strict-ssl=false in .npmrc.",
                    line=lineno,
                    evidence=line[:180],
                )
            )

        auth_m = _NPMRC_AUTH_RE.match(line)
        if auth_m:
            has_auth = True
            val = auth_m.group(2).strip().strip("\"'")
            if not (val.startswith("${") and val.endswith("}")) and not is_placeholder_secret(val):
                findings.append(
                    make_finding(
                        "DEP014",
                        rel,
                        f"Hardcoded npm authentication credential in {rel}. Secret value redacted.",
                        line=lineno,
                        evidence=_redact_npmrc_line(line)[:200],
                    )
                )

        if _PLAIN_HTTP_RE.search(line):
            findings.append(
                make_finding(
                    "DEP004",
                    rel,
                    f"Plaintext http:// registry URL in {rel}.",
                    line=lineno,
                    evidence=_redact_url_creds(line)[:200],
                )
            )

        reg_m = re.match(r"^registry\s*=\s*(\S+)", line, re.IGNORECASE)
        if reg_m:
            reg_url = reg_m.group(1).strip().strip("\"'")
            host = urlparse(reg_url).hostname or ""
            if host and host.lower() not in {"registry.npmjs.org", "registry.yarnpkg.com"}:
                unscoped_custom_registry = (lineno, reg_url)

    if unscoped_custom_registry and has_auth:
        lineno, reg_url = unscoped_custom_registry
        findings.append(
            make_finding(
                "DEP002",
                rel,
                f"Unscoped private npm registry '{reg_url}' paired with authentication risks dependency confusion.",
                line=lineno,
                evidence=f"registry={_redact_url_creds(reg_url)}"[:200],
            )
        )


def _audit_requirements_txt(
    rel: str,
    text: str,
    findings: list[Finding],
    resolved: list[ResolvedDependency],
) -> None:
    hashed_pkgs = 0
    unhashed_pkgs = 0

    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if " #" in line:
            line = line.split(" #", 1)[0].strip()
        if not line:
            continue

        if line.startswith(("--extra-index-url", "-i ", "--index-url", "--trusted-host", "-r ", "--requirement", "-e ", "--editable")):
            if "--extra-index-url" in line:
                findings.append(
                    make_finding(
                        "DEP002",
                        rel,
                        "pip --extra-index-url merges private and public PyPI indexes, enabling dependency confusion.",
                        line=lineno,
                        evidence=_redact_url_creds(line)[:200],
                    )
                )
            if "--trusted-host" in line:
                findings.append(
                    make_finding(
                        "DEP010",
                        rel,
                        "pip --trusted-host disables TLS verification for package downloads.",
                        line=lineno,
                        evidence=line[:200],
                    )
                )
            _check_url_risks(line, rel, lineno, findings)
            continue

        if _VCS_SPEC_RE.search(line) or line.startswith(("http://", "https://", "file:")):
            _check_url_risks(line, rel, lineno, findings)
            continue

        has_hash = "--hash=" in line
        if has_hash:
            hashed_pkgs += 1
            if re.search(r"--hash=(?:sha1|md5):", line, re.IGNORECASE):
                findings.append(
                    make_finding(
                        "DEP007",
                        rel,
                        "Weak SHA-1/MD5 --hash digest used in requirements file.",
                        line=lineno,
                        evidence=line[:200],
                    )
                )
        else:
            unhashed_pkgs += 1

        req_part = line.split("--", 1)[0].split(";", 1)[0].strip()
        if not req_part:
            continue

        if " @ " in req_part:
            pkg_part, url_part = req_part.split(" @ ", 1)
            _check_url_risks(url_part.strip(), rel, lineno, findings, pkg_name=pkg_part.strip())
            continue

        m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)$", req_part)
        if not m:
            continue
        pkg = m.group(1)
        spec = m.group(2).strip()

        if not spec or spec == "*" or (spec.startswith(">=") and "<" not in spec and "==" not in spec):
            findings.append(
                make_finding(
                    "DEP003",
                    rel,
                    f"Python dependency '{pkg}' is unpinned or unbounded ('{spec or '<unpinned>'}').",
                    line=lineno,
                    evidence=req_part[:180],
                    metadata={"package": pkg, "spec": spec},
                )
            )

        typo = _check_typosquat(pkg, "PyPI")
        if typo:
            findings.append(
                make_finding(
                    "DEP009",
                    rel,
                    f"PyPI dependency '{pkg}' is edit-distance 1 from popular package '{typo}'.",
                    line=lineno,
                    evidence=req_part[:180],
                    metadata={"package": pkg, "suspected_target": typo},
                )
            )

        floor = _check_safe_floor(pkg, spec, "PyPI")
        if floor:
            min_ver, rationale = floor
            findings.append(
                make_finding(
                    "DEP013",
                    rel,
                    f"PyPI dependency '{pkg}{spec}' is below safe floor {min_ver}: {rationale}",
                    line=lineno,
                    evidence=req_part[:180],
                    metadata={"package": pkg, "version": spec, "safe_floor": min_ver},
                )
            )

        eq_m = re.match(r"^==\s*([A-Za-z0-9_.-]+)$", spec)
        if eq_m:
            resolved.append(ResolvedDependency("PyPI", pkg, eq_m.group(1), rel, lineno))

    if hashed_pkgs > 0 and unhashed_pkgs > 0:
        findings.append(
            make_finding(
                "DEP006",
                rel,
                f"Requirements file mixes {hashed_pkgs} hashed and {unhashed_pkgs} unhashed entries.",
                evidence=f"hashed={hashed_pkgs}, unhashed={unhashed_pkgs}",
            )
        )


def _audit_pip_conf(rel: str, text: str, findings: list[Finding]) -> None:
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if re.match(r"^extra-index-url\s*=", line, re.IGNORECASE):
            findings.append(
                make_finding(
                    "DEP002",
                    rel,
                    "pip.conf sets extra-index-url, enabling PyPI dependency confusion attacks.",
                    line=lineno,
                    evidence=_redact_url_creds(line)[:200],
                )
            )
        if re.match(r"^trusted-host\s*=", line, re.IGNORECASE):
            findings.append(
                make_finding(
                    "DEP010",
                    rel,
                    "pip.conf sets trusted-host, disabling TLS verification for package downloads.",
                    line=lineno,
                    evidence=line[:200],
                )
            )
        _check_url_risks(line, rel, lineno, findings)


def _audit_setup_py(rel: str, text: str, findings: list[Finding]) -> None:
    for lineno, raw in enumerate(text.splitlines(), start=1):
        if _SETUP_PY_DANGER_RE.search(raw):
            findings.append(
                make_finding(
                    "DEP001",
                    rel,
                    f"setup.py executes shell, network, or decoded payload at install time (line {lineno}).",
                    line=lineno,
                    evidence=raw.strip()[:200],
                )
            )
            break


def _audit_pyproject_toml(
    path: Path,
    rel: str,
    text: str,
    findings: list[Finding],
    resolved: list[ResolvedDependency],
) -> None:
    for lineno, raw in enumerate(text.splitlines(), start=1):
        if _PLAIN_HTTP_RE.search(raw) or _URL_CRED_RE.search(raw) or _VCS_SPEC_RE.search(raw):
            _check_url_risks(raw, rel, lineno, findings)

    try:
        data = tomllib.loads(text)
    except Exception:
        return
    if not isinstance(data, dict):
        return

    uv_cfg = (data.get("tool") or {}).get("uv") if isinstance(data.get("tool"), dict) else None
    if isinstance(uv_cfg, dict):
        indexes = uv_cfg.get("index")
        if isinstance(indexes, list):
            for idx in indexes:
                if not isinstance(idx, dict):
                    continue
                url = str(idx.get("url") or "")
                host = (urlparse(url).hostname or "").lower()
                if host and host not in {"pypi.org", "test.pypi.org"} and not idx.get("explicit") and not idx.get("default"):
                    findings.append(
                        make_finding(
                            "DEP002",
                            rel,
                            f"Non-explicit private uv index '{url}' can fall back to public PyPI (dependency confusion).",
                            evidence=_redact_url_creds(url)[:200],
                        )
                    )

    proj = data.get("project")
    deps = proj.get("dependencies") if isinstance(proj, dict) else None
    if isinstance(deps, list) and deps:
        for item in deps:
            if not isinstance(item, str):
                continue
            item_s = item.strip()
            if " @ " in item_s:
                pkg_part, url_part = item_s.split(" @ ", 1)
                _check_url_risks(url_part.strip(), rel, 1, findings, pkg_name=pkg_part.strip())
                continue
            m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)$", item_s.split(";", 1)[0].strip())
            if not m:
                continue
            pkg, spec = m.group(1), m.group(2).strip()
            if spec == "*":
                findings.append(
                    make_finding(
                        "DEP003",
                        rel,
                        f"pyproject.toml dependency '{pkg}' uses wildcard version '*'.",
                        evidence=item_s[:180],
                    )
                )
            typo = _check_typosquat(pkg, "PyPI")
            if typo:
                findings.append(
                    make_finding(
                        "DEP009",
                        rel,
                        f"PyPI dependency '{pkg}' in pyproject.toml is edit-distance 1 from popular package '{typo}'.",
                        evidence=item_s[:180],
                        metadata={"package": pkg, "suspected_target": typo},
                    )
                )
            floor = _check_safe_floor(pkg, spec, "PyPI")
            if floor:
                min_ver, rationale = floor
                findings.append(
                    make_finding(
                        "DEP013",
                        rel,
                        f"PyPI dependency '{pkg}{spec}' is below safe floor {min_ver}: {rationale}",
                        evidence=item_s[:180],
                        metadata={"package": pkg, "version": spec, "safe_floor": min_ver},
                    )
                )
            eq_m = re.match(r"^==\s*([A-Za-z0-9_.-]+)$", spec)
            if eq_m:
                resolved.append(ResolvedDependency("PyPI", pkg, eq_m.group(1), rel, 1))

        parent = path.parent
        py_locks = ("uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock", "requirements.lock")
        from remmap.scanners.workspace_locks import ancestor_uv_workspace_lock
        if not any((parent / lk).exists() for lk in py_locks) and ancestor_uv_workspace_lock(path) is None:
            findings.append(
                make_finding(
                    "DEP008",
                    rel,
                    f"Manifest '{rel}' declares {len(deps)} dependencies without a Python lockfile.",
                    evidence=f"Missing: {', '.join(py_locks[:3])}",
                )
            )


def _audit_uv_or_poetry_lock(
    rel: str,
    text: str,
    findings: list[Finding],
    resolved: list[ResolvedDependency],
) -> None:
    try:
        data = tomllib.loads(text)
    except Exception:
        return
    if not isinstance(data, dict):
        return
    pkgs = data.get("package")
    if not isinstance(pkgs, list):
        return
    for entry in pkgs:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or "").strip()
        ver = str(entry.get("version") or "").strip()
        if not name or not ver:
            continue
        resolved.append(ResolvedDependency("PyPI", name, ver, rel, 1))
        floor = _check_safe_floor(name, ver, "PyPI")
        if floor:
            min_ver, rationale = floor
            findings.append(
                make_finding(
                    "DEP013",
                    rel,
                    f"Locked Python package '{name}=={ver}' is below safe floor {min_ver}: {rationale}",
                    evidence=f"{name}=={ver}",
                    metadata={"package": name, "version": ver, "safe_floor": min_ver},
                )
            )


def _audit_cargo_toml(
    path: Path,
    rel: str,
    text: str,
    findings: list[Finding],
) -> None:
    for lineno, raw in enumerate(text.splitlines(), start=1):
        if _PLAIN_HTTP_RE.search(raw) or _URL_CRED_RE.search(raw):
            _check_url_risks(raw, rel, lineno, findings)

    try:
        data = tomllib.loads(text)
    except Exception:
        return
    if not isinstance(data, dict):
        return

    deps = data.get("dependencies")
    if isinstance(deps, dict) and deps:
        for pkg, spec in deps.items():
            if isinstance(spec, str) and spec.strip() == "*":
                findings.append(
                    make_finding(
                        "DEP003",
                        rel,
                        f"Cargo dependency '{pkg}' uses wildcard version '*'.",
                        evidence=f'{pkg} = "*"',
                    )
                )
            elif isinstance(spec, dict):
                git_url = spec.get("git")
                rev = str(spec.get("rev") or "")
                if isinstance(git_url, str) and not _COMMIT_SHA_RE.fullmatch(rev):
                    findings.append(
                        make_finding(
                            "DEP005",
                            rel,
                            f"Cargo git dependency '{pkg}' lacks a 40-character rev commit SHA pin.",
                            evidence=f'{pkg} = {{ git = "{_redact_url_creds(git_url)}" }}'[:200],
                        )
                    )
        if not (path.parent / "Cargo.lock").exists() and not (path.parent.parent / "Cargo.lock").exists():
            findings.append(
                make_finding(
                    "DEP008",
                    rel,
                    f"Cargo manifest '{rel}' declares dependencies without a Cargo.lock file.",
                    evidence="Missing Cargo.lock",
                )
            )


def _audit_cargo_lock(
    rel: str,
    text: str,
    findings: list[Finding],
    resolved: list[ResolvedDependency],
) -> None:
    try:
        data = tomllib.loads(text)
    except Exception:
        return
    pkgs = data.get("package") if isinstance(data, dict) else None
    if not isinstance(pkgs, list):
        return
    missing_checksum: list[str] = []
    for entry in pkgs:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or "").strip()
        ver = str(entry.get("version") or "").strip()
        src = str(entry.get("source") or "").strip()
        chk = str(entry.get("checksum") or "").strip()
        if src.startswith("registry+") and not chk:
            missing_checksum.append(name)
        if name and ver and src.startswith("registry+"):
            resolved.append(ResolvedDependency("crates.io", name, ver, rel, 1))
    if missing_checksum:
        findings.append(
            make_finding(
                "DEP006",
                rel,
                f"{len(missing_checksum)} registry crates in {rel} lack SHA-256 checksums ({', '.join(missing_checksum[:5])}).",
                evidence=", ".join(missing_checksum[:8]),
            )
        )


def _audit_go_mod(
    path: Path,
    rel: str,
    text: str,
    findings: list[Finding],
    resolved: list[ResolvedDependency],
) -> None:
    has_require = False
    in_require = False
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("//"):
            continue
        if _PLAIN_HTTP_RE.search(line) or _URL_CRED_RE.search(line):
            _check_url_risks(line, rel, lineno, findings)
        if line.startswith("require ("):
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue
        if line.startswith("require "):
            body = line[len("require "):].strip()
            parts = body.split()
            if len(parts) >= 2:
                has_require = True
                resolved.append(ResolvedDependency("Go", parts[0], parts[1].lstrip("v"), rel, lineno))
        elif in_require:
            parts = line.split()
            if len(parts) >= 2:
                has_require = True
                resolved.append(ResolvedDependency("Go", parts[0], parts[1].lstrip("v"), rel, lineno))

    if has_require and not (path.parent / "go.sum").exists():
        findings.append(
            make_finding(
                "DEP008",
                rel,
                f"Go module '{rel}' declares dependencies without a go.sum integrity file.",
                evidence="Missing go.sum",
            )
        )


def _default_osv_fetcher(osv_url: str, queries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Passive, read-only OSV.dev batch query with strict SSRF & HTTPS enforcement."""
    parsed = urlparse(osv_url)
    if parsed.scheme != "https":
        raise ValueError(f"OSV endpoint must use https:// (got {parsed.scheme!r}).")
    ok, reason = validate_public_url(osv_url, resolve_dns=True)
    if not ok:
        raise ValueError(f"Blocked OSV endpoint: {reason}")

    opener = urllib.request.build_opener(_SafeRedirectHandler())
    payload = json.dumps({"queries": queries}).encode("utf-8")
    req = urllib.request.Request(
        osv_url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": f"RemMap/{__version__} (+https://remmap.com)",
        },
        method="POST",
    )
    with opener.open(req, timeout=15) as resp:
        raw = resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace")
    data = json.loads(raw)
    results = data.get("results")
    return results if isinstance(results, list) else []


def _classify_osv_severity(vuln: dict[str, Any]) -> tuple[str, Severity]:
    """Map an OSV vulnerability entry to (DEP015|DEP016, Severity)."""
    db_sev = str((vuln.get("database_specific") or {}).get("severity") or "").upper()
    if db_sev == "CRITICAL":
        return "DEP015", Severity.CRITICAL
    if db_sev == "HIGH":
        return "DEP015", Severity.HIGH
    if db_sev in {"MODERATE", "MEDIUM"}:
        return "DEP016", Severity.MEDIUM
    if db_sev == "LOW":
        return "DEP016", Severity.LOW

    for sev_item in vuln.get("severity") or []:
        if not isinstance(sev_item, dict):
            continue
        score_s = str(sev_item.get("score") or "")
        try:
            score = float(score_s)
            if score >= 9.0:
                return "DEP015", Severity.CRITICAL
            if score >= 7.0:
                return "DEP015", Severity.HIGH
            if score >= 4.0:
                return "DEP016", Severity.MEDIUM
            return "DEP016", Severity.LOW
        except ValueError:
            continue
    return "DEP016", Severity.MEDIUM


def _run_osv_live_checks(
    resolved: list[ResolvedDependency],
    osv_url: str,
    fetcher: OsvFetcher,
    result: ScanResult,
) -> None:
    unique_map: dict[tuple[str, str, str], ResolvedDependency] = {}
    for dep in resolved:
        key = (dep.ecosystem, dep.name, dep.version)
        if key not in unique_map:
            unique_map[key] = dep
    deps_list = list(unique_map.values())[:_MAX_OSV_PACKAGES]
    if not deps_list:
        return

    for start in range(0, len(deps_list), _OSV_BATCH_SIZE):
        chunk = deps_list[start : start + _OSV_BATCH_SIZE]
        queries = [
            {"version": d.version, "package": {"name": d.name, "ecosystem": d.ecosystem}}
            for d in chunk
        ]
        try:
            batch_res = fetcher(osv_url, queries)
        except Exception as exc:
            result.errors.append(f"OSV live query failed: {exc}")
            return

        for dep, entry in zip(chunk, batch_res):
            vulns = entry.get("vulns") if isinstance(entry, dict) else None
            if not isinstance(vulns, list):
                continue
            for v in vulns:
                if not isinstance(v, dict):
                    continue
                vid = str(v.get("id") or "OSV-UNKNOWN")
                aliases = [str(a) for a in (v.get("aliases") or []) if isinstance(a, str)]
                summary = str(v.get("summary") or "").strip()[:180]
                rule_id, sev = _classify_osv_severity(v)
                alias_str = f" ({', '.join(aliases[:3])})" if aliases else ""
                msg = f"{dep.ecosystem} package '{dep.name}@{dep.version}' matches OSV advisory {vid}{alias_str}"
                if summary:
                    msg += f": {summary}"
                result.findings.append(
                    make_finding(
                        rule_id,
                        dep.target,
                        msg,
                        line=dep.line,
                        evidence=f"{dep.ecosystem}:{dep.name}@{dep.version} -> {vid}",
                        severity=sev,
                        metadata={
                            "ecosystem": dep.ecosystem,
                            "package": dep.name,
                            "version": dep.version,
                            "osv_id": vid,
                            "aliases": aliases,
                        },
                    )
                )


_LICENSE_COLLECTION_DIRS = {"third_party", "third-party", "thirdparty", "third_party_libs"}
_ATTRIBUTION_MANIFESTS = {
    "cargo.toml", "go.mod", "package.json", "pyproject.toml", "requirements.txt",
    "setup.cfg", "metadata", "pkg-info",
}
_ATTRIBUTION_LICENSE_RE = re.compile(
    r"(?:licen[cs]es?|copying|copyright|notices?|unlicense|authors)(?:[-_.][a-z0-9_.-]+)?",
    re.I,
)


def _is_attribution_manifest(path: Path, root: Path) -> bool:
    """Return True for metadata-only copies kept in a third-party license collection."""
    try:
        relative = path.relative_to(root) if root.is_dir() else path
    except ValueError:
        relative = path
    parts = relative.parts
    package = None
    for i in range(len(parts) - 2):
        if parts[i].lower() in _LICENSE_COLLECTION_DIRS and parts[i + 1].lower() in ("licenses", "licences"):
            # <collection>/<ecosystem>/<package>@<version> or <collection>/<package>@<version>
            for depth in (i + 2, i + 3):
                if depth < len(parts) - 1:
                    name = parts[depth]
                    at = name.rfind("@")
                    if at > 0 and at < len(name) - 1:
                        base = root if root.is_dir() else Path()
                        package = base.joinpath(*parts[:depth + 1])
                        break
            if package is not None:
                break
    if package is None or path.is_symlink():
        return False
    has_license = False
    pending = [package]
    count = 0
    try:
        while pending:
            directory = pending.pop()
            if directory.is_symlink():
                return False
            for child in directory.iterdir():
                count += 1
                if count > 500 or child.is_symlink():
                    return False
                if child.is_dir():
                    pending.append(child)
                    continue
                if not child.is_file():
                    return False
                low = child.name.lower()
                if child.suffix.lower() in {
                    ".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts",
                    ".exe", ".dll", ".so", ".bat", ".cmd", ".ps1", ".rb", ".pl",
                }:
                    return False
                if _ATTRIBUTION_LICENSE_RE.fullmatch(child.name):
                    has_license = True
                elif low not in _ATTRIBUTION_MANIFESTS:
                    return False
        return has_license
    except OSError:
        return False


def scan_deps(
    target: str | Path,
    *,
    live: bool = False,
    osv_url: str = DEFAULT_OSV_BATCH_URL,
    osv_fetcher: OsvFetcher | None = None,
) -> ScanResult:
    """Audit package manifests, lockfiles, and registry configs (offline by default; --live queries OSV.dev)."""
    root = Path(target)
    result = ScanResult(subcommand="deps", target=str(target), scanners_run=["deps"])
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    resolved: list[ResolvedDependency] = []

    for path in iter_files(root):
        if not is_deps_file(path):
            continue
        text = safe_read_text(path)
        if text is None:
            continue
        result.files_scanned += 1
        rel = rel_target(path, root)
        name = path.name.lower()
        first_finding = len(result.findings)

        if name == "package.json":
            _audit_package_json(path, rel, text, result.findings, resolved, root=root)
        elif name in {"package-lock.json", "npm-shrinkwrap.json"}:
            _audit_package_lock(rel, text, result.findings, resolved)
        elif name == ".npmrc":
            _audit_npmrc(rel, text, result.findings)
        elif _REQ_FILE_RE.match(path.name):
            _audit_requirements_txt(rel, text, result.findings, resolved)
        elif name in {"pip.conf", "pip.ini"}:
            _audit_pip_conf(rel, text, result.findings)
        elif name == "setup.py":
            _audit_setup_py(rel, text, result.findings)
        elif name in {"pyproject.toml", "uv.toml"}:
            _audit_pyproject_toml(path, rel, text, result.findings, resolved)
        elif name in {"uv.lock", "poetry.lock"}:
            _audit_uv_or_poetry_lock(rel, text, result.findings, resolved)
        elif name == "cargo.toml":
            _audit_cargo_toml(path, rel, text, result.findings)
        elif name == "cargo.lock":
            _audit_cargo_lock(rel, text, result.findings, resolved)
        elif name == "go.mod":
            _audit_go_mod(path, rel, text, result.findings, resolved)
        elif name in {"yarn.lock", "pnpm-lock.yaml", "go.sum"}:
            for lineno, raw in enumerate(text.splitlines(), start=1):
                if _PLAIN_HTTP_RE.search(raw) or _URL_CRED_RE.search(raw):
                    _check_url_risks(raw, rel, lineno, result.findings)

        added = result.findings[first_finding:]
        if any(f.rule_id == "DEP008" for f in added) and _is_attribution_manifest(path, root):
            result.findings[first_finding:] = [f for f in added if f.rule_id != "DEP008"]

    if live:
        if osv_fetcher is None:
            parsed = urlparse(osv_url)
            if parsed.scheme != "https":
                result.errors.append(f"Blocked OSV endpoint: must use https:// (got {parsed.scheme!r}).")
            else:
                ok, reason = validate_public_url(osv_url, resolve_dns=True)
                if not ok:
                    result.errors.append(f"Blocked OSV endpoint: {reason}")
                else:
                    _run_osv_live_checks(resolved, osv_url, _default_osv_fetcher, result)
        else:
            _run_osv_live_checks(resolved, osv_url, osv_fetcher, result)

    result.findings = deduplicate_findings(result.findings)
    return result


def scan_deps_live(
    target: str | Path,
    *,
    osv_url: str = DEFAULT_OSV_BATCH_URL,
    osv_fetcher: OsvFetcher | None = None,
) -> ScanResult:
    """Convenience wrapper for live OSV.dev-augmented dependency scanning."""
    return scan_deps(target, live=True, osv_url=osv_url, osv_fetcher=osv_fetcher)
