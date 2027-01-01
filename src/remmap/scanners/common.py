"""Shared file traversal, safe text reading, line lookup, and SSRF protection utilities."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

from remmap.scanners.scan_cache import current_cache


SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    "target",
    ".next",
    ".cache",
}

MAX_TEXT_BYTES = 5 * 1024 * 1024  # 5 MB safety guard per text file

# Test fixtures and testdata hold planted or adversarial inputs, not deployed configuration.
FIXTURE_DIR_NAMES = frozenset({
    "fixture",
    "fixtures",
    "__fixtures__",
    "testdata",
    "test_data",
    "test-data",
    "testfixtures",
    "test_fixtures",
    "test-fixtures",
})

# Tailscale CGNAT (100.64.0.0/10) and IPv6 ULA Tailscale prefix (fd7a:115c:a1e0::/48)
_TAILSCALE_V4 = ipaddress.ip_network("100.64.0.0/10")
_TAILSCALE_V6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")
_BLOCKED_HOST_SUFFIXES = (
    ".local",
    ".internal",
    ".localhost",
    ".localdomain",
    ".ts.net",
    ".home.arpa",
)

SECRET_PATTERNS = [
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{30,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
]


def is_fixture_path(path: str | Path, root: str | Path | None = None) -> bool:
    """True when a path sits under a test fixture or testdata directory.

    Only directories below the scan root count, so scanning a fixtures folder
    directly still audits its files.
    """
    p = Path(path)
    parts = p.parts
    if root is not None:
        try:
            parts = p.relative_to(Path(root)).parts
        except ValueError:
            pass
    return any(part.lower() in FIXTURE_DIR_NAMES for part in parts[:-1])


def iter_files(target: str | Path) -> list[Path]:
    """Walk target file or directory, skipping noisy VCS/dependency and test fixture folders."""
    cache = current_cache()
    if cache is None:
        return _iter_files(target)
    root = Path(target)
    key = str(root)
    directories = getattr(cache, "directories", None)
    if directories is None:
        directories = {}
        cache.directories = directories
    if key not in directories:
        result = _iter_files(root)
        if len(directories) < 1024:
            directories[key] = tuple(result)
        return result
    return list(directories[key])


def _iter_files(target: str | Path) -> list[Path]:
    root = Path(target)
    if not root.exists():
        return []
    if root.is_file():
        return [root]
    collected: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and d.lower() not in FIXTURE_DIR_NAMES)
        for fn in sorted(filenames):
            collected.append(Path(dirpath) / fn)
    return collected


def safe_read_text(path: Path, max_bytes: int = MAX_TEXT_BYTES) -> str | None:
    """Read a UTF-8 text file safely, returning None if binary or oversized."""
    cache = current_cache()
    try:
        if cache is None:
            size = path.stat().st_size
        else:
            info = path.stat()
            size = info.st_size
        if size > max_bytes:
            return None
        if cache is not None:
            name = str(path)
            signature = (info.st_dev, info.st_ino, size, info.st_mtime_ns, info.st_ctime_ns, info.st_mode)
            key = (name,)
            cached = cache.files.get(key)
            if cached is not None and cached[0] == signature:
                cache.files.move_to_end(key)
                return cached[1]
        raw = path.read_bytes()
        if b"\x00" in raw[:4096]:
            result = None
        else:
            result = raw.decode("utf-8", errors="replace")
        if cache is not None:
            cost = (len(result) if result is not None else 0) + len(name) + 256
            previous = cache.files.pop(key, None)
            if previous is not None:
                cache.file_chars -= previous[2]
            limit = 32_000_000
            if cost <= limit:
                while cache.files and cache.file_chars + cost > limit:
                    _, old = cache.files.popitem(last=False)
                    cache.file_chars -= old[2]
                cache.files[key] = (signature, result, cost)
                cache.file_chars += cost
        return result
    except OSError:
        return None


def line_number_for_offset(text: str, offset: int) -> int:
    """Return 1-based line number for a character offset."""
    if offset <= 0:
        return 1
    return text.count("\n", 0, offset) + 1


def line_snippet(text: str, line_no: int) -> str:
    """Return trimmed single-line snippet for a 1-based line number."""
    lines = text.splitlines()
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1].strip()[:240]
    return ""


def rel_target(path: Path, base: str | Path) -> str:
    """Return a clean relative path string when possible."""
    try:
        cache = current_cache()
        if cache is None:
            base_path = Path(base).resolve()
            resolved = path.resolve()
        else:
            paths = getattr(cache, "resolved_paths", None)
            if paths is None:
                paths = {}
                cache.resolved_paths = paths
            base_key = str(Path(base))
            path_key = str(path)
            base_path = paths.get(base_key)
            if base_path is None:
                base_path = Path(base).resolve()
                if len(paths) < 50000:
                    paths[base_key] = base_path
            resolved = paths.get(path_key)
            if resolved is None:
                resolved = path.resolve()
                if len(paths) < 50000:
                    paths[path_key] = resolved
        if base_path.is_file():
            return path.name
        return resolved.relative_to(base_path).as_posix()
    except Exception:
        return path.as_posix()


# Placeholder markers that documentation and templates use instead of a real credential.
_PLACEHOLDER_SEGMENT_RE = re.compile(
    r"(?:^|[\s\-_.:/=\"'(<\[])(?:your|example|placeholder|changeme|dummy|sample|fake|redacted|todo|x{3,})"
    r"(?=$|[\s\-_.:/=\"')>\]])",
    re.IGNORECASE,
)
_PLACEHOLDER_HERE_RE = re.compile(r"(?:^|[\s\-_.])here[\"')>\s]*$", re.IGNORECASE)
_PLACEHOLDER_PREFIX_RE = re.compile(
    r"^(?:your|replace|changeme|change[-_]me|example|placeholder|dummy|fake|sample|insert|paste|enter|put|add)[-_ ]",
    re.IGNORECASE,
)


def is_placeholder_secret(value: str) -> bool:
    """True for placeholder credentials such as YOUR_KEY, um_YOUR_KEY, xoxb-YOUR-TOKEN-HERE, or sk-example-token.

    Recognizes YOUR_..., ..._HERE, and example/placeholder markers anywhere in the value,
    including after a credential prefix (um_, xoxb-, sk-) or a "Bearer " scheme.
    """
    raw = (value or "").strip().strip("'\"")
    if not raw:
        return True
    token = raw[7:].strip() if raw.lower().startswith("bearer ") else raw
    if not token or token.startswith("$") or (token.startswith("<") and token.endswith(">")):
        return True
    if "<" in token and ">" in token:
        return True
    if _PLACEHOLDER_PREFIX_RE.match(token):
        return True
    if _PLACEHOLDER_SEGMENT_RE.search(token):
        return True
    if _PLACEHOLDER_HERE_RE.search(token):
        return True
    if token.endswith("...") or token.endswith("\u2026"):
        return True
    return False


def has_hardcoded_secret(text: str) -> re.Match[str] | None:
    """Return first high-confidence hardcoded secret match, if any."""
    for pat in SECRET_PATTERNS:
        m = pat.search(text)
        if m:
            return m
    return None


def first_real_secret(text: str, skip=None) -> re.Match[str] | None:
    """Return the first hardcoded secret match that is not a placeholder and not rejected by skip(match)."""
    best = None
    for pat in SECRET_PATTERNS:
        for m in pat.finditer(text):
            if is_placeholder_secret(m.group(0)):
                continue
            if skip is not None and skip(m):
                continue
            if best is None or m.start() < best.start():
                best = m
            break
    return best


def is_blocked_ip(ip_str: str) -> bool:
    """Return True if IP is private, loopback, link-local, metadata, multicast, reserved, or Tailscale."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    if isinstance(ip, ipaddress.IPv4Address) and ip in _TAILSCALE_V4:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip in _TAILSCALE_V6:
        return True
    return False


def validate_public_url(url: str, *, resolve_dns: bool = True) -> tuple[bool, str]:
    """Validate URL scheme and block private/loopback/link-local/Tailscale/metadata SSRF targets."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return False, f"Unsupported URL scheme '{parsed.scheme}'; only http and https are allowed."
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, "URL is missing a hostname."
    if host in ("localhost", "ip6-localhost", "metadata.google.internal", "metadata"):
        return False, f"Blocked internal hostname: {host}"
    if any(host.endswith(suffix) for suffix in _BLOCKED_HOST_SUFFIXES):
        return False, f"Blocked internal/Tailscale domain: {host}"

    try:
        ipaddress.ip_address(host)
        if is_blocked_ip(host):
            return False, f"Blocked private/reserved/Tailscale IP target: {host}"
        return True, ""
    except ValueError:
        pass

    if not resolve_dns:
        return True, ""

    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        return False, f"DNS resolution failed for {host}: {exc}"

    if not infos:
        return False, f"DNS resolution returned no addresses for {host}"

    for _family, _type, _proto, _canon, sockaddr in infos:
        ip_str = sockaddr[0]
        if is_blocked_ip(ip_str):
            return False, f"Hostname {host} resolves to blocked IP {ip_str}"
    return True, ""


def deduplicate_findings(findings: Iterable) -> list:
    """Remove duplicate findings by (rule_id, target, line, message)."""
    seen: set[tuple[str, str, int, str]] = set()
    unique = []
    for f in findings:
        key = (f.rule_id, f.target, f.line, f.message)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique
