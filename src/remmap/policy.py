"""Baseline, suppression, .remmapignore, and .remmap.toml policy engine."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # Python 3.10 fallback (bundled tomli)
    try:
        from remmap import _vendor_tomli as tomllib  # type: ignore[no-redef]
    except Exception:  # pragma: no cover
        tomllib = None  # type: ignore[assignment]


def _parse_simple_toml(text: str) -> dict[str, Any]:
    """Minimal zero-dependency TOML subset parser for Python 3.10 (.remmap.toml)."""
    root: dict[str, Any] = {}
    current: dict[str, Any] = root
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1].strip()
            target_tbl = root
            for part in [s.strip().strip('"').strip("'") for s in sec.split(".") if s.strip()]:
                nxt = target_tbl.setdefault(part, {})
                if not isinstance(nxt, dict):
                    nxt = {}
                    target_tbl[part] = nxt
                target_tbl = nxt
            current = target_tbl
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            key = k.strip().strip('"').strip("'")
            val_s = v.strip()
            if val_s == "true":
                current[key] = True
            elif val_s == "false":
                current[key] = False
            else:
                try:
                    current[key] = _literal_python_source(val_s)
                except (SyntaxError, ValueError):
                    current[key] = val_s.strip('"').strip("'")
    return root
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from remmap import __version__
from remmap._python_parse import literal_source as _literal_python_source
from remmap.models import Finding, ScanResult, Severity

BASELINE_SCHEMA = "remmap-baseline-v1"
DEFAULT_CONFIG_NAMES = (".remmap.toml", "remmap.toml")
DEFAULT_IGNORE_NAME = ".remmapignore"


VALID_RUNTIME_MODES = ("observe", "enforce")
VALID_RUNTIME_ON_ERROR = ("warn", "deny")
VALID_FAIL_ON = ("critical", "high", "medium", "low", "none")


@dataclass
class RuntimePolicy:
    """Runtime policy from the [runtime] section of .remmap.toml."""

    mode: str = "observe"
    allow_tools: list[str] = field(default_factory=list)
    deny_tools: list[str] = field(default_factory=list)
    allow_mcp_servers: list[str] = field(default_factory=list)
    deny_mcp_servers: list[str] = field(default_factory=list)
    pin_mcp_packages: bool = False
    fail_on: str = "high"
    on_error: str = "warn"
    ignore_rules: set[str] = field(default_factory=set)
    log_file: str | None = None

    def __post_init__(self) -> None:
        self.mode = str(self.mode or "observe").strip().lower()
        if self.mode not in VALID_RUNTIME_MODES:
            raise ValueError(f"Invalid runtime mode {self.mode!r}; expected one of {VALID_RUNTIME_MODES}.")
        self.on_error = str(self.on_error or "warn").strip().lower()
        if self.on_error not in VALID_RUNTIME_ON_ERROR:
            raise ValueError(f"Invalid runtime on_error {self.on_error!r}; expected one of {VALID_RUNTIME_ON_ERROR}.")
        self.fail_on = str(self.fail_on or "high").strip().lower()
        if self.fail_on not in VALID_FAIL_ON:
            raise ValueError(f"Invalid runtime fail_on {self.fail_on!r}; expected one of {VALID_FAIL_ON}.")
        self.ignore_rules = {str(r).strip().upper() for r in self.ignore_rules if str(r).strip()}

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "allow_tools": list(self.allow_tools),
            "deny_tools": list(self.deny_tools),
            "allow_mcp_servers": list(self.allow_mcp_servers),
            "deny_mcp_servers": list(self.deny_mcp_servers),
            "pin_mcp_packages": self.pin_mcp_packages,
            "fail_on": self.fail_on,
            "on_error": self.on_error,
            "ignore_rules": sorted(self.ignore_rules),
            "log_file": self.log_file,
        }


def parse_runtime_section(raw: dict[str, Any], *, base_dir: Path | None = None) -> RuntimePolicy:
    """Parse a [runtime] mapping into a validated RuntimePolicy."""
    def _str_list(key: str, alt: str | None = None) -> list[str]:
        val = raw.get(key)
        if val is None and alt:
            val = raw.get(alt)
        if isinstance(val, list):
            return [str(x).strip() for x in val if str(x).strip()]
        return []

    mode = str(raw.get("mode", "observe")).strip().lower()
    on_error = str(raw.get("on_error") or raw.get("on-error") or "warn").strip().lower()
    fail_on = str(raw.get("fail_on") or raw.get("fail-on") or "high").strip().lower()
    pin_val = raw.get("pin_mcp_packages")
    if pin_val is None:
        pin_val = raw.get("pin-mcp-packages", False)
    pin_mcp_packages = bool(pin_val) if isinstance(pin_val, bool) else str(pin_val).strip().lower() == "true"

    log_raw = raw.get("log_file") or raw.get("log-file")
    log_file: str | None = None
    if isinstance(log_raw, str) and log_raw.strip():
        lp = Path(log_raw.strip())
        log_file = str(lp if lp.is_absolute() or base_dir is None else (base_dir / lp))

    ignore_rules = {r.upper() for r in _str_list("ignore_rules", "ignore-rules")}
    return RuntimePolicy(
        mode=mode,
        allow_tools=_str_list("allow_tools", "allow-tools"),
        deny_tools=_str_list("deny_tools", "deny-tools"),
        allow_mcp_servers=_str_list("allow_mcp_servers", "allow-mcp-servers"),
        deny_mcp_servers=_str_list("deny_mcp_servers", "deny-mcp-servers"),
        pin_mcp_packages=pin_mcp_packages,
        fail_on=fail_on,
        on_error=on_error,
        ignore_rules=ignore_rules,
        log_file=log_file,
    )


@dataclass
class RemMapPolicy:
    """Merged scan policy from .remmap.toml, .remmapignore, and CLI flags."""

    ignore_rules: set[str] = field(default_factory=set)
    exclude_patterns: list[str] = field(default_factory=list)
    baseline_path: str | None = None
    fail_on: str | None = None
    config_source: str | None = None
    inline_ignore: bool = True
    rules_file: str | None = None
    modules: list[str] | None = None
    disable_modules: list[str] | None = None
    profile: str | None = None
    runtime: RuntimePolicy = field(default_factory=RuntimePolicy)
    llm: Any = None
    rulepacks: list[str] = field(default_factory=list)
    enable_rules: set[str] = field(default_factory=set)
    disable_rules: set[str] = field(default_factory=set)
    severity_overrides: dict[str, Severity] = field(default_factory=dict)
    suppress_paths: dict[str, list[str]] = field(default_factory=dict)
    plugins: list[str] = field(default_factory=list)


def finding_fingerprint(finding: Finding) -> str:
    """Stable line-independent fingerprint for baseline matching."""
    norm_target = finding.target.replace("\\", "/").lstrip("./")
    anchor = (finding.evidence or finding.message or finding.title).strip()
    raw = f"{finding.rule_id.upper()}|{norm_target}|{anchor}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _resolve_root(target: str) -> Path:
    p = Path(target)
    if p.exists():
        return p.parent.resolve() if p.is_file() else p.resolve()
    return Path.cwd().resolve()


def _parse_ignore_file(path: Path) -> list[str]:
    patterns: list[str] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return patterns
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append(line)
    return patterns


def load_policy(
    target: str,
    *,
    config_path: str | None = None,
    no_config: bool = False,
    cli_ignore_rules: Iterable[str] = (),
    cli_exclude: Iterable[str] = (),
    cli_baseline: str | None = None,
    inline_ignore: bool | None = None,
) -> RemMapPolicy:
    """Load and merge .remmap.toml, .remmapignore, and CLI overrides."""
    policy = RemMapPolicy()
    root = _resolve_root(target)

    if not no_config:
        cfg_file: Path | None = None
        if config_path:
            cfg_file = Path(config_path)
            if not cfg_file.is_file():
                raise FileNotFoundError(f"Config file not found: {config_path}")
        else:
            for name in DEFAULT_CONFIG_NAMES:
                candidate = root / name
                if candidate.is_file():
                    cfg_file = candidate
                    break

        if cfg_file is not None:
            policy.config_source = str(cfg_file)
            raw_toml = cfg_file.read_text(encoding="utf-8")
            data = tomllib.loads(raw_toml) if tomllib is not None else _parse_simple_toml(raw_toml)
            section = data.get("scan") if isinstance(data.get("scan"), dict) else data
            if isinstance(section, dict):
                raw_ignore = section.get("ignore_rules") or section.get("ignore-rules") or []
                if isinstance(raw_ignore, list):
                    for item in raw_ignore:
                        s = str(item).strip().upper()
                        if s:
                            policy.ignore_rules.add(s)
                raw_excl = section.get("exclude") or []
                if isinstance(raw_excl, list):
                    for item in raw_excl:
                        s = str(item).strip()
                        if s:
                            policy.exclude_patterns.append(s)
                raw_base = section.get("baseline")
                if isinstance(raw_base, str) and raw_base.strip():
                    bp = Path(raw_base.strip())
                    policy.baseline_path = str(bp if bp.is_absolute() else (cfg_file.parent / bp))
                raw_fail = section.get("fail_on") or section.get("fail-on")
                if isinstance(raw_fail, str) and raw_fail.strip().lower() in ("critical", "high", "medium", "low", "none"):
                    policy.fail_on = raw_fail.strip().lower()
                raw_inline = section.get("inline_ignore")
                if raw_inline is None:
                    raw_inline = section.get("inline-ignore")
                if isinstance(raw_inline, bool):
                    policy.inline_ignore = raw_inline
                raw_rf = section.get("rules_file") or section.get("rules-file")
                if isinstance(raw_rf, str) and raw_rf.strip():
                    rfp = Path(raw_rf.strip())
                    policy.rules_file = str(rfp if rfp.is_absolute() else (cfg_file.parent / rfp))
                raw_mods = section.get("modules")
                if isinstance(raw_mods, list):
                    policy.modules = [str(x).strip() for x in raw_mods if str(x).strip()]
                raw_dis = section.get("disable_modules") or section.get("disable-modules")
                if isinstance(raw_dis, list):
                    policy.disable_modules = [str(x).strip() for x in raw_dis if str(x).strip()]
                raw_prof = section.get("profile")
                if isinstance(raw_prof, str) and raw_prof.strip():
                    policy.profile = raw_prof.strip()
            raw_rt = data.get("runtime")
            if isinstance(raw_rt, dict):
                policy.runtime = parse_runtime_section(raw_rt, base_dir=cfg_file.parent)
            raw_llm = data.get("llm")
            if isinstance(raw_llm, dict):
                from remmap.llm.provider import parse_llm_section
                policy.llm = parse_llm_section(raw_llm)
            raw_rules_sec = data.get("rules")
            if isinstance(raw_rules_sec, dict):
                raw_packs = raw_rules_sec.get("packs") or []
                if isinstance(raw_packs, list):
                    for item in raw_packs:
                        s = str(item).strip()
                        if not s:
                            continue
                        if s.startswith(("./", "../", "/")) or (cfg_file.parent / s).exists():
                            pp = Path(s)
                            policy.rulepacks.append(str(pp if pp.is_absolute() else (cfg_file.parent / pp).resolve()))
                        else:
                            policy.rulepacks.append(s)
                raw_enable = raw_rules_sec.get("enable") or []
                if isinstance(raw_enable, list):
                    for item in raw_enable:
                        s = str(item).strip().upper()
                        if s:
                            policy.enable_rules.add(s)
                raw_disable = raw_rules_sec.get("disable") or []
                if isinstance(raw_disable, list):
                    for item in raw_disable:
                        s = str(item).strip().upper()
                        if s:
                            policy.disable_rules.add(s)
                raw_sev_ov = raw_rules_sec.get("severity_overrides") or raw_rules_sec.get("severity-overrides") or {}
                if isinstance(raw_sev_ov, dict):
                    for rid, sev_val in raw_sev_ov.items():
                        rid_u = str(rid).strip().upper()
                        sev_s = str(sev_val).strip().lower()
                        if not rid_u:
                            continue
                        try:
                            policy.severity_overrides[rid_u] = Severity(sev_s)
                        except ValueError as exc:
                            raise ValueError(
                                f"Invalid severity override for {rid_u!r}: {sev_val!r} "
                                f"(expected critical, high, medium, low, or info)"
                            ) from exc
                raw_sp = raw_rules_sec.get("suppress_paths") or raw_rules_sec.get("suppress-paths") or {}
                if isinstance(raw_sp, dict):
                    for rid, pats in raw_sp.items():
                        rid_u = str(rid).strip().upper()
                        if not rid_u:
                            continue
                        if isinstance(pats, str):
                            pats = [pats]
                        if isinstance(pats, list):
                            cleaned = [str(x).strip() for x in pats if str(x).strip()]
                            if cleaned:
                                policy.suppress_paths.setdefault(rid_u, []).extend(cleaned)
                raw_plugins = raw_rules_sec.get("plugins") or []
                if isinstance(raw_plugins, list):
                    for item in raw_plugins:
                        s = str(item).strip()
                        if s and s not in policy.plugins:
                            policy.plugins.append(s)

        ignore_file = root / DEFAULT_IGNORE_NAME
        if ignore_file.is_file():
            policy.exclude_patterns.extend(_parse_ignore_file(ignore_file))

    for item in cli_ignore_rules:
        for part in str(item).split(","):
            rid = part.strip().upper()
            if rid:
                policy.ignore_rules.add(rid)

    for pat in cli_exclude:
        s = str(pat).strip()
        if s:
            policy.exclude_patterns.append(s)

    if cli_baseline:
        policy.baseline_path = cli_baseline

    if inline_ignore is not None:
        policy.inline_ignore = inline_ignore

    return policy


def _matches_exclude(target: str, patterns: list[str]) -> bool:
    if not patterns:
        return False
    norm = target.replace("\\", "/").lstrip("./")
    parts = [p for p in norm.split("/") if p]
    for raw_pat in patterns:
        pat = raw_pat.replace("\\", "/").lstrip("./")
        if not pat:
            continue
        if pat.endswith("/"):
            prefix = pat.rstrip("/")
            if norm == prefix or norm.startswith(prefix + "/") or prefix in parts:
                return True
            continue
        if fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(Path(norm).name, pat):
            return True
        if "/" in pat and pat.endswith("/**"):
            prefix = pat[:-3].rstrip("/")
            if norm == prefix or norm.startswith(prefix + "/"):
                return True
        if "/" not in pat and any(fnmatch.fnmatch(part, pat) for part in parts):
            return True
    return False


def load_baseline(path: str | Path) -> set[str]:
    """Load baseline fingerprints from a RemMap baseline JSON file."""
    p = Path(path)
    data = json.loads(p.read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("entries"), list):
        return {
            str(e["fingerprint"])
            for e in data["entries"]
            if isinstance(e, dict) and e.get("fingerprint")
        }
    if isinstance(data, dict) and isinstance(data.get("fingerprints"), list):
        return {str(fp) for fp in data["fingerprints"] if fp}
    raise ValueError(f"Unrecognized RemMap baseline format in {path}")


def write_baseline(result: ScanResult, path: str | Path) -> int:
    """Write deterministic baseline JSON for all findings in result."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    seen: dict[str, dict[str, Any]] = {}
    from remmap.scanners.api_context import expand_api_specification_findings

    for f in expand_api_specification_findings(result.findings):
        fp = finding_fingerprint(f)
        if fp not in seen:
            seen[fp] = {
                "fingerprint": fp,
                "rule_id": f.rule_id,
                "severity": f.severity.value,
                "target": f.target.replace("\\", "/").lstrip("./"),
                "title": f.title,
            }
    entries = sorted(seen.values(), key=lambda e: (e["rule_id"], e["target"], e["fingerprint"]))
    payload = {
        "schema": BASELINE_SCHEMA,
        "tool": "remmap",
        "version": __version__,
        "count": len(entries),
        "entries": entries,
    }
    p.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return len(entries)



_INLINE_IGNORE_RE = re.compile(
    r"remmap-ignore\s*:\s*([A-Za-z0-9_,\s*-]+?)(?:\s*(?:--|reason\s*:|\|)\s*.*)?(?:\*/|-->)?\s*$",
    re.IGNORECASE,
)


def parse_inline_ignore_rules(line_text: str) -> set[str]:
    """Extract suppressed rule IDs (or '*') from a single source line."""
    m = _INLINE_IGNORE_RE.search(line_text)
    if not m:
        return set()
    raw_rules = m.group(1)
    rules: set[str] = set()
    for token in re.split(r"[,\s]+", raw_rules.strip()):
        tok = token.strip().upper()
        if not tok:
            continue
        if tok in ("*", "ALL"):
            rules.add("*")
        elif re.match(r"^[A-Z][A-Z0-9_-]{1,31}$", tok):
            rules.add(tok)
    return rules


def _resolve_finding_file(finding_target: str, scan_root: Path) -> Path | None:
    raw = finding_target.strip()
    if not raw or raw.startswith(("http://", "https://")):
        return None
    cand = Path(raw)
    if cand.is_absolute():
        return cand if cand.is_file() else None
    for base in (scan_root, Path.cwd()):
        resolved = base / cand
        if resolved.is_file():
            return resolved
    return None


def _is_inline_suppressed(
    finding: Finding,
    scan_root: Path,
    file_cache: dict[Path, list[str]],
) -> bool:
    file_path = _resolve_finding_file(finding.target, scan_root)
    if file_path is None:
        return False
    lines = file_cache.get(file_path)
    if lines is None:
        try:
            lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            lines = []
        file_cache[file_path] = lines
    if not lines:
        return False
    idx = max(1, int(finding.line or 1)) - 1
    rule_id = finding.rule_id.upper()
    for check_idx in (idx, idx - 1):
        if 0 <= check_idx < len(lines):
            ignored = parse_inline_ignore_rules(lines[check_idx])
            if "*" in ignored or rule_id in ignored:
                return True
    return False


def _apply_policy(
    result: ScanResult,
    policy: RemMapPolicy,
    *,
    baseline_fps: set[str] | None = None,
    target_root: str | Path | None = None,
) -> ScanResult:
    """Filter findings by ignore_rules, exclude_patterns, baseline, and inline remmap-ignore comments."""
    fps = baseline_fps or set()
    effective_disabled = (policy.ignore_rules | policy.disable_rules) - policy.enable_rules
    if (
        not effective_disabled
        and not policy.exclude_patterns
        and not policy.suppress_paths
        and not policy.severity_overrides
        and not fps
        and not policy.inline_ignore
    ):
        return result

    scan_root = _resolve_root(str(target_root if target_root is not None else result.target))
    file_cache: dict[Path, list[str]] = {}

    kept: list[Finding] = []
    suppressed = 0
    for f in result.findings:
        rid_u = f.rule_id.upper()
        if rid_u in effective_disabled:
            suppressed += 1
            continue
        if _matches_exclude(f.target, policy.exclude_patterns):
            suppressed += 1
            continue
        rule_sup_pats = policy.suppress_paths.get(rid_u)
        if rule_sup_pats and _matches_exclude(f.target, rule_sup_pats):
            suppressed += 1
            continue
        if fps and finding_fingerprint(f) in fps:
            suppressed += 1
            continue
        if policy.inline_ignore and _is_inline_suppressed(f, scan_root, file_cache):
            suppressed += 1
            continue
        ov_sev = policy.severity_overrides.get(rid_u)
        if ov_sev is not None and f.severity != ov_sev:
            f.metadata.setdefault("original_severity", f.severity.value)
            f.severity = ov_sev
        kept.append(f)

    result.findings = kept
    result.suppressed += suppressed
    return result



def apply_policy(
    result: ScanResult,
    policy: RemMapPolicy,
    *,
    baseline_fps: set[str] | None = None,
    target_root: str | Path | None = None,
) -> ScanResult:
    """Apply policy to each occurrence, then regroup remaining API advisories."""
    from remmap.scanners.api_context import (
        expand_api_specification_findings,
        group_api_specification_findings,
    )

    expanded = expand_api_specification_findings(result.findings)
    if expanded is result.findings:
        return _apply_policy(result, policy, baseline_fps=baseline_fps, target_root=target_root)
    result.findings = expanded
    filtered = _apply_policy(result, policy, baseline_fps=baseline_fps, target_root=target_root)
    filtered.findings = group_api_specification_findings(filtered.findings)
    return filtered
