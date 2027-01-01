"""Open-Source License Compliance & SPDX Policy Auditor (LIC001-LIC019)."""

from __future__ import annotations

import json
from pathlib import Path

from remmap.models import ScanResult
from remmap.rules import RULES, make_finding
from remmap.scanners._license_audit.engine import audit_path
from remmap.scanners.common import deduplicate_findings, rel_target

_LICENSE_FILENAMES = {
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "pyproject.toml",
    "poetry.lock",
    "uv.lock",
    "cargo.toml",
    "cargo.lock",
    "go.mod",
    "composer.json",
    "composer.lock",
    "gemfile.lock",
    "pom.xml",
    "bom.json",
    "sbom.json",
    "cyclonedx.json",
    "spdx.json",
}


def is_license_file(path: Path, text: str | None = None) -> bool:
    """Return True if path is a supported package manifest, lockfile, or SBOM for license auditing."""
    name = path.name.lower()
    if name in _LICENSE_FILENAMES or name.endswith(".cdx.json") or name.endswith(".spdx.json"):
        return True
    return False


def _nearest_license(root: Path, target: str) -> str | None:
    if root.is_file():
        return None
    parts = Path(target).parts
    if not parts or Path(target).is_absolute() or ".." in parts:
        return None
    directory = root / Path(*parts[:-1])
    root_abs = root
    while True:
        try:
            for entry in sorted(directory.iterdir()):
                name = entry.name.lower()
                if (
                    name in ("license", "licence", "copying", "unlicense")
                    or name.startswith(("license.", "licence.", "copying.", "license-", "licence-"))
                ) and entry.is_file():
                    return entry.relative_to(root_abs).as_posix()
        except (OSError, ValueError):
            pass
        if directory == root_abs or directory == directory.parent:
            return None
        directory = directory.parent


_THIRD_PARTY_DIRS = {
    "vendor", "_vendor", "vendors", "third_party", "third-party", "thirdparty",
    "node_modules", "external", "externals", "deps", "dependencies", "contrib",
}


class _WorkspaceLicenses:
    def __init__(self, root: Path):
        self.root = root
        self.json_cache: dict[Path, Any] = {}
        self.license_cache: dict[Path, list[tuple[Path, str]]] = {}

    def read_json(self, path: Path) -> dict | None:
        if path not in self.json_cache:
            try:
                if path.is_symlink():
                    self.json_cache[path] = None
                else:
                    data = json.loads(path.read_text(encoding="utf-8"))
                    self.json_cache[path] = data if isinstance(data, dict) else None
            except (OSError, ValueError, UnicodeError):
                self.json_cache[path] = None
        return self.json_cache[path]

    @staticmethod
    def normalize(value: Any) -> str:
        from remmap.scanners._license_audit.extractors import _normalize_npm_license
        from remmap.scanners._license_audit.spdx_expr import normalize_license_string
        text = _normalize_npm_license(value)
        return normalize_license_string(text)[0] if text else ""

    def file_licenses(self, directory: Path) -> list[tuple[Path, str]]:
        if directory not in self.license_cache:
            from remmap.scanners._license_audit.extractors import identify_license_text
            found = []
            try:
                entries = sorted(directory.iterdir())
            except OSError:
                entries = []
            for entry in entries:
                name = entry.name.lower()
                if not (
                    name in {"license", "licence", "copying", "unlicense"}
                    or name.startswith(("license.", "licence.", "copying.", "license-", "licence-"))
                ):
                    continue
                if not entry.is_file():
                    continue
                try:
                    if entry.is_symlink() or entry.stat().st_size > 1024 * 1024:
                        lic = ""
                    else:
                        lic = identify_license_text(entry.read_text(encoding="utf-8", errors="replace"))
                except OSError:
                    lic = ""
                found.append((entry, self.normalize(lic) if lic else ""))
            self.license_cache[directory] = found
        return self.license_cache[directory]

    def package(self, target: str, component: str, version: str) -> Path | None:
        if not self.root.is_dir():
            return None
        rel = Path(target)
        if rel.is_absolute() or ".." in rel.parts:
            return None
        if any(p.lower() in _THIRD_PARTY_DIRS for p in rel.parts[:-1]):
            return None
        directory = self.root / rel.parent
        manifest = self.read_json(directory / "package.json")
        if not manifest or manifest.get("private") is not True:
            return None
        name = str(manifest.get("name") or "")
        if not name or name != component or str(manifest.get("version") or "") != version:
            return None
        basename = rel.name.lower()
        lock_path = directory / ("npm-shrinkwrap.json" if basename == "npm-shrinkwrap.json" else "package-lock.json")
        lock = self.read_json(lock_path)
        if basename == "package.json":
            return directory
        if basename in {"package-lock.json", "npm-shrinkwrap.json"} and lock:
            packages = lock.get("packages")
            own = packages.get("") if isinstance(packages, dict) else None
            if isinstance(own, dict):
                lock_name = str(own.get("name") or lock.get("name") or "")
                lock_version = str(own.get("version") or lock.get("version") or "")
            else:
                lock_name = str(lock.get("name") or "")
                lock_version = str(lock.get("version") or "")
            if lock_name == component and lock_version == version:
                return directory
        return None

    def declarations(self, directory: Path) -> tuple[list[tuple[Path, str]], bool]:
        declarations: list[tuple[Path, str]] = []
        invalid = False

        def add(path: Path, data: dict) -> None:
            nonlocal invalid
            for key in ("license", "licenses"):
                if key in data and data[key] not in (None, "", [], {}):
                    lic = self.normalize(data[key])
                    if not lic or lic.upper() in {"NOASSERTION", "NONE"}:
                        invalid = True
                    else:
                        declarations.append((path, lic))

        manifest_path = directory / "package.json"
        manifest = self.read_json(manifest_path)
        if manifest:
            add(manifest_path, manifest)
        for name in ("package-lock.json", "npm-shrinkwrap.json"):
            lock_path = directory / name
            lock = self.read_json(lock_path)
            if lock:
                packages = lock.get("packages")
                own = packages.get("") if isinstance(packages, dict) else None
                if isinstance(own, dict):
                    add(lock_path, own)
        for path, lic in self.file_licenses(directory):
            if not lic:
                invalid = True
            else:
                declarations.append((path, lic))
        return declarations, invalid

    def inherited(self, directory: Path) -> dict | None:
        current = directory
        own = True
        while True:
            declarations, invalid = self.declarations(current)
            if invalid:
                return None
            if declarations:
                # An explicitly declared license in the package itself is not inherited.
                if own:
                    own_manifest = self.read_json(directory / "package.json") or {}
                    if any(own_manifest.get(k) for k in ("license", "licenses")):
                        return None
                    for name in ("package-lock.json", "npm-shrinkwrap.json"):
                        lock = self.read_json(directory / name) or {}
                        packages = lock.get("packages")
                        entry = packages.get("") if isinstance(packages, dict) else None
                        if isinstance(entry, dict) and any(entry.get(k) for k in ("license", "licenses")):
                            return None
                values = {lic for _, lic in declarations}
                if len(values) != 1:
                    return None
                lic = next(iter(values))
                if lic not in {"MIT", "MIT-0", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "0BSD", "Unlicense", "CC0-1.0"}:
                    return None
                source = declarations[0][0]
                return {
                    "inherited_license": source.relative_to(self.root).as_posix(),
                    "inherited_spdx": lic,
                }
            if current == self.root or current == current.parent:
                return None
            current = current.parent
            own = False

    def consistent_pair(self, directory: Path) -> bool:
        declarations, invalid = self.declarations(directory)
        return not invalid and len({lic for _, lic in declarations}) <= 1


def scan_license(target: str | Path, *, policy: str = "commercial-safe") -> ScanResult:
    """Audit open-source licenses, SPDX expressions, and transitive copyleft propagation."""
    root = Path(target)
    result = ScanResult(subcommand="license", target=str(target), scanners_run=["license"])
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    res = audit_path(root, policy=policy)
    result.files_scanned = len(getattr(res, 'files', []) or [])
    from remmap.models import Severity

    has_root_license = root.is_dir() and any(
        (root / name).is_file()
        for name in ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING", "COPYING.md")
    )
    _helper_dirs = ("scripts/", "tools/", "examples/", "fixtures/", "test/", "tests/")

    workspace_licenses = _WorkspaceLicenses(root)
    workspace_findings: dict[int, tuple[Path, str, str]] = {}

    for f in res.findings:
        if f.rule_id not in RULES:
            continue
        src_p = str(getattr(f, "target", "") or getattr(f, "source", "") or "")
        t = rel_target(Path(src_p), root) if src_p and Path(src_p).exists() else (src_p or str(target))
        t_norm = t.replace("\\", "/").lstrip("./")
        evidence = str(
            getattr(f, "license_expr", "")
            or getattr(f, "license_expression", "")
            or getattr(f, "component", "")
            or getattr(f, "package", "")
            or ""
        )[:200]
        sev_override = None
        license_meta: dict = {}
        if f.rule_id == "LIC009" and has_root_license and any(t_norm.startswith(hd) for hd in _helper_dirs):
            sev_override = Severity.INFO
        if f.rule_id == "LIC009":
            _dirs = [x.lower() for x in Path(t_norm).parts[:-1]]
            _name = Path(t_norm).name.lower()
            _helper = any(x in ("examples", "example", "fixtures", "__fixtures__", "tests", "test", "__tests__", "samples", "testdata") for x in _dirs)
            _third_party_lock = _name in ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "uv.lock", "poetry.lock", "cargo.lock", "go.sum")
            if _helper and not _third_party_lock:
                inherited = _nearest_license(root, t_norm)
                if inherited:
                    sev_override = Severity.INFO
                    license_meta = {"inherited_license": inherited}
        workspace_package = None
        if (
            f.rule_id == "LIC009"
            and not str(getattr(f, "license_expr", "") or "").strip()
            and Path(t_norm).name.lower() in {"package.json", "package-lock.json", "npm-shrinkwrap.json"}
        ):
            workspace_package = workspace_licenses.package(
                t,
                str(getattr(f, "component", "") or ""),
                str(getattr(f, "version", "") or ""),
            )
            if workspace_package is not None:
                inherited_workspace = workspace_licenses.inherited(workspace_package)
                if inherited_workspace:
                    license_meta = inherited_workspace
                    sev_override = Severity.INFO
                else:
                    # Keep explicit conflicts visible even in helper directories.
                    declarations, invalid = workspace_licenses.declarations(workspace_package)
                    if invalid or len({lic for _, lic in declarations}) > 1:
                        sev_override = None
                        license_meta = {}

        result.findings.append(
            make_finding(
                rule_id=f.rule_id,
                message=f.message,
                target=t,
                line=int(getattr(f, "line", 1) or 1),
                evidence=evidence,
                severity=sev_override,
                metadata=license_meta,
            )
        )
        if workspace_package is not None:
            workspace_findings[id(result.findings[-1])] = (
                workspace_package,
                str(getattr(f, "component", "") or ""),
                str(getattr(f, "version", "") or ""),
            )
    grouped: dict[tuple[Path, str, str], list] = {}
    for finding in result.findings:
        key = workspace_findings.get(id(finding))
        if key is not None:
            grouped.setdefault(key, []).append(finding)
    removed: set[int] = set()
    for key, items in grouped.items():
        if len(items) < 2 or not workspace_licenses.consistent_pair(key[0]):
            continue
        primary = next((f for f in items if Path(f.target).name.lower() == "package.json"), items[0])
        for finding in items:
            if finding is primary or finding.target == primary.target or finding.severity != primary.severity:
                continue
            primary.metadata.setdefault("additional_locations", []).append(
                {"target": finding.target, "line": finding.line}
            )
            removed.add(id(finding))
    result.findings = deduplicate_findings([f for f in result.findings if id(f) not in removed])
    return result
