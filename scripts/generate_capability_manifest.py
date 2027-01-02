#!/usr/bin/env python3
"""Generate a deterministic, machine-readable capability manifest from flagship remmap.

Single source of truth for version, built-in rules, rule families, CLI modules,
and MCP server tools. Supports inspecting either the current working tree or a
released git tag via --git-ref (so public surfaces never publish unreleased main
capabilities early).
"""
from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys
import tempfile
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def _extract_from_tree(tree_root: pathlib.Path, include_rules: bool = False) -> dict[str, Any]:
    code = r'''
import json, sys
from collections import Counter
sys.path.insert(0, "src")
import remmap
from remmap import rules, cli, mcp_server

all_rules = rules.list_rules()
families = Counter()
severities = Counter()
scanners = Counter()
rule_rows = []
for r in all_rules:
    rid = r.rule_id
    fam = rid.split("-")[0] if "-" in rid else ("".join(c for c in rid if c.isalpha()) or rid)
    families[fam] += 1
    severities[str(r.severity).lower()] += 1
    scanners[str(r.scanner)] += 1
    rule_rows.append([
        r.rule_id,
        str(r.scanner),
        str(r.severity).lower(),
        str(r.title),
        str(r.cwe or ""),
        str(r.owasp_agentic or ""),
        str(r.owasp_mcp or ""),
        str(r.mitre_atlas or ""),
    ])

rule_rows.sort(key=lambda x: x[0])

mods_raw = cli.list_modules_summary() if hasattr(cli, "list_modules_summary") else []
modules = []
for m in mods_raw:
    if isinstance(m, dict):
        modules.append({
            "name": str(m.get("name", "")),
            "description": str(m.get("description", "")),
            "default": bool(m.get("default", True)),
        })
    elif isinstance(m, (list, tuple)) and m:
        modules.append({"name": str(m[0]), "description": str(m[1]) if len(m) > 1 else "", "default": True})
    else:
        modules.append({"name": str(m), "description": "", "default": True})

mcp_tools_raw = getattr(mcp_server, "MCP_TOOLS", [])
mcp_tools = sorted(
    t["name"] if isinstance(t, dict) and "name" in t else str(t)
    for t in mcp_tools_raw
)

packs_raw = cli.list_packs() if hasattr(cli, "list_packs") else []

out = {
    "schema": "remmap-capability-manifest/1",
    "version": str(getattr(remmap, "__version__", "")),
    "rule_count": len(all_rules),
    "family_count": len(families),
    "families": dict(sorted(families.items())),
    "severities": dict(sorted(severities.items())),
    "scanner_count": len(scanners),
    "module_count": len(modules),
    "modules": modules,
    "mcp_tool_count": len(mcp_tools),
    "mcp_tools": mcp_tools,
    "pack_count": len(packs_raw),
}
if sys.argv[1] == "1":
    out["rules"] = rule_rows
print(json.dumps(out, indent=2, sort_keys=False))
'''
    res = subprocess.run(
        [sys.executable, "-c", code, "1" if include_rules else "0"],
        cwd=str(tree_root),
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(res.stdout)


def extract_manifest(repo_root: pathlib.Path, git_ref: str | None = None, include_rules: bool = False) -> dict[str, Any]:
    if not git_ref:
        data = _extract_from_tree(repo_root, include_rules=include_rules)
        data["source_ref"] = "HEAD"
        return data
    with tempfile.TemporaryDirectory(prefix="remmap-manifest-") as td:
        subprocess.run(
            ["git", "-C", str(repo_root), "worktree", "add", "--detach", td, git_ref],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            data = _extract_from_tree(pathlib.Path(td), include_rules=include_rules)
            data["source_ref"] = git_ref
            return data
        finally:
            subprocess.run(
                ["git", "-C", str(repo_root), "worktree", "remove", "--force", td],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )


def render_flagship_ts(manifest: dict[str, Any]) -> str:
    lines = [
        "// Single source of truth for the flagship remmap release shown across remmap.com.",
        "// Generated from remmap capability manifest (scripts/generate_capability_manifest.py).",
        "// Pages, feeds and discovery files write placeholders such as __REMMAP_VERSION__ wherever",
        "// the current flagship version or its counts appear; the Worker fills them from these constants",
        "// on every text response, so a release only needs this file updated.",
        "// Historical benchmark results keep the values recorded when they ran.",
        f'export const FLAGSHIP_VERSION = "{manifest["version"]}";',
        f'export const FLAGSHIP_RULES = {manifest["rule_count"]};',
        f'export const FLAGSHIP_MODULES = {manifest["module_count"]};',
        f'export const FLAGSHIP_MCP_TOOLS = {manifest["mcp_tool_count"]};',
        "",
        'const NUMBER_WORDS = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve"];',
        "const moduleWord = NUMBER_WORDS[FLAGSHIP_MODULES] ?? String(FLAGSHIP_MODULES);",
        "const VALUES: [string, string][] = [",
        '  ["__REMMAP_VERSION__", FLAGSHIP_VERSION],',
        '  ["__REMMAP_RULES__", String(FLAGSHIP_RULES)],',
        '  ["__REMMAP_MODULES__", String(FLAGSHIP_MODULES)],',
        '  ["__REMMAP_MODULES_WORD__", moduleWord],',
        '  ["__REMMAP_MODULES_TITLE__", moduleWord.charAt(0).toUpperCase() + moduleWord.slice(1)],',
        '  ["__REMMAP_MCP_TOOLS__", String(FLAGSHIP_MCP_TOOLS)],',
        "];",
        "",
        "export function applyFlagshipVersion(body: string): string {",
        '  if (!body.includes("__REMMAP_")) return body;',
        "  let result = body;",
        "  for (const [placeholder, value] of VALUES) {",
        "    result = result.split(placeholder).join(value);",
        "  }",
        "  return result;",
        "}",
        "",
        "export function isVersionedTextResponse(res: Response): boolean {",
        '  const ct = (res.headers.get("Content-Type") || "").toLowerCase();',
        '  return !res.headers.get("Content-Encoding") && /(text\\/|json|xml|markdown|yaml)/.test(ct);',
        "}",
    ]
    return "\n".join(lines) + "\n"


def render_rules_data_ts(manifest: dict[str, Any]) -> str:
    rows = manifest.get("rules")
    if not isinstance(rows, list):
        raise ValueError("Manifest must be generated with --include-rules to render rules-data.ts")
    lines = [
        "// Built-in rule catalog for flagship remmap, generated deterministically from remmap rules.",
        "// Each rule links from SARIF and JSON output as https://remmap.com/tools#rule-<id>.",
        "// Regenerate on release via scripts/generate_capability_manifest.py --git-ref v<version> --include-rules.",
        "export type RuleRow = [id: string, scanner: string, severity: string, title: string, cwe: string, owaspAgentic: string, owaspMcp: string, mitreAtlas: string];",
        f'export const RULE_CATALOG_SOURCE_VERSION = "{manifest["version"]}";',
        "export const RULE_ROWS: RuleRow[] = [",
    ]
    for row in rows:
        lines.append("  " + json.dumps(row, ensure_ascii=False) + ",")
    lines.append("];")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate or verify RemMap capability manifest.")
    ap.add_argument("--repo", type=pathlib.Path, default=REPO_ROOT, help="Path to remmap repo")
    ap.add_argument("--git-ref", default=None, help="Optional git tag/ref to inspect in a temp worktree")
    ap.add_argument("--include-rules", action="store_true", help="Include full rule catalog rows")
    ap.add_argument("--output", type=pathlib.Path, default=None, help="Write JSON manifest to path")
    ap.add_argument("--render-flagship-ts", type=pathlib.Path, default=None, help="Write remmap-ai src/flagship.ts")
    ap.add_argument("--render-rules-data-ts", type=pathlib.Path, default=None, help="Write remmap-ai src/rules-data.ts")
    ap.add_argument("--check", type=pathlib.Path, default=None, help="Verify existing manifest JSON matches")
    args = ap.parse_args()

    need_rules = args.include_rules or args.render_rules_data_ts is not None
    manifest = extract_manifest(args.repo, git_ref=args.git_ref, include_rules=need_rules)

    if args.check:
        existing = json.loads(args.check.read_text(encoding="utf-8"))
        keys = ["schema", "version", "rule_count", "family_count", "families", "module_count", "mcp_tool_count", "mcp_tools"]
        diffs = [k for k in keys if existing.get(k) != manifest.get(k)]
        if diffs:
            print(f"DRIFT DETECTED in {args.check}: mismatched fields {diffs}", file=sys.stderr)
            return 1
        print(f"OK: {args.check} matches {args.git_ref or 'HEAD'} (v{manifest['version']}, {manifest['rule_count']} rules, {manifest['module_count']} modules, {manifest['mcp_tool_count']} MCP tools)")
        return 0

    if args.render_flagship_ts:
        args.render_flagship_ts.parent.mkdir(parents=True, exist_ok=True)
        args.render_flagship_ts.write_text(render_flagship_ts(manifest), encoding="utf-8")

    if args.render_rules_data_ts:
        args.render_rules_data_ts.parent.mkdir(parents=True, exist_ok=True)
        args.render_rules_data_ts.write_text(render_rules_data_ts(manifest), encoding="utf-8")

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    elif not args.render_flagship_ts and not args.render_rules_data_ts:
        print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
