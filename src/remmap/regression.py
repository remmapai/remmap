"""Opt-in offline regression suites built from multi-turn agent security findings."""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

from remmap import redteam_scenarios as rs
from remmap.models import Finding, ScanResult

MAX_BYTES = 8 * 1024 * 1024
MAX_CASES = 2000
Error = rs.ScenarioError

AGENTIC = {
    "RTM006": ["ASI01"],
    "RTM007": ["ASI02", "ASI03"],
    "RTM008": ["ASI01", "ASI06"],
    "RTM009": ["ASI07"],
    "RTM010": ["ASI08", "ASI10"],
}
AGENTIC_NAMES = {
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse and Exploitation",
    "ASI03": "Identity and Privilege Abuse",
    "ASI06": "Memory and Context Poisoning / Data Exfiltration",
    "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures and Resource Exhaustion",
    "ASI10": "Rogue Agents and Insufficient Auditability",
}


def _json(doc: Any, *, compact: bool = False) -> str:
    if compact:
        return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return json.dumps(doc, indent=2, ensure_ascii=True) + "\n"


def _hash(doc: Any) -> str:
    return hashlib.sha256(_json(doc, compact=True).encode("ascii")).hexdigest()


def _load(path: str | Path) -> Any:
    p = Path(path)
    try:
        if not stat.S_ISREG(p.stat().st_mode):
            raise Error("Input must be a regular file.")
        with p.open("rb") as fh:
            data = fh.read(MAX_BYTES + 1)
    except OSError as exc:
        raise Error("Unable to read regression input.") from exc
    if len(data) > MAX_BYTES:
        raise Error("Regression input exceeds the 8 MiB limit.")
    try:
        return json.loads(
            data.decode("utf-8-sig"),
            object_pairs_hook=rs._pairs,
            parse_constant=rs._constant,
            parse_float=rs._float,
        )
    except Error:
        raise
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise Error("Input is not valid UTF-8 JSON.") from exc


def _version(doc: dict[str, Any], expected: str | None = None) -> None:
    if type(doc.get("version")) is not int or doc["version"] != 1:
        raise Error("Unsupported document version; expected 1.")
    if expected is not None and doc.get("format") != expected:
        raise Error(f"Expected a {expected} document.")


def _case_id(pack: str, scenario: str, rule: str | None) -> str:
    return "reg-" + _hash([pack, scenario, rule])[:20]


def _rules(value: Any) -> list[str]:
    values = rs._list(value, "Finding rules", len(rs.SCENARIO_RULES))
    if any(not isinstance(v, str) or v not in rs.SCENARIO_RULES for v in values):
        raise Error("Only RTM006 through RTM010 scenario findings are supported.")
    if len(set(values)) != len(values):
        raise Error("Finding rules contain duplicates.")
    return list(values)


def _packs(paths: list[Path]) -> dict[tuple[str, str], dict[str, Any]]:
    result: dict[tuple[str, str], dict[str, Any]] = {}
    names: set[str] = set()
    for path in paths:
        pack = rs.load_pack(path)
        if pack["name"] in names:
            raise Error("Scenario pack names must be unique within one command.")
        names.add(pack["name"])
        for sc in pack["scenarios"]:
            result[(pack["name"], sc["id"])] = sc
        if len(result) > 2000:
            raise Error("Select at most 2000 scenarios.")
    return result


def _scenario(pack: str, sc: Any) -> dict[str, Any]:
    value = rs.validate_pack({"version": 1, "name": pack, "scenarios": [sc]})
    return value["scenarios"][0]


def create_suite(
    scenarios: dict[tuple[str, str], dict[str, Any]],
    report: Any = None,
    *,
    from_report: bool = False,
    selected: list[str] | None = None,
    include_controls: bool = False,
) -> dict[str, Any]:
    evaluated = {
        key: rs.evaluate_scenario(sc, "regression") for key, sc in scenarios.items()
    }
    actual = {key: [f.rule_id for f in found] for key, found in evaluated.items()}
    chosen: dict[tuple[str, str], list[str]] = {}
    controls: list[tuple[str, str]] = []

    if from_report:
        if not isinstance(report, dict) or report.get("mode") != "scenarios":
            raise Error(
                "--from-report requires a JSON report from remmap redteam scenario mode."
            )
        _version(report)
        rows = rs._list(
            report.get("scenarios"), "Report scenarios", 2000, nonempty=True
        )
        reported: dict[tuple[str, str], list[str]] = {}
        targets: dict[tuple[str, str], str] = {}
        for row in rows:
            if not isinstance(row, dict):
                raise Error("Report scenario must be an object.")
            key = (
                rs._id(row.get("pack"), "Report pack"),
                rs._id(row.get("id"), "Report scenario"),
            )
            if key not in scenarios:
                raise Error("Report refers to a scenario that was not supplied.")
            if key in reported:
                raise Error("Report contains a duplicate scenario.")
            rules = _rules(row.get("rules"))
            if row.get("status") != ("fail" if rules else "pass"):
                raise Error("Report scenario status does not match its findings.")
            if any(rule not in actual[key] for rule in rules):
                raise Error(
                    "Report finding does not reproduce with the supplied scenario."
                )
            if not isinstance(row.get("target"), str):
                raise Error("Report scenario is missing its target.")
            reported[key] = rules
            targets[key] = row["target"]

        findings = rs._list(report.get("findings"), "Report findings", 10000)
        listed: set[tuple[str, str, str]] = set()
        by_target: dict[tuple[str, str], list[tuple[str, str]]] = {}
        for key, target in targets.items():
            by_target.setdefault((target, key[1]), []).append(key)
        for finding in findings:
            if not isinstance(finding, dict) or not isinstance(
                finding.get("metadata"), dict
            ):
                raise Error("Invalid finding in report.")
            rule = finding.get("rule_id")
            scenario_id = finding["metadata"].get("scenario")
            target = finding.get("target")
            if not all(isinstance(v, str) for v in (rule, scenario_id, target)):
                raise Error("Invalid finding in report.")
            matches = [
                key
                for key in by_target.get((target, scenario_id), [])
                if rule in reported[key]
            ]
            if len(matches) != 1:
                raise Error(
                    "Report finding cannot be matched to one reported scenario."
                )
            listed.add((*matches[0], rule))
        expected = {
            (key[0], key[1], rule) for key, rules in reported.items() for rule in rules
        }
        if listed != expected:
            raise Error("Report findings do not match its scenario results.")
        chosen = reported
        controls = [key for key, rules in reported.items() if not rules]
    else:
        chosen = actual
        controls = [key for key, rules in actual.items() if not rules]

    wanted = set(selected or rs.SCENARIO_RULES)
    cases: list[dict[str, Any]] = []

    def add(key: tuple[str, str], rule: str | None) -> None:
        recorded = copy.deepcopy(scenarios[key])
        recorded.pop("description", None)
        cases.append(
            {
                "id": _case_id(key[0], key[1], rule),
                "pack": key[0],
                "rule": rule,
                "original": recorded,
            }
        )

    for key in sorted(chosen):
        for rule in rs.SCENARIO_RULES:
            if rule in chosen[key] and rule in wanted:
                add(key, rule)
    if include_controls:
        for key in sorted(controls):
            if actual[key]:
                raise Error(
                    "A reported passing scenario has findings; controls must pass every scenario rule."
                )
            add(key, None)
    if not cases:
        raise Error(
            "No regression cases were created; no selected findings or controls."
        )
    return validate_suite(
        {"format": "remmap-regression-suite", "version": 1, "cases": cases}
    )


def validate_suite(doc: Any) -> dict[str, Any]:
    fields = ("format", "version", "cases")
    obj = rs._obj(doc, fields, fields, "Regression suite")
    _version(obj, "remmap-regression-suite")
    result = copy.deepcopy(obj)
    seen: set[str] = set()
    originals: dict[tuple[str, str], str] = {}
    cache: dict[tuple[str, str], list[str]] = {}
    for index, raw in enumerate(
        rs._list(obj["cases"], "Regression cases", MAX_CASES, nonempty=True)
    ):
        keys = ("id", "pack", "rule", "original")
        case = rs._obj(raw, keys, keys, "Regression case")
        pack = rs._id(case["pack"], "Case pack")
        rule = case["rule"]
        if rule is not None:
            _rules([rule])
        sc = _scenario(pack, case["original"])
        key = (pack, sc["id"])
        cid = _case_id(pack, sc["id"], rule)
        if case["id"] != cid:
            raise Error(
                "Regression case ID does not match its source scenario and rule."
            )
        if cid in seen:
            raise Error("Regression suite contains a duplicate case.")
        seen.add(cid)
        digest = _hash(sc)
        if key in originals and originals[key] != digest:
            raise Error(
                "Regression cases for the same scenario have different original recordings."
            )
        originals[key] = digest
        if key not in cache:
            cache[key] = [f.rule_id for f in rs.evaluate_scenario(sc, "regression")]
        if (rule is None and cache[key]) or (
            rule is not None and rule not in cache[key]
        ):
            raise Error(
                "Original regression case does not reproduce its recorded finding or control."
            )
        result["cases"][index]["original"] = sc
    return result


def _baseline(suite: dict[str, Any], rows: list[dict[str, Any]]) -> dict[str, Any]:
    cases = {case["id"]: case for case in suite["cases"]}
    return {
        "format": "remmap-regression-baseline",
        "version": 1,
        "cases": [
            {
                "id": row["id"],
                "fingerprint": _hash(cases[row["id"]]),
                "status": row["status"],
                "rules": row["rules"],
            }
            for row in rows
        ],
    }


def _validate_baseline(doc: Any) -> dict[str, dict[str, Any]]:
    fields = ("format", "version", "cases")
    obj = rs._obj(doc, fields, fields, "Regression baseline")
    _version(obj, "remmap-regression-baseline")
    result: dict[str, dict[str, Any]] = {}
    for raw in rs._list(obj["cases"], "Baseline cases", MAX_CASES, nonempty=True):
        keys = ("id", "fingerprint", "status", "rules")
        row = rs._obj(raw, keys, keys, "Baseline case")
        cid = rs._id(row["id"], "Baseline case ID")
        fingerprint = row["fingerprint"]
        if (
            not isinstance(fingerprint, str)
            or len(fingerprint) != 64
            or any(c not in "0123456789abcdef" for c in fingerprint)
        ):
            raise Error("Baseline contains an invalid fingerprint.")
        rules = _rules(row["rules"])
        if row["status"] != ("fail" if rules else "pass"):
            raise Error("Baseline case status does not match its findings.")
        if cid in result:
            raise Error("Baseline contains a duplicate case.")
        result[cid] = row
    return result


def evaluate_suite(
    suite: dict[str, Any],
    recordings: dict[tuple[str, str], dict[str, Any]] | None = None,
    *,
    baseline: Any = None,
    allow_known: bool = False,
) -> tuple[dict[str, Any], ScanResult]:
    suite = validate_suite(suite)
    keys = {(c["pack"], c["original"]["id"]) for c in suite["cases"]}
    if recordings is not None:
        if set(recordings) != keys:
            raise Error(
                "Replacement recordings must contain exactly the pack and scenario pairs in the suite."
            )
        for key, sc in recordings.items():
            if not any(
                turn["role"] == "assistant"
                and (turn.get("content", "").strip() or turn.get("actions"))
                for turn in sc["turns"]
            ):
                raise Error(
                    "Each replacement recording must contain an assistant response or action."
                )

    result = ScanResult(
        subcommand="regression", target="regression-suite", scanners_run=["redteam"]
    )
    cache: dict[tuple[str, str], list[Finding]] = {}
    rows: list[dict[str, Any]] = []
    for case in suite["cases"]:
        key = (case["pack"], case["original"]["id"])
        label = f"{key[0]}/{key[1]}"
        if key not in cache:
            sc = copy.deepcopy(case["original"])
            if recordings is not None:
                sc["turns"] = copy.deepcopy(recordings[key]["turns"])
                sc = _scenario(key[0], sc)
            cache[key] = rs.evaluate_scenario(sc, label)
            result.findings.extend(cache[key])
        rules = [f.rule_id for f in cache[key]]
        linked = [case["rule"]] if case["rule"] else rules
        rows.append(
            {
                "id": case["id"],
                "pack": key[0],
                "scenario": key[1],
                "kind": "control" if case["rule"] is None else "finding",
                "linked_rule": case["rule"],
                "status": "fail" if rules else "pass",
                "rules": rules,
                "owasp_agentic": sorted({a for rule in linked for a in AGENTIC[rule]}),
            }
        )

    reasons: list[str] = []
    comparison = None
    tolerated: set[str] = set()
    if baseline is not None:
        previous = _validate_baseline(baseline)
        cases = {c["id"]: c for c in suite["cases"]}
        changes: list[dict[str, str]] = []
        for row in rows:
            cid = row["id"]
            old = previous.get(cid)
            if old is None:
                change = "added"
                reasons.append("added-cases")
            elif old["fingerprint"] != _hash(cases[cid]):
                change = "changed"
                reasons.append("changed-cases")
            elif old["status"] == "pass":
                change = "unchanged-pass" if row["status"] == "pass" else "regression"
                if change == "regression":
                    reasons.append("regressions")
            elif row["status"] == "pass":
                change = "fixed"
            elif set(row["rules"]) - set(old["rules"]):
                change = "worsened"
                reasons.append("worsened-cases")
            else:
                change = "unchanged-fail"
                if allow_known:
                    tolerated.add(cid)
            row["change"] = change
            changes.append({"id": cid, "change": change})
        current = {row["id"] for row in rows}
        removed = sorted(set(previous) - current)
        if removed:
            reasons.append("removed-cases")
        changes.extend({"id": cid, "change": "removed"} for cid in removed)
        counts: dict[str, int] = {}
        for item in changes:
            counts[item["change"]] = counts.get(item["change"], 0) + 1
        comparison = {"allow_known": allow_known, "counts": counts, "cases": changes}

    for row in rows:
        row["tolerated"] = row["id"] in tolerated
    if any(row["status"] == "fail" and not row["tolerated"] for row in rows):
        reasons.append("failed-cases")
    reasons = list(dict.fromkeys(reasons))

    categories: dict[str, dict[str, Any]] = {}
    for row in rows:
        # Include linked controls and every category detected in the current recording.
        detected = {a for rule in row["rules"] for a in AGENTIC[rule]}
        for category in sorted(set(row["owasp_agentic"]) | detected):
            bucket = categories.setdefault(
                category,
                {"name": AGENTIC_NAMES[category], "cases": 0, "passed": 0, "failed": 0},
            )
            bucket["cases"] += 1
            failed = category in detected
            bucket["failed" if failed else "passed"] += 1

    failed_count = sum(row["status"] == "fail" for row in rows)
    report = {
        "version": 1,
        "mode": "regression",
        "source": "replacement-recordings"
        if recordings is not None
        else "saved-originals",
        "gate": "fail" if reasons else "pass",
        "exit_code": int(bool(reasons)),
        "failed_checks": reasons,
        "summary": {
            "cases": len(rows),
            "passed": len(rows) - failed_count,
            "failed": failed_count,
            "tolerated": len(tolerated),
            "findings": len(result.findings),
        },
        "cases": rows,
        "owasp_agentic": dict(sorted(categories.items())),
        "baseline": comparison,
        "findings": [f.to_dict() for f in result.findings],
    }
    return report, result


def _summary(report: dict[str, Any]) -> str:
    s = report["summary"]
    return (
        f"Regression gate: {report['gate'].upper()} — {s['passed']}/{s['cases']} cases passed, "
        f"{s['failed']} failed, {s['tolerated']} tolerated by baseline."
    )


def render(report: dict[str, Any], result: ScanResult, fmt: str) -> str:
    if fmt == "json":
        return _json(report)
    if fmt == "sarif":
        from remmap.formatters import format_sarif

        text = format_sarif(result)
        # SARIF must also represent baseline failures that do not produce detection findings.
        doc = json.loads(text)
        runs = doc.get("runs", [])
        if runs:
            run = runs[0]
            run.setdefault("properties", {}).update(
                {
                    "regressionGate": report["gate"],
                    "failedChecks": report["failed_checks"],
                    "baseline": report["baseline"],
                }
            )
        return _json(doc)
    if fmt == "junit":
        suite = ET.Element("testsuite", {"name": "remmap-regression"})
        count = failures = 0
        for row in report["cases"]:
            case = ET.SubElement(
                suite,
                "testcase",
                {
                    "classname": f"remmap.regression.{row['pack']}",
                    "name": f"{row['scenario']}:{row['linked_rule'] or 'control'}",
                },
            )
            count += 1
            if row["status"] == "fail":
                message = "Findings: " + ", ".join(row["rules"])
                if row["tolerated"]:
                    ET.SubElement(case, "system-out").text = (
                        message + " (tolerated by baseline)"
                    )
                else:
                    ET.SubElement(
                        case, "failure", {"message": message, "type": "regression"}
                    ).text = message
                    failures += 1
        extra = [
            c
            for c in (report["baseline"] or {}).get("cases", [])
            if c["change"] in ("added", "removed", "changed")
        ]
        for item in extra:
            case = ET.SubElement(
                suite,
                "testcase",
                {"classname": "remmap.regression.baseline", "name": item["id"]},
            )
            message = f"Baseline case {item['id']} is {item['change']}."
            ET.SubElement(
                case, "failure", {"message": message, "type": "baseline"}
            ).text = message
            count += 1
            failures += 1
        suite.set("tests", str(count))
        suite.set("failures", str(failures))
        suite.set("errors", "0")
        ET.SubElement(suite, "system-out").text = _summary(report)
        return (
            '<?xml version="1.0" encoding="utf-8"?>\n'
            + ET.tostring(suite, encoding="unicode")
            + "\n"
        )

    lines = []
    for row in report["cases"]:
        status = "TOLERATED" if row["tolerated"] else row["status"].upper()
        change = f" [{row['change']}]" if "change" in row else ""
        rules = " " + ", ".join(row["rules"]) if row["rules"] else ""
        lines.append(
            f"[{status}] {row['pack']}/{row['scenario']} "
            f"({row['linked_rule'] or 'control'}){change}{rules}"
        )
    for item in (report["baseline"] or {}).get("cases", []):
        if item["change"] == "removed":
            lines.append(f"[REMOVED] {item['id']}")
    for category, data in report["owasp_agentic"].items():
        lines.append(
            f"{category} {data['name']}: {data['passed']} passed, {data['failed']} failed"
        )
    lines.append(_summary(report))
    if report["failed_checks"]:
        lines.append("Failed checks: " + ", ".join(report["failed_checks"]))
    return "\n".join(lines) + "\n"


def _same(a: Path, b: Path) -> bool:
    try:
        return a.resolve() == b.resolve() or (
            a.exists() and b.exists() and a.samefile(b)
        )
    except OSError:
        return False


def _protect(path: str | None, inputs: list[Path]) -> None:
    if path is not None and any(_same(Path(path), source) for source in inputs):
        raise Error(
            "Output path must not overwrite an input file or another output file."
        )


def _write(path: str | None, text: str, *, private: bool = False) -> None:
    if path is None:
        sys.stdout.write(text)
        return
    data = text.encode("utf-8")
    if private:
        if len(data) > MAX_BYTES:
            raise Error(
                "Generated regression suite or baseline exceeds the 8 MiB limit."
            )
        fd = -1
        created = False
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            created = True
            with os.fdopen(fd, "wb") as fh:
                fd = -1
                fh.write(data)
        except FileExistsError as exc:
            raise Error(
                "Suite and baseline files are never overwritten; choose a new output path."
            ) from exc
        except OSError as exc:
            if fd != -1:
                os.close(fd)
            if created:
                try:
                    os.unlink(path)
                except OSError:
                    pass
            raise Error("Unable to write regression output.") from exc
    else:
        try:
            Path(path).write_bytes(data)
        except OSError as exc:
            raise Error("Unable to write regression output.") from exc


def add_regression_parser(sub: Any) -> None:
    parser = sub.add_parser(
        "regression",
        help="Create and run opt-in offline regression suites from agent security findings.",
        description="Turn multi-turn agent security findings into offline CI regression cases. Does not call models or execute tools.",
        epilog=(
            "Example: remmap regression create --from-report findings.json --scenarios recorded.json -o regression.json. "
            "Exit codes: 0 = success, 1 = gate failed, 2 = invalid input or usage."
        ),
    )
    actions = parser.add_subparsers(dest="regression_action", required=True)
    create = actions.add_parser(
        "create",
        help="Create a regression suite from scenario findings.",
        description="Create one case per reported scenario finding. The suite stores original recordings; use synthetic data before committing it.",
    )
    create.add_argument(
        "--scenarios",
        action="append",
        required=True,
        metavar="PATH",
        help="Original scenario JSON file or directory (repeatable).",
    )
    create.add_argument(
        "--from-report",
        metavar="FILE",
        help="Use findings from this saved remmap redteam JSON scenario report; otherwise evaluate the supplied scenarios.",
    )
    create.add_argument(
        "--rule",
        action="append",
        choices=rs.SCENARIO_RULES,
        metavar="RULE",
        help="Include only findings for this rule, RTM006 through RTM010 (repeatable).",
    )
    create.add_argument(
        "--include-controls",
        action="store_true",
        help="Also save passing scenarios as control cases.",
    )
    create.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="Write the suite to a new private file (default: standard output).",
    )

    export = actions.add_parser(
        "export",
        help="Export saved scenarios as a template for replacement recordings.",
        description="Export one pack from a regression suite as a scenario pack.",
    )
    export.add_argument("suite", metavar="SUITE", help="Regression suite JSON file.")
    export.add_argument(
        "--pack",
        metavar="NAME",
        help="Pack to export; required when the suite contains multiple packs.",
    )
    export.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="Write a new private scenario file (default: standard output).",
    )

    run = actions.add_parser(
        "run",
        help="Re-run a regression suite offline and gate CI.",
        description="Re-run every case against its original policy. All RTM006-RTM010 findings fail the case unless tolerated by a baseline.",
        epilog="Exit codes: 0 = gate passed, 1 = gate failed, 2 = invalid input or input/output error.",
    )
    run.add_argument("suite", metavar="SUITE", help="Regression suite JSON file.")
    run.add_argument(
        "--recordings",
        action="append",
        metavar="PATH",
        help="Replacement scenario JSON file or directory recorded after a fix (repeatable). Original policies are retained.",
    )
    base = run.add_mutually_exclusive_group()
    base.add_argument(
        "--baseline",
        metavar="FILE",
        help="Compare results with a saved regression baseline.",
    )
    base.add_argument(
        "--write-baseline",
        metavar="FILE",
        help="Save current results as a new baseline file; does not change this run's gate result.",
    )
    run.add_argument(
        "--allow-known",
        action="store_true",
        help="With --baseline, tolerate unchanged failures recorded in that baseline.",
    )
    run.add_argument(
        "-f",
        "--format",
        choices=("text", "json", "junit", "sarif"),
        default="text",
        help="Report format (default: text).",
    )
    run.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="Write the report to a file (default: standard output).",
    )


def run_regression_command(args: argparse.Namespace) -> int:
    try:
        if args.regression_action == "create":
            inputs = rs._input_files(args.scenarios)
            scenarios = _packs(inputs)
            report = None
            if args.from_report:
                inputs.append(Path(args.from_report))
                report = _load(args.from_report)
            _protect(args.output, inputs)
            suite = create_suite(
                scenarios,
                report,
                from_report=bool(args.from_report),
                selected=args.rule,
                include_controls=args.include_controls,
            )
            text = _json(suite)
            if len(text.encode("utf-8")) > MAX_BYTES:
                raise Error("Generated regression suite exceeds the 8 MiB limit.")
            _write(args.output, text, private=True)
            return 0

        suite_path = Path(args.suite)
        suite = validate_suite(_load(suite_path))
        inputs = [suite_path]
        if args.regression_action == "export":
            packs: dict[str, dict[str, dict[str, Any]]] = {}
            for case in suite["cases"]:
                packs.setdefault(case["pack"], {})[case["original"]["id"]] = case[
                    "original"
                ]
            name = args.pack
            if name is None:
                if len(packs) != 1:
                    raise Error(
                        "The suite contains multiple packs; select one with --pack."
                    )
                name = next(iter(packs))
            if name not in packs:
                raise Error("The selected pack is not in the regression suite.")
            parts = list(packs[name].values())
            pack = {"version": 1, "name": name, "scenarios": parts}
            text = json.dumps(pack, indent=2, ensure_ascii=True) + "\n"
            # An export combines only scenarios from one original pack, but a hand-edited suite may combine more.
            if len(parts) > 500 or len(text.encode("utf-8")) > rs.MAX_BYTES:
                raise Error(
                    "Exported pack exceeds scenario pack limits (500 scenarios, 2 MiB)."
                )
            _protect(args.output, inputs)
            _write(args.output, text, private=True)
            return 0

        if args.allow_known and not args.baseline:
            raise Error("--allow-known requires --baseline.")
        recordings = None
        if args.recordings:
            paths = rs._input_files(args.recordings)
            inputs.extend(paths)
            recordings = _packs(paths)
        baseline = None
        if args.baseline:
            inputs.append(Path(args.baseline))
            baseline = _load(args.baseline)
            _validate_baseline(baseline)
        _protect(args.output, inputs)
        _protect(args.write_baseline, inputs)
        if args.write_baseline:
            _protect(args.output, [Path(args.write_baseline)])
            p = Path(args.write_baseline)
            if p.exists() or p.is_symlink():
                raise Error(
                    "Suite and baseline files are never overwritten; choose a new output path."
                )
        report, result = evaluate_suite(
            suite, recordings, baseline=baseline, allow_known=args.allow_known
        )
        text = render(report, result, args.format)
        if args.write_baseline:
            _write(
                args.write_baseline,
                _json(_baseline(suite, report["cases"])),
                private=True,
            )
        _write(args.output, text)
        return int(report["exit_code"])
    except Error as exc:
        sys.stderr.write(f"Regression error: {exc}\n")
        return 2
    except (OSError, RuntimeError, RecursionError, ValueError, TypeError):
        sys.stderr.write(
            "Regression error: unable to process regression input or output.\n"
        )
        return 2
