"""Kubernetes, Terraform, CloudFormation, Helm, Kustomize & PQC Auditor (K8S/IAC/CFN/HLM/PQC)."""

from __future__ import annotations

from pathlib import Path

from remmap.models import ScanResult
from remmap.rules import RULES, make_finding
from remmap.scanners._k8s_iac_audit.engine import audit_paths
from remmap.scanners.common import deduplicate_findings, rel_target


def is_k8s_iac_file(path: Path, text: str | None = None) -> bool:
    """Return True if path is a K8s manifest, Terraform/tfplan, CloudFormation, Helm, or Kustomize file."""
    name = path.name.lower()
    suffix = path.suffix.lower()
    if suffix == ".tf":
        return True
    if name in {"chart.yaml", "chart.yml", "kustomization.yaml", "kustomization.yml"}:
        return True
    if suffix in {".yaml", ".yml", ".json"} and text:
        head = text[:4096]
        if "apiVersion:" in head and "kind:" in head:
            return True
        if "AWSTemplateFormatVersion" in head or ('"Resources"' in head and '"AWS::' in head):
            return True
        if suffix == ".json" and '"planned_values"' in head and '"terraform_version"' in head:
            return True
    return False


def scan_k8s_iac(target: str | Path) -> ScanResult:
    """Run deep Kubernetes, Terraform, CloudFormation, Helm, Kustomize, and PQC checks."""
    root = Path(target)
    result = ScanResult(subcommand="k8s", target=str(target), scanners_run=["k8s_iac"])
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    report = audit_paths([str(root)])
    result.files_scanned = int(report.get("files_scanned", 0))
    for item in report.get("findings", []):
        rid = str(item.get("rule_id", ""))
        # DCK001-DCK010 are superseded by CTR001-CTR024 in the container scanner.
        if rid.startswith("DCK") or rid not in RULES:
            continue
        fpath = str(item.get("file") or item.get("path") or "")
        t = rel_target(Path(fpath), root) if fpath and Path(fpath).exists() else fpath
        result.findings.append(
            make_finding(
                rule_id=rid,
                message=str(item.get("message", "")),
                target=t,
                line=int(item.get("line") or 1),
                evidence=str(item.get("resource") or item.get("snippet") or "")[:200],
            )
        )
    result.findings = deduplicate_findings(result.findings)
    return result
