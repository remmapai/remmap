"""Comprehensive Wave 1 rule-parity tests for flagship remmap v0.10.0 (391 rules, 15 MCP tools)."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from remmap import __version__
from remmap.cli import main as cli_main
from remmap.mcp_server import handle_jsonrpc_message
from remmap.modules import MODULES, resolve_modules
from remmap.rules import RULES
from remmap.scanners.api import scan_api
from remmap.scanners.auto import scan_auto
from remmap.scanners.ci import scan_ci
from remmap.scanners.container import scan_container
from remmap.scanners.iam import scan_iam
from remmap.scanners.k8s_iac import scan_k8s_iac
from remmap.scanners.license import scan_license
from remmap.scanners.sbom import scan_sbom
from remmap.threats import (
    feed_url,
    filter_advisories,
    summarize,
    validate_feed_url,
)


def test_v0100_version_rules_and_modules() -> None:
    try:
        import tomllib
    except ImportError:  # Python 3.10
        from remmap import _vendor_tomli as tomllib
    project = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    assert __version__ == tomllib.loads(project)["project"]["version"]
    assert len(RULES) == 1005
    tools_resp = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    assert tools_resp is not None and len(tools_resp["result"]["tools"]) == 28
    assert "iam" in MODULES["infra"].scanners
    assert "k8s_iac" in MODULES["infra"].scanners
    assert "ci" in MODULES["infra"].scanners
    assert "container" in MODULES["infra"].scanners
    assert "license" in MODULES["supply-chain"].scanners
    # Verify no duplicate DCK* rules were registered (superseded by CTR001-CTR024)
    assert not any(rid.startswith("DCK") for rid in RULES)
    mods, scanners = resolve_modules(modules=["infra"])
    assert mods == ["infra"]
    assert {"infra", "iam", "k8s_iac", "ci", "container", "snowflake", "api"} == scanners


def test_iam_aws_gcp_azure_and_clean(tmp_path: Path) -> None:
    (tmp_path / "aws-bad.json").write_text(
        json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "*", "Resource": "*"},
                {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"},
            ],
        }),
        encoding="utf-8",
    )
    (tmp_path / "aws-trust-bad.json").write_text(
        json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"},
            ],
        }),
        encoding="utf-8",
    )
    (tmp_path / "gcp-bad.json").write_text(
        json.dumps({
            "bindings": [
                {"role": "roles/owner", "members": ["allUsers"]},
            ]
        }),
        encoding="utf-8",
    )
    (tmp_path / "azure-bad.json").write_text(
        json.dumps({
            "Name": "OverbroadAdmin",
            "IsCustom": True,
            "Actions": ["*"],
            "AssignableScopes": ["/"],
        }),
        encoding="utf-8",
    )
    res = scan_iam(tmp_path)
    ids = {f.rule_id for f in res.findings}
    assert {"IAM001", "IAM003", "IAM008", "IAM014", "IAM015", "IAM018", "IAM021"}.issubset(ids)

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "safe-policy.json").write_text(
        json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["s3:GetObject"],
                    "Resource": ["arn:aws:s3:::my-app-bucket/public/*"],
                }
            ],
        }),
        encoding="utf-8",
    )
    assert scan_iam(clean_dir).findings == []


def test_k8s_iac_cfn_kustomize_pqc(tmp_path: Path) -> None:
    (tmp_path / "pod.yaml").write_text(
        """apiVersion: v1
kind: Pod
metadata:
  name: risky-pod
spec:
  hostNetwork: true
  containers:
    - name: app
      image: nginx:latest
      securityContext:
        privileged: true
        runAsUser: 0
""",
        encoding="utf-8",
    )
    (tmp_path / "main.tf").write_text(
        """resource "aws_security_group" "open_ssh" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_kms_key" "no_rot" {
  enable_key_rotation = false
}
""",
        encoding="utf-8",
    )
    (tmp_path / "template.yaml").write_text(
        """AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  DbPassword:
    Type: String
    Default: "hardcoded-pass-123"
Resources:
  MyDb:
    Type: AWS::RDS::DBInstance
    DeletionPolicy: Delete
    Properties:
      Engine: postgres
""",
        encoding="utf-8",
    )
    res = scan_k8s_iac(tmp_path)
    ids = {f.rule_id for f in res.findings}
    assert {"K8S001", "K8S003", "K8S004", "IAC001", "IAC011", "CFN001"}.issubset(ids)
    assert not any(rid.startswith("DCK") for rid in ids)


def test_ci_audit_multi_platform_and_clean(tmp_path: Path) -> None:
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    expr_title = "$" + "{{ github.event.pull_request.title }}"
    expr_sec = "$" + "{{ toJSON(secrets) }}"
    (wf_dir / "bad.yml").write_text(
        f"""name: BadCI
on: [pull_request]
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo "{expr_title}"
      - run: echo '{expr_sec}'
""",
        encoding="utf-8",
    )
    res = scan_ci(tmp_path)
    ids = {f.rule_id for f in res.findings}
    assert {"CI001", "CI002", "CI004", "CI025"}.issubset(ids)

    clean_dir = tmp_path / "clean_repo" / ".github" / "workflows"
    clean_dir.mkdir(parents=True)
    (clean_dir / "safe.yml").write_text(
        """name: SafeCI
on:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
      - run: pytest -q
""",
        encoding="utf-8",
    )
    assert scan_ci(tmp_path / "clean_repo").findings == []


def test_container_audit_and_sensitive_host_mount_parity(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text(
        """FROM python:latest
RUN curl -fsSL https://example.com/install.sh | sh
RUN chmod 777 /app
CMD ["python3", "app.py"]
""",
        encoding="utf-8",
    )
    (tmp_path / "docker-compose.yml").write_text(
        """services:
  web:
    image: nginx:latest
    privileged: true
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /etc:/host-etc:ro
""",
        encoding="utf-8",
    )
    res = scan_container(tmp_path)
    ids = {f.rule_id for f in res.findings}
    assert {"CTR001", "CTR002", "CTR004", "CTR006", "CTR010", "CTR013"}.issubset(ids)
    ctr010_msgs = [f.message for f in res.findings if f.rule_id == "CTR010"]
    assert any("socket" in m.lower() for m in ctr010_msgs)
    assert any("sensitive host path" in m.lower() for m in ctr010_msgs)

    clean_dir = tmp_path / "clean_ctr"
    clean_dir.mkdir()
    (clean_dir / "Dockerfile").write_text(
        """FROM python:3.12-slim@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
WORKDIR /app
COPY app.py /app/app.py
RUN useradd -m -u 10001 appuser
USER 10001
HEALTHCHECK CMD ["python3", "-c", "print(1)"]
CMD ["python3", "/app/app.py"]
""",
        encoding="utf-8",
    )
    assert scan_container(clean_dir).findings == []


def test_api_deep_rules_api009_to_api036(tmp_path: Path) -> None:
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "Weak API", "version": "1.0.0"},
        "servers": [{"url": "https://api.example.com"}],
        "security": [{"oauth": ["*"]}],
        "components": {
            "securitySchemes": {
                "oauth": {
                    "type": "oauth2",
                    "flows": {
                        "authorizationCode": {
                            "authorizationUrl": "http://auth.example.com/authorize",
                            "tokenUrl": "https://auth.example.com/token",
                            "scopes": {"*": "All access"},
                        }
                    },
                }
            }
        },
        "paths": {
            "/users": {
                "post": {
                    "operationId": "dupOp",
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "username": {"type": "string"},
                                        "isAdmin": {"type": "boolean"},
                                    },
                                }
                            }
                        }
                    },
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {"passwordHash": {"type": "string"}},
                                    }
                                }
                            },
                        }
                    },
                },
                "get": {
                    "operationId": "dupOp",
                    "responses": {"200": {"description": "List"}},
                },
            }
        },
    }
    p = tmp_path / "openapi.json"
    p.write_text(json.dumps(spec), encoding="utf-8")
    ids = {f.rule_id for f in scan_api(p).findings}
    assert {"API009", "API012", "API014", "API015", "API016", "API028", "API035"}.issubset(ids)


def test_sbom_deep_validator_rules(tmp_path: Path) -> None:
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {"timestamp": "not-a-timestamp"},
        "components": [
            {
                "type": "library",
                "bom-ref": "dup-ref",
                "name": "pkg-a",
                "version": "1.0.0",
                "purl": "not-a-valid-purl",
                "hashes": [{"alg": "MD5", "content": "d41d8cd98f00b204e9800998ecf8427e"}],
            },
            {
                "type": "library",
                "bom-ref": "dup-ref",
                "name": "pkg-b",
                "version": "2.0.0",
            },
        ],
        "dependencies": [{"ref": "missing-ref", "dependsOn": ["also-missing"]}],
    }
    (tmp_path / "bom.json").write_text(json.dumps(bom), encoding="utf-8")
    ids = {f.rule_id for f in scan_sbom(tmp_path).findings}
    assert {"SBOM002", "SBOM004", "SBOM012", "SBOM015", "SBOM020", "SBOM023"}.issubset(ids)


def test_license_audit_copyleft_and_clean(tmp_path: Path) -> None:
    bad_dir = tmp_path / "bad_lic"
    bad_dir.mkdir()
    (bad_dir / "package.json").write_text(
        json.dumps({"name": "demo", "version": "1.0.0", "license": "MIT", "dependencies": {"agpl-dep": "1.0.0"}}),
        encoding="utf-8",
    )
    (bad_dir / "package-lock.json").write_text(
        json.dumps({
            "name": "demo",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "demo", "version": "1.0.0", "license": "MIT"},
                "node_modules/agpl-dep": {"version": "1.0.0", "license": "AGPL-3.0-only"},
            },
        }),
        encoding="utf-8",
    )
    res = scan_license(bad_dir)
    ids = {f.rule_id for f in res.findings}
    assert "LIC002" in ids

    clean_dir = tmp_path / "clean_lic"
    clean_dir.mkdir()
    (clean_dir / "LICENSE").write_text(
        "MIT License\n\nCopyright (c) 2026 Demo\n\n"
        "Permission is hereby granted, free of charge, to any person obtaining a copy\n"
        "of this software and associated documentation files (the 'Software'), to deal\n"
        "in the Software without restriction, including without limitation the rights\n"
        "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell\n"
        "copies of the Software.\n\n"
        "THE SOFTWARE IS PROVIDED 'AS IS', WITHOUT WARRANTY OF ANY KIND.\n",
        encoding="utf-8",
    )
    (clean_dir / "package-lock.json").write_text(
        json.dumps({
            "name": "clean-pkg",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "clean-pkg", "version": "1.0.0", "license": "MIT"},
                "node_modules/mit-dep": {"version": "1.0.0", "license": "MIT"},
            },
        }),
        encoding="utf-8",
    )
    assert scan_license(clean_dir).findings == []


def test_threats_url_filter_ssrf_cli_and_mcp(capsys) -> None:
    u = feed_url("stix", severity="critical", window="15d", kev=True)
    assert u == "https://remmap.com/threats.stix.json?severity=critical&window=15d&kev=1"

    for bad in [
        "http://remmap.com",
        "file:///etc/passwd",
        "https://user:pass@remmap.com",
        "https://localhost/threats.json",
        "https://mybox.ts.net/threats.json",
        "https://127.0.0.1/threats.json",
        "https://10.0.0.5/threats.json",
        "https://192.168.1.1/threats.json",
        "https://169.254.169.254/latest/meta-data",
        "https://100.64.0.1/threats.json",
        "https://100.100.100.100/threats.json",
    ]:
        with pytest.raises(ValueError):
            validate_feed_url(bad, resolve_dns=False)

    sample = [
        {"id": "ADV-1", "severity": "critical", "package": "mcp-server", "title": "RCE", "known_exploited": True},
        {"id": "ADV-2", "severity": "low", "package": "other", "title": "Minor", "known_exploited": False},
    ]
    filtered = filter_advisories(sample, min_severity="high", kev=True, package="mcp")
    assert len(filtered) == 1 and filtered[0]["id"] == "ADV-1"
    assert summarize(sample) == {"total": 2, "by_severity": {"critical": 1, "low": 1}, "known_exploited": 1}

    rc = cli_main(["threats", "url", "--format", "stix", "--window", "15d"])
    assert rc == 0
    assert "https://remmap.com/threats.stix.json?window=15d" in capsys.readouterr().out

    with patch("remmap.threats.fetch_feed", return_value={"advisories": sample}):
        rc2 = cli_main(["threats", "check", "--fail-on", "critical", "--json"])
        assert rc2 == 1
        out_json = json.loads(capsys.readouterr().out)
        assert out_json["summary"]["total"] == 1

    resp = handle_jsonrpc_message({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {"name": "threat_feed", "arguments": {"action": "url", "format": "stix"}},
    })
    assert resp is not None
    payload = json.loads(resp["result"]["content"][0]["text"])
    assert payload["url"] == "https://remmap.com/threats.stix.json"

    resp_bad = handle_jsonrpc_message({
        "jsonrpc": "2.0",
        "id": 100,
        "method": "tools/call",
        "params": {"name": "threat_feed", "arguments": {"action": "url", "base": "https://100.64.0.1"}},
    })
    assert resp_bad is not None and resp_bad["result"]["isError"] is True


def test_explain_wave1_rules(capsys) -> None:
    for rid in ("IAM001", "K8S001", "IAC009", "CFN001", "CI025", "CTR010", "API014", "SBOM015", "LIC002"):
        rc = cli_main(["explain", rid])
        assert rc == 0
        out = capsys.readouterr().out
        assert rid in out
