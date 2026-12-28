# RemMap

**Unified AI, MCP, Agentic, ML Model & Snowflake Security CLI.**

Zero runtime dependencies (Python 3.10+; includes a bundled TOML parser for Python 3.10). Native **SARIF 2.1.0**, **OCSF 1.3.0 Security Finding** (`class_uid: 2001`), and **OWASP Agentic Top 10 (`ASI01`–`ASI10`) / OWASP MCP Top 10 (`MCP01`–`MCP10`)** tagging across every subcommand.

## Quick Start

```bash
# Install from PyPI (or run ephemerally with uvx)
pip install remmap
# or
uvx remmap scan .

# Run via Docker (multi-arch linux/amd64, linux/arm64)
docker run --rm -v "$PWD:/workspace" ghcr.io/remmapai/remmap scan /workspace
```

## Unified Subcommands

| Command | Scope | Rules |
| :--- | :--- | :--- |
| `remmap scan <path>` | Auto-detect and run all applicable security scanners in one pass | 127 security rules, including `HOK001` for hook scripts |
| `remmap snowflake <path>` | Snowflake SQL/DDL, Terraform, Cortex, Managed MCP, RSS & `ACCOUNT_USAGE` posture | `SNW001`–`SNW028` (28) |
| `remmap mcp <path>` | MCP configs, OAuth/PKCE, Origin/CORS, SSRF, tool poisoning & rug-pull checks | `MCP001`–`MCP016` (16, incl. Code-Mode) |
| `remmap skill <path>` | `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules` prompt-injection & exfil | `SKL001`–`SKL010` (10) |
| `remmap scan` (hooks) | Agent hook scripts that build shell commands from MCP server names or tool input | `HOK001` (1) |
| `remmap model <path>` | Magic-byte checks, pickle opcodes, SafeTensors, GGUF, ONNX, Keras & HF configs | `MDL001`–`MDL010` (10) |
| `remmap trace <path>` | Agent execution traces & OTLP spans (injection, PII, secrets, loops, SSRF) | `TRC001`–`TRC008` (8) |
| `remmap api <path>` | OpenAPI / Swagger auth, query-key leaks, webhooks & SSRF parameters | `API001`–`API008` (8) |
| `remmap infra <path>` | GitHub Actions, Kubernetes, Terraform, Dockerfiles, TLS & network configs | `INF001`–`INF010` (10) |
| `remmap site <url>` | Public domain/URL security headers & agent discovery with strict SSRF blocking | `SIT001`–`SIT008` (8) |
| `remmap a2a <path>` | A2A Agent Cards, including v1 supportedInterfaces, for transport, auth, signatures and injection risks | `A2A001`–`A2A010` (10) |
| `remmap gateway <path>` | LLM gateway / router configs (LiteLLM-style) for hardcoded credentials, TLS, auth, cleartext upstreams, CORS and prompt logging | `GWY001`–`GWY006` (6) |
| `remmap guardrails <path>` | NeMo Guardrails-style configs for explicitly empty input/output rails and disabled prompt-injection detection; cloud guardrail configs for Amazon Bedrock Guardrails (Terraform, CloudFormation), Google Cloud Model Armor (Terraform, JSON/YAML exports), and Azure AI content filter policies (Terraform, Bicep, ARM) | `GRD001`–`GRD010` (10) |
| `remmap rules` | List all built-in rules with OWASP Agentic, OWASP MCP & CWE mappings | — |

## Incremental CI Adoption (Baselines, `.remmap.toml`, `.remmapignore`, Markdown Reports)

Adopt RemMap in existing repositories without fixing historical findings all at once:

```bash
# 1. Snapshot existing findings into a deterministic baseline file
remmap scan . --write-baseline .remmap-baseline.json

# 2. In CI, report and fail only on NEW findings not in the baseline
remmap scan . --baseline .remmap-baseline.json --fail-on high -f sarif -o remmap.sarif

# 3. Generate a Markdown security posture report with 10/10 OWASP Agentic & MCP Top 10 matrices
remmap scan . --format markdown -o SECURITY-POSTURE.md
```

RemMap also auto-loads `.remmap.toml` (`[scan]` with `ignore_rules`, `exclude`, `baseline`, `fail_on`) and `.remmapignore` from the target directory (disable with `--no-config`).

## Built-in MCP Server (`remmap mcp`)

Run RemMap directly inside **Claude Desktop**, **Claude Code**, **Cursor**, **VS Code**, or **Codex** as a zero-API-key stdio MCP server with 8 compact tools:

- `triage_advisory(query, refresh=False)` — Correlates a CVE ID or AI/MCP keyword across NVD 2.0, FIRST EPSS, CISA KEV, the live [RemMap AI/MCP Threat Feed](https://remmap.com/threats.json), and MITRE ATLAS / OWASP crosswalk with local SQLite caching.
- `scan_repo(path, min_severity="medium")` — Runs RemMap static security rules locally, including hook-script rule `HOK001` and Code-Mode rules `MCP013`–`MCP016`. Optimization findings stay on `optimize_repo`.
- `audit_site(url)` — Audits public agent-readiness (`/llms.txt`, `/.well-known/agent.json`, `/.well-known/mcp.json`, `/robots.txt`) and security headers with strict SSRF, private-IP, localhost, and Tailscale blocking.
- `map_framework(query)` — Instant offline lookup across MITRE ATLAS, OWASP Agentic Top 10, OWASP MCP Top 10, OWASP LLM Top 10, and matching RemMap rules.
- `optimize_repo(path)` — Reports MCP schema, prompt-efficiency, cache-prefix, and agent-loop optimization findings.
- `doctor_check(path)` — Read-only checkup of the requested repository. User-level harness scanning is off unless requested.
- `audit_runtime()` — Reports localhost LLM runtime findings and hardware fit estimates.
- `watch_status()` — Reports whether optional `remmap watch` is enabled.

### Claude Desktop / Claude Code / Cursor Config

```json
{
  "mcpServers": {
    "remmap": {
      "type": "stdio",
      "command": "remmap",
      "args": ["mcp"]
    }
  }
}
```

If `remmap` is not on `PATH`, use a pinned ephemeral launcher:

```json
{
  "mcpServers": {
    "remmap": {
      "type": "stdio",
      "command": "uvx",
      "args": ["remmap==0.4.3", "mcp"]
    }
  }
}
```

VS Code project config uses `.vscode/mcp.json` with a top-level `servers` object. Codex uses `.codex/config.toml`:

```toml
[mcp_servers.remmap]
command = "remmap"
args = ["mcp"]
```

Or if installed via `pip install remmap`:

```bash
remmap mcp
```

> Scanning MCP configs from the CLI still works identically: pass a path or flag (e.g. `remmap mcp . --format sarif`).

## Output Formats & CI Gating

Every scanner supports `--format text|json|jsonl|sarif|ocsf` and `--fail-on critical|high|medium|low|none`:

```bash
# SARIF 2.1.0 for GitHub Code Scanning
remmap scan . --format sarif --fail-on high --output remmap.sarif

# OCSF 1.3.0 Security Finding JSONL for Snowflake Security Data Lake / SIEM
remmap snowflake ./snowflake-infra --format ocsf --output findings.ocsf.jsonl
```

## GitHub Action

Drop one workflow step into any repository:

```yaml
- name: RemMap Security Scan
  uses: remmapai/remmap@v1
  with:
    target: "."
    subcommand: "scan"
    format: "sarif"
    fail-on: "high"
    upload-sarif: "true"
```

## Snowflake Security Data Lake Pack

Ready-to-run Snowflake SQL templates in [`integrations/snowflake/`](integrations/snowflake/README.md):
- `01_schema.sql` — `REMMAP_OCSF_FINDINGS` table (projected columns + `VARIANT`, clustered)
- `02_ingest_snowpipe.sql` — `FILE FORMAT`, `STAGE`, `COPY INTO`, and Snowpipe auto-ingest
- `03_posture_views.sql` — Severity, OWASP Agentic Top 10, and OWASP MCP Top 10 rollup views
- `04_trust_center_queries.sql` — Trust Center-compatible SQL detection queries

## VS Code Extension

[RemMap for VS Code](https://github.com/remmapai/remmap-vscode) shows inline diagnostics from the installed remmap CLI in VS Code and compatible editors. It is available on [Open VSX](https://open-vsx.org/extension/remmapai/remmap-vscode) (v0.6.0), and the `.vsix` package is on [GitHub Releases](https://github.com/remmapai/remmap-vscode/releases).

## Dependency & Package Supply-Chain Module (`deps`)

Audit npm/Node, Python, Rust, and Go manifests, lockfiles, and registry configs (`DEP001`–`DEP016`) offline, or enable opt-in passive HTTPS [OSV.dev](https://osv.dev) CVE/GHSA lookups with `--live`:

```bash
remmap deps .                        # Offline SCA & supply-chain audit
remmap deps . --live -f sarif        # Add passive OSV.dev CVE checks with SARIF 2.1.0 output
remmap scan . --modules deps         # Run only the deps module inside unified scan
```

Covers lifecycle install-script malware (`DEP001`), dependency confusion (`DEP002`), floating versions (`DEP003`), plaintext HTTP registries (`DEP004`), unpinned Git deps (`DEP005`), lockfile integrity hashes (`DEP006`–`DEP007`), missing lockfiles (`DEP008`), typosquatting/slopsquatting (`DEP009`), disabled TLS verification (`DEP010`), unverified tarballs/path traversal (`DEP011`), lockfile drift (`DEP012`), AI/MCP/ML safe version floors (`DEP013`), redacted registry credential leaks (`DEP014`), and live OSV.dev advisories (`DEP015`–`DEP016`). Also exposed via the `audit_deps` MCP tool. See [docs/DEPS_MODULE.md](docs/DEPS_MODULE.md).

## Pre-commit

```yaml
repos:
  - repo: https://github.com/remmapai/remmap
    rev: v0.4.3
    hooks:
      - id: remmap-scan
```

## License

MIT — [remmap.com](https://remmap.com)

## Ecosystem Commands (v0.4.0)

| Command | Purpose |
|---|---|
| `remmap doctor` | Zero-config, read-only discovery of current repo, local AI harness configs, and localhost LLM runtimes |
| `remmap scan <path>` | Unified static security scan across MCP, Skills, Models, Traces, APIs, Infra, A2A, Gateways, Guardrails & Snowflake |
| `remmap optimize <path>` | Audit MCP tool-schema bloat, prompt efficiency, cache prefixes & agent loop bounds (optional `--ai` local proposals) |
| `remmap runtime` | Measure local RAM/VRAM, audit localhost Ollama/llama.cpp/vLLM (`RNT001`–`RNT004`), and advise safe model fit |
| `remmap fix [--apply]` | Dry-run by default; preview or apply safe deterministic fixes with atomic `.remmap.bak` backups |
| `remmap init` | Install pre-commit, GitHub Actions (SARIF + PR summary), Claude Code hook, `.mcp.json`, and Cursor / VS Code / Codex configs when those project directories exist or the matching flag is passed |
| `remmap watch` | Optional AI & agent host event capture (off by default) writing local OCSF 1.3.0 + OTel GenAI JSONL / local syslog for your existing SIEM agent |

Output formats include `text`, `json`, `jsonl`, `sarif`, `ocsf`, `ecs`, `cef`, `leef`, `markdown`, `gitlab`, `html`, and `junit`. Run `remmap siem <splunk|elastic|sentinel|wazuh|qradar|datadog|list>` (or the `siem_config` MCP tool) for turnkey local-only SIEM ingestion configs, or stream local events with `remmap watch --once -f <jsonl|ocsf|ecs|cef|leef> --out /var/log/remmap/watch.log`.

See [docs/INSTALL.md](docs/INSTALL.md) for full installation, `remmap watch` configuration, OS log fallback notes, and copy-paste SIEM handoff configs (`integrations/siem/` and `integrations/snowflake/`).

[![remmapai/remmap MCP server](https://glama.ai/mcp/servers/remmapai/remmap/badges/score.svg)](https://glama.ai/mcp/servers/remmapai/remmap)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-remmapai-remmap-47594d9c/badge.svg)](https://www.tensorblock.co/mcp/servers/github-remmapai-remmap-47594d9c)


<!-- mcp-name: com.remmap/remmap -->
