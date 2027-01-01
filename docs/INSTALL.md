# RemMap Installation & Operations Guide (v0.28.4)

RemMap is a zero-dependency Python 3.10+ CLI and MCP server for AI security, MCP/prompt optimization, local LLM runtime auditing, and optional host AI event capture.

## 1. Install

### Zero-install ephemeral run (recommended first step)
```bash
uvx remmap doctor
```

### Persistent install
```bash
# With uv
uv tool install remmap

# With pipx
pipx install remmap

# With pip
pip install remmap
```

### Standalone single-file binary (no Python required)
Pre-built executables for macOS (`arm64`, `x86_64`), Linux (`x86_64`, `arm64`), and Windows (`x86_64`) are attached to GitHub Releases with `SHA256SUMS.txt`, keyless Cosign signatures, and SLSA provenance. If a build runner is unavailable, the release contains the verified executables currently available, and a later build adds the missing ones:

```bash
# macOS / Linux (verifies SHA-256 checksum, installs to ~/.local/bin/remmap)
curl -fsSL https://raw.githubusercontent.com/remmapai/remmap/main/scripts/install.sh | bash
```

```powershell
# Windows x86_64 (verifies SHA-256 checksum, installs to %LOCALAPPDATA%\remmap\remmap.exe)
irm https://raw.githubusercontent.com/remmapai/remmap/main/scripts/install.ps1 | iex
```

### Docker
```bash
docker run --rm -v "$PWD:/work" ghcr.io/remmapai/remmap:latest scan /work
```

## 2. Quickstart Workflow

```bash
# 1. Zero-config read-only discovery (repo + local AI harnesses + localhost runtimes)
remmap doctor

# 2. Audit security + MCP/prompt optimization
remmap scan . --format sarif --fail-on high
remmap optimize . --format text

# 3. Preview safe deterministic fixes (dry-run by default; creates .remmap.bak on --apply)
remmap fix --dry-run
remmap fix --apply

# 4. Add pre-commit, GitHub Actions CI, Claude Code hook & MCP configs
remmap init --integrations
remmap init --cursor --vscode --codex

# 5. Audit local Ollama / llama.cpp / vLLM & hardware memory headroom
remmap runtime
```

## 3. Optional AI & Agent Host Event Capture (`remmap watch`)

`remmap watch` is an **optional module inside flagship `remmap`**, **off by default**. It captures user-selected LLM, agent, and AI-security events into a local OCSF 1.3.0 + OpenTelemetry GenAI JSONL file (and optional local syslog) so the log/SIEM agent already on your host can consume them.

**Explicit boundaries:** RemMap Watch is **not** an EDR. It does not block processes, enforce runtime policy, send alerts, or forward logs remotely.

Watch can see local harness and MCP configs, instruction files, reachable localhost runtimes, new RemMap findings, and opt-in OS logs that already exist and match AI keywords. It cannot see kernel, process, or network activity unless a readable OS log already recorded it, and it cannot read rotated, truncated, or privileged logs the current user cannot open.

`remmap watch --once` writes a one-shot local snapshot even while Watch is disabled. The polling loop stays off until `remmap watch enable`.

### Enable, configure, and disable

```bash
# Turn on with a preset (minimal | standard | full)
remmap watch enable --preset standard

# Customize individual AI event categories or local syslog output
remmap watch config --enable tool_permission_changes --output-syslog
remmap watch config --disable model_runtime_activity

# Capture one read-only snapshot immediately
remmap watch --once

# Run foreground polling loop (SIGINT/SIGTERM safe)
remmap watch run

# Check status or turn off cleanly
remmap watch status
remmap watch disable
```

### Configuration file (`~/.remmap/watch.toml`)

```toml
[watch]
enabled = false
preset = "standard" # minimal | standard | full
interval_seconds = 300
retention_days = 30
strip_secrets = true # Redacts API keys, tokens, JWTs, auth headers & private keys before writing

[watch.events]
agent_mcp_changes = true
skill_prompt_config_changes = true
model_runtime_activity = true
tool_permission_changes = true
security_rule_findings = true

[watch.logs]
enabled = false # Opt-in existing OS log readers (no kernel collector)
windows = ["sysmon", "eventlog"]
linux = ["auditd", "journald", "syslog", "sysmon-linux"]
macos = ["unified_log"]
custom_paths = []

[watch.output]
ocsf_jsonl_path = "~/.remmap/watch/ai-events.ocsf.jsonl"
local_syslog = false
```

### Opt-in OS log sources & privilege fallback

| Platform | Sources | Filter | Unprivileged Fallback |
|---|---|---|---|
| **Windows** | Sysmon (`Microsoft-Windows-Sysmon/Operational`), Event Log (`Application`) via `wevtutil` | AI/LLM/agent keywords only | Records non-fatal fallback note and continues |
| **Linux** | `auditd` (`/var/log/audit/audit.log`), `journald`, `syslog`, `sysmon-linux` | AI/LLM/agent keywords only | Skips unreadable privileged files gracefully |
| **macOS** | Unified Log via built-in `/usr/bin/log show` | AI/LLM/agent predicate | Records non-fatal fallback note and continues |
| **Custom** | User-configured `custom_paths` | AI/LLM/agent keywords only | Skips missing/unreadable files gracefully |

### Event schema: OCSF 1.3.0 + OTel GenAI + MITRE ATLAS / OWASP

Each JSONL line is a valid **OCSF 1.3.0** `Detection Finding` (`class_uid: 2004`) carrying:
- `metadata.version = "1.3.0"`, `device.hostname`, `finding_info.uid` / `title` / `desc`
- `unmapped.remmap.event_category`: one of the 5 user-selected AI event categories
- `unmapped.mitre_atlas`: MITRE ATLAS technique IDs where mapped (e.g. `AML.T0051`)
- `unmapped.owasp`: OWASP Agentic (`ASI01`–`ASI10`) and OWASP MCP (`MCP01`–`MCP10`) IDs where mapped
- `unmapped.otel_genai`: OpenTelemetry GenAI semantic fields (`gen_ai.system`, `gen_ai.agent.name`, `gen_ai.tool.name`, `gen_ai.operation.name`)

### Connecting existing host log agents & SIEMs

Generate copy-paste handoff snippets with the real absolute OCSF JSONL path. Most agents do not expand `~` and often run as a service account:

```bash
remmap watch handoff --agent splunk
remmap watch handoff --agent elastic
remmap watch handoff --agent fluentbit
remmap watch handoff --agent wazuh
remmap watch handoff --agent datadog
remmap watch handoff --agent otel
remmap watch handoff --agent sentinel
remmap watch handoff --agent opensearch
remmap watch handoff --agent snowflake
```

Ready-to-use templates are also shipped in `integrations/siem/` and `integrations/snowflake/`.

## 4. Opt-In Local AI Optimization (`remmap optimize --ai`)

Uses **only** your own local Ollama / llama.cpp runtime (`http://127.0.0.1:11434`) to propose tighter prompts and MCP tool descriptions. Proposals are **never auto-applied** and are rejected unless deterministic checks confirm estimated token reduction, preserved tool/safety structure, and zero new security findings:

```bash
remmap optimize . --ai --ai-model qwen2.5-coder:7b
```
