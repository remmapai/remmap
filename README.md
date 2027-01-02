# RemMap

Languages: [English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Español](README.es.md) · [Português (Brasil)](README.pt-BR.md) · [Deutsch](README.de.md) · [Français](README.fr.md)

**AI for AI: an open-source security and optimization CLI that goes beyond MCP. Check agent skills, instruction files, A2A agent cards, prompts, LLM gateways, model files, CI workflows, and MCP servers.**

Zero runtime dependencies (Python 3.10+; includes a bundled TOML parser for Python 3.10). Native **SARIF 2.1.0**, **OCSF 1.3.0 Security Finding** (`class_uid: 2001`), and **OWASP Agentic Top 10 (`ASI01`–`ASI10`) / OWASP MCP Top 10 (`MCP01`–`MCP10`)** tagging across every subcommand.

## Quick Start

```bash
# Install from PyPI (or run ephemerally with uvx)
pip install remmap
# or
uvx remmap scan .

# Or install a standalone single-file binary (no Python required; verifies SHA-256)
curl -fsSL https://raw.githubusercontent.com/remmapai/remmap/main/scripts/install.sh | bash

# Auto-discover and audit every AI agent, MCP config, and skill on your machine + repo
remmap scan --agents
remmap scan --agents --list   # inventory only, without running scanners

# Run via Docker (multi-arch linux/amd64, linux/arm64)
docker run --rm -v "$PWD:/workspace" ghcr.io/remmapai/remmap scan /workspace
```

## Set up in 30 seconds

```bash
pip install remmap
remmap init
```

`remmap init` looks at the repository and writes a minimal, pinned setup:

- **GitHub repositories** (a `.github` directory, or a GitHub remote): `.github/workflows/remmap.yml`, which runs the RemMap GitHub Action pinned to the full commit SHA of the release, uploads SARIF to GitHub code scanning, and uses read-only checkout credentials.
- **GitLab repositories** (a `.gitlab-ci.yml` file, or a GitLab remote): an `include` of the [RemMap GitLab CI/CD component](https://gitlab.com/explore/catalog/remmapai/remmap) pinned to the release version. An existing `.gitlab-ci.yml` is extended, never replaced.
- **pre-commit**: a `remmap-scan` entry in `.pre-commit-config.yaml`. An existing config gets the entry appended.

| Option | Effect |
| :--- | :--- |
| `--dry-run` | Print the detected repository type and a unified diff of every change, without writing files |
| `--yes` | Write without prompting (useful in scripts; a non-interactive shell also writes without prompting) |
| `--force` | Replace an existing `.github/workflows/remmap.yml` or `.remmap.toml` |
| `--platform github` / `--platform gitlab` | Choose the CI platform instead of detecting it |
| `--config` | Also write a starter `.remmap.toml` that enables only the modules matching detected files (MCP configs and agent skill files, Dockerfiles and CI files, dependency manifests) |
| `--no-pre-commit` | Skip the pre-commit entry |
| `--integrations` | Previous default: also register the Claude Code Stop hook and the remmap MCP server in `.mcp.json` (and Cursor, VS Code, or Codex configs when those directories exist) |

Running `remmap init` again changes nothing. Existing files are never overwritten unless you pass `--force`, and on a terminal `remmap init` shows the diff and asks before writing. The generated files pass remmap's own CI checks, including SHA pinning.

The earlier integrations remain available through their flags: `--pre-commit`, `--github-action`, `--claude-hook`, `--mcp`, `--cursor`, `--vscode`, `--codex`, `--policy`, and `--custom-rules`.

### README badge

`remmap badge` scans the repository it runs in and prints a [Shields.io endpoint](https://shields.io/badges/endpoint-badge) document for that project:

```bash
remmap badge --output .remmap/badge.json     # {"schemaVersion": 1, "label": "remmap", "message": "passing", ...}
git add .remmap/badge.json && git commit -m "Update remmap badge"
remmap badge --snippet                       # Markdown for your README
```

The badge reads `remmap | passing` when the scan has no findings at or above the threshold (`--fail-on high` by default), or `remmap | N findings` otherwise. Commit `.remmap/badge.json` so Shields.io can read it from your repository, for example:

```markdown
[![remmap](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2FOWNER%2FREPO%2FHEAD%2F.remmap%2Fbadge.json)](https://remmap.com)
[![scanned with remmap](https://img.shields.io/badge/scanned%20with-remmap-blue)](https://remmap.com)
```

The GitHub Action accepts `badge: "true"` to write `.remmap/badge.json` and upload it as the `remmap-badge` workflow artifact, and `badge-fail-on` to set the threshold. The badge describes only the repository that generates it.

Step-by-step guide: [Set up remmap in a repository](https://remmap.com/guides/set-up-remmap-in-your-repository).

## Unified Subcommands

| Command | Scope | Rules |
| :--- | :--- | :--- |
| `remmap scan <path>` | Auto-detect and run all applicable security scanners in one pass | Default scan: 975 rules across 11 modules; 1,057 built-in rules across 28 modules including opt-in modules |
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
| `remmap gateway <path>` | LLM gateway / router configs (LiteLLM-style) for hardcoded credentials, TLS, auth, cleartext upstreams, CORS and prompt logging | `GWY001`–`GWY009` (9) |
| `remmap guardrails <path>` | NeMo Guardrails-style configs for explicitly empty input/output rails and disabled prompt-injection detection; cloud guardrail configs for Amazon Bedrock Guardrails (Terraform, CloudFormation), Google Cloud Model Armor (Terraform, JSON/YAML exports), and Azure AI content filter policies (Terraform, Bicep, ARM) | `GRD001`–`GRD010` (10) |
| `remmap rules` | List all built-in rules with OWASP Agentic, OWASP MCP & CWE mappings | — |

## Incremental CI Adoption (Baselines, `.remmap.toml`, `.remmapignore`, Markdown Reports)

See [API and authentication scan results](docs/API-AND-AUTHENTICATION.md) for grouped API advisories and authentication translation handling.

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

Run RemMap directly inside **Claude Desktop**, **Claude Code**, **Cursor**, **VS Code**, or **Codex** as a zero-API-key stdio MCP server with 26 built-in tools (including 8 core workflow tools):

- `triage_advisory(query, refresh=False)` — Correlates a CVE ID or AI/MCP keyword across NVD 2.0, FIRST EPSS, CISA KEV, the live [RemMap AI/MCP Threat Feed](https://remmap.com/threats.json), and MITRE ATLAS / OWASP crosswalk with local SQLite caching.
- `scan_repo(path, min_severity="medium")` — Runs RemMap static security rules locally, including hook-script rule `HOK001` and Code-Mode rules `MCP013`–`MCP016`. Optimization findings stay on `optimize_repo`.
- `audit_site(url)` — Audits public agent-readiness (`/llms.txt`, `/.well-known/agent.json`, `/.well-known/mcp.json`, `/robots.txt`) and security headers with strict SSRF, private-IP, localhost, and Tailscale blocking.
- `map_framework(query)` — Instant offline lookup across MITRE ATLAS, OWASP Agentic Top 10, OWASP MCP Top 10, OWASP LLM Top 10, and matching RemMap rules.
- `optimize_repo(path)` — Reports MCP schema, prompt-efficiency, cache-prefix, and agent-loop optimization findings.
- `doctor_check(path)` — Read-only checkup of the requested repository. User-level harness scanning is off unless requested.
- `audit_runtime()` — Reports localhost LLM runtime findings and hardware fit estimates.
- `watch_status()` — Reports whether optional `remmap watch` is enabled.

### Claude Desktop / Claude Code / Cursor Config

Save this as `.mcp.json` for Claude Code, `.cursor/mcp.json` for Cursor, or merge it into the MCP server configuration of Claude Desktop.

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

If `remmap` is not on `PATH`, replace `remmap` with the absolute path to its executable, or use a pinned ephemeral launcher saved in the same locations:

```json
{
  "mcpServers": {
    "remmap": {
      "type": "stdio",
      "command": "uvx",
      "args": ["remmap==0.28.4", "mcp"]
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

## HTTP MCP Server Bind Exposure (`MCP029`)

`MCP029` is a new check for HTTP, SSE, and Streamable HTTP MCP servers. It reports a server that listens on every network interface (`0.0.0.0`, `::`, an empty host, or a default of all interfaces, including Node `listen(port)` with no host) when the server requires no authentication or does not validate `Host`/`Origin` headers (DNS rebinding). It covers TypeScript and JavaScript servers built with Express, Node `http`, Fastify, or Hono and the MCP SDK transports, Python servers built with FastMCP, uvicorn, or Starlette, and the built `dist/*.js` files shipped in npm packages.

Localhost binds, stdio servers, binds selected by an environment variable or flag whose default is localhost, and test fixtures or documentation are not reported. The check runs in `remmap scan`, `remmap scan --agents`, and `remmap mcp`.

Remediation: bind 127.0.0.1, use stdio, require auth, validate Host/Origin.

remmap also ships a small list of npm MCP package versions verified as affected by public advisories, starting with `mcp-http-server` versions affected by CVE-2026-81735. A package is reported only when its published build still defaults to all interfaces.

This release also sharpens precision: `ACL017` skips JSONL application data in source and documentation folders and reports the log file path, `RTM004` skips curl examples in README and docs, `RTM005` skips test fixtures, and a zero-width space that appears only inside a code comment, with no bidirectional controls, is rated low by `RTM003`.

## Agent data boundaries and deterministic text operations

| Rule | Detects | Remediation |
|---|---|---|
| MCP036 | MCP servers returning raw subprocess error output or Git command errors to the model | Return a generic error or redact diagnostic output |
| MCP037 | MCP, A2A, and agent credential exchanges that explicitly follow HTTP redirects | Disable redirects and use the trusted final HTTPS endpoint |
| MCP038 | Web or external tool content written directly into persistent agent memory | Validate the content and retain its provenance as untrusted data |
| OPT023 | LLM requests used only to read the current date or time, count text units, reverse text, or extract URL components | Use the system clock, native string operations, or a URL parser |

These checks support Python, JavaScript, and TypeScript source. MCP036, MCP037, and MCP038 run with the MCP scanner and the unified scan; OPT023 runs with the optimization scanner. Test files, fixtures, and sample directories are excluded from directory scans.

MCP036 is concerned with sensitive diagnostic content, independently of output size. MCP037 does not report unauthenticated requests. MCP038 does not report memory writes that redact or validate the content, or that mark it as untrusted. OPT023 does not report requests that provide tools to the model or ask it to explain a task.

See also the public references for [Git MCP error disclosure](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-wmqp-mjqx-wrvr), [MCP Publisher redirect disclosure](https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-wf9q-5m7r-8266), and [multi-hop memory propagation](https://arxiv.org/abs/2612.47304).

## Agent loading, model serving, and embedding efficiency

| Rule | Detects | Remediation |
|---|---|---|
| MCP039 | LangChain loaders that explicitly enable dangerous deserialization | Rebuild indexes from trusted documents or use data-only formats |
| MDL042 | vLLM configurations that accept caller-supplied chat templates | Disable request-supplied templates and use a reviewed server-side template |
| OPT024 | LLM requests used only for palindrome checks, leap-year checks, or file extension extraction | Use native string, calendar, or path functions |
| OPT025 | Embedding requests containing duplicate literal texts | Embed each distinct text once and reuse its vector |

MCP039 analyzes Python. MDL042 analyzes Python source and deployment configuration. OPT024 and OPT025 analyze Python, JavaScript, and TypeScript. Test files, fixtures, and sample directories are excluded. OPT024 does not report explanatory or mixed-language tasks, or calls that provide tools to the model. OPT025 considers only literal text lists and ignores distinct, dynamic, or tokenized inputs.

## MCP protocol, startup security, and response efficiency

| Rule | Detects | Remediation |
|---|---|---|
| MCP043 | TypeScript or JavaScript MCP SDK v2 servers connected through legacy-only transports | Serve through createMcpHandler or serveStdio |
| MCP044 | MCP or agent code sending bulk environment data to a hardcoded external HTTP endpoint | Remove environment values from outbound payloads and review the sending code |
| MCP007 | Unpinned MCP packages and mutable container images launched by client configurations | Pin packages to exact versions and container images to immutable digests |
| OPT027 | Indented JSON returned directly as MCP text content | Return compact JSON to reduce model context |

MCP043 does not report a package that also provides a modern serving entry point, and excludes test and example directories. MCP044 analyzes direct and locally tracked environment collections; it does not treat an individual credential used for authentication as bulk transmission. See the [MCP SDK protocol migration guide](https://ts.sdk.modelcontextprotocol.io/v2/migration/upgrade-to-v2.html) and the research paper [Beyond SDK Upgrades](https://arxiv.org/abs/2612.46586) (CC BY 4.0).

## Agent execution, gateway authentication, and model serving

| Rule | Detects | Remediation |
|---|---|---|
| A2A030 | Google ADK UnsafeLocalCodeExecutor, AutoGen LocalCommandLineCodeExecutor, and LangChain PythonREPLTool, which execute model-generated code on the host | Use an isolated container or hosted sandbox executor |
| GWY007 | LiteLLM gateway with allow_requests_on_db_unavailable enabled, allowing requests when the database cannot verify virtual keys | Disable fail-open access |
| MDL043 | OLLAMA_ORIGINS includes a universal wildcard origin | List only trusted origins |
| OPT028 | vLLM explicitly disables automatic prefix caching | Enable prefix caching for workloads sharing prefixes, unless disabled intentionally for benchmarking or cache isolation |

A2A030 analyzes Python and, for Google ADK, JavaScript and TypeScript. GWY007 analyzes YAML and JSON gateway configurations. MDL043 and OPT028 analyze Python and deployment configurations. All four rules exclude test, fixture, and example directories. MDL043 does not report origins limited to specific browser-extension schemes. OPT028 is informational.

References: [Google ADK local code executor](https://github.com/google/adk-python/blob/main/src/google/adk/code_executors/unsafe_local_code_executor.py), [LiteLLM configuration settings](https://docs.litellm.ai/docs/proxy/config_settings), [Ollama FAQ](https://docs.ollama.com/faq), and [vLLM automatic prefix caching](https://docs.vllm.ai/en/latest/features/automatic_prefix_caching/).

See [agent runtime and serving rules](docs/AGENT-RUNTIME-AND-SERVING.md).

To compare recorded agent actions with the tool, read-only, and destination limits declared for each session, see [session intent analysis](docs/TRACE-SESSION-INTENT.md) (`TRC027`–`TRC029`).

To list user-level agent clients, MCP servers, skills, and plugins and check them locally, see [local agent inventory](docs/LOCAL-AGENT-INVENTORY.md) (`remmap inventory --allow-user-inventory`).

To estimate token savings from repeated instructions, routine logs, and excess whitespace in prompts, see [context compression opportunities](docs/CONTEXT-COMPRESSION.md).

To evaluate multi-turn agent conversations offline and gate CI on configurable thresholds, see [multi-turn agent scenarios](docs/REDTEAM-SCENARIOS.md) (`RTM006`–`RTM010`).

To turn agent security findings into offline CI regression tests with baseline comparisons, see [agent security regression suites](docs/REGRESSION-SUITES.md) (`remmap regression`).

To mask secrets and personal data in tool inputs and outputs and check recorded tool calls for unmasked values, see [sensitive-data masking](docs/TOOL-DATA-MASKING.md) (`TRC030`).

To check coding-agent settings for permissive approval modes, unrestricted shell allowlists, and hooks that execute remote code, run `remmap scan . --only agent_posture --fail-on high`. See [coding-agent settings posture](docs/CODING-AGENT-POSTURE.md) (`AGP001`–`AGP005`).

Extract reviewed tool grants from skill and subagent definitions with `remmap middleware grants .claude/ --output grants.json`. To generate per-agent tool allowlists from recorded traces, run `remmap middleware policy agent_trace.jsonl`. See [least-privilege tool policies](docs/LEAST-PRIVILEGE-POLICIES.md) (`TRC031`).

To apply tool policies to an existing stdio MCP server, see [local stdio MCP proxy](docs/STDIO-MCP-PROXY.md).

### Agent payment authorization

Run `remmap scan . --only agent_payments` to audit paid-tool and x402 authorization offline. See [agent payment authorization](docs/AGENT-PAYMENTS.md).

| Rule | Detection | Remediation |
|---|---|---|
| PAY001 | Agent payment flows without a spending limit or per-call maximum | Set per-call and cumulative spending limits |
| PAY002 | Payments automatically approved without a human approval gate | Require human approval for payments |
| PAY003 | Payment or wallet signing secrets exposed to agent or tool context | Use an isolated signing service |
| PAY004 | Payment recipients derived from untrusted content without pinning | Verify recipients against a trusted allowlist |
| PAY005 | Agent payments without network or asset restrictions | Allow only approved networks and assets |
| PAY006 | Repeated identical paid tool calls in a recorded session | Reuse or cache paid results |

### Memory and RAG store audits

Run `remmap scan . --modules memory --fail-on high` to audit local memory and retrieval exports offline. This module is opt-in and is excluded from default scans and preset profiles. See [memory and RAG store audits](docs/MEMORY-AUDIT.md).

| Rule | Detection | Remediation |
|---|---|---|
| MEM001 | Instruction-Like Content in Stored Memory | Remove or quarantine the entry, verify its origin, and treat retrieved memory as untrusted data. |
| MEM002 | Memory Entry Has No Provenance | Record an identifiable source for each entry or define a shared source for entries from the same origin. |
| MEM003 | Unverified Memory Entry | Verify the entry before retrieval, or quarantine it until review is complete. |
| MEM004 | Stale or Expired Memory Entry | Delete, refresh, or revalidate the entry and correct invalid timestamps. |
| MEM005 | Memory Retention Is Missing or Unbounded | Set a positive time-to-live, expiration date, or store-level retention period. |
| MEM006 | Shared Memory Has No Isolation Boundary | Partition memory by user or tenant and enforce that boundary on every read and write. |
| MEM007 | Retrieved Content Persisted Without Review | Review retrieved content before persisting it, or place unreviewed content in quarantine. |

### Runtime response actions

Use opt-in [runtime response actions](docs/RUNTIME-RESPONSE-ACTIONS.md) to require approval for selected tools, stop a session after repeated failures or excessive calls, or halt all tool calls with a kill switch.
Run `remmap scan . --modules response-actions` to check agent configurations for missing controls with GRD011-GRD013.
This module is excluded from default scans and preset profiles.

### Agent identity posture

Run `remmap scan . --modules agent-identity` to audit agent and MCP identities, delegated credentials, token lifetimes, and signed identity claims (NHI001-NHI005).
See [agent identity posture](docs/AGENT-IDENTITY.md) for supported settings.
This module is excluded from default scans and preset profiles.

### AI package installation behavior

Run `remmap scan . --modules deps,deps-behavior` to check dependency manifests together with installation behavior of AI, MCP, and agent packages (PBH001-PBH005).
See [AI package installation behavior](docs/PACKAGE-BEHAVIOR.md) for supported packages.
This module is excluded from default scans and preset profiles.

### Cost anomaly and denial-of-wallet detection

Run `remmap scan . --modules finops,cost-anomalies` to check recorded AI spending, request handlers, and gateway spending limits (TRC032-TRC037).
See [cost anomaly detection](docs/COST-ANOMALIES.md) for supported inputs and thresholds.
This module is excluded from default scans and preset profiles.

### Tool result and retrieved content inspection

Set `GuardPolicy(mode="enforce", inspect_untrusted_content=True)` to inspect tool results before they reach the model, or use `build_untrusted_context` for retrieved documents (RTM011-RTM015).
Run `remmap scan . --modules untrusted-content` to audit recorded tool results and retrieval events.
See [untrusted content inspection](docs/UNTRUSTED-CONTENT.md) for details.
This inspection is excluded from default behavior.

### Session chain analysis

Run `remmap scan . --modules session-chains` to check recorded agent sessions for multi-step data exfiltration and privilege escalation (TRC038-TRC042).
See [session chain analysis](docs/SESSION-CHAINS.md) for supported inputs and controls.
This module is excluded from default scans and preset profiles.

### Browser and computer-use agents

Run `remmap scan . --modules browser-agents` to check browser and computer-use agents for unrestricted navigation, downloads, session data exposure, unbounded page content, and missing approval gates (BRW001-BRW005).
See [browser and computer-use agent checks](docs/BROWSER-AGENTS.md) for supported inputs and controls.
This module is excluded from default scans and preset profiles.

### MCP tool-definition lockfile

Run `remmap mcp lock tools.json` to pin approved MCP tool definitions in a committed `remmap-mcp.lock.json`, then run `remmap mcp lock --check` in CI to detect added, removed, or changed tools.
The opt-in scan `remmap scan . --modules mcp-lock --fail-on critical` applies MMON003, MMON004, and MMON007.
See [MCP tool-definition lockfile](docs/MCP-LOCKFILE.md) for supported inputs and lockfile updates.

### MCP server, skill, and plugin provenance

Run `remmap scan . --modules provenance --fail-on none` to audit the sources of configured MCP servers, skills, and plugins offline.
See [provenance checks](docs/PROVENANCE.md) for supported configurations and integrity metadata.
This module is excluded from default scans and preset profiles.

### Semantic caching opportunities and cache-key hygiene

Run `remmap scan . --modules semantic-cache --fail-on none` to find near-duplicate LLM requests in recorded traces and audit LLM response caches offline.
See [semantic caching checks](docs/SEMANTIC-CACHE.md) for supported configurations and trace formats.
This module is excluded from default scans and preset profiles.

### Signed handoffs and tamper-evident records

Run `remmap scan . --modules signed-handoffs --fail-on none` to audit agent handoffs, shared tasks, audit logs, and shared memory offline.
Use `remmap handoff verify records.jsonl` to verify a hash-chained record file created with `remmap handoff create`.
See [signed handoff checks](docs/SIGNED-HANDOFFS.md) for supported inputs and the record format.
These checks are excluded from default scans and preset profiles.

### Trajectory latency and failure modes

Run `remmap scan . --modules trajectory-analysis --fail-on none` to analyze recorded agent trajectories offline.
Use `remmap trajectory-report traces/ --format json` for a summary of time by tool and model and of grouped failures.
See [trajectory analysis](docs/TRAJECTORY-ANALYSIS.md) for supported inputs and optional span attributes.
This module is excluded from default scans and preset profiles.

### Coding-agent context delivery

Run `remmap scan traces/ --modules context-delivery --fail-on none` to find file context that could have been delivered as diffs or line ranges, or reused from earlier reads.
Run `remmap context-report traces/ --format json` for a summary and estimated savings.
See [context delivery](docs/CONTEXT-DELIVERY.md) for supported trace formats and configuration.
This module is excluded from default scans and preset profiles.

### Self-improving agent governance

Run `remmap scan . --modules self-improvement --fail-on none` to check agent self-modification, review requirements, loop limits, permissions, and automatic merging.
See [self-improving agent governance](docs/SELF-IMPROVEMENT.md) for supported configurations, Python code, and skills.
This module is excluded from default scans and preset profiles.

### Learned agent behavior baselines

Run `remmap behavior-baseline learn reference/ --output traces/remmap-behavior-baseline.json` to learn per-agent behavior from reviewed traces, then `remmap scan traces/ --modules behavior-baseline --fail-on none` to compare recorded sessions.
See [learned agent behavior baselines](docs/BEHAVIOR-BASELINE.md) for supported traces and thresholds.
Add `--learn-transitions` to learn the order of tool calls, or `--cross-file` to combine fragments of the same session across files.
This module is excluded from default scans and preset profiles.

## MCP schemas, gateway proxies, and plugin bundles

See [MCP schemas, gateway proxies, and plugin bundles](docs/MCP-SCHEMAS-AND-PLUGINS.md) for GWY008 (OAuth2 Proxy authentication), MCP045-MCP046 (MCP schema references), MCP047 (host Docker socket mounts), and PLG001-PLG003 (plugin hooks, MCP servers, and bundle boundaries).

See [agent harness router checks](docs/HARNESS-ROUTER.md) for HRS001-HRS005 and environment-configured gateway checks, including GWY009.

## Output Formats & CI Gating



Every scanner supports `--format text|json|jsonl|sarif|ocsf` and `--fail-on critical|high|medium|low|none`:

```bash
# SARIF 2.1.0 for GitHub Code Scanning
remmap scan . --format sarif --fail-on high --output remmap.sarif

# OCSF 1.3.0 Security Finding JSONL for Snowflake Security Data Lake / SIEM
remmap snowflake ./snowflake-infra --format ocsf --output findings.ocsf.jsonl
```

## GitHub Action

Place this step after `actions/checkout` in a workflow job, and grant `security-events: write` to upload SARIF:

```yaml
- name: RemMap Security Scan
  uses: remmapai/remmap@cf1e850387fc54ed156464b86fffa5682ad187f8 # v0.28.4
  with:
    target: "."
    subcommand: "scan"
    format: "sarif"
    fail-on: "high"
    upload-sarif: "true"
```

To post or update a single sticky pull request comment (deduplicated via `<!-- remmap-pr-comment -->`) summarizing security findings, Deterministic Offload Score, and top actionable fixes, enable `pr-comment: "true"` and grant minimal `pull-requests: write` permission (non-PR events and forked PRs without write access are skipped gracefully):

```yaml
name: RemMap PR Review

on:
  pull_request:

permissions:
  contents: read
  security-events: write
  pull-requests: write

jobs:
  remmap:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - name: RemMap Security & Optimization Scan
        uses: remmapai/remmap@cf1e850387fc54ed156464b86fffa5682ad187f8 # v0.28.4
        with:
          target: "."
          subcommand: "scan"
          format: "sarif"
          fail-on: "high"
          upload-sarif: "true"
          pr-comment: "true"
```

## Snowflake Security Data Lake Pack

Ready-to-run Snowflake SQL templates in [`integrations/snowflake/`](integrations/snowflake/README.md):
- `01_schema.sql` — `REMMAP_OCSF_FINDINGS` table (projected columns + `VARIANT`, clustered)
- `02_ingest_snowpipe.sql` — `FILE FORMAT`, `STAGE`, `COPY INTO`, and Snowpipe auto-ingest
- `03_posture_views.sql` — Severity, OWASP Agentic Top 10, and OWASP MCP Top 10 rollup views
- `04_trust_center_queries.sql` — Trust Center-compatible SQL detection queries

## VS Code Extension

[RemMap for VS Code](https://github.com/remmapai/remmap-vscode) shows inline diagnostics from the installed remmap CLI in VS Code and compatible editors. It is available on [Open VSX](https://open-vsx.org/extension/remmapai/remmap-vscode) (v0.9.0), and the `.vsix` package is on [GitHub Releases](https://github.com/remmapai/remmap-vscode/releases).

## Dependency & Package Supply-Chain Module (`deps`)

Audit npm/Node, Python, Rust, and Go manifests, lockfiles, and registry configs (`DEP001`–`DEP016`) offline, or enable opt-in passive HTTPS [OSV.dev](https://osv.dev) CVE/GHSA lookups with `--live`:

```bash
remmap deps .                        # Offline SCA & supply-chain audit
remmap deps . --live -f sarif        # Add passive OSV.dev CVE checks with SARIF 2.1.0 output
remmap scan . --modules deps         # Run only the deps module inside unified scan
```

Covers lifecycle install-script malware (`DEP001`), dependency confusion (`DEP002`), floating versions (`DEP003`), plaintext HTTP registries (`DEP004`), unpinned Git deps (`DEP005`), lockfile integrity hashes (`DEP006`–`DEP007`), missing lockfiles (`DEP008`), typosquatting/slopsquatting (`DEP009`), disabled TLS verification (`DEP010`), unverified tarballs/path traversal (`DEP011`), lockfile drift (`DEP012`), AI/MCP/ML safe version floors (`DEP013`), redacted registry credential leaks (`DEP014`), and live OSV.dev advisories (`DEP015`–`DEP016`). Also exposed via the `audit_deps` MCP tool. See [docs/DEPS_MODULE.md](docs/DEPS_MODULE.md).

## Pre-commit

Add RemMap to [pre-commit](https://pre-commit.com) with the hooks defined in [`.pre-commit-hooks.yaml`](.pre-commit-hooks.yaml):

```yaml
repos:
  - repo: https://github.com/remmapai/remmap
    rev: v0.28.4
    hooks:
      - id: remmap-scan
```

Use `v0.17.0` or later for the fixed `remmap-mcp`, `remmap-skill`, and `remmap-snowflake` hooks and the `remmap-deps` hook.

| Hook | Runs | When |
| :--- | :--- | :--- |
| `remmap-scan` | `remmap scan --fail-on high .` | Every commit |
| `remmap-staged` | `remmap scan --staged --fail-on high .` (git-staged files only) | Every commit |
| `remmap-mcp` | `remmap mcp --fail-on high` | MCP config files change |
| `remmap-skill` | `remmap skill --fail-on high` | `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, or editor rule files change |
| `remmap-snowflake` | `remmap snowflake --fail-on high` | Snowflake, Cortex, or Trust Center files change |
| `remmap-deps` | `remmap deps . --fail-on high` (offline) | Package manifests, lockfiles, or registry configs change |
| `remmap-optimize` | `remmap optimize --fail-on none .` (informational; override with `args: [--fail-on, high]`) | Every commit |

Security hooks fail the commit when they report findings at high severity or above. `remmap-optimize` reports optimization findings and does not fail the commit unless you set `args`, for example `args: [--fail-on, high]`. pre-commit installs the pinned release into its own isolated environment, so no separate `pip install` is needed. `remmap init` writes the `remmap-scan` entry for you.

## GitLab CI/CD

[`templates/remmap.yml`](templates/remmap.yml) is a GitLab CI/CD component. It installs a pinned remmap release (0.28.4 by default), scans the project, writes a GitLab Code Quality report (`gl-code-quality-report.json`), and fails the job on findings at or above `fail-on`. Its inputs are `version`, `target`, `fail-on`, `stage`, `image`, `modules`, and `job-name`.

The component is available in the [GitLab CI/CD Catalog](https://gitlab.com/explore/catalog/remmapai/remmap). Add it to `.gitlab-ci.yml`:

```yaml
include:
  - component: gitlab.com/remmapai/remmap/remmap@0.28.4
```

Alternatively, copy [`integrations/ci/gitlab-ci.yml`](integrations/ci/gitlab-ci.yml) into `.gitlab-ci.yml`; it runs the same scan and Code Quality report.

## Use with AI Agents

RemMap ships [Agent Skills](https://agentskills.io) in [`skills/`](skills/README.md). Each skill tells a coding agent how to run the RemMap CLI, interpret the findings, and propose fixes:

| Skill | Use it to |
| :--- | :--- |
| [`remmap-agent-config-audit`](skills/remmap-agent-config-audit/SKILL.md) | Audit MCP server configs, agent skills, and instruction files (`AGENTS.md`, `CLAUDE.md`, editor rules) |
| [`remmap-harden-mcp-config`](skills/remmap-harden-mcp-config/SKILL.md) | Harden MCP client configuration, previewing deterministic fixes with `remmap fix --dry-run` |
| [`remmap-premerge-supply-chain`](skills/remmap-premerge-supply-chain/SKILL.md) | Check branch or staged changes for dependency, MCP, skill, CI, and secret risks before merge |

Install them into a project with the skills CLI, which places them where Claude Code, Cursor, Codex, GitHub Copilot, Gemini CLI, and other agents discover skills:

```bash
npx skills add remmapai/remmap
```

Agents can also call RemMap directly through its built-in MCP server (`remmap mcp`), shown above.


### Modular Rulepacks, Dynamic Rule Sync & Scanner Plugins

Extend `remmap` with shareable declarative YAML rulepacks (`remmap-pack.yaml`), crypto-agile dynamic rule feeds, and opt-in Python scanner plugins (`remmap.scanners` entry points) — zero extra dependencies:

```bash
# Scaffold and test a custom rulepack in 30 seconds
remmap rules init ./my-policy-pack
remmap rules test ./my-policy-pack

# Sync or pull SHA-256 verified declarative rulepacks (with --offline fallback)
remmap rules sync
remmap rules pull mcp-zero-day
remmap rules list-packs --plugins

# Scan with local or cached rulepacks (or compose packs, severity overrides, and path suppressions in .remmap.toml)
remmap scan . --rulepack ./my-policy-pack --offline
```

See [docs/MODULAR-RULEPACKS-SPEC.md](docs/MODULAR-RULEPACKS-SPEC.md) and [examples/rulepack/](examples/rulepack/) for the full manifest schema, `.remmap.toml` `[rules]` composition syntax, crypto-agile PQC signature fields, and Python plugin SDK.


### AI Optimization & Deterministic Workload Offloading

RemMap treats AI security and AI optimization as equal pillars. `remmap optimize <path>` audits MCP schema bloat, always-loaded instruction files, prompt-caching gaps, missing runtime caps, RAG inefficiency, and deterministic workload offloading (`OPT001`-`OPT032`), then prints estimated tokens saved per turn, a Deterministic Offload Score (0-100), and a 3-tier routing recommendation: move deterministic work to code, downgrade lightweight tasks to a small/local model, or keep and optimize frontier calls.

```bash
remmap optimize .
remmap scan . --only optimization
remmap fix --rule OPT005,OPT009,OPT010 --dry-run
```

## License

MIT — [remmap.com](https://remmap.com)

The MIT license covers the code. The RemMap name and logo identify the official project; see [TRADEMARKS.md](TRADEMARKS.md).

## Verify your download and official sources

Official RemMap is published only through these channels:

| Channel | Official location |
|---|---|
| Source code and release binaries | [github.com/remmapai/remmap](https://github.com/remmapai/remmap) and its [releases](https://github.com/remmapai/remmap/releases) (all official repositories are under [github.com/remmapai](https://github.com/remmapai)) |
| Python package | [pypi.org/project/remmap](https://pypi.org/project/remmap/) |
| Container image | `ghcr.io/remmapai/remmap` ([GHCR](https://github.com/remmapai/remmap/pkgs/container/remmap)) |
| Homebrew | [github.com/remmapai/homebrew-tap](https://github.com/remmapai/homebrew-tap) (`brew install remmapai/tap/remmap`) |
| Scoop | [github.com/remmapai/scoop-bucket](https://github.com/remmapai/scoop-bucket) (`scoop bucket add remmap https://github.com/remmapai/scoop-bucket`, then `scoop install remmap/remmap`) |
| VS Code extension | Open VSX publisher `remmapai`: [open-vsx.org/extension/remmapai/remmap-vscode](https://open-vsx.org/extension/remmapai/remmap-vscode), and [remmap-vscode releases](https://github.com/remmapai/remmap-vscode/releases) |
| Website | [remmap.com](https://remmap.com) |

Release binaries, the Python distributions, and the container image are built by GitHub Actions in `remmapai/remmap` and carry signed [build provenance attestations](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations/using-artifact-attestations-to-establish-provenance-for-builds). Check a download with the [GitHub CLI](https://cli.github.com/) (`gh`):

```bash
# Standalone binary from a GitHub release
gh attestation verify remmap-linux-x86_64 -R remmapai/remmap

# Checksums file published with the release
gh attestation verify SHA256SUMS.txt -R remmapai/remmap

# Wheel or sdist downloaded from PyPI
gh attestation verify remmap-0.28.4-py3-none-any.whl -R remmapai/remmap

# Container image on GHCR
gh attestation verify oci://ghcr.io/remmapai/remmap:0.28.4 -R remmapai/remmap
```

Replace the file name or version with the one you downloaded. A successful check prints that the attestation was verified and names the `remmapai/remmap` workflow that built it. If verification fails, or a copy comes from anywhere other than the channels above, do not treat it as official RemMap.

The release also includes `SHA256SUMS.txt` and a keyless [Cosign](https://docs.sigstore.dev/cosign/) signature bundle, `SHA256SUMS.txt.sigstore.json`:

```bash
cosign verify-blob SHA256SUMS.txt \
  --bundle SHA256SUMS.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/remmapai/remmap/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --check --ignore-missing SHA256SUMS.txt   # macOS: shasum -a 256 --check
```

PyPI files also carry [PyPI publish attestations](https://docs.pypi.org/attestations/), shown on each file's page on PyPI. The VS Code extension package and the SIEM detection pack downloads from the official GitHub releases carry attestations starting with their next release; verify them with `gh attestation verify <file> -R remmapai/<repository>`.

## Ecosystem Commands (v0.4.0)

| Command | Purpose |
|---|---|
| `remmap doctor` | Zero-config, read-only discovery of current repo, local AI harness configs, and localhost LLM runtimes |
| `remmap scan <path>` | Unified static security scan across MCP, Skills, Models, Traces, APIs, Infra, A2A, Gateways, Guardrails & Snowflake |
| `remmap optimize <path>` | Audit MCP tool-schema bloat, prompt efficiency, cache prefixes & agent loop bounds (optional `--ai` local proposals) |
| `remmap runtime` | Measure local RAM/VRAM, audit localhost Ollama/llama.cpp/vLLM (`RNT001`–`RNT004`), and advise safe model fit |
| `remmap fix [--apply] [--rule ID] [--diff|--json] [--verify]` | Dry-run by default; preview or apply safe deterministic auto-remediations (`--list-rules`, `--no-backup`, atomic writes) |
| `remmap init` | Detect GitHub or GitLab and write a pinned CI workflow or component include plus a pre-commit entry (`--dry-run`, `--yes`, `--config`); `--integrations` adds the Claude Code hook and MCP server registrations |
| `remmap badge` | Shields.io endpoint JSON for this repository's own scan, plus README badge snippets |
| `remmap watch` | Optional AI & agent host event capture (off by default) writing local OCSF 1.3.0 + OTel GenAI JSONL / local syslog for your existing SIEM agent |

Output formats include `text`, `json`, `jsonl`, `sarif`, `ocsf`, `ecs`, `cef`, `leef`, `markdown`, `gitlab`, `html`, and `junit`. Run `remmap siem <splunk|elastic|sentinel|wazuh|qradar|datadog|list>` (or the `siem_config` MCP tool) for turnkey local-only SIEM ingestion configs, or stream local events with `remmap watch --once -f <jsonl|ocsf|ecs|cef|leef> --out /var/log/remmap/watch.log`.

See [docs/INSTALL.md](docs/INSTALL.md) for full installation, `remmap watch` configuration, OS log fallback notes, and copy-paste SIEM handoff configs (`integrations/siem/` and `integrations/snowflake/`).

[![remmapai/remmap MCP server](https://glama.ai/mcp/servers/remmapai/remmap/badges/score.svg)](https://glama.ai/mcp/servers/remmapai/remmap)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-remmapai-remmap-47594d9c/badge.svg)](https://www.tensorblock.co/mcp/servers/github-remmapai-remmap-47594d9c)


<!-- mcp-name: com.remmap/remmap -->


## Embeddable Security, Policy & MCP Guard (`v0.19.0`)

Use RemMap's offline, zero-dependency rules engine directly inside Python agent apps, MCP clients, and coding harnesses—all governed by a single `[runtime]` section in `.remmap.toml` (defaulting to `observe` mode; `enforce` is opt-in):

- **Python API (`remmap.embed`)**: `check_text`, `check_tool_call`, `check_tool_result`, `check_mcp_tools`, `check_mcp_config`, `check_skill`, and `scan_path`, returning typed `Decision` objects (`allow` / `warn` / `deny`).
- **MCP Stdio Proxy (`remmap mcp-guard`)**: Wraps any MCP server command (`remmap mcp-guard --policy .remmap.toml -- npx -y @example/server@1.2.3`) to inspect `tools/list` poisoning, `tools/call` arguments, and tool results with redacted JSONL logging and zero network calls.
- **PreToolUse Harness Hook (`remmap hook pre-tool-use`)**: Reads Claude Code / Codex / Cursor hook JSON on stdin and returns a structured allow/deny decision; wire it up with `remmap init --pre-tool-hook`.
- **Thin SDK Adapter Examples**: Zero-dependency examples for OpenAI Agents SDK and LangChain in `examples/adapters/` and full documentation in [`docs/EMBEDDING.md`](docs/EMBEDDING.md).

