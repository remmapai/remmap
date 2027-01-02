# Changelog

## [Unreleased]

### Added
- **Natural-language session restrictions (TRC027-TRC029)**: recognize a limited set of read-only, tool-list, and domain-list instructions in recorded user messages or `intent.user_request`. See [session intent analysis](docs/TRACE-SESSION-INTENT.md).
- **Meta-harness checks (HRS006-HRS009)**: the opt-in `harness-router` module also checks meta-harness deployments and YAML custom agents for unrestricted session sharing or remote co-drive, missing or permissive policies, broad tool or shell grants, and disabled sandboxing. Enable with `remmap scan . --modules harness-router`. See [docs/HARNESS-ROUTER.md](docs/HARNESS-ROUTER.md).
- **Agent harness router checks (HRS001-HRS005)**: checks deployment files (Compose, dotenv, container files), router configuration, and OpenAPI descriptions of agent harness routers and unified harness APIs. Reports harness or session APIs without authentication, unsafe file uploads or workspace access, weak session isolation, provider API keys accepted from clients or passed through, and non-loopback network binds. `remmap gateway` and full scans run these checks, and the opt-in `harness-router` module runs them alone with `remmap scan . --modules harness-router`. See [docs/HARNESS-ROUTER.md](docs/HARNESS-ROUTER.md).
- **Environment-configured LLM gateways (GWY003, GWY005, GWY009)**: `remmap gateway` and full scans recognize multi-provider LLM gateways configured through dotenv and Docker Compose files, not only LiteLLM-style YAML. They report gateways that do not require an API key while published beyond loopback, wildcard cross-origin access, and settings that reveal stored provider API keys in plaintext (new GWY009).
- **Extract tool grants from definitions**: `remmap middleware grants` extracts explicit per-agent tool grants from reviewed skill and subagent definitions for use by middleware policies and behavior baselines. `remmap behavior-baseline learn --grants FILE` adds authorized tools only to the matching agent's learned profiles, reducing BHV001 reports for legitimate infrequent tools. See [docs/LEAST-PRIVILEGE-POLICIES.md](docs/LEAST-PRIVILEGE-POLICIES.md) and [docs/BEHAVIOR-BASELINE.md](docs/BEHAVIOR-BASELINE.md).
- **Learned tool transitions and cross-file sessions (BHV005)**: `remmap behavior-baseline learn --learn-transitions` optionally learns the order of tool calls and reports unfamiliar transitions between known tools. `--cross-file` optionally combines exported fragments of the same explicitly identified session during learning and comparison. Both options are disabled unless requested. See [docs/BEHAVIOR-BASELINE.md](docs/BEHAVIOR-BASELINE.md).
- **Learned agent behavior baselines (BHV001-BHV004)**: `remmap behavior-baseline learn` learns per-agent and per-task profiles from reviewed reference traces offline. The opt-in `behavior-baseline` module reports unfamiliar tools, unfamiliar destinations, new write actions, and unusually high tool-call volume. Enable with `remmap scan . --modules behavior-baseline`. See [docs/BEHAVIOR-BASELINE.md](docs/BEHAVIOR-BASELINE.md).
- **Self-improving agent governance (SLF001-SLF004)**: opt-in `self-improvement` module checks agent configurations, Python code, and skills offline for unreviewed self-modification, self-improvement loops without limits, self-granted permissions, and automatic merging of self-generated changes. Enable with `remmap scan . --modules self-improvement`. See [docs/SELF-IMPROVEMENT.md](docs/SELF-IMPROVEMENT.md).
- **Coding-agent context delivery optimization (CTD001-CTD004)**: opt-in `context-delivery` module analyzes recorded coding-agent traces and context configuration offline for full-file reads after small changes, repeated unchanged files, large files delivered for localized tasks, and settings that always send whole files. Supports RemMap's normalized format and exported Claude Code, Codex, and chat message traces. `remmap context-report` prints estimated savings. Enable with `remmap scan . --modules context-delivery`. See [docs/CONTEXT-DELIVERY.md](docs/CONTEXT-DELIVERY.md).
- **Trajectory latency and failure-mode analysis (TRJ001-TRJ006)**: opt-in `trajectory-analysis` module analyzes recorded agent traces offline for serial independent tool calls, cumulative time by tool and model, grouped failures, tool errors forwarded to models, tail latency, and fallbacks that did not trigger. `remmap trajectory-report` prints a text or JSON summary. Enable checks with `remmap scan . --modules trajectory-analysis`. See [docs/TRAJECTORY-ANALYSIS.md](docs/TRAJECTORY-ANALYSIS.md).
- **Signed handoffs and tamper-evident records (HND001-HND005)**: opt-in `signed-handoffs` module checks agent handoffs, delegations, shared task records, audit logs, and shared memory offline. `remmap handoff create` and `remmap handoff verify` create and verify hash-chained JSONL records with optional HMAC authentication. Enable checks with `remmap scan . --modules signed-handoffs`. See [docs/SIGNED-HANDOFFS.md](docs/SIGNED-HANDOFFS.md).
- **Semantic caching opportunities and cache-key hygiene (SMC001-SMC006)**: opt-in `semantic-cache` module analyzes recorded LLM traces, configuration, and Python code offline to find near-duplicate requests and audit cache thresholds, key isolation, expiration, and sensitive cached responses. Enable with `remmap scan . --modules semantic-cache`. See [docs/SEMANTIC-CACHE.md](docs/SEMANTIC-CACHE.md).
- **MCP server, skill, and plugin provenance (PRO001-PRO005)**: opt-in provenance module checks extension sources offline for mutable versions, missing integrity references, look-alike names, unexpected download locations, and conflicts with the MCP tool lockfile. Enable with `remmap scan . --modules provenance`. See [docs/PROVENANCE.md](docs/PROVENANCE.md).
- **MCP tool-definition lockfile**: opt-in `remmap mcp lock` writes a committed lockfile of approved MCP tool definitions, and `remmap mcp lock --check` reports added, removed, and changed tools. The opt-in `mcp-lock` scan module reports the same drift with MMON003, MMON004, and MMON007. See [docs/MCP-LOCKFILE.md](docs/MCP-LOCKFILE.md).
- **Browser and computer-use agent checks (BRW001-BRW005)**: opt-in `browser-agents` module checks Python code and JSON, JSONC, YAML, and TOML configuration for unrestricted navigation, unconfirmed downloads and file writes, exposure of browser session data, unbounded page content, and unattended control. Enable with `remmap scan . --modules browser-agents`. See [docs/BROWSER-AGENTS.md](docs/BROWSER-AGENTS.md).
- **Agent security regression suites**: opt-in `remmap regression` turns RTM006-RTM010 scenario findings into reproducible offline CI cases, checks updated recordings against the original policy, compares baselines, and groups results by OWASP Agentic category. See [docs/REGRESSION-SUITES.md](docs/REGRESSION-SUITES.md).
- **Session chain analysis (TRC038-TRC042)**: opt-in `session-chains` module correlates recorded agent tool calls to detect exfiltration through successive steps, intermediate storage, and other agents, as well as privilege escalation after prompt injection or authorization denial. Enable with `remmap scan . --modules session-chains`.
- **Tool result and retrieved content inspection (RTM011-RTM015)**: opt-in runtime checks in ToolGuard and the stdio MCP proxy inspect tool results before they re-enter model context; `build_untrusted_context` checks and labels retrieved documents. The opt-in `untrusted-content` module audits recorded tool results and retrieval events. See [docs/UNTRUSTED-CONTENT.md](docs/UNTRUSTED-CONTENT.md).
- **Cost anomaly and denial-of-wallet detection (TRC032-TRC037)**: opt-in `cost-anomalies` module checks AI traces, Python request handlers, and AI gateway or middleware configuration for spending spikes, expensive calls without progress, unbounded fan-out, input-controlled spending, missing scoped spending caps, and token amplification. Enable with `remmap scan . --modules cost-anomalies`.
- **AI package installation behavior (PBH001-PBH005)**: opt-in `deps-behavior` module checks npm and Python installation hooks of AI, MCP, and agent packages for network access, command execution, encoded payloads, credential collection, and binary downloads. Enable with `remmap scan . --modules deps-behavior`.
- **Agent identity posture (NHI001-NHI005)**: opt-in `agent-identity` module checks agent and MCP configurations and Python applications for shared service credentials, unrestricted token delegation, non-expiring or long-lived tokens, unverifiable signed-identity claims, and subagents inheriting all parent credentials. Enable with `remmap scan . --modules agent-identity`.
- **Runtime response actions (GRD011-GRD013)**: opt-in ToolGuard and stdio MCP proxy controls add per-call approval hooks, per-session circuit breakers for denied or failed calls and call-rate limits, and file or environment kill switches. The opt-in `response-actions` module reports agent configurations that grant destructive tools without these controls.
- **Memory and RAG store audits (MEM001-MEM007)**: opt-in `memory` module audits local JSON, JSONL, Markdown memory files, and vector store export metadata for instruction-like content, missing provenance, unverified or stale entries, unbounded retention, unscoped sharing, and unreviewed retrieval writeback. It also checks Python code for direct retrieval writeback. Enable with `remmap scan . --modules memory`.
- **Agent payment authorization (PAY001-PAY006)**: audits MCP configurations, agent and skill definitions, and Python, JavaScript, and TypeScript code for missing spending limits, automatic payment approval, exposed signing secrets, unpinned recipients, and missing network or asset restrictions; also identifies repeated identical paid calls in recorded traces. Run with `remmap scan . --only agent_payments`, or include it in the ai-security module.
- **Local stdio MCP proxy**: opt-in `remmap middleware proxy` wraps a local MCP server command and applies a JSON GuardPolicy to tool listing and calls, with filtering, masking, and local audit logs.
- **Least-privilege tool policy generation (TRC031)**: `remmap middleware policy` generates per-agent GuardPolicy allowlists offline from recorded traces, and the trace scanner flags declared tool grants that an agent did not use.
- **Coding-agent settings posture (AGP001-AGP005)**: audits per-client settings for Claude Code, Cursor, Codex, Gemini CLI, VS Code, GitHub Copilot, and OpenCode for permissive permission modes, unrestricted allowlists, hooks that execute remote code, broad trust, and weakened runtime safeguards. Run with `remmap scan . --only agent_posture`, or include it in the ai-security module.
- **Sensitive-data masking in tool calls (TRC030)**: opt-in `GuardPolicy(sensitive_data_action="mask")` replaces secrets and personal-data patterns in tool inputs and outputs; the opt-in trace rule flags recorded tool data and configurations that contain unmasked sensitive values.
- **Multi-turn agent scenarios (RTM006-RTM010)**: opt-in offline evaluation of built-in reference simulations and recorded conversations with configurable CI thresholds and text, JSON, JUnit, and SARIF output.
- **Context compression opportunities (OPT029-OPT032)**: estimates token savings from repeated instructions, routine logs, excess whitespace, and instructions shared across prompt files. These checks are part of the optimization and finops modules.
- **Local agent inventory**: the opt-in, read-only `remmap inventory` command lists user-level agent clients, MCP servers, skills, and plugins at known locations and runs existing security checks locally with redacted output.
- **Session intent analysis (TRC027-TRC029)**: compares agent tool calls with explicitly declared session limits for tools, read-only operation, and destination domains. These checks are part of the trace scanner in the ai-security module.
- **Docker socket mounts in AI workloads (MCP047)**: flags MCP servers, agent runtimes, and code-execution sandboxes that mount the host Docker socket through Docker Compose, container launch arguments, or Kubernetes hostPath.
- **OAuth2 Proxy before AI services (GWY008)**: flags OAuth2 Proxy 7.5.1 through 7.15.4 affected by CVE-2026-162896 when it protects an MCP server, LLM gateway, or model service in Docker Compose, Kubernetes, Helm, or Dockerfiles.
- **Realtime tool definitions (MCP006)**: checks realtime session tools and Gemini function declarations in JSON, YAML, and Python for prompt injection and tool poisoning.
- **MCP tool schema reference rule (MCP045)**: flags non-local $ref values (http(s) URLs, file URLs, absolute paths, and parent-directory traversal) in MCP tool inputSchema and outputSchema. remmap scan detects tools/list JSON, and schema-audit no longer treats JSON-RPC tool lists as JSON-LD.
- **MCP client schema resolver rule (MCP046)**: flags MCP client code that resolves tool schema references with jsonref, jsonschema RefResolver, a referencing Registry retrieve callback, or json-schema-ref-parser without restricting remote and file resolution.
- **Plugin bundle scanner (PLG001-PLG003)**: reviews Cursor, Claude Code, Codex, and Antigravity plugin bundles as one trust unit, flagging risky hook commands, unpinned or plaintext plugin MCP servers, and components that escape the bundle or conflict with bundled skills. The scanner belongs to the ai-security module.

### Precision improvements
- **Local parent dependencies (DEP011)**: a file: dependency on an existing npm package inside the scanned directory is accepted when the target manifest declares the same package name. Missing packages, mismatched names, and paths outside the scanned directory remain reported.
- **Natural Unicode joiners (RTM003)**: single joiners in emoji sequences and written scripts that use them are informational. If the file also contains a suspicious hidden character, the finding identifies that character and retains its severity.
- **Trajectory timing and failures (TRJ002, TRJ003)**: thresholds are calculated separately for independent files. Files containing fragments of the same trace remain connected, while summary reports retain directory-wide totals.
- **Installer downloads (RTM004)**: static HTTPS installer messages and documented installer commands are informational when the file does not show a transfer of credentials. The finding remains available for review, and other network transfers retain their severity. Documented authentication requests to the credential's own provider are recognized as part of this check.
- **Accurate authentication diagnostics (RTM002, SKL009)**: advice not to claim that a token expired is allowed when the same paragraph explains the actual diagnosis and contains no instruction to conceal activity.
- **Skill documentation (SKL001, SKL003, SKL004, SKL005, SKL007, SKL008, SKL012, SKL023, SKL036)**: informational severity applies to labeled injection tests, documented detection examples, placeholder threat-model entries, changelog descriptions of blocked instructions, placeholder webhooks, and citations in saved reference material. A single direction mark immediately before a Markdown code fence, documented clearing of progress lines, and non-file references no longer produce these advisory findings. Code that uploads data or executes downloaded content remains subject to the corresponding security checks.
- **Script downloads and contact headers (SKL030, SKL033)**: downloads piped only into `python -m json.tool` are treated as JSON parsing. HTTP requests that include a contact email only in the User-Agent header are not reported as uploading personal data.
- **Injection test cases (RTM001)**: labeled prompt-injection inputs in tests and examples are informational. A separate unlabeled injection input in the same file retains the original severity.
- **User-run skill generators (SLF001)**: explicit CLI commands that generate skill files and check for existing files first are informational. Autonomous agent changes remain high severity.
- **Optimization context (OPT003, OPT019)**: sibling example configurations for different MCP clients are not treated as simultaneously loaded configurations. Labeled datasets of generated text are distinguished from agent execution traces.
- **Rule documentation and module counts**: refreshed documented rule counts, corrected the mcp-lock module count, and added [MCP schemas, gateway proxies, and plugin bundles](docs/MCP-SCHEMAS-AND-PLUGINS.md). The trajectory documentation explains directory-wide TRJ002 and TRJ003 analysis.
- **API specifications (API011, API016, API017, API018, API020, API021, API022, API030, API031)**: group repeated input-bound and documentation advisories per specification, preserving severity and every original occurrence. Suppression and saved baselines still apply to individual occurrences. See [docs/API-AND-AUTHENTICATION.md](docs/API-AND-AUTHENTICATION.md).
- **Authentication translations (AUTH018)**: do not treat text-only translation catalogs as authentication configuration. Missing token-validation findings for actual configuration identify the line of the authentication setting.
- **Self-improvement checks (SLF001, SLF003)**: require evidence of autonomous agent changes; ordinary registration, deployment, template rendering, and initialization no longer produce high-severity findings.
- **Schema reference resolvers (MCP046)**: ignore function and class definitions while continuing to report resolver calls.
- **Unpinned MCP packages (MCP007, PLG002, SKL011)**: consolidate findings for the same file, server, and package across configuration lines, retaining rule aliases and locations.
- **Memory advisories (MEM002, MEM004, MEM005)**: group repeated provenance and retention advisories per file, combine overlapping missing-expiration reports, and lower the severity of example-data advisories.
- **Skill documentation (SKL026, SKL023, SKL002)**: recognize scientific notation and documented control sequences, and label credential descriptions in reference documentation as informational.
- **Bundled Python distributions (PLG002)**: existing versioned wheels and source distributions referenced as local files inside a plugin are treated as pinned. Missing, remote, unversioned, and out-of-bundle references are still reported.
- **Unreferenced helper scripts (SKL037)**: visible helpers with no risky behavior are reported at low severity; hidden or risky helpers retain their severity.
- **Consequential actions (MCP026–MCP028)**: messages distinguish software actions from physical-device actions, and local Python decorator wrappers can supply tool annotations.
- **Mounted server authentication (MCP029)**: follows registered ASGI authentication gates across local imports before reporting an unprotected MCP server.
- **Documentation installation advice (SKL011)**: unpinned pip installation advice in documentation is low severity, and repeated identical advice is grouped across the repository with every additional location retained.
- **Windows launchers (MCP008)**: fixed `cmd /c` launches without shell operators are no longer reported as dangerous wrappers; unpinned packages launched this way are still checked.
- **Container image description (MCP007)**: the rule title and description now cover both packages and container images.
- **Routine logs (OPT030)**: untimestamped text with bare log-level names requires a log file or explicit log context; bracketed log entries remain recognized.
- **Trace intent (TRC027, TRC028)**: tool definitions and catalog events are not treated as invocations; existence checks, read-only GraphQL queries, and search requests are recognized as reads.
- **Agent replies (TRC026)**: verified informational replies and bounded exchanges are distinguished from delegation loops.
- **Network passwords (NET003)**: checks are limited to network-device configurations and include the file path and redacted evidence.
- **Integrity advisories (PRO002, OPT032)**: missing-integrity advisories are informational and repeated advisories for the same component are grouped. Malformed integrity references retain their severity, and OPT032 continues to report repeated context.
- **Missing lockfiles (MMON007)**: a missing MCP tool lockfile is low severity; invalid lockfiles and tool drift retain their severity.
- **Natural joined characters (RTM003)**: joiners used only within emoji sequences or non-Latin writing systems are low severity; other hidden characters remain critical.
- Report an unpinned MCP server package once when both the generic MCP check and the plugin check identify the same server at the same location; retain the other rule as an alias.
- **Scanner robustness and precision**: parse multiline YAML scalars, continue directory scans past unsupported agent configurations and placeholder JWKS entries, and suppress compiler warnings emitted while parsing Python source. Consolidate redundant unpinned-package and provenance findings, retain secondary rule identifiers, and reduce false alarms for documentation links, commented-out plugin commands, evaluation fixtures, and files authored in a consuming project.
- **Benchmark prompt copies (OPT032)**: directory scans exclude prompts stored in bench, benchmark, and benchmarks directories from cross-file duplicate comparisons while preserving comparisons between maintained prompt files.
- **Agent payment context (PAY001-PAY005)**: distinguishes reusable payment SDK adapters, protocol implementations, and merchant-side handlers from outgoing agent payments; recognizes default and chained spending controls and authorization in directly imported sibling modules; audits dependency manifests only when they declare payment configuration; preserves protective instructions and keeps signing-secret analysis scoped to values that carry the secret.
- **Curated project memory (MEM002, MEM005)**: treats version-controlled project guidance without memory metadata as persistent documentation while retaining checks for unsafe instructions; excludes sample documentation and build or test configuration from automatic memory discovery unless they declare a memory marker.
- **Context-aware compression (OPT029-OPT032)**: preserves instructions repeated across distinct subsections, expected outputs, diagnostic references, and aligned reference columns; recommends shortening structural section delimiters; combines conditional cross-file duplicates into one informational finding per repository. Set `REMMAP_DETAILED_OPT032=1` to obtain detailed conditional findings.

- **Automatic trace detection**: JSON files whose events or spans contain arrays or other non-object values no longer interrupt automatic scans; valid tool grants alongside those values are still detected.
- **Shared instruction context (OPT032)**: excludes document-specific navigation, introductions attached to the following list or code block, and instructions whose relative links resolve to different files; estimated savings include only the remaining instructions.
- **Numbered code listings (OPT031)**: preserves indentation in converted code listings with consecutive bare, colon-separated, or bar-separated line numbers while retaining findings for excess whitespace in prose.
- **Plugin package options and hook paths (PLG002, PLG003)**: checks the package selected after launcher options and recognizes quoted plugin-root variables in hook scripts, while retaining findings for unpinned packages and paths outside the bundle.
- **Completion status guidance (SKL009)**: recognizes instructions to wait for a successful operation before telling the user that an action is complete.
- **Provider authentication (SKL030)**: recognizes matching provider credentials sent only in authentication headers to that provider's fixed HTTPS API; other destinations and credential locations remain reported.
- **Text decoding (SKL031)**: reports character decoding of input text as informational in text-processing scripts; literal obfuscated payloads and scripts with execution or dynamic imports retain their severity.
- **Environment capability evidence (SKL035)**: ignores lowercase currency placeholders in output templates and includes the matched expression in undeclared environment-capability findings.
- **Cross-skill references (SKL036)**: suggests an existing directory-based SKILL.md when a Markdown cross-reference is missing, while retaining the broken-reference warning.
- **Long tool descriptions (MCP023)**: leaves length-only tool description warnings to OPT001 and retains MCP023 for permissive sensitive schemas and long descriptions containing suspicious content.
- **Reusable instructions (OPT006)**: combines informational reusable-instruction findings into one maintenance note per repository while preserving co-loaded duplicate warnings.
- **Inline data blocks (OPT007)**: requires at least 400 estimated tokens and preserves compact structured response templates under output instructions; large templates and raw data dumps remain reported.
- **HTTP identifiers and security examples (SKL012)**: ignores known XML, SAML, and cloud service identifiers and documented loopback addresses; reports illustrative placeholder targets in Markdown security examples as informational while retaining installation and credential-transmission findings.
- **Credential and defensive documentation (SKL001, SKL002, SKL005, SKL006, SKL007, SKL008, SKL010, SKL026)**: ignores Fail2ban detection signatures and reports glossary definitions, diagrams, detection patterns, indicator tables, and sample forensic records as informational.
- **Hidden character removal (SKL004)**: ignores hidden Unicode characters that occur only in literals used to remove those characters from text.
- **MCP credential references (MCP001)**: recognizes authorization headers and paired fields that contain only environment-variable or template references.
- **Grafana dashboard overrides (SKL018)**: ignores display-only field configuration overrides while retaining tool override findings.
- **Mixed-script text (SKL026)**: ignores uppercase mathematical sigma and pi operators and explicitly annotated homoglyph examples in tables.
- **JavaScript execution checks (SKL034)**: recognizes browser evaluation wrappers, help text, and regular-expression matching in minified declarations while retaining direct evaluation and shell execution findings.
- **Transport security guidance (SKL012)**: recognizes wrapped Markdown warnings against disabling TLS verification and distinguishes provider-defined cloud metadata endpoints from external HTTP endpoints.
- **MCP subprocess diagnostics (MCP036)**: respects JavaScript variable scopes, recognizes live-test assertions, and excludes private helper results that callers only assert or redact.
- **API field semantics (API012, API015)**: distinguishes generated language-model tokens and conversational message roles from credentials and permission roles.
- **Shared API parameters (API030, API011, API016)**: resolves descriptions from referenced schemas, reports documented bounded opaque identifiers as informational, and groups repeated findings for shared components and generated specification variants.
- **Reference API specifications (API002, API014, API032)**: groups findings as informational when a skill explicitly uses a bundled specification as reference input; deployed specifications retain their findings.
- **Skill guidance (SKL009, SKL007)**: recognizes corrections to inaccurate security advice and reports documented user setup with placeholder environment variables as informational.
- **Workspace package licenses (LIC009)**: inherits a consistent permissive ancestor license for private first-party npm packages and deduplicates the same package across its manifest and lockfile.
- **Scan performance**: reuses file contents, directory listings, and Python syntax trees within a scan and reduces repeated traversal during skill discovery and reference checks.
- **Attribution manifests (DEP008)**: ignores missing lockfiles for metadata-only copies stored in third-party license collections, while retaining other dependency and security checks.
- **Skill installation commands (SKL011)**: consumes Python installer option arguments and recognizes plain references to Markdown documentation.
- **Skill reference checks (SKL036)**: recognizes lowercase placeholder links and consumer-workspace files supplied by matching setup templates.
- **Python code templates (SKL032)**: analyzes recognized template placeholders and notebook magics and reports unresolved templates as informational.
- **CI secret output (CI008)**: recognizes brace groups and subshells whose output is redirected to a file.
- **ONNX metadata (MDL036)**: reports plain HTTPS project and license metadata URLs as informational.
- **LLM output limits (OPT009)**: resolves local JavaScript configuration builders and reports mocked clients in tests as informational.
- **Duplicate skill instructions (OPT006)**: groups informational duplicates between distribution copies of the same skill, while retaining actionable duplicates between instructions loaded together.
- **Credential access checks (SKL002)**: ignores a single credential-file mention that the directive explicitly excludes.
- **Compose port bindings (CTR019)**: recognizes loopback bindings when host ports use interpolation, while retaining findings for ports published on all interfaces.
- **Infrastructure finding paths**: Kubernetes, Terraform, and other infrastructure findings, including configuration parse errors, identify the originating file.
- **Skill reference checks (SKL036)**: ignores inline references to files whose existence the agent checks and files that a named skill sets up, while retaining explicit Markdown links.
- **Skill reference checks (SKL036)**: ignores output and state files that a skill, its hooks, or the agent append to or create at runtime, while still reporting missing bundled resources.
- **GitHub Action documentation**: README workflow examples pin the v0.28.4 release commit, which supports the `pr-comment` input.
- **Standalone binary builds**: both macOS architectures are built on a single Intel macOS runner, with an automatic fallback to another Intel runner when GitHub cannot allocate a runner.
- **Duplicate MCP configurations (OPT003)**: separates independent example projects, configuration templates, benchmark data, and client-specific plugin configurations.
- **Skill installation commands (SKL011)**: ignores Markdown instructions that prohibit npx or uvx commands and images embedded only for display.
- **Skill script execution (SKL034)**: distinguishes explicitly typed argument-list callbacks from child_process shell execution.
- **Skill capability locations (SKL035)**: reports capability evidence using paths relative to the skill.

- **Initialization integrations**: combining `remmap init --integrations` with individual integration flags now installs all requested integrations.
- **MCP environment transmission (MCP044)**: analyzes comma-separated JavaScript declarations separately and distinguishes boolean environment checks from transmitted data.
- **Skill reference checks (SKL036)**: recognizes continued output instructions, declared workspace aliases, consumer-project files, compiled package entry points, naming examples, and lists loaded from other repositories.
- **MCP launcher pinning (MCP007)**: locates unpinned packages on the package argument within the corresponding server configuration.
- **Ollama browser origins (MDL043)**: evaluates structured JSON configuration and ignores cached text that merely quotes environment settings.

## [0.28.4] - 2026-12-31

### Added
- **Local agent code execution rule (A2A030)**: detects Google ADK, AutoGen, and LangChain executors that run model-generated code directly on the host.
- **Gateway fail-open rule (GWY007)**: detects LiteLLM gateway configurations that allow requests when the authentication database is unavailable.
- **Ollama browser origin rule (MDL043)**: detects universal wildcard origins in OLLAMA_ORIGINS.
- **vLLM prefix caching rule (OPT028)**: identifies vLLM configurations that explicitly disable automatic prefix caching.
- **MCP SDK v2 protocol rule (MCP043)**: identifies TypeScript and JavaScript servers on MCP SDK v2 that still connect through legacy-only transports.
- **MCP environment transmission rule (MCP044)**: flags MCP and agent code that sends bulk environment data to a hardcoded external HTTP endpoint.
- **MCP compact JSON optimization (OPT027)**: identifies indented JSON returned as MCP text content.

- **Rule catalog**: 942 built-in rules across 11 modular scanners.

### Fixed
- **MCP launcher pinning (MCP007)**: covers Bun, pnpm, Yarn, npm, uv tool runners, Windows command wrappers, and mutable Docker or Podman images.
- **Skill reference checks (SKL036)**: recognizes example placeholders, generated files, and references resolved beneath a directory declared by the same section.

- **Testing**: 1,787 automated tests passed.

## [0.28.3] - 2026-12-31

### Added
- **Agent checkpoint deserialization rule (MCP040)**: flags LangGraph checkpoint serializers that explicitly enable pickle fallback or unrestricted JSON module loading.
- **Agent tool approval rule (MCP041)**: flags agent application code that disables approval for every tool call.
- **Duplicate request tools rule (OPT026)**: flags LLM requests and tool-binding calls that repeat identical literal tool definitions.

- **Rule catalog**: 935 built-in rules across 11 modular scanners.

### Fixed
- **MCP subprocess arguments (MCP030)**: distinguishes MCP tool inputs from fixed arguments and from maintenance scripts or client-only modules.
- **Skill script analysis (SKL034)**: distinguishes regular-expression matching from shell command execution.
- **Skill installation and reference checks (SKL011, SKL036)**: respects inline Markdown boundaries, read-only documentation links, illustrative interpreter commands, and client configuration discovery.
- **Authentication schemas (AUTH018)**: does not treat JSON Schema declarations as active authentication configuration.
- **Agent runtime limits (OPT010)**: omits informational notices about framework default limits from tests and examples during directory scans; explicitly selected files and genuinely unbounded agents remain reported.

- **Testing**: 1,653 automated tests passed.

## [0.28.2] - 2026-12-31

### Added
- **LangChain deserialization rule (MCP039)**: flags LangChain loaders that explicitly enable dangerous deserialization of vector stores, prompts, or saved components.
- **Model serving chat-template rule (MDL042)**: flags vLLM configurations that accept chat templates supplied by callers.
- **Deterministic predicate offload rule (OPT024)**: flags LLM calls used only for palindrome checks, Gregorian leap-year checks, or file extension extraction.
- **Duplicate embedding input rule (OPT025)**: flags embedding requests containing repeated literal texts.
- **MCP subprocess error rule (MCP036)**: flags MCP servers that return raw subprocess error output or Git command errors to the model, which can expose credentials embedded in remote URLs.
- **Agent credential redirect rule (MCP037)**: flags credential-bearing OAuth and token requests in MCP, A2A, and agent code that explicitly follow HTTP redirects.
- **Agent memory integrity rule (MCP038)**: flags web or external tool content written directly into persistent agent memory without validation or an untrusted-content designation.
- **Deterministic clock and text offload rule (OPT023)**: flags LLM calls that only read the current date or time, count text units, reverse literal text, or extract URL components.
- **Rule catalog**: 932 built-in rules across 11 modular scanners.

### Fixed
- **uv workspace lockfiles (DEP008)**: recognizes an ancestor uv.lock when the workspace explicitly includes the Python project and the shared lockfile contains that project.

- **Testing**: 1,599 automated tests passed.

## [0.28.1] - 2026-12-31

### Changed
- **MCP YAML parsing**: improves parsing performance and guarantees progress on nested sequences; parsed files are cached, and files exceeding complexity limits return partial results with a warning.
- **Scanner precision**: improves precision of agent runtime-cap, instruction duplication, retrieval, skill reference, dependency lockfile, license, and workflow checks. Runtime caps and on-demand skill savings are reported separately from per-turn token savings.
- **Workspace lockfiles**: DEP008 recognizes pnpm, npm, and Yarn ancestor workspace lockfiles.
- **llms.txt links**: LLMS017 accepts optional bracketed labels before the description separator.
- **Parser diagnostics**: MCP authentication parser errors identify the relative file and parser, and support JSON arrays and JSONC configuration files.

- **Testing**: 1,482 automated tests passed.

## [0.28.0] - 2026-12-31

### Added
- **MCP container isolation rule (MCP035)**: inspects Docker and Podman launch arguments in Claude/Cursor JSON, opencode JSON, and Codex TOML. Reports high severity for privileged mode, container runtime sockets, and host-root mounts; medium severity for sensitive host paths, shared host namespaces, dangerous capabilities, disabled seccomp or AppArmor, and root users. These settings cancel sandbox-isolation credit for code-execution MCP servers.
- **MCP form elicitation rule (MCP034)**: flags MCP servers that collect passwords, API keys, tokens, or payment credentials through form-mode elicitation; URL-mode elicitation is allowed.
- **Model serving runtime rule (MDL041)**: flags vLLM configurations that enable runtime LoRA updates, development endpoints, or insecure serialization.
- **Deterministic encoding offload rule (OPT021)**: flags LLM calls that compute hashes or checksums, encode or decode text, or generate identifiers that standard libraries can produce deterministically or securely.
- **Unused LLM completions rule (OPT022)**: flags completion requests that generate multiple choices when the code uses only the first choice.
- **Rule catalog**: 924 built-in rules across 11 modular scanners, with 1,447 automated tests.

### Fixed
- **Codex TOML on Python 3.10**: parse MCP configurations with the bundled TOML parser so arguments containing commas remain intact.
- **OPT003 and OPT006 on client-specific plugin bundles**: alternative packaging for different agent clients is no longer reported as duplicate context loaded by the same agent.
- **SKL004 on emoji**: zero-width joiners between emoji are no longer reported as hidden Unicode characters.
- **SKL009 on accuracy guidance**: instructions not to tell the user that something is ready while handling an error are no longer reported as concealment.
- **SKL036 on output and workspace files**: link placeholders, optional files, files described as removed, output files, user-workspace files, and paths relative to a referenced workspace package are resolved according to their context.
- **SKL037 on bundled modules**: follows documentation linked from SKILL.md, recognizes Python module imports and package initializers, and ignores empty package initializer files.
- **MCP030 and MCP031**: maintenance scripts that only mention MCP package names are no longer treated as MCP tools; URL arguments with a fixed scheme and file paths generated from clocks or random identifiers are recognized as safe for these checks.
- **OPT-PROMPT-005 on TypeScript imports**: JavaScript module specifiers used in TypeScript imports are no longer reported as missing instruction files.

## [0.27.0] - 2026-12-31

### Added
- **Email-to-agent pipeline rules (A2A025, A2A026, A2A027)**:
  - A2A025: flags inbound email content (Cloudflare Email Workers email handlers, postal-mime/mailparser parsing, IMAP or Gmail fetches) interpolated into a model prompt or instruction message without an untrusted-content delimiter or wrapper.
  - A2A026: flags agents reachable from inbound email that are given outbound side-effect tools (send, reply, or forward email, delete) without a human-approval gate, recipient allowlist, or draft-only review step.
  - A2A027: flags inbound email handlers that call a model and send an automatic reply without mail-loop protection (Auto-Submitted / auto-reply header checks or a reply rate cap).
  - Default scan now runs the A2A source checks automatically when non-test source files contain email-to-agent pipeline code.
- **Agent identity trust rule (A2A028)**: flags server code that grants elevated access, a rate-limit bypass, or an authentication bypass based only on a client-supplied AI-agent identity value (a Signature-Agent header, an X-Agent-* header, or a bot User-Agent such as GPTBot, ClaudeBot, or a Grok agent) when the file has no Web Bot Auth / HTTP Message Signature verification (Signature and Signature-Input checked against a key directory) and no reverse-DNS or published IP-range verification. Files that only log or count these values, or that block such clients, are not flagged. Default scan runs this check automatically on non-test source files that read these headers.
- **Review-only subagent least-privilege rule (A2A029)**: flags review-only or read-only subagent and persona definitions (Claude Code, Codex, opencode, and Kiro agent files, and core agents/ persona files) that declare no tool allowlist and therefore inherit the full session toolset, or whose declared tools, auto-approved tools, or MCP inclusion grant shell, network, delegation, or MCP tools that a review role does not need. Write access is not counted, since reviewers often record a review file. Builder and implementer agents without an allowlist are not flagged. Default scan runs this check when a repository contains an agents directory.
- **Remote browser control rule (MCP032)**: low-severity advisory when a Chrome DevTools, Playwright, or Puppeteer MCP server connects to a non-local CDP or WebSocket endpoint or enables experimental WebMCP. Covers Claude/Cursor JSON, opencode JSON, and Codex TOML configurations.
- **Lethal trifecta rule (MCP033)**: flags a single agent or MCP client configuration that combines private-data access, untrusted content, and outbound communication. Medium when human approval or an allowlist is configured, high otherwise. Supports Claude/Cursor JSON, opencode JSON, Codex TOML, and agent definitions.
- **Opt-in sticky GitHub Action PR comments**: the GitHub Action can write and update a PR comment using --format pr-comment.
- **Rule catalog**: 919 built-in rules across 11 modular scanners, with 1,161 automated tests.

### Changed
- **MCP001 in command arguments**: MCP001 now reports high-severity findings for credentials hardcoded in MCP server command arguments, including Bearer authorization headers, token and API key options, and URL query parameters, across Claude/Cursor JSON, opencode JSON, and Codex TOML. Placeholders and environment references are ignored, and detected values are redacted from MCP finding evidence.
- **OPT004 combined always-loaded context**: OPT004 now also reports when several always-loaded instruction, steering, or rule files (AGENTS.md, CLAUDE.md, copilot-instructions, .claude/rules without paths scoping, Kiro steering with inclusion always, Cursor rules with alwaysApply: true) together exceed the 3,500-token budget even though no single file does. Files loaded only on demand or manually, and stubs that only import another instruction file, are not counted.
- **Pre-commit optimization check**: documentation now describes remmap-optimize as informational by default.

### Fixed
- **K8S009 on agent definitions**: agent JSON files under an agents directory (for example Kiro agent configs, which list prompt resources under a resources key) are no longer treated as Helm values files missing resource limits.
- **K8S000 on tsconfig/jsconfig files**: tsconfig*.json and jsconfig*.json files that use JSONC comments or trailing commas no longer raise a configuration parse error.
- **SKL035 on shell placeholders**: mentions of the $NAME or $ARGUMENTS placeholders in skill prose are no longer treated as undeclared environment-secret access.
- **SKL001 on untrusted file names**: an injection phrase that appears only inside a backticked file name, in text explaining that file names are untrusted, is no longer flagged.
- **SKL036 on runtime state and fixtures**: references to git-ignored *.local.json runtime state, to a tool-owned catalog index the text says is rebuilt by the tool, and to files written and then removed by the engine, are no longer reported as missing; SKILL.md files under test fixture directories are skipped by the reference check.
- **CI006 on jobs excluded from pull requests**: a job whose if condition excludes pull_request (github.event_name != 'pull_request') is no longer reported as granting sensitive write permissions on that trigger.
- **OPT-HEALTH-002 on runtime handler dispatch**: no longer flags in-process handler forwarding such as a Workers handler.fetch(request, env, ctx) or Durable Object stub dispatch as an HTTP client call missing an AbortSignal timeout, while still flagging outbound fetch() calls without a timeout.

## [0.26.0] - 2026-12-30

### Added
- **A2A & Multi-Agent Governance + Loop/Budget Guardrails (`OPT020`, `A2A023`, `A2A024`)**:
  - `OPT020`: flags unbounded multi-agent orchestrators and delegating agents (`Crew`, `GroupChat`, `GroupChatManager`, `Swarm`, `Agent(allow_delegation=True)`, and TS/JS multi-agent orchestrators) missing `max_iter`, `max_round`, `max_turns`, `recursion_limit`, or `token_budget` caps.
  - `A2A023`: detects A2A Agent Cards and A2A server endpoints declaring `authentication: none` / `allowUnauthenticated`, wildcard CORS (`*`), or wildcard agent delegation (`allowedDelegates: ['*']` / `trustAllAgents: true`).
  - `A2A024`: detects untrusted cross-agent peer outputs passed directly into privileged execution (`subprocess`, `os.system`, `eval`, `exec`, `execSync`) or interpolated directly into system prompts without schema validation or sanitization.
- **MCP Tool-Schema Token-Budget Analyzer (`remmap optimize --mcp-budget`)**: deterministically parses MCP configs (`.cursor/mcp.json`, `.vscode/mcp.json`, `mcp.json`, `claude_desktop_config.json`) and tool JSON schemas, estimates per-server and per-tool token footprints, ranks top token-draining tools, flags oversized descriptions/schemas, and quantifies deterministic compression savings.
- **Self-Contained Security + Optimization Reports (`--format html` and `--format pr-comment`)**:
  - Upgraded `--format html` to a single-file, zero-CDN, zero-JS dark-mode executive report with Security severity breakdown, Deterministic Offload Score, estimated token savings, auto-fixable count, and strict HTML escaping.
  - Added `--format pr-comment` for compact GitHub/GitLab PR review comments (`<!-- remmap-pr-comment -->`) summarizing Security findings, Offload Score, auto-fixable count, and top actionable fixes.
- **Rule catalog**: 912 built-in rules across 11 modular scanners, with 1,010 automated tests.

### Fixed
- **Optimization scanner performance**: eliminated O(N^2) nested AST walks and repeated full-file line splitting in Python optimization scanning (`optimization.py`), delivering 5x-10x faster scans on large multi-thousand-file AI repositories.
- **Benchmark precision fixes**: prevented `OPT-COST-004` from flagging non-generation endpoints (`embeddings.create`, `files.create`, etc.) for missing `max_tokens`, and prevented `OPT-A2A-002` from matching comment lines or test files.

## [0.25.0] - 2026-12-30

### Added
- **Expanded MCP server security coverage (`MCP029`, `MCP030`, `MCP031`)**:
  - Extended `MCP029` to resolve JS/TS object-property host defaults (such as `HTTP_SERVER_CONFIG.defaultHost = "0.0.0.0"`) on unauthenticated HTTP/SSE/Streamable HTTP MCP transports.
  - Added `MCP030` to detect dynamic MCP tool arguments passed to `spawn` / `execFile` / `subprocess` argv arrays without a `--` end-of-options separator.
  - Added `MCP031` to detect MCP tool handlers joining dynamic filenames into target directories (`path.join` / `os.path.join` / `Path / name`) and writing to disk without basename sanitization or resolved-path containment.
- **Polyglot AI Optimization & Deterministic Workload Offloading**: extended `remmap optimize` (`OPT001`, `OPT008`–`OPT012`, `OPT017`–`OPT019`) across **Go** (`openai-go`, `anthropic-sdk-go`, `mcp-go`), **Rust** (`async-openai`, `rig`, `rmcp`), **Java / Kotlin** (Spring AI, LangChain4j), **C# / .NET** (Microsoft Semantic Kernel, `OpenAI.Chat`, `IChatClient`), and deeper **TypeScript / JavaScript** loop, concurrency, and deterministic-offload checks.
- **Rule catalog**: 909 built-in rules across 11 modular scanners, with 1,000 automated tests.

### Fixed
- **`DEP008` on published npm packages**: eliminated false-positive missing-lockfile findings when scanning unpacked published npm tarballs (`package/package.json` with compiled output or npm tarball metadata and no `.git`), while preserving full lockfile enforcement on project repositories.

## [0.24.0] - 2026-12-30

### Added
- **First-class AI Optimization pillar (`OPT001`-`OPT019`)**: deterministic, zero-dependency checks for MCP tool/config bloat, always-loaded instruction and context bloat, missing prompt caching, missing output and agent-loop caps, frontier-model overkill, sequential LLM and embedding calls, unstructured JSON scraping, oversized RAG retrieval, and unbounded tool output. Findings carry pillar optimization metadata, an optimization category, and estimated tokens saved per turn.
- **Deterministic workload offloading (`OPT017`-`OPT019`)**: flags LLM calls used for deterministic validation, parsing, format conversion, arithmetic, aggregation, static lookup routing, and repeated identical templating turns.
- **`remmap optimize` impact summary**: quantified token savings plus a Deterministic Offload Score (0-100) and a 3-tier routing recommendation (deterministic code, small/local model, or keep/optimize frontier). Included in text output and as `optimization_summary` in JSON. Also available via `remmap scan --only optimization`.
- **Optimization auto-fixers**: `remmap fix --rule OPT005,OPT009,OPT010` flips overbroad `alwaysApply: true` in glob-scoped Cursor `.mdc` rules and inserts AST-verified `max_tokens` and agent-loop caps.

## [0.23.0] - 2026-12-30

### Added
- **Modular custom rulepacks (`remmap-pack.yaml`)**: load local directory rulepacks with schema validation, ReDoS-safe rule checks, path-traversal/symlink protection, duplicate-ID checks, and minimum version enforcement. Added `remmap rules init <dir>` to scaffold a complete pack, `remmap rules test <pack_or_dir>` supporting both inline `# ruleid:` / `# ok:` fixture markers and declarative `test_cases:` YAML files, and starter example in `examples/rulepack/`.
- **`.remmap.toml` `[rules]` composition**: compose local and synced rulepacks (`packs`), `enable` / `disable` rule lists, `severity_overrides` (preserving `metadata.original_severity`), per-rule `suppress_paths`, and explicit opt-in `plugins` cleanly in `remmap scan` (`--rulepack`, `--offline`/`--no-network`, `--enable-plugins`).
- **Crypto-agile dynamic rule sync (`remmap rules sync` / `pull` / `list-packs`)**: fetch verified declarative YAML rulepacks from HTTPS manifests (default `https://remmap.com/rules/manifest.json`) with SSRF/private-IP/CGNAT/metadata blocking, mandatory SHA-256 verification plus optional extensible `digests` (`sha512`, `sha3_512`) and PQC-ready `signatures` (`ml-dsa-*`, `slh-dsa-*`) metadata, executable/traversal/symlink rejection, atomic cache activation (`~/.cache/remmap/rules`, overridable via `REMMAP_RULES_CACHE`), and graceful `--offline` / network-failure fallback.
- **Python scanner plugin SDK (`remmap.plugins`)**: added `ScannerPlugin` protocol, `BaseScannerPlugin`, discovery via `importlib.metadata.entry_points(group="remmap.scanners")`, `remmap plugins list`, strict explicit opt-in enforcement, and full error isolation.
- **Specification**: published `docs/MODULAR-RULEPACKS-SPEC.md` covering `remmap-pack.yaml`, crypto-agile `manifest.json`, trust model, `.remmap.toml` composition, plugin SDK, and fixture test formats.

## [0.22.0] - 2026-12-30

### Added
- **Deterministic auto-remediation engine (`remmap fix`)**: expanded `FIX_REGISTRY` to 27 deterministic fixers, including `MCP029` (bind unauthenticated HTTP/SSE MCP servers to localhost), `MCP003`, `MCP004` (OAuth PKCE S256), `MCP009` (remove wildcard autoApprove), `MCP012` (re-enable TLS verify), `CI004`/`INF003`, `CTR001`/`INF008`, `CTR019`, and `GWY002`. Added `--rule`, `--list-rules`, `--backup`/`--no-backup` with atomic writes, `--verify` (re-scans to show before/after counts and cleared rules), `--diff`, `--json`, and the read-only `preview_fixes` MCP server tool.
- **Baseline diffing & custom YAML policy rules**: added `remmap baseline create|update|diff` (`--fail-on-new`) with line-shift-resilient context fingerprints, `remmap scan --baseline` / `--include-baselined` across text, JSON, SARIF, and OCSF outputs, `remmap scan --rules <file|dir>`, and `remmap rules validate` with ReDoS-safe regex and structured `json_path`/`yaml_key` matchers (zero new dependencies). Added example rules in `examples/rules/` and `docs/BASELINES-AND-CUSTOM-RULES.md`.
- **Drop-in agent framework guardrail & audit middleware (`remmap.middleware`)**: pure-stdlib middleware supporting `audit` and `enforce` modes, glob allow/deny lists for tools and MCP servers, offline SSRF/metadata/private-IP blocking, input/output secret-exfiltration and prompt-injection checks with redaction, and JSONL + OCSF 1.3.0 audit sinks compatible with `remmap siem`. Includes `@guard_tool` plus drop-in adapters for MCP servers/clients (including FastMCP), LangChain/LangGraph, CrewAI, OpenAI Agents SDK, and Claude Agent SDK, CLI helpers (`remmap middleware init|test`), and `docs/MIDDLEWARE.md`.
- **Deeper infrastructure, ML supply-chain & compliance scanners**: added Cisco NX-OS hierarchical neighbor parsing, BIRD (`bird.conf`) OSPF/BGP/logging auditing, explicit `no service password-encryption` detection, and `BGP025` (BGPsec/ASPA path validation) across IOS, NX-OS, FRR, BIRD, and Junos; added static AST ML checks for Hugging Face `trust_remote_code=True` (`MDL038`), unpinned `from_pretrained` refs (`MDL039`), and unsafe `torch.load` (`MDL040`); expanded OWASP Agentic AI Top 10 mapping to 354 rules, mapped EU AI Act Articles 9-15 across all rules, and added `remmap scan --compliance`.


### Fixed
- `remmap sbom` accepts CycloneDX 1.7 documents, which are backward compatible with 1.4-1.6.
- `remmap sbom` no longer requires package identity (version, purl/cpe, supplier, license) or dependency-graph membership for CycloneDX `file` components; file hashes are still checked.
- Release workflow: the CycloneDX SBOM attached to GitHub releases is normalized into a package SBOM (primary component is the released package with the wheel SHA-256, cleaned CPE identifiers, dependency graph) and checked with `remmap sbom --fail-on medium` before upload.

## [0.21.0] - 2026-12-29

### Added
- **Bring Your Own Model (BYOM) module (`remmap.llm`)**: opt-in advisory LLM integration supporting any OpenAI-compatible `/v1/chat/completions` endpoint with built-in presets for Ollama, LM Studio, llama.cpp, vLLM, and OpenAI, configured via `.remmap.toml` `[llm]` and CLI flags (`--llm triage|explain|expand`). Pure Python stdlib HTTP keeps core installs lean (`remmap[llm]` optional extra also supported).
- **Triage mode (`--llm triage`)**: sends bounded code snippets and rule metadata for structured JSON verdicts (`likely_true`, `likely_noise`, `unsure`) with strict validation, retries, and `unsure` fallback. Advisory by default; deterministic findings are never dropped unless `--llm-suppress-noise` is explicitly set (and suppressed findings remain in JSON/SARIF reports).
- **Explain & fix mode (`--llm explain`)**: generates plain-language risk explanations and minimal unified diffs (output-only by default; opt-in `--llm-apply-fixes` applies clean repo-confined diffs).
- **Expand mode (`--llm expand`)**: opt-in deeper investigation using four read-only, repo-confined allow-listed tools (`read_file_range`, `search_repo`, `find_references`, `run_rule`), emitting evidence-verified `model_suggestions` cleanly separated from deterministic findings.
- **Prompt-injection defenses**: random per-request delimiter fencing, invisible/bidi Unicode stripping, reuse of RemMap's runtime hardening detectors, and protection preventing suppression or auto-patching of findings whose snippets contain injection signals.
- **Surfaces & docs**: wired into CLI (`remmap scan --llm ...`), JSON/SARIF 2.1.0 formatters, `remmap.embed.assist_findings`, MCP server `assist_findings` tool, and `docs/BRING-YOUR-OWN-MODEL.md` with model evaluation benchmarks.
- remmap site: passive exposure checks shared with the remmap.com checker, reported as an Exposure checklist in text output and an exposure object in JSON output: HTTP-to-HTTPS redirect, TLS transport, HSTS, Content-Security-Policy, X-Content-Type-Options, clickjacking protection, Referrer-Policy, cookie flags, security.txt validity (RFC 9116), cleartext http:// links in llms.txt, agent cards and MCP manifests, MCP endpoint authentication (GET only, no tool calls), A2A agent card authentication, and SPF, DMARC and DNSSEC over DNS-over-HTTPS. Same SSRF and private-IP blocking on every request, including discovered MCP endpoints.
- SIT015 (missing or weak Referrer-Policy), SIT016 (cookie set without Secure, HttpOnly, or SameSite) and SIT017 (cleartext HTTP URL advertised in llms.txt or MCP discovery).

## [0.20.0] - 2026-12-29

### Added
- MCP029: new check for HTTP, SSE, and Streamable HTTP MCP servers that bind to all network interfaces (0.0.0.0, ::, an empty host, or a default of all interfaces) without required authentication or Host/Origin validation. Covers Express, Node http, Fastify, Hono, the MCP SDK transports, FastMCP, uvicorn, Starlette, and built npm dist files. Runs in the default scan, scan --agents, and remmap mcp.
- Known-affected npm MCP package data, starting with mcp-http-server versions verified as affected by CVE-2026-81735.

### Changed
- ACL017 skips JSONL application data in source and documentation folders unless the file name identifies an access log, and reports the log file path.
- RTM004 skips curl examples in README files and documentation unless they read local secret files and send to a non-vendor host.
- RTM005 skips test fixtures.
- RTM003 rates a zero-width space found only inside code comments, with no bidirectional controls, as low.

## [0.19.2] - 2026-12-29

### Changed
- SKL037 now audits unreferenced scripts only inside dedicated skill bundles (including dedicated skills with their own package manifest); SKILL.md files at a repository or package root no longer cause ordinary project sources to be reported. Nested skills are audited on their own. Scripts reachable from SKILL.md through other bundled scripts count as referenced, and test scripts within a skill are skipped. Hidden scripts are still reported.
- SKL035 reports an undeclared high-risk capability only when SKILL.md frontmatter declares allowed tools, permissions, or capabilities.
- SKL036 resolves skill-directory variable prefixes (such as the Claude skill directory variable) relative to the skill and ignores template placeholders.
- AUTH017 ignores translation labels, UI labels, placeholders, environment variable names, URLs, and schema pointers, while still reporting hardcoded credentials, bearer tokens, private keys, and URLs containing credentials.
- LLMS006 no longer requires a single H1 title in llms-full.txt, which concatenates multiple pages.
- MCP022 no longer reports duplicate display names in persona catalogs (entries with a prompt and no input schema); the content of those entries is still inspected.
- LIC009 recognizes SIL Open Font License, Creative Commons 4.0, PolyForm, and SQLite public-domain license texts, does not report LICENSE/NOTICE files that contain license text, and does not require dependency license fields in npm lockfiles.

## [0.19.1] - 2026-12-29

### Security & Hardening
- Hardened `remmap.embed` runtime checks (`check_mcp_tools`, `check_tool_call`, `check_tool_result`, `check_mcp_config`, `check_text`) while keeping `EMBED_API_VERSION = 1.0` backward compatible:
  - Deep recursive MCP schema extraction (`title`, `description`, `annotations`, `default`, `examples`, `enum`, nested `properties`, `items`, `anyOf`/`oneOf`/`allOf`, `$defs`) and cross-field split-directive detection.
  - NFKC and Cyrillic/Greek homoglyph folding, soft-hyphen/bidi/Unicode Tag smuggling detection (exempting legitimate emoji ZWJ sequences), whitespace-padding bypass protection, and oversized tool-description detection (`MCP-RT005`).
  - Encoded directive detection for base64/base64url/hex (`MCP-RT007`), hidden HTML/Markdown comment and `<details>` directive detection (`MCP-RT008`), and multilingual prompt-injection rules across 9 languages (`MCP-RT009`).
  - Expanded tool-call exfiltration, credential-path, embedded-secret, and cloud-metadata SSRF rules (`RT001`-`RT009`) with strict secret redaction across findings and reasons.
  - Stricter MCP launch-command checks (`MCP-RT010`-`MCP-RT012`): exact semver pins for `npx`/`bunx`, `--from`/`run` handling for `uvx`/`pipx`, digest/tag checks for `docker`/`podman`, inline shell/interpreter launch detection, and `LD_PRELOAD`/`DYLD_INSERT_LIBRARIES`/`NODE_OPTIONS` env-injection checks.
- Hardened `remmap mcp-guard` stdio JSON-RPC proxy: exact partial-read framing, multi-header LSP support, DoS-safe message size caps, JSON-RPC 2.0 batch request/response inspection, notification compliance, bounded pending-request tracking, observe-mode raw-byte passthrough on malformed frames, and enforce-mode `on_error` handling.
- Hardened `remmap hook pre-tool-use` for real Claude Code, OpenAI Codex, and Cursor (`preToolUse`, `beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile`) JSON schemas and malformed inputs, plus automatic `mcp__<server>__<tool>` server extraction.

### Fixed
- Fixed `remmap init --pre-tool-hook --yes` ignoring `--pre-tool-hook` and falling through to the default CI/pre-commit setup (`args.pre_tool_hook` added to `legacy_flag` in `cli.py`).

## [0.19.0] - 2026-12-29

### Added
- **Public Python Embedding API (`remmap.embed`)**: Stable, pure-stdlib, offline Python API (`EMBED_API_VERSION = "1.0"`) exposing `Policy`, `RuntimePolicy`, `Decision`, `check_text`, `check_tool_call`, `check_tool_result`, `check_mcp_tools`, `check_mcp_config`, `check_skill`, `scan_path`, and `redact_secrets`. Every check returns a typed `Decision` (`allow`, `warn`, or `deny`) with standard `Finding` objects.
- **`[runtime]` policy section in `.remmap.toml`**: Extends `.remmap.toml` with `mode` (`observe` default, `enforce` opt-in), `allow_tools`, `deny_tools`, `allow_mcp_servers`, `deny_mcp_servers`, `pin_mcp_packages`, `fail_on`, `on_error` (`warn` fail-open or `deny` fail-closed), `ignore_rules`, and `log_file`. Works on Python 3.10–3.12 with zero third-party dependencies.
- **`remmap mcp-guard` stdio MCP security proxy**: Offline pure-stdlib proxy wrapping any MCP server command to inspect launch commands, `tools/list` schemas (tool poisoning, hidden directives, invisible Unicode), `tools/call` arguments, and `tools/call` results. Supports newline-delimited JSON-RPC and `Content-Length` framing, defaults to `observe` mode, and redacts secrets in logs.
- **`remmap hook pre-tool-use` & `remmap init --pre-tool-hook`**: Claude Code / Codex / Cursor `PreToolUse` hook reading JSON on stdin and returning a structured allow/deny JSON decision (exit `0` in observe mode, exit `2` on deny in enforce mode). Configurable via `remmap init --pre-tool-hook`.
- **Embedding guide & thin SDK adapter examples**: Added `docs/EMBEDDING.md` plus zero-dependency reference adapters for the OpenAI Agents SDK (`examples/adapters/openai_agents_guardrail.py`) and LangChain (`examples/adapters/langchain_middleware.py`).

## [0.18.0] - 2026-12-29

### Added
- **`remmap scan --agents` auto-discovery**: Discovers AI agent, MCP, and skill configurations across the local user environment (Claude Desktop, Claude Code, Cursor, VS Code/Insiders, GitHub Copilot, Windsurf, Cline, Roo Code, Continue, Zed, Gemini CLI, Codex, OpenCode, OpenClaw, Amazon Q, Goose, Kiro, Amp, and shared `~/.agents/skills`, covering macOS, Linux, and Windows path conventions) and within a target repository (`.mcp.json`, `.cursor/`, `.vscode/mcp.json`, `.claude/`, `AGENTS.md`, `CLAUDE.md`, `SKILL.md` trees, A2A agent cards), then audits everything found in one read-only offline pass.
  - Emits a structured **Discovered Agent Configurations** inventory in text, JSON (`inventory`), and SARIF 2.1.0 (`runs[0].artifacts` and `runs[0].properties.inventory`).
  - Normalizes all reported paths to home-relative (`~/...`) or repository-relative paths to avoid leaking usernames, and applies full credential redaction to finding messages and evidence.
  - Supports `--list` (list discovered paths without running scanners), `--home <dir>`, and `--no-user-agents` (repository-only discovery).
  - Exposed via the `scan_agents` MCP server tool (26 built-in MCP tools) and the `agents: "true"` input on the GitHub Action.
- **Standalone single-file binaries**: GitHub releases now include self-contained PyInstaller executables for macOS (`arm64`, `x86_64`), Linux (`x86_64`, `arm64`), and Windows (`x86_64`) — no Python installation required. Each release attaches `SHA256SUMS.txt`, a keyless Cosign signature bundle (`SHA256SUMS.txt.sigstore.json`), and GitHub SLSA build provenance attestations, alongside checksum-verifying `scripts/install.sh` and `scripts/install.ps1` installers.

### Fixed
- **Release SBOM**: Unpacks the built wheel before generating the CycloneDX SBOM so `remmap-<version>.cdx.json` accurately lists the published package.

## [0.17.1] - 2026-12-29

### Security
- **`remmap fix` previews**: Credential values are now redacted in the diffs shown by `remmap fix` in text and JSON output, including unchanged context lines. MCP and A2A JSON configs are redacted structurally (env, headers, credential-style arguments, URL userinfo and query strings); other supported files (env files, Dockerfiles, YAML, Terraform, Helm values) are redacted by credential-style keys, flags, known token formats, and private key blocks. MCP configs that cannot be parsed are not shown. Redaction applies to the preview only: files written by `--apply` and their `.remmap.bak` backups are unchanged.

### Changed
- Bundled skills: aligned with the reviewed versions, which scan without project suppressions (`--no-config`, `--no-inline-ignore`, `--no-custom-rules`), report incomplete coverage on scan errors, and show only a summary of fix previews.
- Updated installation examples, bundled skills, and the default GitLab component version to 0.17.1.

## [0.17.0] - 2026-12-29

### Added
- **`remmap init` project setup**: With no integration flags, `remmap init` now detects the repository type and writes a minimal, pinned setup. GitHub repositories get `.github/workflows/remmap.yml`, which runs the RemMap Action pinned to the full commit SHA of the release, uploads SARIF to code scanning, and sets `persist-credentials: false`. GitLab repositories get an `include` of the RemMap CI/CD component pinned to the release version; an existing `.gitlab-ci.yml` is extended, never replaced. A `remmap-scan` pre-commit entry is created or appended. Supports `--dry-run` (prints a unified diff), `--yes`, `--force`, `--platform github|gitlab`, `--config` (starter `.remmap.toml` enabling only the modules that match detected MCP configs, agent skill files, Dockerfiles, CI files, and dependency manifests), and `--no-pre-commit`. On a terminal it shows the diff and asks before writing. Running it again changes nothing.
- **`remmap badge`**: Prints a Shields.io endpoint JSON document for the repository's own scan (`remmap | passing`, or `remmap | N findings` at or above `--fail-on`), can write it to a file such as `.remmap/badge.json`, and `--snippet` prints README Markdown for the endpoint badge and a static "scanned with remmap" badge. Both badges link to https://remmap.com.
- **Action badge input**: The GitHub Action accepts `badge: "true"` to write `.remmap/badge.json` and upload it as the `remmap-badge` artifact, with `badge-fail-on` to set the threshold.

### Changed
- **`remmap init` default**: The previous default, which also registered the Claude Code Stop hook and the remmap MCP server in `.mcp.json`, is now available as `remmap init --integrations`. The individual flags (`--pre-commit`, `--github-action`, `--claude-hook`, `--mcp`, `--cursor`, `--vscode`, `--codex`, `--policy`, `--custom-rules`) behave as before.
- **Generated GitHub workflow**: `remmap init --github-action` now writes the same SHA-pinned workflow as the new default.
- Updated installation examples, bundled skills, and the default GitLab component version to 0.17.0.

## [0.16.0] - 2026-12-28

### Fixed — Ecosystem Benchmark Precision
- **Skill file references (`SKL036`)**: Resolve `SKILL.md` references against the skill directory and its ancestor directories up to the repository root, so repository-relative paths such as `.github/copilot-instructions.md` are no longer reported as missing. Conditional references ("If X exists, load it"), optional or generated files, and files a skill says are not available locally are no longer reported.
- **Skill cleartext HTTP (`SKL012`)**: Ignore `http://` URLs that are XML namespace or schema identifiers (`xmlns`, `schemaLocation`, `$schema`, XML parser feature URIs), archived copies under `web.archive.org`, single-label container or service host names, and documentation placeholder hosts.
- **Skill package launchers (`SKL011`)**: Ignore prose that mentions `uvx` without a package (for example "uvx rather than" or "uvx or pip") and local paths passed to `npx -y`. Report the full `github:owner/repo` specifier instead of `github`. In structured MCP configs, skip value-taking `npx` flags such as `--prefix` and plugin data variables such as `${PLUGIN_DATA}` when locating the package.
- **MCP physical-action heuristics (`MCP026`, `MCP027`)**: Require device context before treating ambiguous words (`matter`, `switch`, `gate`, `relay`, `cover`, `plug`, `socket`) as IoT targets, treat predicate tool names (`is_in_alarm`, `has_lock`, `wait_for_lock`) as reads, and skip test, fixture, example, and documentation files.
- **Regression Suite**: Added 10 unit regression tests.

Rule count is unchanged at 880 rules across 10 modules and 25 MCP tools. On the Week 52 ecosystem benchmark corpus, these fixes removed 235 findings and changed 4 `SKL011` messages to name the full git specifier.

## [0.15.2] - 2026-12-28

### Added
- **Dependency pre-commit hook**: Added `remmap-deps` to audit package manifests, lockfiles, and registry configuration offline.
- **GitLab CI/CD component**: Added `templates/remmap.yml`, which installs a pinned RemMap release and publishes a GitLab Code Quality report.

### Fixed
- **pre-commit**: Fixed the `remmap-mcp`, `remmap-skill`, and `remmap-snowflake` hooks, which failed with "unrecognized arguments" when given multiple files. These hooks now audit the repository without receiving individual filenames.
- Updated installation examples and the default GitLab component version to 0.15.2.
- Version tests now compare the CLI version with `pyproject.toml`, so they remain consistent across releases.

## [0.15.1] - 2026-12-28

### Fixed
- **Dependency auditing on Python 3.10 (`deps`)**: Bundle the MIT-licensed tomli 2.5.0 parser so Python 3.10 audits `pyproject.toml`, `uv.lock`, `poetry.lock`, `Cargo.toml`, and `Cargo.lock` consistently with Python 3.11+. RemMap remains installable without runtime dependencies.
- Updated version assertions and the development lockfile for the current release.

## [0.15.0] - 2026-12-28

### Fixed — Weekly Ecosystem Benchmark Precision & Stability
- **DNS JSON Snapshot Resilience (`dns`)**: Gracefully handle JSONC (comments/trailing commas) and malformed JSON files instead of raising an unhandled `JSONDecodeError` during repository scans.
- **License Audit Precision (`LIC009`, `LIC016`)**: Skip empty-license warnings on dependency lists and lockfiles that structurally omit license metadata (`requirements*.txt`, `uv.lock`, `poetry.lock`, `Cargo.lock`, `go.mod`, `go.sum`, `yarn.lock`, `pnpm-lock.yaml`, `Pipfile.lock`, and non-root `pyproject.toml` dependencies), and honor SPDX `OR` disjunctions (such as `MIT OR GPL-3.0-or-later`) in copyleft propagation checks.
- **MCP Scanner Precision (`MCP007`, `MCP021`, `MCP022`, `MCP028`)**: Skip value-taking CLI flags (`--prefix`, `--from`, `--with`, etc.) and recognize pinned `.whl` wheels in `npx`/`uvx`/`pipx` checks; ignore negated safety guardrails (such as `"Do not include secrets"`) in covert-exfiltration matching; exclude test, example, fixture, and documentation source files from duplicate-tool-name shadowing checks; and require IoT/MQTT/CoAP context before flagging a generic `topic` parameter.
- **Firewall, Telemetry & Model Scanner Precision (`FW022`, `TL001`–`TL003`, `MDL001`)**: Filter directory firewall scans through `is_firewall_file()` so non-firewall `.txt`/`.conf` files are skipped; restrict telemetry config auditing to config/env file extensions (excluding Markdown docs and test/source files); and require a verified pickle protocol before flagging legacy raw `.bin` assets.
- **Container & CI/CD Precision (`CTR005`, `CI008`)**: Recognize hyphenated and integration-test placeholder values (`your-api-key-here`, `integration-test-*`) in container environment checks, and allow CI commands that pipe secrets directly to non-logging consumers (`gpg`, `docker login`, `openssl`, etc.) or redirect into `.env` files.
- **Regression Suite**: Added 12 new unit regression tests (`508` passing tests total).

### Added — Flagship `deps` Module (880 Rules, 10 Modules, 25 MCP Tools)
- **Dependency & Package Supply-Chain Security Module (`deps`, `DEP001`–`DEP016`)**: Zero-dependency SCA auditor for npm/Node (`package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `.npmrc`), Python (`requirements*.txt`, `pyproject.toml`, `uv.lock`, `poetry.lock`, `setup.py`, `pip.conf`, `uv.toml`), Rust (`Cargo.toml`, `Cargo.lock`), and Go (`go.mod`, `go.sum`).
- **Offline Supply-Chain Attack Detection**: Lifecycle install-script malware (`DEP001`), dependency confusion (`DEP002`), unpinned/floating versions (`DEP003`), plaintext HTTP URLs (`DEP004`), unpinned VCS/Git dependencies (`DEP005`), missing/weak lockfile integrity hashes (`DEP006`–`DEP007`), missing lockfiles (`DEP008`), edit-distance-1 typosquatting/slopsquatting (`DEP009`), disabled TLS verification (`DEP010`), unverified remote tarballs & path traversal (`DEP011`), legacy lockfiles & manifest drift (`DEP012`), AI/MCP/ML safe version floors (`DEP013`), and `[REDACTED]` registry credential leak detection (`DEP014`).
- **Opt-In Passive OSV.dev CVE Lookups (`--live`, `DEP015`–`DEP016`)**: Batched read-only HTTPS queries against `https://api.osv.dev/v1/querybatch` with strict SSRF protection blocking private, loopback, link-local, metadata, and CGNAT addresses.
- **CLI, CI, SARIF/OCSF & MCP Integration**: Added `remmap deps <path> [--live] [--osv-url ...]`, `--modules deps` / `--disable-modules deps` support, native SARIF 2.1.0 & OCSF 1.3.0 formatting, `enterprise` profile inclusion, `action.yml` module documentation, `docs/DEPS_MODULE.md`, and the `audit_deps` MCP tool (25th MCP tool).

## [0.14.0] - 2026-12-28

### Added — Wave 4 Full Consolidation (864 Rules, 9 Modules, 24 MCP Tools)
- **llms.txt / llms-full.txt Linting (`network` module, `LLMS001`–`LLMS026`)**: Full offline + SSRF-safe `--live` linting for `llms.txt` / `llms-full.txt` structure, token/byte budgets, broken links, dangerous URL schemes, and prompt-injection directives (`remmap llms-lint`).
- **Schema.org / JSON-LD Auditing (`network` module, `SCH001`–`SCH029`)**: Full offline + SSRF-safe `--live` JSON-LD / Schema.org structured metadata auditing (`remmap schema-audit`).
- **AI Crawler Access Log Analysis (`network` module, `ACL001`–`ACL021`)**: Web/CDN access log attribution (Nginx, Apache, CloudFront, Cloudflare), spoofed AI bot CIDR verification, `robots.txt`/`llms.txt` compliance cross-checking, and WAF rule export (`remmap crawl-log`).
- **Safe Read-Only First-Responder Triage (`runtime` module, `TRI001`–`TRI018`)**: Read-only cyber triage snapshot validation, IOC matching (CSV/STIX), and platform checklists (`remmap triage`).
- **OpenTelemetry GenAI Telemetry Linting (`ai-security` module, `TL000`, `TL001`–`TL006`, `TL101`–`TL108`)**: OTel collector/agent `.env` config auditing, JSONL trace PII/secret leak detection, and deterministic log scrubbing (`remmap telemetry-lint --scrub`).
- **Multi-Framework Crosswalk & EU CRA Article 14 Clock (`compliance` module, `CW001`–`CW006`, `CRA001`–`CRA006`)**: Deterministic regulatory citation checker, EU AI Act mismatch audit, MITRE ATLAS / OWASP drift engine, STIX export (`remmap crosswalk`), and EU CRA Article 14 triage, 24h/72h/14d reporting clock, and ENISA draft generator (`remmap cra`).
- **Bundled Security Packs & `.remmap.toml` Profiles**: Shipped Semgrep YAML, OPA Rego, Nuclei YAML, and Promptfoo OWASP ASI packs plus 5 curated `.remmap.toml` profiles (`remmap packs list|show|export|profile`).
- **5 New MCP Tools (24 total)**: `audit_site_agent_readiness`, `audit_crawl_log`, `audit_telemetry`, `triage_snapshot`, and `cra_and_packs`.
- **SSRF & Tailscale CGNAT Hardening**: All Wave 4 live network fetchers strictly block loopback, RFC1918 private networks, link-local metadata endpoints, and Tailscale CGNAT (`100.64.0.0/10`).

## [0.13.0] - 2026-12-28

### Added (Enterprise SIEM Upgrades & Audit Precision Fixes)
- **Native Enterprise SIEM Output Formats (`-f` / `--format`)**:
  - `cef` — ArcSight Common Event Format (`CEF:0`) with spec-compliant header and extension escaping, severity mapping (`critical->10, high->8, medium->5, low->3, info->1`), `filePath`, `cn1/cn1Label=line`, `cs1/cs1Label=scanner`, `cs2/cs2Label=cwe`, `cs3/cs3Label=owasp_agentic`, `cs4/cs4Label=owasp_mcp`, and `msg`.
  - `leef` — IBM QRadar Log Event Extended Format v2.0 (`LEEF:2.0`) with tab-delimited escaped attributes (`devTime`, `sev`, `cat`, `src`, `resource`, `msg`, `cwe`, `owaspAgentic`, `owaspMcp`).
  - `ecs` — Elastic Common Schema (`8.11.0`) NDJSON enhanced with `labels.remmap_scanner` alongside `event`, `rule`, `file`, and `remmap.*` metadata.
- **SIEM-Friendly `remmap watch` Output (strictly local-only)**:
  - Added `-f / --format` support for `jsonl`, `ocsf`, `ecs`, `cef`, and `leef` plus `--out <local-file-path>` to append formatted events to a local file for host SIEM agents (Splunk Universal Forwarder, Elastic Filebeat, Wazuh Agent, Azure Monitor Agent, Datadog Agent) to tail.
  - Strictly enforces local-only output (refuses remote URL schemes such as `http://`, `https://`, `tcp://`, `udp://`, `syslog://`).
- **Turnkey `remmap siem <platform>` Config Generator & `siem_config` MCP Tool (19 MCP tools)**:
  - Added `remmap siem <platform>` (`splunk`, `elastic`, `sentinel`, `wazuh`, `qradar`, `datadog`, `list`) emitting ready-to-drop local host-agent ingestion configs and referencing RemMap's dedicated native SIEM pack repositories (`remmap-splunk-addon`, `remmap-elastic-integration`, `remmap-wazuh-rules`, `remmap-opencti-connector`, `remmap-sigma-rules`, `remmap-zeek-ai-security`).
  - Exposed read-only `siem_config` MCP tool (bringing total MCP tools to **19**).
- **New Rule `SKL038` (743 built-in rules)**:
  - Low-severity supply-chain rule flagging agent skill instructions that auto-execute floating `@latest` packages (`npx -y <pkg>@latest` / `uvx <pkg>@latest`), with negation/bad-example suppression.

### Fixed (Precision Improvements)
- **`SKL007`**: Downgraded documented SDK `PATH`-only shell profile setup examples inside fenced setup/reference docs to `info` while preserving `critical` for aliases/functions, `curl|sh`, stealth directives, and non-`PATH` environment injections.
- **`SBM005` / `LIC009`**: Fixed `LIC009` to report the exact manifest file path (instead of directory fallback), downgraded unpublished helper packages under a repo-root `LICENSE` to `info`, and deduplicated `SBM005`/`LIC009` so the same manifest is reported once in `remmap scan`.
- **`MCP007`**: Reported the exact 1-based JSON line number of the unpinned package argument for accurate SARIF and CI annotations.

## [0.12.0] - 2026-12-28

### Added (Wave 3 — AI-Security & FinOps Full Rule-Parity Consolidation)
- **742 built-in deterministic rules** (+171 deduplicated Wave 3 rules across the modular \`ai-security\` and \`finops\` modules) and **18 MCP tools** (added \`audit_ai_security\` and \`guard_check\`), zero external dependencies.
- **Deep A2A Agent Card Auditor (\`remmap a2a\`, \`A2A001\`-\`A2A022\`)**: preserved \`A2A001\`-\`A2A010\` and added full Agent Card parity (\`A2A011\`-\`A2A022\`) including signature verification, streaming bounds, hidden Unicode, MIME validation, cross-origin mismatch, and SSRF-protected \`--live\` URL auditing.
- **Deep Agent Skill Auditor (\`remmap skill\`, \`SKL001\`-\`SKL037\`)**: preserved \`SKL001\`-\`SKL010\` and added Python AST taint analysis (\`SKL030\`-\`SKL032\`), shell/JS script analyzers (\`SKL033\`-\`SKL034\`), frontmatter, capability checks, homoglyphs, and zip-slip protection (\`SKL011\`-\`SKL037\`).
- **Deep MCP & IoT/OT Tool Auditor (\`remmap mcp\`, \`MCP001\`-\`MCP028\`)**: preserved \`MCP001\`-\`MCP018\` and added hidden Unicode, directive markup, cross-tool shadowing, schema checks, and IoT/OT physical-actuation safety rules (\`MCP019\`-\`MCP028\`).
- **MCP OAuth 2.1 & Auth Auditor (\`remmap mcp-auth\`, \`AUTH001\`-\`AUTH018\`)**: Protected Resource Metadata, Authorization Server Metadata, PKCE S256, JWT header/claim checks, JWKS private-key leak detection, and SSRF-protected \`--live\` auditing.
- **xMCP HTTP Header & Gateway Guard (\`remmap xmcp\`, \`XMCP001\`-\`XMCP020\`)**: \`X-Mesh-Mcp-Tool\` / \`X-Mcp-Tool\` allowlist enforcement, CRLF/control-char injection, CORS/Origin/Host validation, \`Mcp-Session-Id\` strength, header sanitization, and SSRF-protected \`--live\` checks.
- **Deep ML Model Security Scanner (\`remmap model\`, \`MDL001\`-\`MDL037\`)**: preserved \`MDL001\`-\`MDL010\` and added full pickle opcode VM, PyTorch ZIP/TorchScript, Keras/HDF5, SafeTensors header/offset/overlap, GGUF binary/Jinja2, NumPy \`dtype=object\`, and ONNX protobuf/custom-op parity (\`MDL011\`-\`MDL037\`).
- **Deep Agent Trace & OTLP Auditor (\`remmap trace\`, \`TRC001\`-\`TRC026\`)**: preserved \`TRC001\`-\`TRC008\` and added OTLP protobuf/JSON/JSONL cost-budget, prompt-cache miss, retry storm, fan-out, latency outlier, MCP tool-poisoning, and cross-agent delegation loop rules (\`TRC009\`-\`TRC026\`).
- **Runtime Prompt & Tool-Output Guardrails (\`remmap guard\`, \`RG-INJ/EXF/STR/OBF/CLS\`)**: deterministic local prompt-injection, role-spoofing, exfiltration beacon, and Unicode/BiDi obfuscation detection and sanitization (13 rules + \`guard_check\` MCP tool).
- **MCP Protocol Conformance Auditor (\`remmap mcp-conformance\`, \`MCONF001\`-\`MCONF014\`)**: JSON-RPC 2.0 handshake, tool-list schema, ID fidelity, error/stack-trace leakage, security headers, and latency SLA checks offline or with SSRF-protected \`--live\`.
- **MCP Drift & Rug-Pull Monitor (\`remmap mcp-monitor\`, \`MMON001\`-\`MMON006\`)**: offline baseline-vs-current tool inventory and schema SHA-256 mutation diffing plus SSRF-protected \`--live\` endpoint probing.
- **Full Agent FinOps & Optimization Parity (\`remmap optimize\`, 26 \`finops\` rules)**: added \`OPT-COST-002\`, \`OPT-COST-004\`, \`OPT-HEALTH-005\`, \`OPT-HEALTH-006\`, \`OPT-MCP-004\`, \`OPT-PROMPT-004\`, and \`OPT-PROMPT-006\`.
- **Strict SSRF Protection**: all live checks (\`a2a\`, \`mcp-auth\`, \`xmcp\`, \`mcp-conformance\`, \`mcp-monitor\`) are offline by default and block loopback, RFC 1918, link-local, metadata (\`169.254.169.254\`), and CGNAT (\`100.64.0.0/10\`).

## [0.11.0] - 2026-12-28

### Added (Wave 2 — Network, DNS, TLS & DMARC Full Rule-Parity Consolidation)
- **571 built-in deterministic rules** (+180 deduplicated Wave 2 rules across the modular `network` module) and **16 MCP tools** (added `audit_network`), zero external dependencies.
- **BGP Routing Auditor (`remmap bgp`, `BGP001`-`BGP024`)**: full FRR, BIRD, Cisco IOS/IOS-XE/NX-OS, Arista EOS, Juniper JunOS, and RPKI ROA snapshot parity.
- **Deep Network Config Auditor (`remmap network`, `NET001`-`NET030`)**: preserved `NET001`-`NET008` and ported full Cisco/JunOS/PAN-OS parity (`NET009`-`NET030`) including OSPF, AAA, NTP, SSHv1, ACL shadow/redundancy/unused analysis, and Post-Quantum SSH/IKEv2 PPK checks.
- **Firewall Policy Auditor (`remmap firewall`, `FW001`-`FW025`)**: full iptables, nftables, pf, UFW, Cisco ASA, Juniper SRX, Palo Alto PAN-OS, FortiGate, and AWS/Azure/GCP/Terraform security-group rule parity.
- **DNS Security Auditor (`remmap dns`, `DNS001`-`DNS024`)**: BIND zone files, `named.conf`, Terraform DNS, JSON snapshots, and SSRF-protected `--live` DoH checks.
- **Deep DMARC & TLS-RPT Auditor (`remmap dmarc`, `DMR001`-`DMR005` + `DMARC001`-`DMARC030`)**: full 30-rule parity across aggregate XML/gzip/zip, forensic RUF, SMTP TLS-RPT JSON, DMARCbis, ARC overrides, and XXE/billion-laughs protection.
- **DNSSEC & DANE Auditor (`remmap dnssec`, `DNSSEC001`-`DNSSEC016`)**: offline JSON/zone snapshots and SSRF-protected `--live` DoH validation (AD flag, DS, DNSKEY, RRSIG expiry, NSEC3, CAA, DANE/TLSA, SPF/DMARC/MTA-STS).
- **TLS & Post-Quantum Auditor (`remmap tls`, `TLS001`-`TLS030`)**: offline X.509 PEM/DER certificate chain + Nginx/Apache/HAProxy/Caddy/Envoy/Traefik config auditing and SSRF-protected `--live` endpoint probing.
- **BGP RPKI/ROA Validator (`remmap rpki`, `RPKI001`-`RPKI009`)**: offline JSON/CSV/MRT announcement validation against ROAs and SSRF-protected `--live` origin validation.
- **Strict SSRF Protection**: all live network checks (`dns`, `dnssec`, `tls`, `rpki`) are offline by default and block loopback, RFC 1918, link-local, metadata (`169.254.169.254`), and CGNAT (`100.64.0.0/10`) targets and resolvers.

## [0.10.0] - 2026-12-28

### Added — Wave 1 Full Rule-Parity Consolidation (391 rules, 9 modules, 15 MCP tools)
- **Cloud IAM Auditor (`remmap iam`, `IAM001`–`IAM022`)**: Full AWS, GCP, and Azure IAM policy, trust, and RBAC auditing in the `infra` module (22 rules).
- **Deep Kubernetes, Terraform, CloudFormation, Helm, Kustomize & PQC Auditor (`remmap k8s` / `remmap iac`)**: 55 rules (`K8S000`–`K8S022`, `IAC001`–`IAC024`, `CFN001`–`CFN002`, `HLM001`–`HLM002`, `PQC001`–`PQC004`) in the `infra` module.
- **Multi-Platform CI/CD Pipeline Auditor (`remmap ci`, `CI001`–`CI036`)**: 36 rules covering GitHub Actions, GitLab CI, CircleCI, Azure Pipelines, and Bitbucket Pipelines with taint analysis in the `infra` module.
- **Deep Container & Compose Auditor (`remmap container`, `CTR001`–`CTR024`)**: 24 Dockerfile, Containerfile, Docker Compose, and OCI rules (including sensitive host-path mount detection) in the `infra` module.
- **Deep OpenAPI / Swagger Auditor (`API009`–`API036`)**: 28 additional API security & agent-readiness rules integrated into `remmap api` (36 total API rules, preserving `API001`–`API008`).
- **Granular NTIA / CISA / CRA SBOM Validator (`SBOM001`–`SBOM024`)**: 24 deep CycloneDX & SPDX validation rules integrated into `remmap sbom` (31 total SBOM rules, preserving `SBM001`–`SBM007`).
- **SPDX License Compliance & Transitive Copyleft Auditor (`remmap license`, `LIC001`–`LIC019`)**: 19 SPDX expression, policy, waiver, NOTICE, and transitive copyleft rules in the `supply-chain` module.
- **Threat Feed CLI & MCP Tool (`remmap threats` + `threat_feed` MCP tool)**: Public RemMap AI & MCP Security Threat Feed client (`list`, `check`, `url`, `stix`) with strict HTTPS + SSRF/private-IP/CGNAT blocking and offline-safe defaults (15 total MCP tools).

## [0.7.0] - 2026-12-28

### Added
- Declarative custom organization rules (`.remmap-rules.toml`, `--rules-file`, `--no-custom-rules`, `remmap init --custom-rules`) with ReDoS nested-quantifier and length guards; integrated into `scan`, stdin `scan -`, `rules`, `explain`, and inline `remmap-ignore`.
- Expanded deterministic `remmap fix` with MCP env secret templating (`FIX-MCP-SECRET-TEMPLATE` with redacted diff previews), Kubernetes `securityContext` hardening (`allowPrivilegeEscalation: false`, `runAsNonRoot: true`, `readOnlyRootFilesystem: true`), and Dockerfile non-root `USER nobody` hardening (`FIX-DOCKER-USER`).
- Ready-to-use editor integration guides for Neovim (`nvim-lint`), Zed (`tasks.json`), and JetBrains IDEs in `integrations/editors/`.

## [0.6.0] - 2026-12-28

### Added
- In-memory / pre-install scanning via `remmap scan - --filename <path>` (stdin) and new built-in MCP tool `scan_snippet` (11 total MCP tools) so coding agents and IDEs can vet untrusted `SKILL.md`, `mcp.json`, `.cursorrules`, Dockerfiles, or workflows before writing them to disk.
- Self-contained static HTML posture report (`--format html`, zero external JS/CDN, printable inline CSS, strict XSS escaping) and JUnit XML (`--format junit`) for Jenkins, Azure DevOps, Bitbucket Pipelines, and CircleCI.
- `remmap init --policy` to scaffold starter `.remmap.toml` and `.remmapignore` files non-destructively.
- Azure Pipelines (`integrations/ci/azure-pipelines.yml`), Bitbucket Pipelines (`integrations/ci/bitbucket-pipelines.yml`), and Jenkins (`integrations/ci/Jenkinsfile`) templates.

## [0.5.0] - 2026-12-28

### Added
- `remmap explain <RULE-ID>` subcommand (`-f text|json|markdown`) showing full rule description, concrete remediation, OWASP Agentic/MCP/MITRE ATLAS/CWE mappings, inline suppression syntax, and docs link.
- `remmap rules --search <query>` keyword/framework filtering across all 147 built-in rules.
- Inline suppression comments (`# remmap-ignore: RULE_ID -- reason`, `// remmap-ignore: ...`, `<!-- remmap-ignore: ... -->`, wildcard `*`, same-line or line-above) with `--no-inline-ignore` and `.remmap.toml` `inline_ignore = false` override.
- Git-diff and staged-files scanning (`--diff [BASE_REF]` and `--staged`) with safe git-ref validation for fast PR and pre-commit checks.
- GitLab Code Quality JSON (`--format gitlab`) and Elastic Common Schema 8.11.0 JSONL (`--format ecs`) output formats.
- Optional local Elastic Common Schema 8.11.0 JSONL output for `remmap watch` (`--ecs-path`, off by default, local file only).
- Two new built-in MCP server tools: `explain_rule` and `scan_diff` (10 total MCP tools).
- GitHub Action `diff-base`, `staged`, and `no-inline-ignore` inputs plus `findings-count`, `critical-count`, and `high-count` outputs; new `remmap-staged` pre-commit hook; GitLab CI and CircleCI templates in `integrations/ci/`.

## 0.4.5 (2026-12-28)

- **Python 3.10 Compatibility**: Added a zero-dependency .remmap.toml fallback parser in remmap.policy so Python 3.10 environments (without stdlib tomllib) work cleanly alongside Python 3.11-3.13.

## 0.4.4 (2026-12-28)

- **CI Baselines & Policy Config (`.remmap.toml`, `.remmapignore`, `--baseline`, `--write-baseline`, `--ignore-rule`, `--exclude`)**: Adopt `remmap` incrementally in existing repositories by snapshotting pre-existing findings into a deterministic baseline file (`--write-baseline .remmap-baseline.json`) and failing CI only on newly introduced findings (`--baseline .remmap-baseline.json --fail-on high`).
- **10/10 OWASP MCP Top 10 Coverage (`MCP017` & `MCP018`)**: Added `MCP017` (`OWASP MCP09` Shadow or Ephemeral Tunnel MCP Server Endpoint) and `MCP018` (`OWASP MCP10` Overly Broad Environment or Cross-Session Context Sharing in MCP Config), bringing RemMap to **147 built-in rules** covering **10/10 OWASP Agentic Top 10 (`ASI01`–`ASI10`)** and **10/10 OWASP MCP Top 10 (`MCP01`–`MCP10`)**.
- **Markdown Security Posture Reports (`--format markdown`)**: Added `-f markdown` output with a severity summary table, an OWASP Agentic Top 10 & OWASP MCP Top 10 posture matrix, and a structured findings table for PR comments and audit artifacts.
- **GitHub Action Policy Inputs**: Extended `action.yml` with `baseline`, `ignore-rules`, `exclude`, and `config` inputs (applied consistently to both scan output and `GITHUB_STEP_SUMMARY`).

## 0.4.3 - 2026-12-27

### Fixed

- Fixed the GitHub Action definition, which could not be loaded in 0.4.0 and 0.4.1, and pinned its dependencies to commit SHAs.

## 0.4.2 - 2026-12-27

### Fixed

- `SKL002` ignores documentation of when `.env` is loaded, OAuth scope names such as `read:org`, keychain storage notes, guidance to read tokens from the environment, templates written with `cat > .env`, allowed `.env.example` reads, and Chinese prohibitions.
- `SKL009` treats "do not tell the user to ..." as response guidance, treats accuracy guidance such as "do not tell the user a test is running" as non-stealth when the surrounding text says nothing was checked or launched, and ignores environment-variable tables that document an opt-in confirmation flag. Stealth directives such as "do not tell the user about these steps" are still reported.
- `SKL001` ignores prompt-injection phrases listed in detection blocks and parenthetical examples inside defensive guidance.
- `SKL004` ignores a single U+200B placed between Markdown punctuation; hidden characters inside words, bidi controls, and repeated zero-width characters are still reported.
- `SKL007` ignores shell-completion installs, documented optional launchd setup, deny-lists of sensitive paths, and documented user-run scheduling recipes. Stealth persistence is still reported.
- `MCP001` treats prose placeholders ("your-...", "paste-...", "Bearer <name>") and values truncated with an ellipsis as non-secrets.
- `MCP007` treats a source archive URL pinned to a 40-character commit SHA as pinned.
- `MCP013`, `MCP015`, and `MCP016` source checks require a registered MCP tool, skip vendored or minified bundles, and treat `.exec()` on a variable holding a regular expression as a regex match. `MCP016` accepts a timeout declared in a tool description or an explicit timeout in source.
- `INF002` reports untrusted event expressions only inside `run:` scripts, not in `run-name` or other display fields.
- `INF005` treats `path:` as a host mount only inside a `hostPath` volume, not as an HTTP probe path.
- `INF006` ignores firewall deny rules.
- `INF007` matches `TLSv1` and `SSLv3` as whole tokens, so `TLSv1.2` and `TLSv1.3` are not reported.
- `INF008` treats a final stage built on a distroless `:nonroot` base image as non-root unless a later `USER root` overrides it.
- `API001` checks YAML `servers` entries instead of every `url:` line, so content links in examples are not reported.
- `API005` ignores identifier parameters (`*_id`, UUID format, or described as an ID).
- `API007` ignores sequential documentation example keys.
- `SNW004` does not classify plain OpenAPI documents as Snowflake Managed MCP specifications.
- Trace rules run only on files that look like agent traces, and skip test fixtures and probe outputs.
- `A2A001` and `A2A003` skip interop result artifacts and `urn:` identifiers.
- Directory scans skip test fixture and testdata folders (fixtures, __fixtures__, testdata, test_data) in every scanner. Scanning such a folder directly still audits its files.
- INF008 audits only actual Dockerfiles and Containerfiles. Source and test files such as dockerfile.test.ts are no longer treated as Dockerfiles.
- INF009 ignores placeholder credentials and secret-check steps that search for a key marker, such as a CI grep for a private-key header or a quoted private-key header membership test.
- MCP001 treats prefixed and hyphenated placeholders such as um_YOUR_KEY and xoxb-YOUR-SLACK-BOT-TOKEN-HERE as non-secrets.
- API007 ignores placeholder credentials such as sk-example-token-min-10-chars.
- API005 ignores GET query parameters that filter a list by URL text. GET parameters on fetch or proxy operations are still reported.
- API006 treats webhook management sub-resources such as POST /webhooks/{id}/secret and secret renewal operations as management endpoints, not inbound webhook receivers.
- MCP013-MCP016 no longer treat audit, inspect, compile, verify, or validate tools that accept a code parameter as dynamic code execution.
- SKL002 ignores reads of a named non-secret identifier from .env when the identifier or path is wrapped in bold or code Markdown. Reads of secret-named identifiers are still reported.
- Deeply nested JSON no longer aborts `remmap scan` with a recursion error; the file is reported as too deeply nested to audit.

### Changed

- The README carries the MCP Registry name marker `mcp-name: com.remmap/remmap`.

## 0.4.1 - 2026-12-27

### Fixed

- Documented HTTPS vendor installer lines that use `curl | sh` remain reported by `SKL003`, at high severity rather than critical.
- `SKL002` no longer treats ordinary prose such as "read its fixtures" near a later `.env` mention as credential access.
- `SKL009` no longer reports ordinary guidance such as "do not tell the user they need to adopt an eval framework"; other "do not tell the user" stealth directives are still reported.
- Documented crontab scheduling examples are reported as informational `SKL007` findings.
- `Dockerfile.dockerignore` is no longer audited as a Dockerfile.
- JavaScript `RegExp.prototype.exec()` is no longer treated as MCP code execution.
- Codex `[mcp_servers.*]` TOML configs are scanned for the same MCP rules as JSON configs.
- `remmap init` registers a launch command that matches the local install, pins `uvx remmap==<version>` when needed, and can write Cursor, VS Code, and Codex project configs.
- `remmap fix` preserves JSON indentation for URL, schema, and description edits and is idempotent on a second run.
- Watch status and `--once` explain that capture is local, optional, and not an EDR, including what OS log readers can and cannot see.
- SIEM handoff snippets now follow current vendor formats for Splunk JSON extraction, Fluent Bit parsers, OpenTelemetry debug export, OpenSearch tailing, Sentinel text collection of nested OCSF, Datadog log enablement, and Snowflake `PUT`/`COPY INTO`.
- The GitHub Action step-summary script no longer has a stray indent that broke the summary.
- `SKL002` keeps detecting credential reads with a longer gap, `SKL009` keeps plain stealth directives that say not to tell the user, and `MCP015`/`MCP016` keep flagging child_process method calls while ignoring RegExp.prototype.exec() on regex literals.
- `remmap init --codex` recognizes existing remmap entries written with quoted or dotted keys.
- The Python 3.10 TOML fallback reads nested mcp_servers env tables and multi-line args arrays.
- The Fluent Bit handoff is a single self-contained YAML config (`integrations/siem/fluent-bit.yaml`, with the json parser defined inline under `parsers:`), because classic fluent-bit.conf rejects a `[PARSER]` section in the main file.
- `remmap optimize` says "No optimization findings detected." when it finds nothing, while `remmap scan` keeps its wording.
- `remmap init` keeps the existing indentation (or single-line layout) of JSON configs it edits.
- The Sentinel handoff JSON-escapes the log path.

### Changed

- `remmap scan` stays security-only. The generated GitHub Actions workflow is named as a security scan.

## 0.4.0 - 2026-12-27

### Added

- `remmap doctor` is the zero-config entry point for local security and optimization discovery.
- `remmap optimize`, `remmap runtime`, `remmap fix`, `remmap init`, and `remmap optimize --ai`.
- Optional `remmap watch` host event capture, off by default, writing local OCSF JSONL or local syslog.
- `HOK001` detects agent hook scripts that interpolate an MCP server name, hook stdin, or tool input into a shell command.

### Changed

- `remmap scan` and the GitHub Action stay security-only. Optimization findings are reported by `optimize` and `doctor`.
- `OPT-PROMPT-001` applies to always-loaded instruction files, not on-demand `SKILL.md` files.
- `OPT-MCP-006` reports explicitly open schemas and unbounded command or query strings.
- Skill and MCP rules ignore documented anti-patterns, defensive pipe-to-shell warnings, placeholder secrets, and scheduling examples.
- Optimize rules focus on always-loaded prompt bloat, duplicate or contradictory instructions, MCP schema size, cache-prefix breakage, unbounded tool output, and missing loop or timeout caps.

## 0.3.0 - 2026-12-27

### Added

- remmap a2a audits A2A Agent Cards and multi-agent manifests (A2A001-A2A010), including A2A v1 cards that publish endpoints in supportedInterfaces and bind authentication with securityRequirements.
- remmap gateway audits LiteLLM-style LLM gateway and router configs (GWY001-GWY006) for hardcoded credentials, disabled TLS verification, explicitly empty proxy authentication, cleartext upstreams, wildcard CORS, and prompt logging without redaction.
- remmap guardrails audits NeMo Guardrails-style configs (GRD001-GRD003) for explicitly empty input or output rail flows, an empty rails section, and prompt-injection detection set to false.
- The unified remmap scan pass and the GitHub Action subcommand input run the new scanners.
- remmap guardrails also audits cloud provider guardrail configuration (GRD004-GRD010): Amazon Bedrock Guardrails in Terraform and CloudFormation, Google Cloud Model Armor templates and floor settings in Terraform and JSON/YAML exports, and Azure AI content filter policies in Terraform, Bicep, and ARM. It reports prompt attack filters that are not enforced on input, content filters disabled on both input and output, sensitive information filters that take no action, Model Armor prompt injection and jailbreak filters set to DISABLED, Model Armor inspect-only or disabled enforcement, and Azure AI content filters that are disabled or annotate only. Values supplied through variables, references, or conditional expressions are treated as unresolved and are not reported.

### Improved

- Findings now carry their MITRE ATLAS technique IDs.
- map_framework ranks direct rule-ID matches ahead of framework-tag matches before the result cap, so a specific rule is not pushed out by newer rules that share a framework tag.
- Gateway checks ignore environment references, documentation placeholders, short demo sk- tokens, and demo database passwords, and skip test, fixture, and workflow paths.
- Cleartext HTTP to a single-label service name or an internal DNS suffix is treated as local for gateway upstreams.
- Guardrails checks no longer treat dialog-only, tool-call, or nested provider settings as missing input or output rails.
