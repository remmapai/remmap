# Learned agent behavior baselines

RemMap can learn normal tool behavior from reviewed agent traces and compare later recorded sessions with that baseline.
The `behavior-baseline` module is disabled in default scans and preset profiles.
Learning and comparison run offline. RemMap does not execute tools or send trace data anywhere.

```bash
remmap behavior-baseline learn reference/ --output traces/remmap-behavior-baseline.json
remmap scan traces/ --modules behavior-baseline --fail-on none
remmap behavior-baseline check traces/
remmap behavior-baseline check traces/session.jsonl --baseline saved-baseline.json --format json
```

Use reference traces that you have reviewed and that represent the expected behavior of each agent.
The baseline is never updated automatically from the traces being checked.

## Rules

| Rule | Detection | Severity |
| --- | --- | --- |
| BHV001 | The agent uses a tool absent from its learned profile. | Medium |
| BHV002 | A known tool contacts a destination absent from that tool's learned behavior. | Medium |
| BHV003 | A known tool performs a write action that it did not perform in the reference sessions. | Medium |
| BHV004 | A session records substantially more tool calls than the agent's reference sessions. | Low |
| BHV005 | The agent moves between two known tools in an order absent from its learned profile. Requires `--learn-transitions`. | Low |

A deviation is a signal for review, not proof of malicious activity.
For BHV001 through BHV003, repeated deviations are grouped by rule and tool within each session and file.
An unfamiliar tool produces BHV001 without also producing BHV002 or BHV003 for the same call.

## Recording agents and tasks

Save reference traces as JSON, JSONL, or NDJSON, up to 5 MiB per file.
For example:

```jsonl
{"type":"tool_call","session_id":"session-1","agent_id":"support","task_type":"lookup","tool":"read_file","arguments":{"path":"notes.txt"}}
{"type":"tool_call","session_id":"session-1","agent_id":"support","task_type":"lookup","tool":"fetch_page","arguments":{"url":"https://docs.example.com/help","method":"GET"}}
```

Each profile belongs to one agent and, when recorded, one `task_type`.
Use separate task types when the same agent performs substantially different kinds of work.
An agent is identified by `agent_id`, `agentId`, `agent_name`, `agentName`, or a string `agent`, or by the `gen_ai.agent.id`, `gen_ai.agent.name`, `agent.id`, or `agent.name` attribute.
A root document can declare the agent and task type for all of its events.
A dedicated start event can also identify the agent:

```json
{"type":"session_start","session_id":"session-1","agent_id":"support"}
```

When a session records exactly one agent, calls in that session without an agent inherit it.

Learning omits calls without an identifiable agent, avoiding a shared profile for unrelated agents.
For an export of a single coding agent or client that does not record agent identifiers, pass `--agent`:

```bash
remmap behavior-baseline learn reference/ --agent coding-agent --output traces/remmap-behavior-baseline.json
```

This assigns that name to unidentified calls.
The saved baseline records which learned profiles also apply to unidentified calls during later comparisons.
Explicitly identified calls for other agents are not compared with those profiles.

## Learning requirements and thresholds

Each profile requires at least five distinct reference sessions.
Change this with `--min-sessions`, using a value of 2 or greater.
Profiles with fewer sessions are omitted, and learning fails if no profile qualifies.
Identical reference files are counted once.
Fragments that share an explicit session identifier do not count as separate reference sessions.

Mark a reference session as excluded with `baseline_exclude: true` on a session start event or another coordinating event.
Messages from assistants and tools, and tool results, cannot exclude a session.

Use complete sessions where possible.
By default, each evaluated file is analyzed separately, even if several files reuse a session identifier. See [cross-file session analysis](#cross-file-session-analysis) to combine exported fragments.
Within a file, events are grouped by `session_id`, `sessionId`, or the `session.id` attribute, otherwise by `trace_id` or `traceId`.
Events without identifiers share one session within that file.
Each agent and task type within a session has a separate call count.

The BHV004 limit is the largest of:

- 20 calls;
- three times the largest call count observed for that profile in one reference file and session;
- the median observed call count plus six times the median absolute deviation, with a minimum deviation of one.

BHV004 reports when the number of calls exceeds this limit.

### Authorized tools absent from reference sessions

Some authorized tools are used infrequently and may not appear in the reference traces.
Add each such tool with a repeatable `--allow-tool` option:

```bash
remmap behavior-baseline learn reference/ --allow-tool search_archive --output traces/remmap-behavior-baseline.json
```

This adds exact tool names to every learned profile.
It does not change tools already learned from reference sessions.
For a newly added tool, write detection uses the tool name, and recorded network destinations remain subject to BHV002.

### Per-agent grants

```bash
remmap behavior-baseline learn reference/ --grants grants.json --output traces/remmap-behavior-baseline.json
```

`grants.json` maps agents to exact tool names, e.g., `{"reader": ["Read", "Archive"]}`. This adds tools only to the learned profiles of the matching agent, unlike `--allow-tool` which applies to every profile. Use only reviewed grants. RemMap never infers grants from the traces being checked. This option can be combined with `--allow-tool`; all granted tool names must be exact, without wildcards. To generate this file from skill and subagent definitions, run [`remmap middleware grants`](LEAST-PRIVILEGE-POLICIES.md#extracting-grants-from-skill-and-subagent-definitions).

## Learned tool transitions

Add `--learn-transitions` when learning a behavior baseline to compare the order of tool calls:

```bash
remmap behavior-baseline learn reference/ --learn-transitions --output traces/remmap-behavior-baseline.json
```

Existing baselines and baselines learned without this option do not report BHV005.

When enabled, RemMap evaluates tool sequences against the learned profile. If two known tools occur in succession in an order absent from the learned profile for that specific agent and task type, RemMap reports BHV005 with low severity. For example, if reference sessions use `read_file`, then `review_changes`, then `write_file`, a later session moving directly from `read_file` to `write_file` produces BHV005.

BHV005 is advisory. Review the session to verify the behavior. If the session is authorized, relearn the baseline from the reviewed traces.

Transition checks use the following rules:
- Calls in the same recorded event are treated as parallel; no transition is checked between tools within that event.
- Consecutive steps with the same set of tools are collapsed, so repeated polling does not create transitions.
- Only tools followed by other tools in at least two distinct reference sessions are checked as the start of a transition.
- If a tool preceded at least four different tools and at least half of those successors appeared in only one reference session, transitions from that source are not reported.
- Transitions involving an unfamiliar tool are not reported as BHV005; BHV001 reports the unfamiliar tool.
- Tools added with `--allow-tool` that were absent from reference traces do not produce BHV005.

For exceptionally large parallel batches (more than 4096 possible pairs), only the first 64 distinct tools in each batch are compared. RemMap saves only salted hashes for these transitions.

## Cross-file session analysis

By default, RemMap analyzes each file separately. Use the `--cross-file` flag during learning to combine reference fragments and save the setting for later scans and checks. This option can be combined with `--learn-transitions`. To enable cross-file analysis for a single comparison, including with an older baseline, use `check --cross-file`.

Use this option only when exported identifiers uniquely identify sessions. When combining fragments:
- Only fragments with the same explicit session identifier, or the same trace identifier when no session identifier is present, are combined.
- Files without identifiers remain separate.
- Each fragment must identify the same agent and task type. RemMap does not infer an agent or task type from another file.
- Sidechain conversations remain separate.
- Files using different discovered baselines remain separate.

If every call has a recorded time, calls are ordered by time. Supported time fields are `startTimeUnixNano`, `timestamp`, `start_time`, and `startTime`. Both numeric times and ISO 8601 timestamps with a timezone are supported. If any call has no recorded time, fragments are ordered by natural file path order, so `part-2.jsonl` precedes `part-10.jsonl`.

Calls with the same call identifier and tool in different files are counted once. Learning excludes a combined session if any fragment marks that session with `baseline_exclude: true`. BHV004 counts calls across the combined session. Learn with `--cross-file` as well when evaluating complete sessions so that the volume threshold reflects complete sessions.

## Supported formats and precision

- Flat events with `tool` or `tool_name`, including `tool_call` events whose `tool` is an object or whose tool is named by `name`.
- OpenAI-style assistant `tool_calls` and `toolCalls`.
- Claude Code and chat messages containing assistant `tool_use` blocks.
- Codex rollout `session_meta` and `response_item` tool calls.
- MCP `tools/call` requests.
- OpenTelemetry `resourceSpans`, including agent identifiers in resource attributes.
- JSON containers with `events`, `spans`, `messages`, `execution_logs`, or `sessions`, and session records containing `actions` or `steps`.

Tool results, tool definitions, dry runs, and blocked, denied, rejected, cancelled, or skipped calls are ignored.
Recorded calls with the same call identifier and tool within a session are counted once.
RemMap does not search tool outputs or nested argument data for additional tool calls.

Destination checks use direct `url`, `uri`, `endpoint`, `destination_url`, `target_url`, `webhook_url`, and `urls` arguments, and OpenTelemetry `url.full` and `http.url` attributes.
Only absolute HTTP, HTTPS, WS, and WSS destinations are compared, by normalized hostname.
General web-browsing tools, such as `browser_navigate`, `visit-link`, and `web_search`, are treated as open-ended when their reference sessions contacted at least two different hosts.
BHV002 does not report new destinations for those open-ended browsing tools.
A browsing tool that contacted only one host in the reference sessions remains subject to destination checks.

Write detection uses an explicit `action_type` when present.
Otherwise, network tools use the HTTP method and other tools use the verb in the tool name, including editing tools such as `Edit` and `apply_patch`.
Unknown tools without an explicit action are not treated as writes.

Agents or task types without a matching learned profile are not checked.
The informational check command reports how many sessions had no matching profile.

## Baseline discovery and storage

`remmap scan . --modules behavior-baseline` looks for `remmap-behavior-baseline.json` beside each trace and then in parent directories, stopping at the scanned directory.
For a directly scanned file, only the file's own directory is searched.
The nearest baseline applies.
An invalid baseline produces an error and does not fall back to another baseline.
Without a baseline, the module reports no findings.
Use `remmap behavior-baseline check --baseline FILE` to select a baseline stored elsewhere.

Directory analysis skips hidden directories, dependency directories, and test or fixture directories.
Learning fails when a reference file is invalid, so that a baseline is not silently learned from incomplete input.

The baseline stores salted SHA-256 hashes of agent and task identities, tool names, and destination hosts, together with aggregate counts and flags.
It does not store prompts, tool arguments, full URLs, file paths, or session identifiers.
These hashes reduce exposure but are not encryption; keep the baseline with the same care as other internal configuration.
The baseline does not authenticate the traces it was learned from.

New baseline files are created with owner-only permissions on POSIX systems.
The learning command refuses to overwrite an existing file.
`--force` replaces only an existing valid behavior baseline.
Symbolic links are not followed.

`remmap behavior-baseline check` prints an informational report and exits with 0, or with 2 if the input or baseline cannot be analyzed.
Use `remmap scan --modules behavior-baseline --fail-on ...` for CI gating.

After an authorized change to an agent's behavior, review new reference traces and create a replacement baseline:

```bash
remmap behavior-baseline learn reference/ --output traces/remmap-behavior-baseline.json --force
```

Individual rules can be disabled in `.remmap.toml`:

```toml
[rules]
disable = ["BHV001", "BHV004"]
```
