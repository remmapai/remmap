# Least-privilege tool policies

Generate separate tool allowlists for each agent from recorded traces, entirely offline.
Save the following synthetic example as `agent_trace.jsonl`:

```jsonl
{"type": "tool_grants", "agent": "reader", "tools": ["read_file", "delete_file"]}
{"type": "tool_call", "agent": "reader", "tool": "read_file", "arguments": {"path": "notes.txt"}}
{"type": "tool_call", "agent": "writer", "tool": "write_file", "arguments": {"path": "summary.txt"}}
```

```bash
remmap middleware policy agent_trace.jsonl --output policies.json
remmap middleware policy agent_trace.jsonl --agent reader --format toml --output reader.toml
remmap trace agent_trace.jsonl
```

The default output is JSON with an `agents` object mapping each agent name to a [GuardPolicy](MIDDLEWARE.md) document.
Use `--agent` to write one policy object for that agent. TOML output requires `--agent` and writes a `[runtime]` section that `GuardPolicy.load(config_path="reader.toml")` and `remmap middleware test --policy` can read.
Without `--output`, the policy is written to standard output. Existing files are never overwritten.

```python
import json
from pathlib import Path

from remmap.middleware import GuardPolicy, ToolGuard

document = json.loads(Path("policies.json").read_text())
reader = ToolGuard(GuardPolicy.from_dict(document["agents"]["reader"]))
```

## Behavior

- Policies default to `enforce` mode. Use `--mode audit` to create audit-only policies. Generated JSON retains the other default GuardPolicy protections. Generated policies set `on_error` to `deny`.
- Each agent's allowlist contains the sorted, distinct tools recorded for that agent. GuardPolicy matches tool names without regard to case, so generated names are lowercase. If no tools remain, the policy sets `"deny_tools": ["*"]`, because an empty GuardPolicy `allow_tools` list is otherwise unrestricted.
- Supported inputs are JSON, JSONL, and NDJSON: flat `tool` and `tool_name` fields, OpenAI-style `tool_calls`, and OTLP JSON with `gen_ai.tool.name` or `tool.name` attributes. RemMap middleware JSONL audit logs are also supported.
- The agent is identified by `agent`, `agent_name`, or `agent_id`, or by the attributes `gen_ai.agent.name`, `agent.name`, `gen_ai.agent.id`, or `agent.id`. Middleware audit logs use the same agent fields in `metadata`. An event without an agent inherits one from its parent span or from the root of a JSON document. If a tool call still has no agent, the command stops; use `--default-agent NAME` to assign those calls to one agent. Multiple identifiers on one event must agree.
- Tool results, dry runs, and calls marked `blocked`, `denied`, `rejected`, `cancelled`, `canceled`, `skipped`, or `not_executed` do not grant access. Denied middleware calls and middleware warnings that record a violation or security finding are also excluded.
- Other recorded calls, including calls recorded with an error status, count as observed use. Assistant requests count even when execution is not separately recorded.
- Generation fails without writing a policy if an input is malformed or a used tool name cannot become an exact entry. Tool names containing `*`, `?`, `[`, `]`, or `:` are rejected so that recorded names are not turned into broader patterns.
- The output contains agent and tool identifiers, but no tool arguments, outputs, or session identifiers.

Multiple files and directories can be passed together. Usage is combined across files by agent name, and a repeated input file is read only once.
Directory input includes recognized trace files and skips symbolic links. Each input file must be valid UTF-8 and no larger than 5 MiB; directory input reads its JSON, JSONL, and NDJSON files to identify traces, so use a directory intended for recorded traces or pass files directly.

## Narrowing generated policies

```bash
remmap middleware policy recorded/ --min-calls 2 --exclude-tools 'shell*' --grants grants.json
```

| Option | Effect |
|---|---|
| `--min-calls N` | Include a tool only if that agent used it at least N times (default: 1). |
| `--exclude-tools PATTERN ...` | Remove tools matching any of these patterns from every generated policy. |
| `--grants FILE` | Read current grants from a JSON object such as `{"reader": ["read_file", "search_*"]}` and keep only matching tools. Agents absent from this file receive no tools. |

If a trace file also records grants for an agent, only that agent's calls matching those recorded grants are included from that file. Multiple grant declarations for the same agent in one file are combined.

## Extracting grants from skill and subagent definitions

```bash
remmap middleware grants .claude/ --output grants.json
remmap middleware policy recorded/ --grants grants.json
```

Offline extraction processes `SKILL.md` and subagent definitions in Markdown, JSON, and TOML formats. Directory discovery reads `SKILL.md` and definitions under `agents` or `subagents` directories, skipping symlinks. It reads `tools`, `allowed-tools`, `allowed_tools`, `allowedTools`, and permission maps, removing disallowed tools. Wildcards, patterns, and command-restricted grants (e.g., `Bash(git status *)`) are omitted with a warning. Definitions without explicit declarations are omitted. Conflicting definitions with the same name cause an error. The output file is never overwritten; use reviewed definitions.

## TRC031: granted tools not used in traces

**TRC031** reports agents that are granted tools or tool patterns with no matching use by that agent in the recorded traces.
It complements SKL013, which flags overbroad wildcard grants, and A2A029, which checks subagent permissions: replace unused or broad permissions with an explicit minimal tool list after reviewing representative activity.

The trace scanner, part of the `ai-security` module, recognizes these grant declarations:

- A dedicated event: `{"type": "tool_grants", "agent": "reader", "tools": ["read_file", "delete_file"]}`.
- A `granted_tools` list on an event or on the root of a JSON document containing `events`, `spans`, or `resourceSpans`.
- `allowed_tools` in an existing [session intent](TRACE-SESSION-INTENT.md) declaration, when that declaration is associated with an agent.

Grant entries use the same case-insensitive glob matching as GuardPolicy. A pattern is unused only if it matches none of that agent's recorded tools. Usage by another agent does not count.
Declarations on assistant, tool, or function messages, and grant-like data nested inside tool arguments, are ignored. Traces without grant declarations receive no TRC031 findings.

`remmap trace` evaluates each file separately. `remmap middleware policy` combines all of its input files and writes TRC031 findings to standard error, leaving the policy on standard output. With `--grants`, those findings compare against the supplied grants file. Findings do not change the generation command's exit status.

Disable the rule in `.remmap.toml` if needed:

```toml
[rules]
disable = ["TRC031"]
```

## Review before deployment

Review generated policies before deploying them. Use representative recordings, because a legitimate tool that is used only rarely may be absent.
Observed use does not prove that a tool was appropriate, and these checks do not authenticate who wrote a trace.
Generated allowlists restrict tool names, not tool arguments or individual MCP servers.
The binary OTLP protobuf format and automatic extraction from static skill or subagent definition files are not supported by this command.
