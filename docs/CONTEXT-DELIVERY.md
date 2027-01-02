# Coding-agent context delivery

RemMap analyzes recorded coding-agent traces offline to find file content that could have been delivered as a diff, reused from earlier context, or limited to selected lines.
The `context-delivery` module is disabled in default scans and preset profiles.

```bash
remmap scan traces/ --modules context-delivery --fail-on none
remmap scan traces/ --only context-delivery --format json --fail-on none
remmap context-report traces/
remmap context-report traces/session.jsonl --format json
```

All four rules have low severity.
Use `--fail-on` to choose a CI threshold.
`remmap context-report` is informational and exits with 0, or with 2 when the input cannot be analyzed.
Recording remains local; RemMap does not read the source files named in a trace or send trace data anywhere.

## Rules

| Rule | Detection |
| --- | --- |
| CTD001 | A whole file of at least 2,000 characters was delivered again after a change. The estimated diff against the previous delivery is at most 25% of the new content, and saves at least 1,000 characters. |
| CTD002 | The same whole file, containing at least 2,000 characters, was delivered again while the previous delivery remained in context. |
| CTD003 | A whole file of at least 16,000 characters and 200 lines was delivered, but a recorded selection or the following localized edits used at most 25% of it. Edit regions include ten surrounding lines on each side. |
| CTD004 | Context delivery configuration explicitly sets initial reads, reads after edits, or repeated reads to deliver whole files. |

Each delivery produces at most one finding.
Repeated findings for the same rule and file are combined until the context resets.
A large file read without evidence of a smaller selection or localized edit does not trigger CTD003.
If an edit affects a broad area, replaces all occurrences, or cannot be uniquely located, RemMap does not infer a localized task.

## Supported input

Use `.json`, `.jsonl`, or `.ndjson` files up to 5 MiB.
Events are analyzed in recorded order, and each input file is analyzed separately.
Findings in JSONL and NDJSON refer to the line containing the delivered content; findings in a JSON document use line 1.

### Claude Code

Export or copy a Claude Code session transcript in JSONL format, then point RemMap at that file:

```bash
remmap context-report ./session.jsonl
```

The module pairs `Read`, `Edit`, `MultiEdit`, `Write`, and simple file-reading `Bash` calls with their results.
It separates sessions and sidechain agents and resets recorded context at compaction boundaries.

### Codex

The same commands accept Codex rollout JSONL files.
RemMap recognizes `function_call`, `custom_tool_call`, and `local_shell_call` records and their results, including single-file `cat` commands and `apply_patch` changes.
`compacted` records reset the context.
Shell commands that combine files, pipe output, redirect output, or expand wildcards are not treated as whole-file reads.

### Cursor, MCP clients, and chat messages

For Cursor or any other client, export the recorded context to the normalized format below.
RemMap also reads a JSON document with a `messages` array, using assistant `tool_calls` and `tool` messages, or assistant `tool_use` blocks and `tool_result` blocks.
Recognized read tools include `read_file`, `read_text_file`, and MCP names such as `mcp__filesystem__read_text_file`.
Calls with range parameters such as `offset`, `limit`, `head`, or `tail` are treated as partial reads.
Only paired calls and successful results are analyzed.

## Normalized traces

```json
{
  "context_delivery": {
    "session_id": "session-1",
    "events": [
      {"type": "read", "path": "src/app.py", "mode": "full", "content": "..."},
      {"type": "edit", "path": "src/app.py", "old_text": "old value", "new_text": "new value"},
      {"type": "read", "path": "src/app.py", "mode": "diff", "content": "-old value\n+new value\n"},
      {"type": "reset"}
    ]
  }
}
```

For JSONL, write one event per line and add `"format": "remmap-context-delivery"` to each event.

| Field or event | Meaning |
| --- | --- |
| `read`, `context` | File content delivered to the agent. Set `mode` to `full`, `range`, `diff`, or `outline`. If omitted, the mode is `full` unless a range parameter is present. |
| `edit` | A localized change. Use `old_text` and `new_text`, or an `edits` list of such objects. |
| `write`, `delete`, `invalidate` | Discard the remembered content of `path`. An `invalidate` event without a path clears the session. |
| `reset`, `context_reset`, `compaction` | Start a new context, so the next full read is expected. |
| `session_id`, `agent_id` | Separate context between sessions and agents. |
| `selection` | On a full read, the inclusive, one-based `start_line` and `end_line` actually needed by the task. |
| `requires_full_context` | Set to `true` on an event when the agent needs the entire file. The delivered content is still remembered for later comparisons. When set on the `context_delivery` document, it suppresses trace findings for that document. |
| `error`, `success`, `truncated`, `delivered` | Failed, truncated, or undelivered reads are ignored. |

Native transcripts and chat messages also respect an explicit user request to review or read an entire file during that user turn.
Calls issued in parallel before an earlier read returned are not reported as repeated deliveries.
Paths are normalized lexically; relative and absolute paths are not assumed to refer to the same file.

## Configuration

Record the context delivery settings of your coding agent in a JSON document:

```json
{
  "context_delivery": {
    "config": {
      "default_read": "range",
      "after_edit": "diff",
      "repeat_reads": "reuse",
      "max_file_chars": 8000
    }
  }
}
```

CTD004 reports `"after_edit": "full"` and `"repeat_reads": "full"`.
It also reports `"default_read": "full"` unless `max_file_chars` is a positive integer below 16,000.
These are RemMap's normalized configuration fields for describing an agent's behavior; this module does not change agent settings.
Missing settings are not reported.
Set `"requires_full_context": true` in the configuration for a workflow that intentionally needs whole files.
A document may contain both `config` and `events`.

## Reports and discovery

The report counts file deliveries and estimates saved characters.
Token estimates divide saved characters by four and are approximate.
Reports include scrubbed paths and counts, but do not include file contents.
Directory scans skip test fixtures, hidden directories, dependency directories, and symbolic links.
To inspect a fixture or another individual file, pass that file directly.
Unrelated files in a directory are ignored.
An invalid or unrecognized file selected directly produces an error.

## Relationship to other optimization checks

OPT007 checks raw data embedded in prompts and skill instructions.
OPT016 checks code that returns unbounded output from tools.
TRC018 checks oversized tool output in general agent traces.
The context-delivery module adds checks based on the sequence of file deliveries and edits within a coding agent's context.

Examples are in `tests/fixtures/context_delivery/unsafe/session.json` and `tests/fixtures/context_delivery/safe/session.json`.
