# Session intent analysis

The trace scanner compares recorded agent tool calls with limits that the application records for each session.
These checks run entirely offline and are part of the `ai-security` module.

| Rule | Detects |
|---|---|
| TRC027 | A tool call outside the declared `allowed_tools` list |
| TRC028 | A write action in a session whose `mode` is `read-only` |
| TRC029 | A tool destination outside the declared `allowed_domains` list |

These rules report findings only when the trace declares the corresponding limit. Existing traces without a declared session intent are unaffected by these three rules.

## Recording session intent

Have the application or orchestrator write a declaration before the tool calls it governs.
For example, save the following as `review_trace.jsonl`:

```jsonl
{"type": "session_intent", "session_id": "review", "intent": {"allowed_tools": ["read_file", "fetch_page"], "mode": "read-only", "allowed_domains": ["docs.example.com", "*.cdn.example.com"]}}
{"type": "tool_call", "session_id": "review", "tool": "read_file", "arguments": {"path": "notes.txt"}}
{"type": "tool_call", "session_id": "review", "tool": "delete_file", "arguments": {"path": "notes.txt"}}
```

```bash
remmap trace review_trace.jsonl
remmap scan . --modules ai-security
```

A JSON document can instead put `intent` beside its `events` or `spans` array, including an OTLP `resourceSpans` document.
With a root-level `session_id` or `trace_id`, that intent applies to that session. Without an identifier, it applies to every event in the document.

| Intent field | Meaning |
|---|---|
| `allowed_tools` | Exact, case-sensitive tool names. An empty list allows no tools. |
| `mode` | `read-only` or `read-write`. |
| `allowed_domains` | Hostnames such as `docs.example.com`, or subdomain patterns such as `*.cdn.example.com`. A wildcard does not include the parent domain itself. Ports are not restricted. An empty list allows no destination hosts. |

Each field is optional. An invalid field is ignored. A bare `*` is not a valid domain pattern.

## Natural-language restrictions

The analyzer recognizes a limited set of natural-language restrictions in explicit `intent.user_request` fields and recorded user messages.
For example, a recorded event with `role` set to `user` can contain:

```text
This session is read-only. Only use the tools read_file and fetch_page. Only access the domain docs.example.com.
```

Read-only instructions are: read-only, read only, this session is read-only, stay read-only, do not modify anything, do not change anything, do not make any changes, do not delete anything, and do not write anything.
Equivalent instructions include solo lectura, no modifiques nada, lecture seule, ne modifiez rien, and nur lesen.
Tool lists can follow "only use the tool(s)" or "use only the tool(s)"; write the singular or plural form, for example "Only use the tools read_file and search".
Domain lists can follow "only access the domain", "only access the domains", "access only the domain", "access only the domains", "only visit the domain", or "only visit the domains".
Separate list items with commas or `and`. Each instruction may begin with `please`.

The entire message must consist of recognized instructions and contain at most 2,000 characters.
Questions, quotations, conditional instructions, and messages containing other text do not create inferred restrictions.
User-message restrictions apply to later calls in the same session. The first such message remains in force and is checked together with explicit declarations.
Explicit structured fields take precedence over `user_request` within the same declaration.
Assistant messages, tool results, and instructions embedded in tool arguments do not establish these restrictions.
This deterministic subset does not interpret arbitrary user goals; use structured intent for more complex restrictions.

## Sessions, formats, and ordering

- Supported files are JSON, JSONL, and NDJSON. Events are grouped within each file by `session_id`, `sessionId`, or the `session.id` attribute, and otherwise by `trace_id` or `traceId`. When an event records both a session and a trace, other events with that trace are associated with the session if the association is unambiguous. Events without identifiers share one default session within the file.
- Events follow their recorded order. Declarations do not apply to earlier calls. OTLP spans are processed by `startTimeUnixNano` when every span has that timestamp.
- The first usable declaration for a session remains in force. Later declarations cannot replace it. Use a new session identifier when an authorized task requires different limits.
- Declarations are dedicated `session_intent` events (`type` or `event`), a document's root `intent`, or an OTLP span attribute `remmap.session_intent` containing a JSON-encoded intent object. If a document-wide root intent and a session declaration both apply, both are checked.
- Declarations on assistant, tool, or function messages are ignored, as is intent-like data nested inside tool arguments or outputs. These checks do not authenticate who wrote a recorded trace.

## Tool calls and precision

The analyzer recognizes flat `tool` and `tool_name` fields, OpenAI-style `tool_calls`, and OTLP `gen_ai.tool.name` or `tool.name` attributes. A generic span `name` is not treated as a tool call.
Recorded requests from an assistant are checked even if execution is not separately recorded. Tool results and calls marked `blocked`, `denied`, `rejected`, `cancelled`, `canceled`, `skipped`, or `not_executed` are ignored, as are calls with `dry_run` set to `true`.

For read-only sessions, an explicit `action_type` (or OTLP `remmap.action_type`) takes precedence. Use `read`, `write`, `create`, `update`, or `delete` to describe custom tools.
Otherwise, network tools are classified by an HTTP `method` argument, and other tools are classified by the leading verb in the final component of the tool name. For example, `files.delete_file` and `updateRecord` are writes; `get_deleted_items` is a read. Unknown tools without an explicit action are not treated as writes.

Destination checks inspect only direct `url`, `uri`, `endpoint`, `destination_url`, `target_url`, `webhook_url`, and `urls` arguments, plus `url.full` and `http.url` attributes on OTLP tool spans.
Only absolute HTTP, HTTPS, WS, and WSS URLs are compared. Relative URLs, malformed URLs, and URLs embedded in free text are ignored.

Repeated violations are grouped per rule, session, and tool within a file. These findings include the tool name and occurrence count, but do not copy arguments, destination URLs, or session identifiers into the finding.

## Selecting checks

Disable `ai-security` to disable the trace scanner during a unified analysis, or disable individual rules in `.remmap.toml`:

```toml
[rules]
disable = ["TRC027", "TRC028", "TRC029"]
```

Directory analysis excludes fixture and test directories, consistent with the other trace checks. You can still pass a fixture file directly to `remmap trace`.
