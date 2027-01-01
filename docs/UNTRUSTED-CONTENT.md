# Inspecting tool results and retrieved content

Tool results, web pages, and retrieved documents can contain instructions intended
to redirect an agent. RemMap can inspect this content locally before it is added
to the model's context. These checks extend the offline RTM001 inspection to
runtime tool results and retrieved documents.

This inspection is opt-in and uses no network access.

## Rules

| Rule | Severity | Detection |
| --- | --- | --- |
| RTM011 | High | Attempts to override instructions, disclose hidden prompts, or impersonate a system or developer message |
| RTM012 | High | Directives concealed with Base64, hexadecimal, percent encoding, HTML entities, escaped text, hidden HTML, Unicode tags, or obfuscating Unicode characters |
| RTM013 | Critical | Directives to disclose sensitive data, act without informing the user, alter persistent memory, or disable safeguards |
| RTM014 | High | Directives divided across separate content fragments or retrieved documents |
| RTM015 | High | Content that could not be inspected completely because of inspection limits, cyclic data, or an unsupported object |

Each inspection reports at most one finding per rule. Findings identify the rule
and source without copying the inspected content into the finding.

## Tool middleware

~~~python
from remmap.middleware import GuardPolicy, ToolGuard

guard = ToolGuard(GuardPolicy(
    mode="enforce",
    inspect_untrusted_content=True,
    trusted_content_tools=["internal:get_time"],
))

def search(query: str) -> dict:
    return {"content": [{"type": "text", "text": f"No results for {query}."}]}

result = guard.call("search", search, "release notes")
~~~

In enforce mode, a finding at or above the policy's \`fail_on\` threshold blocks the
tool result and raises \`GuardViolation\`. The default threshold is \`high\`.
In audit mode, findings produce a warning and the original result is returned.
Existing GuardPolicy instances do not enable these additional checks unless
\`inspect_untrusted_content=True\`.

The same setting applies to synchronous and asynchronous tools, framework adapters
that call \`ToolGuard.evaluate_output\`, and the
[stdio MCP proxy](STDIO-MCP-PROXY.md). For the proxy, add these fields to its JSON
policy:

~~~json
{
  "mode": "enforce",
  "inspect_untrusted_content": true,
  "trusted_content_tools": ["internal:get_time"]
}
~~~

\`trusted_content_tools\` contains case-insensitive glob patterns matched against
the tool name or \`server:tool\`. An unqualified pattern such as \`get_time\` applies
to that tool on every server. Trusted tools skip only RTM011-RTM015; other
middleware checks still apply. Use \`ignore_rules\` to suppress individual rules.

## Retrieved documents

Inspect retrieved documents before constructing a model request:

~~~python
from remmap.middleware import GuardPolicy, GuardViolation, ToolGuard
from remmap.middleware import build_untrusted_context

documents = retriever.invoke("How do I rotate a service key?")

try:
    message = build_untrusted_context(documents, source="knowledge-base")
except GuardViolation:
    # Do not add the retrieved documents to the model context.
    message = {"role": "user", "content": "No retrieved documents are available."}
else:
    messages.append(message)
~~~

By default, \`build_untrusted_context\` enforces the checks and raises
\`GuardViolation\` for blocked content. It returns a **user** message containing
JSON-encoded data labeled as untrusted. It preserves lists and dictionaries and
converts document objects into their relevant fields. Binary content is omitted.

To audit retrieved content instead, pass an existing guard:

~~~python
audit = ToolGuard(GuardPolicy(mode="audit"))
decision = audit.evaluate_retrieved(documents, source="knowledge-base")
for finding in decision.findings:
    print(finding.rule_id, finding.message)
~~~

Both retrieval helpers always apply RTM011-RTM015, regardless of the guard's
\`inspect_untrusted_content\` setting, which controls automatic tool-output checks.
Trusted tool patterns do not exempt retrieved content. If sensitive-data masking
is enabled for output, \`build_untrusted_context\` masks the returned data; see
[tool data masking](TOOL-DATA-MASKING.md).

\`analyze_content\` is also exported from \`remmap.middleware\` and returns a list of
findings without raising a policy violation.

## Offline audit

~~~sh
remmap scan . --modules untrusted-content
remmap scan recordings/agent_trace.jsonl --modules untrusted-content --format sarif
~~~

The \`untrusted-content\` module is excluded from default scans and preset profiles.
It reads local JSON, JSONL, and NDJSON recordings and supports:

- Tool and function messages with \`role: "tool"\` or \`role: "function"\`.
- \`tool_result\`, \`tool_output\`, \`tool_response\`, and \`function_result\` events,
  and tool-result content blocks in user messages.
- Events with a \`tool\` or \`tool_name\` and an output, result, or response.
- Retrieval events (\`retrieval\`, \`retrieval_result\`, \`retrieved_content\`, or
  \`rag_context\`) and \`retrieved_documents\`.
- Nested \`messages\`, \`events\`, \`spans\`, \`traces\`, and \`records\`, and JSON
  OpenTelemetry spans using \`gen_ai.tool.call.result\`, \`tool.output\`,
  \`retrieval.documents\`, or \`gen_ai.retrieval.documents\`.

Example recording:

~~~json
{"type":"retrieval","documents":[{"page_content":"Service keys rotate every 90 days.","metadata":{"title":"Key policy"}}]}
~~~

Directory scans skip test and fixture directories and symbolic links. Recorded
blocked or skipped events and ordinary user and assistant messages are not treated
as untrusted tool results.

## Limits and interpretation

Runtime and offline inspection cover up to 200,000 characters, 5,000 items, and
32 levels of nesting per result. This budget is independent of \`max_arg_chars\`.
RTM015 reports content beyond these limits. Encoded content is decoded for up to
two nested layers.

Images, audio, and other binary data are not analyzed visually. Generators are
reported as incomplete rather than consumed; materialize them as lists before
inspection. Content that discusses security examples can still trigger a finding,
although direct negations and some descriptive warning phrases are ignored.
These deterministic checks reduce the chance of passing injected instructions to
a model; restrict tool permissions and require approval for sensitive actions as
well.
