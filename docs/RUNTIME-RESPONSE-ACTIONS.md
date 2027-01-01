# Runtime response actions

Add approval gates, session circuit breakers, and an operator-controlled kill switch to [tool middleware](MIDDLEWARE.md) or the [local stdio MCP proxy](STDIO-MCP-PROXY.md).
These controls are optional. Without `response_actions`, existing middleware and proxy behavior is unchanged.
To mask sensitive tool data, combine them with [sensitive-data masking](TOOL-DATA-MASKING.md).

## Python quick start

```python
from remmap.middleware import ApprovalRequest, GuardPolicy, ToolGuard

def approve(request: ApprovalRequest) -> bool:
    # Present the request through your application's trusted approval interface.
    return request.tool_name == "delete_file" and request.arguments.get("path", "").startswith("temporary/")

guard = ToolGuard(
    GuardPolicy(
        mode="enforce",
        response_actions={
            "approval_tools": ["delete_*", "drop_*"],
            "circuit_breaker": {
                "failure_threshold": 3,
                "max_calls": 30,
                "window_seconds": 60,
            },
            "kill_switch": {
                "file": "/absolute/path/operator-stop",
                "env": "AGENT_TOOLS_STOP",
            },
        },
    ),
    approval_hook=approve,
)

def read_doc(path):
    return "Document contents"

with guard.session("conversation-1"):
    print(guard.call("read_doc", read_doc, "notes.txt"))

print(guard.circuit_status())
```

Each control is independent; configure only the controls you need. Replace the example approval function with a decision from a trusted person or service.
Once enabled, response actions enforce in both `audit` and `enforce` modes.
Blocked calls raise `GuardViolation` when using `call` or `acall`.
Direct `evaluate_input` and `evaluate_output` calls return a decision with verdict `deny`.
Audit sinks receive the final decision.

## Approval gates

`approval_tools` contains case-insensitive glob patterns matching a tool name or a server-qualified name such as `files:delete_*`.
The hook receives an `ApprovalRequest` with `tool_name`, a separate copy of `arguments`, `server_name`, `framework`, and `session_id`.
Only the boolean value `True` approves the call. Each matching call requires a new approval.
A missing hook, a rejected request, or a hook exception denies the call.
Approval never overrides an existing policy denial or a kill switch.

If sensitive-data masking is enabled, the hook receives masked arguments.
Arguments that cannot be copied safely cause the request to be denied.

`ToolGuard.acall` supports asynchronous and synchronous approval hooks.
Synchronous calls, direct evaluations, framework adapters, and the stdio proxy use synchronous hooks.
An asynchronous hook used through a synchronous interface denies the call.

## Circuit breakers and sessions

- `failure_threshold` opens the circuit after this cumulative number of denied or failed calls in a session. Exceptions raised by tools, denied inputs and outputs, rejected approvals, and MCP error results count as failures. A single guarded invocation counts at most once.
- `max_calls` limits calls in a sliding window. `window_seconds` defaults to 60. Exceeding the limit opens the circuit.
- Either or both limits can be configured.

An open circuit remains open until an operator resets it.
A successful call does not clear the cumulative failure count.

```python
with guard.session("conversation-2"):
    guard.call("read_doc", read_doc, "notes.txt")

guard.reset_circuit("conversation-1")
```

Without a session context, the guard uses the `default` session.
Contexts are isolated across threads and asynchronous tasks.
A guard tracks up to 1,024 sessions; additional sessions are denied until existing sessions are reset.
State is held in memory and is not shared between processes.

## Kill switch

`kill_switch.file` halts tool calls while the specified path exists.
`kill_switch.env` reads the named environment variable before and after calls.
The environment switch is inactive when the variable is unset, empty, or equal to `0`, `false`, `no`, or `off` (case-insensitive). Any other value activates it.
If both are configured, either one halts calls.

The guard checks the switch before execution and again before returning a result.
Activating it withholds output from a call already in progress, but cannot interrupt that call or undo its actions.
Remove the file and clear the environment variable to resume.
Resetting a circuit breaker does not clear the kill switch.
If the file cannot be checked because of an operating-system error other than its absence, the guard blocks the call.
Use an absolute path that the agent cannot create or remove. Relative paths are resolved from the process working directory.

## MCP proxy

Save the same configuration as a JSON policy:

```json
{
  "mode": "enforce",
  "allow_tools": ["read_doc", "delete_*"],
  "response_actions": {
    "approval_tools": ["delete_*"],
    "circuit_breaker": {"failure_threshold": 3, "max_calls": 30, "window_seconds": 60},
    "kill_switch": {"file": "/absolute/path/operator-stop"}
  }
}
```

```bash
remmap middleware proxy --policy /absolute/path/policy.json --server-name files \
  --approval-command /absolute/path/python \
  --approval-arg /absolute/path/approve.py \
  -- python /absolute/path/server.py
```

The approval executable starts directly, without a shell, for each call requiring approval.
It receives the approval request as JSON on standard input.
It must exit with status 0 and print only `true` to approve.
Any other output, a nonzero exit, or a timeout after 60 seconds denies the call.
If no approval command is supplied, calls requiring approval are denied.
The approval command is accepted only as a command-line option, not from the policy file.
The proxy waits for approval before processing its next protocol message.

Each proxy process represents one session. Listing tools does not request approval or consume the tool-call limit.
Embedded applications can pass `approval_hook` to `MCPToolProxy` or `run_stdio_proxy`.
Existing proxy limitations, including its scope of tool calls and results, still apply.

## Check agent configurations

```bash
remmap scan . --modules response-actions --fail-on high
```

| Rule | Severity | Detection |
|---|---|---|
| GRD011 | Medium | An agent or MCP server declares destructive, command-execution, or payment tools without an enabled kill switch. |
| GRD012 | Medium | Such a configuration declares no enabled circuit breaker or finite execution limit. |
| GRD013 | High | A destructive, command-execution, or payment tool has no required approval gate. |

This scanner module is opt-in and excluded from default scans and preset profiles.
It reads JSON, JSONC, YAML, and TOML files offline.
It recognizes files such as `agent.json`, `agents.yaml`, `agent-config.json`, files in an `agents` directory, MCP configuration files, nested `agent` or `agents` definitions, and GuardPolicy objects with an explicit mode and tool list.

Controls can be declared on an individual agent or inherited from its parent configuration.
Common declarations include `kill_switch`, `circuit_breaker`, `max_tool_calls`, `max_iterations`, `require_approval`, and an individual tool's `requires_approval`.
Read-only tools, disabled agents, and tools explicitly denied by policy do not trigger these rules.
Tools identified by `annotations.destructiveHint: true` are treated as destructive.

For an MCP server launched through `remmap middleware proxy`, the scanner also reads the referenced policy when that file is inside the scanned directory.
Relative policy paths are resolved from the configuration file for this static check; use absolute paths when configuring a client, and keep the policy inside the project if you want the static check to read it.

Directory scans skip tests, fixtures, documentation, and templates.
They also skip coding-agent client settings, such as Claude Code, OpenCode, Kiro, and Zed settings, because these clients can provide approval and interruption controls that are not declared in the project.
You can pass one of those client settings files directly to inspect its declared controls.
The scanner checks declared configuration; it does not verify that a third-party agent enforces those declarations.
