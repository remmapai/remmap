# Signed handoffs and tamper-evident records between agents

The opt-in `signed-handoffs` module checks agent handoffs, delegations, shared task records,
agent audit logs, and shared memory offline. It complements A2A007 and A2A011, which check
signatures on A2A agent cards.

```bash
remmap scan . --modules signed-handoffs
remmap scan . --modules ai-security,signed-handoffs --format sarif --fail-on high
```

The module is excluded from default scans and every preset profile.
It does not execute inspected code or contact a network service.

| Rule | Severity | Detection |
|---|---|---|
| HND001 | High | A handoff, delegation, or shared task record without a signature, HMAC, or equivalent proof; or a policy that does not require signed messages. An unkeyed content hash is not authentication. |
| HND002 | High | Disabled signature verification, acceptance of unsigned messages, algorithm `none`, MD5 or SHA-1, a hardcoded signing secret, or a recognized receiver without visible verification. |
| HND003 | Medium | A handoff, delegation, or shared task without a nonce, timestamp, expiration, or sequence field; explicitly disabled replay protection; or a recognized receiver without a visible replay check. |
| HND004 | Medium | An agent audit log or ledger without hash chaining, or explicit changes to such a log without visible chaining. |
| HND005 | High | Agent memory or a handoff store that explicitly allows unrestricted writes, including world-writable file permissions. |

## Configuration and records

Supported files are JSON, JSONC, JSONL, NDJSON, YAML, TOML, and Python source.

```json
{
  "agent_handoff": {
    "from_agent": "planner",
    "to_agent": "worker",
    "task": "prepare report",
    "signature": "sample-signature",
    "alg": "EdDSA",
    "nonce": "handoff-001",
    "expires_at": "2030-01-01T00:05:00Z"
  },
  "agent_delegation": {
    "require_signature": true,
    "verify_signatures": true,
    "shared_secret": "env:HANDOFF_SIGNING_KEY",
    "allowed_algorithms": ["HS256"],
    "require_nonce": true
  },
  "agent_audit_log": {
    "append_only": true,
    "hash_chain": true
  },
  "shared_agent_memory": {
    "writable_by": ["planner", "worker"]
  }
}
```

- Handoff records and policies are recognized under names such as `agent_handoff`,
  `agent_delegation`, `a2a_handoff`, `multi_agent_handoffs`, `shared_agent_tasks`, and
  `shared_task_records`. The same names work as `type` or `kind` values.
  Generic records such as `handoff` or `message` are checked when they identify both a
  sending agent and a receiving agent, for example with `from_agent` and `to_agent`.
- Record authentication fields include `signature`, `signatures`, `hmac`, `mac`, `jws`,
  and `proof`, also when stored in `metadata` or `headers`.
  Policies can declare `require_signature`, verification keys, or signing-key references.
  A policy that declares mutual TLS authentication is treated as authenticating its channel.
- Recorded messages need at least one of `nonce`, `timestamp`, `issued_at`, `expires_at`,
  `ttl`, `seq`, or a related field. Policies can use `require_nonce`, `replay_protection`,
  or a TTL. For stronger protection, sign both a unique nonce and an expiration time,
  and have the receiver reject repeated or expired messages.
- Logs are recognized under `agent_audit_log`, `agent_ledger`, `agent_event_log`, and similar
  agent-prefixed names. Use `hash_chain: true`, or store `prev_hash` and `hash` on each entry.
- Stores are recognized under `agent_memory`, `shared_agent_memory`, `agent_handoff_store`,
  `a2a_task_store`, and similar names. Only explicitly unrestricted write access is reported.
- Disabled objects, JSON schemas, standard framework conversation messages, and A2A agent
  cards are skipped unless they contain a separately recognized structure.

## Python

The module checks dictionaries, keyword-based constructors, and functions with explicit
names such as `send_agent_handoff`, `create_agent_delegation`, and `receive_agent_handoff`.
It follows simple assignments, later additions of signature and nonce fields, and calls
that sign a record. Use a constant-time comparison such as `hmac.compare_digest` when
verifying an HMAC, and load keys from the environment or a secret manager.

```python
def receive_agent_handoff(message, seen):
    verify_signature(message)
    if message["nonce"] in seen:
        raise ValueError("replayed message")
    seen.add(message["nonce"])
    return message["task"]
```

## Create and verify hash-chained records

Start with a JSONL file containing one JSON object per line:

```jsonl
{"from_agent":"planner","to_agent":"worker","task":"prepare report"}
{"from_agent":"worker","to_agent":"planner","task":"report ready"}
```

Create a separate chained file and verify it:

```bash
remmap handoff create events.jsonl -o chained.jsonl --format json
remmap handoff verify chained.jsonl
remmap handoff verify chained.jsonl --expected-head SAVED_FINAL_HASH
```

For authentication, add the same HMAC option to both commands.
The environment variable must contain a key of at least 32 bytes.

```bash
remmap handoff create events.jsonl -o authenticated.jsonl --hmac-key-env HANDOFF_SIGNING_KEY
remmap handoff verify authenticated.jsonl --hmac-key-env HANDOFF_SIGNING_KEY --require-hmac
```

Creation never overwrites an existing output file.
Each output line contains `record` (the original object), `seq` (starting at zero),
`prev_hash`, `hash`, and, when requested, `hmac`.
The first `prev_hash` is 64 zero characters. Each subsequent `prev_hash` is the preceding
entry's `hash`.

The `hash` is SHA-256 over the canonical JSON encoding of `record`, `seq`, and `prev_hash`.
Canonical JSON sorts object keys, uses no unnecessary whitespace, escapes non-ASCII
characters, and is encoded as ASCII. The optional `hmac` is HMAC-SHA256 over the same bytes.

Verification exits with 0 for a valid chain, 1 for an integrity failure or malformed record,
and 2 for unreadable input or invalid usage. Duplicate JSON keys and non-finite numbers are
rejected. Without a key, the command checks only the hash chain and states that HMAC
authenticity was not verified. Supplying a key requires every record to contain a valid HMAC.

A hash chain alone cannot detect removal of the final records or replacement of the entire
file by someone who recomputes every hash. Save the final hash in a separate trusted location
and use `--expected-head`, or use HMAC with a protected key. Files are limited to 50 MiB and
individual lines to 1 MiB.

## Limits

Directory scans skip test, fixture, documentation, example, and vendored directories,
as well as symbolic links and oversized files. Pass an individual file to check a fixture directly.
The static scan detects the presence of fields and settings; it does not cryptographically
verify recorded message signatures. Use `remmap handoff verify` for files in the documented
chain format. Protections implemented in other files may not be visible.
JavaScript and TypeScript source are not analyzed by this module.
Findings contain generic descriptions and do not include message contents or secrets.

Disable individual rules in `.remmap.toml`:

```toml
[rules]
disable = ["HND003"]
```
