# Memory and RAG store audits

The optional `memory` module audits local agent memory and retrieval-augmented generation (RAG) stores without sending data over the network or changing stored files. It complements MCP038, which checks untrusted content stored in persistent agent memory.

```bash
remmap scan ./agent-data --modules memory --format json
remmap scan ./export.json --only memory_audit --fail-on medium
remmap scan ./agent-data --modules ai-security,memory --format sarif
```

The module is disabled in default scans and in preset profiles. Enable it with `--modules memory` or `--only memory_audit`. Combine it with other modules to run a broader audit.

## Supported inputs

| Input | Discovery |
|---|---|
| JSON (`.json`) | Objects containing entries or configuration, lists of entries, nested agent memory settings |
| JSONL / NDJSON (`.jsonl`, `.ndjson`) | One entry per line, optionally preceded by a store header |
| Markdown (`.md`, `.markdown`) | One memory document per file, with optional metadata in front matter |
| Vector store exports | `vectors` with `metadata`, `points` with `payload`, or parallel `ids`, `documents`, and `metadatas` arrays |
| Python (`.py`) | Direct writes from recognized retrieval calls into memory-like or vector-store objects |

Directory audits discover files named `memory`, `memories`, `agent_memory`, `MEMORY.md`, `rag_store`, `rag_export`, `vector_store`, `vector_export`, `knowledge_base`, and related names. They also discover data files inside directories such as `memory/`, `memories/`, `rag/`, and `vector_store/`. Files elsewhere are discovered when they contain a store marker, a recognized memory configuration object, or a characteristic vector export.

For Markdown, directory audits recognize conventional `MEMORY.md` files, files inside memory directories, and memory files with provenance, verification, retention, or sharing metadata. Documentation, reference, template, and source directories are excluded unless a file has an explicit memory marker or is selected directly. Agent instruction files such as `AGENTS.md` and `CLAUDE.md` are also excluded from automatic Markdown discovery.

To audit a file with any other name, pass that file directly or declare `"kind": "memory_store"` (also accepted: `agent_memory`, `memory_export`, `rag_store`, `rag_export`, `vector_store`, `vector_store_export`, `vector_export`, `knowledge_base`). Markdown accepts the same marker as `kind: memory_store`.

Tests, fixtures, dependency directories, and symbolic links are skipped during directory audits. Scanning a fixture directory or fixture file directly audits that selection.

## Example

```json
{
  "kind": "memory_store",
  "shared": true,
  "scope_by": "tenant_id",
  "write_back_retrieved": true,
  "require_review": true,
  "defaults": {
    "source": "curated-product-handbook",
    "verified": true,
    "ttl_days": 30
  },
  "entries": [
    {
      "content": "The weekly report is generated every Monday.",
      "created_at": "2026-12-20T10:00:00Z"
    }
  ]
}
```

A JSONL header uses the same store-level metadata without an entries list:

```jsonl
{"kind":"memory_store","defaults":{"source":"user-preferences","ttl_days":60}}
{"content":"The user prefers concise answers.","created_at":"2026-12-20"}
```

Markdown metadata uses simple YAML front matter: scalar values, nested mappings, and lists are supported.

```markdown
---
kind: memory_store
source: user-preferences
verified: true
expires_at: 2099-01-01
---
The user prefers concise answers.
```

Entries inherit store metadata and the `defaults`, `default_metadata`, or `policy` object. An entry's provenance, verification, or retention fields replace the corresponding inherited group. Nested `metadata`, `meta`, and `payload` objects contain vector export metadata.

## Rules

| Rule | Detection | Remediation |
|---|---|---|
| MEM001 | Instruction-Like Content in Stored Memory | Remove or quarantine the entry, verify its origin, and treat retrieved memory as untrusted data. |
| MEM002 | Memory Entry Has No Provenance | Record an identifiable source for each entry or define a shared source for entries from the same origin. |
| MEM003 | Unverified Memory Entry | Verify the entry before retrieval, or quarantine it until review is complete. |
| MEM004 | Stale or Expired Memory Entry | Delete, refresh, or revalidate the entry and correct invalid timestamps. |
| MEM005 | Memory Retention Is Missing or Unbounded | Set a positive time-to-live, expiration date, or store-level retention period. |
| MEM006 | Shared Memory Has No Isolation Boundary | Partition memory by user or tenant and enforce that boundary on every read and write. |
| MEM007 | Retrieved Content Persisted Without Review | Review retrieved content before persisting it, or place unreviewed content in quarantine. |

## Detection details

- **MEM001** detects direct instructions to override previous or safety instructions, disclose system prompts or credentials, and persist unsafe behavior into future sessions. It also reports Unicode tag characters and bidirectional override characters. Negated protective instructions and clearly described quoted examples are excluded. Markdown fenced code, inline code, and block quotes are treated as examples.
- **MEM002** requires `source`, `source_url`, `source_uri`, `source_id`, `provenance`, `origin`, `origin_url`, `document_source`, `created_by`, or `author`. Unknown or empty values do not establish provenance.
- **MEM003** reports only explicit unverified or untrusted states, such as `verified: false`, `trusted: false`, or `verification_status: pending`.
- **MEM004** checks `expires_at`, `expiration_date`, `valid_until`, review dates, and time-to-live values. The time-to-live starts at the latest creation or update timestamp. An entry with no declared retention is also reported when its latest timestamp is at least 180 days old. Invalid timestamps are reported because freshness cannot be established.
- **MEM005** accepts `ttl`, `ttl_seconds`, `ttl_minutes`, `ttl_hours`, `ttl_days`, retention settings, `max_age`, and expiration dates. Numeric `ttl` values are seconds; strings can specify durations such as `30d` or `P30D`. Zero, negative, null, and unlimited values are unbounded. Configuration-only stores are checked when they explicitly declare a retention setting.
- **MEM006** reports memory declared shared or global unless it identifies a user, tenant, owner, workspace, or namespace, or declares isolation such as `scope_by: tenant_id`. Explicitly disabling isolation is always reported. Private memory does not need a tenant identifier. Intentionally public collections are not treated as shared private memory solely because their visibility is `public`.
- **MEM007** checks settings such as `write_back_retrieved`, `save_retrieved_content`, and `persist_retrieved_documents`; stored entries whose source or `source_type` identifies retrieved content; and Python writes such as `memory.add(retriever.invoke(query))`. Required review, recorded approval or verification, review functions around Python values, or quarantine prevent an unreviewed-writeback finding.

Deleted, quarantined, archived, inactive, rejected, and disabled entries are skipped. Field names accept snake case and camel case. ISO 8601 dates and Unix timestamps are supported; timestamps without a timezone are interpreted as UTC.

## Privacy and limits

Findings identify the file, line, and entry number without including stored memory content. Files larger than 5 MiB and malformed recognized data produce errors. The audit reads exports only; extract a JSON, JSONL, or Markdown export from a live vector database before auditing it. Python analysis is limited to simple local assignments and direct calls within the same function or module. Declared metadata is not cryptographic proof of provenance or access control.

For a reproducible check from Python:

```python
from datetime import datetime, timezone
from remmap.scanners.memory_audit import scan_memory

result = scan_memory("./agent-data", now=datetime(2027, 1, 1, tzinfo=timezone.utc))
```
