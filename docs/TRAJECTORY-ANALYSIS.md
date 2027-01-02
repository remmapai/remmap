# Trajectory latency and failure-mode analysis

RemMap analyzes recorded AI agent trajectories offline when you enable the optional `trajectory-analysis` module.
It identifies tool calls that could run in parallel, attributes execution time to tools and models, groups related failures, and checks how errors and fallbacks were handled.
Print a summary report to review latency and failure modes together.

```bash
remmap scan traces/ --modules trajectory-analysis --fail-on none
remmap scan traces/ --modules ai-security,trajectory-analysis --format json
remmap trajectory-report traces/
remmap trajectory-report traces/agent_trace.json --format json
```

The module is excluded from default scans and preset profiles.
All six findings have low severity; use the standard `--fail-on` option to choose a CI threshold.
`remmap trajectory-report` is informational: it exits 0, or 2 when the input cannot be analyzed.

## Input

The module reuses RemMap's trace parsers for OTLP (JSON and Protobuf), OpenInference, Langfuse, LangSmith, Jaeger, Datadog, CrewAI, and AutoGen.
Supported files are `.json`, `.jsonl`, `.ndjson`, `.pb`, and `.otlp`, up to 5 MiB each.
Decompress compressed exports before analyzing them.
A file must contain at least one tool or model span to be analyzed.

Directory scans skip test fixture directories, hidden directories, dependency directories, and symbolic links.
Unrelated or unrecognized files in a directory are ignored.
An unreadable or invalid file selected directly produces an error.

Spans with the same trace identifier are combined across the selected files, and repeated exports of the same span in later files are counted once.
Traces without an identifier remain separate by file.
Optional annotations below are read from span attributes, Langfuse metadata, LangSmith extra metadata, or the corresponding attributes of other supported formats.

## Directory-wide timing and failures

TRJ002 and TRJ003 calculate thresholds across all traces in the scanned files, including independent traces. A directory finding names one contributing file, even when several files or traces contribute.
As a result, a finding reported for an individual file can disappear in a directory scan if another contributor has a larger share of execution time. Conversely, failures from several independent traces can together reach the TRJ003 threshold.
For results specific to one recording, scan that file directly and do not treat the file named by an aggregate finding as the only source.

## Rules

| Rule | Detection |
| --- | --- |
| TRJ001 | Consecutive successful tool calls under the same parent ran serially and could save at least 1,000 ms if executed in parallel. The estimated savings are the sum of their durations minus the longest duration. |
| TRJ002 | One tool or model accounts for at least 60% of cumulative exclusive execution time, with at least three calls and at least 5,000 ms. Only the largest contributor is reported. Nested tool and model time is subtracted from its parent. |
| TRJ003 | At least three failures have the same class and root-cause group. Classes include timeouts, rate limits, schema errors, context limits, authentication, authorization, and connection failures. |
| TRJ004 | A tool error or its output appears in the input of the next model call, or the tool records `error.forwarded: true`, with no recorded handling or fallback. |
| TRJ005 | A tool or model has at least eight timed calls, and at least two are tail calls. Its nearest-rank p95 is at least 2,000 ms and at least three times its median; tail calls meet the same threshold. |
| TRJ006 | A failed tool or model call declares an applicable fallback, but the completed portion of the trajectory records neither that fallback nor a later successful call to the same operation. |

## Optional annotations

| Attribute | Meaning |
| --- | --- |
| `agent.parallel_group` | Tool calls with the same nonempty group and parent are independent candidates for parallel execution. |
| `tool.parallelizable` | Set to `true` to declare a tool call parallelizable, or `false` to exclude it. |
| `depends_on` | Identifier, or list of identifiers, of spans that must finish first. |
| `tool.sequential`, `tool.side_effects` | Set to `true` to exclude a call from parallel execution recommendations. |
| `root_cause` | Explicit cause used to group failures. Alternatively, `caused_by` refers to another failed span. |
| `error.handled` | Set to `true` when an error was handled, recovered, or sanitized. The same annotation on a containing span also applies. |
| `error.forwarded` | Set to `true` when the tool error was sent to the next model call. |
| `fallback.target` | Name of the tool or model that should handle a failure. |
| `fallback.on` | Failure class, comma-separated classes, or list of classes for which the fallback applies. |
| `fallback.enabled` | Set to `false` when the fallback is disabled. |
| `fallback.for` | Record on the fallback span with the identifier of the failed span it handled. |

Without an explicit parallel group, TRJ001 can suggest a group of differently named successful tools whose names begin with a read-only verb such as `get`, `list`, `fetch`, or `search`, provided they share a recorded parent.
This heuristic skips names containing mutation verbs.
Both explicit and inferred groups stop at model calls, recorded dependencies, overlapping calls, gaps longer than ten seconds, or when a later call's input contains an earlier call's output.
Verify independence before parallelizing inferred candidates.

## Failure grouping

Failures are grouped by class and by `root_cause` when present.
Otherwise, RemMap normalizes URLs, identifiers, quoted values, and numbers in the error text and groups matching messages.
Each group is identified by a short hash.
Cancelled operations are not counted, and an error propagated to a containing tool or model span is attributed to the deeper failure.
Unclassified errors appear in the summary under `other` but do not produce TRJ003 findings.

## Relationship to existing trace checks

TRC015 continues to report retry storms: three or more consecutive failures of the same tool or model.
Those failures are excluded from TRJ003, TRJ004, and TRJ006 findings.
Separate failures outside the retry storm can still produce trajectory findings.

TRC017 continues to report individual spans longer than 30,000 ms.
Those spans are excluded from the timing calculations for TRJ002 and TRJ005.
TRJ001 may still identify a parallelization opportunity involving such a span; it reports potential savings rather than another latency-outlier finding.

TRC021 continues to report traces that end with an unhandled error.
TRJ004 does not repeat a finding for the span identified by TRC021.

## Summary report

The text and JSON reports include counts, exclusive time, median and p95 latency by tool and model, failure classes, root-cause groups, estimated parallel savings, and counts from the existing trace checks.
When spans declare `depends_on`, the report also shows the longest path through those recorded operation dependencies.
Summary lists are limited to the largest or first entries; the JSON report contains all trajectory findings.
The summary includes failures and timing counts associated with existing checks so that the overall picture remains visible, without emitting duplicate findings.

Reports include tool and model names, trace identifiers, and file paths after scrubbing, but do not include prompts, tool payloads, or raw error messages.

## Limitations

The analysis depends on recorded timestamps, errors, and annotations.
If a trace does not record error handling, a handled error can appear unhandled; add `error.handled` to record that handling.
Parallel savings are estimates and assume that all calls in a group can run concurrently.
Missing or negative durations are ignored for timing analysis.

Examples are available in `tests/fixtures/trajectory_analysis/unsafe/agent_trace.json` and `tests/fixtures/trajectory_analysis/safe/agent_trace.json`.
