# Context compression opportunities

Find repeated instructions, routine logs, and excess whitespace in prompts and agent instruction files:

```
remmap optimize . --offline
remmap optimize . --offline --format json
```

The checks are part of the **optimization** and **finops** modules and also run with `remmap scan . --modules optimization --offline`. Analysis is local and read-only: it does not send prompts to a model or modify files. All four rules emit informational findings. To disable one or more checks, use `remmap optimize . --offline --ignore-rule OPT029,OPT032`. Disabling the containing modules disables these checks along with the other optimization checks.

| Rule | Detection |
|---|---|
| OPT029 | Repeated imperative instructions within the same section of a file, or long decorative separators repeated at least three times in that section. |
| OPT030 | Runs of at least eight consecutive labeled log entries, with or without timestamps. The estimate retains the first and last entries and all warnings and errors, and accounts for the summary text replacing routine INFO, DEBUG, and TRACE entries. |
| OPT031 | Excess blank lines, repeated internal spaces, or trailing padding in prose. A finding requires an estimated saving of at least ten tokens. |
| OPT032 | Identical short instructions shared by different prompt, skill, or system instruction files. |

## Supported files

Supported files include `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `SKILL.md`, `.cursorrules`, `.github/copilot-instructions.md`, `system_prompt.txt`, `*.prompt.md`, `*.instructions.md`, `Cursor rule files`, and Markdown or text files under `prompts/` or `skills/` directories. Generic documentation such as README files and ordinary source files is excluded by these checks. Directory scans exclude test and example directories and symbolic links; an explicitly selected test or example file can still be analyzed.

## Estimates

Findings include `metadata.estimated_tokens_saved` and `metadata.estimated_characters_saved`. Text savings use RemMap's deterministic token estimator, so the same input produces the same result without downloading a tokenizer. Whitespace uses a separate estimate because that tokenizer combines newline runs and ignores horizontal spaces: each excess horizontal character counts as one unit, each excess blank line counts as two units, and the total is divided by four with rounding.

The estimates describe a possible reduction and vary by model tokenizer. Findings contain line numbers and counts rather than excerpts of the prompt. Content suggested for removal by one of these checks is not counted again by a later compression check.

Cross-file matches between files that are not known to load together are conditional savings. Skill files are loaded on demand, so cross-file findings in a skill are also conditional. Conditional savings are stored in `metadata.estimated_conditional_tokens_saved` and excluded from the per-turn total.

## Precision

The duplicate checks ignore differences in whitespace, letter case outside inline code, and unordered list markers. Within a file, repeated instructions in different sections are retained because they may apply to different tasks. Example, conditional, and reference sections are excluded from duplicate detection.

Code blocks, frontmatter, quotations, tables, and HTML comments are preserved. Logs are also recognized inside unlabeled fences and fences labeled log or logs. Log analysis is disabled when the document asks to preserve, count, or reproduce complete logs, and whitespace analysis is disabled when the document requires preserving formatting.

Long duplicate paragraphs across files remain covered by OPT006, and large fenced data blocks remain covered by OPT007.

Review findings before editing. Keep duplicated instructions when a prompt or skill must remain self-contained, and keep complete logs when the task depends on every entry.

OPT031 also preserves converted code listings that begin at least three consecutive lines with sequential line numbers, either bare or followed by a colon or vertical bar. OPT032 excludes navigation instructions about the current document and introductory lines ending in a colon before a list, table, or code block. If relative links in otherwise identical instructions resolve to different files, those instructions are not treated as shared.

During directory scans, OPT032 excludes files in `bench`, `benchmark`, and `benchmarks` directories from cross-file duplicate comparisons.
