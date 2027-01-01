# Local agent inventory

`remmap inventory` lists user-level AI agent clients and their MCP servers, skills, and plugins, then passes the collected items to RemMap's existing MCP, skill, and plugin checks.

~~~bash
# Preview the supported locations without accessing your home directory.
remmap inventory --list-locations

# Inventory known locations and run all three checks.
remmap inventory --allow-user-inventory

# Report JSON for selected clients.
remmap inventory --allow-user-inventory --client claude-code --client cursor --format json

# List items without running checks.
remmap inventory --allow-user-inventory --inventory-only

# Run only selected checks and fail if high or critical findings exist.
remmap inventory --allow-user-inventory --scanners mcp plugins --fail-on high

# Use another home directory, such as a copied test home.
remmap inventory --allow-user-inventory --home ./example-home
~~~

This is an optional command in the AI Security module. Other RemMap commands do not start this inventory. The Python API requires the same opt-in:

~~~python
from remmap.inventory import discover_inventory

report = discover_inventory(allow_user_inventory=True, clients=["cursor"])
~~~

## Collected items

- **Clients and MCP servers:** fixed JSON and TOML configuration files for supported clients, including macOS, Linux, and Windows conventions. Run `--list-locations` for the full list. Each server reports its name, source, transport, executable name or endpoint origin, enabled state, and counts of environment and header entries.
- **Skills:** only files named `SKILL.md` under the listed user skill directories and discovered plugins.
- **Plugins:** Claude Code and Codex plugin caches, local Claude Code plugins, Cursor plugins, and Gemini CLI extensions. For each plugin, the command reads its manifest, the default `mcp.json`, `.mcp.json`, and `hooks/hooks.json` files, and bundled `SKILL.md` files.

The checks reuse the existing scanners. MCP checks cover configuration-level rules, skill checks cover SKL001–SKL010, and plugin checks cover the collected default component files. Hook scripts and custom component paths are not read. YAML configuration files identify the client by their presence but are not read.

Traversal is bounded by file size, total size, number of files, directory entries, and depth. Skipped or partial items appear under `warnings`.

## Privacy

- Nothing in the home directory is accessed unless `--allow-user-inventory` is given.
- The command is read-only and local-only. It writes its report to standard output and does not use the network, start subprocesses, or write a cache or temporary files.
- It reads only the known agent locations described above. It does not read credential stores, conversation history, personal instruction files, or arbitrary files referenced by a configuration.
- Symbolic links and hard links below the selected home directory are skipped, as are special files. Linked skills appear in the warnings as skipped.
- Configuration files are parsed in memory. Environment and header values are discarded rather than passed to scanners, and only their counts are reported.
- The report omits command arguments and source excerpts. Endpoint URLs are reduced to their origin, paths are relative to the home directory, and project paths are not reported. Remaining output is redacted for recognizable credentials and email addresses. Findings contain the canonical rule description rather than source text.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Inventory completed, including when some items were skipped. |
| 1 | A finding meets or exceeds the requested `--fail-on` threshold. The default is `none`. |
| 2 | Opt-in is missing, an option is invalid, or the selected home directory cannot be accessed. |
