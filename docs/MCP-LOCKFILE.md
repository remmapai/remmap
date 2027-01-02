# MCP tool-definition lockfile

Pin approved MCP tool definitions in a committed lockfile and check later changes in CI. The command is offline: it does not start MCP servers, contact a model, or make network requests.

```bash
remmap mcp lock tools.json
git add tools.json remmap-mcp.lock.json

remmap mcp lock --check
remmap mcp lock --check --format json
remmap scan . --modules mcp-lock --fail-on critical
```

`remmap mcp lock` writes `remmap-mcp.lock.json` in the current directory by default. Review the tool definitions before creating the lockfile, and commit the lockfile together with those definitions. The lockfile stores SHA-256 hashes of each complete tool definition and of each field, plus the approved definitions so later checks can show readable differences. Server commands, environment variables, and headers outside the tool definitions are not copied into the lockfile.

## Supported inputs

- JSON manifests with a `tools` array, and JSON arrays of tool definitions.
- Recorded JSON-RPC `tools/list` responses.
- `.jsonl` and `.ndjson` recordings, and JSON arrays of recorded messages. Paginated responses in one recording are combined; an incomplete recording that ends with `nextCursor` is rejected.
- MCP server configurations containing tool definition objects under `mcpServers`, `mcp_servers`, or `servers`.

Tools are identified by file, server, and tool name. The same tool name on different servers is pinned separately. Object key order, file formatting, and tool order do not affect the result. Changes to names, descriptions, input and output schemas, annotations, titles, and other definition fields are detected.

`remmap mcp lock` accepts multiple files or directories. With no path, it discovers tool definitions in the current directory. Directory discovery includes JSON and JSONL files containing tool definitions with `inputSchema` (or a named tool with `outputSchema`). It skips tests, fixtures, dependency directories, and symbolic links. Pass a file directly to pin it or to include a fixture; explicit files may also contain tool definitions without a schema.

The lockfile records its inputs relative to its own directory. Put the lockfile in a directory that contains all of its inputs. Use `--lockfile` to choose another location:

```bash
remmap mcp lock services/weather --lockfile services/weather/remmap-mcp.lock.json
remmap mcp lock --check --lockfile services/weather/remmap-mcp.lock.json
```

## Checking and updating

`--check` never writes files. Without additional paths, it checks every input recorded in the lockfile. For a recorded directory, newly discovered tool definition files are also checked.

| Exit code | Meaning |
|---|---|
| 0 | The lockfile was written, or the current definitions match it. |
| 1 | Tool definitions were added, removed, or changed. |
| 2 | Invalid arguments, a missing or invalid lockfile, or an input that cannot be verified. |

Text output lists each added and removed tool and shows old and new values for changed fields, including nested schema descriptions. Control characters are escaped. JSON output contains the same changes in a structured form.

An existing lockfile is not overwritten unless you pass `--force`. After reviewing and approving a change, regenerate the lockfile and commit it:

```bash
remmap mcp lock tools.json --force
```

Regeneration uses the paths supplied to that command, so repeat the desired input paths.

## Scan rules

Enable the `mcp-lock` module with `remmap scan . --modules mcp-lock --fail-on critical`, alone or together with other modules. It is excluded from default scans and every preset profile. The scanner finds `remmap-mcp.lock.json` files below the scan directory, including nested projects. Scanning a lockfile or a pinned manifest directly checks the corresponding lockfile.

| Rule | Severity | Detection |
|---|---|---|
| MMON003 | Critical | A tool was added, removed, or renamed compared with the approved lockfile. |
| MMON004 | Critical | An existing tool's description, schema, annotations, or other fields changed. |
| MMON007 | Critical | The lockfile is missing or invalid, or a pinned input is missing or cannot be read. |

Duplicate JSON keys, duplicate tool names, malformed definitions, and lockfile paths outside the lockfile directory are rejected. Explicit input files and previously pinned files must not be symbolic links.

The lockfile itself is not signed. Require review of changes to both the tool definitions and the committed lockfile. This feature compares saved definitions; it does not extract tool definitions from source code or enforce the lockfile during live MCP sessions.

To audit a directory or file literally named `lock`, use `remmap mcp ./lock`.

## Continuous integration

```yaml
- name: Check approved MCP tool definitions
  run: remmap mcp lock --check
```
