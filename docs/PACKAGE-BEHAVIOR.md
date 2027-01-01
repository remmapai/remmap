# AI package installation behavior

The optional `deps-behavior` module performs an offline behavioral audit of installation hooks in AI, MCP, and agent packages.
It complements the dependency checks DEP001-DEP016 by following installation commands into local scripts and imports.

```bash
remmap scan . --modules deps-behavior
remmap scan . --modules deps,deps-behavior --format sarif --fail-on high
remmap scan ./node_modules/example-mcp/package.json --modules deps-behavior
```

The module is excluded from default scans and preset profiles.

| Rule | Check | Remediation |
|---|---|---|
| PBH001 | Network Access During AI Package Installation | Remove network access from installation hooks or require an explicit, documented setup step after installation. |
| PBH002 | Command Execution During AI Package Installation | Replace installation-time command execution with packaged, prebuilt files and review any command that must remain. |
| PBH003 | Encoded Payload During AI Package Installation | Remove the encoded payload and use readable installation code that can be reviewed before installation. |
| PBH004 | Credential or Environment Collection During AI Package Installation | Stop the installation, remove the package, and rotate any credentials exposed to its installation scripts. |
| PBH005 | Binary Download During AI Package Installation | Use platform-specific package artifacts with verified integrity, or download optional binaries only through an explicit user action. |

## Supported packages

- npm `package.json` hooks: `preinstall`, `install`, `postinstall`, `prepublish`, `preprepare`, and `prepare`.
  The scanner follows local JavaScript, TypeScript, Python, and shell scripts, inline interpreter commands, relative imports, and npm, pnpm, or Yarn script references.
- Python `setup.py`, including custom installation commands, and in-tree build backends declared through `build-system.backend-path` in `pyproject.toml`.
- Installed npm dependencies under `node_modules`, which this module reads without executing them.
  Other dependency directories, including Python virtual environments, are skipped unless an individual package is selected.

A package is in scope when its name or keywords identify AI, MCP, or agent functionality, or when its runtime, optional, or peer dependencies include a recognized AI or MCP library.
Installed npm dependencies of an in-scope AI project are also checked.
Development-only dependencies do not by themselves bring a package into scope.
Unrelated packages and npm scripts that run separately from installation, such as `start` and `test`, are ignored.

## What is reported

- **PBH001** reports network requests, socket connections, and download commands during installation.
  Requests limited to loopback addresses are ignored.
- **PBH002** reports operating-system commands executed by installation code and pipelines that send downloaded content directly to an interpreter.
  Recognized local build commands, such as compiling native extensions or reading a Git revision, are ignored.
- **PBH003** reports execution of decoded data and decoding of encoded content that contains commands, network addresses, or credential locations.
  Decoding ordinary data, such as an image, does not by itself produce a finding.
- **PBH004** reports reading credential files and serializing or transmitting bulk environment data or secret environment values.
  Reading a single environment setting for local configuration, or passing the inherited environment to a child process, is ignored.
- **PBH005** reports downloading executable files or archives and making downloaded content executable.
  A binary download produces PBH005 instead of a separate PBH001 finding for the same script.

Findings identify the installation entry point and do not copy the inspected script or credential values into evidence.

## Example

Prefer installation hooks that only perform local preparation:

```json
{
  "name": "example-mcp",
  "version": "1.0.0",
  "scripts": {
    "postinstall": "node scripts/prepare.js"
  }
}
```

For CI, the pre-commit framework, or a GitHub Actions step, run the module before installing dependencies to inspect the project's own hooks.
Run it again after installing dependencies to inspect the installed packages:

```yaml
- run: remmap scan . --modules deps,deps-behavior --format sarif --fail-on high
```

An agent can run the same command and read the SARIF or JSON output.

## Context and limitations

Directory scans skip tests, fixtures, and Python virtual environments. A manifest can still be selected directly.
The scanner does not follow symlinked directories or installation references and does not follow references outside the package directory.
Each installation entry group follows at most 64 scripts and commands, and files larger than 2 MiB are not read.

Python analysis examines code reachable when an installation entry point or custom build backend is loaded, together with recognized installation command classes.
This is static analysis of local files. It does not execute packages, download dependencies, inspect packed archives, or prove that a package is free of malicious behavior.
Legitimate packages can download optional components during installation; review each finding in the context of the package.
