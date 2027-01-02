"""Detect mutable MCP server packages launched through alternative package runners."""
from __future__ import annotations

import re

_NPM_PIN = re.compile(r"^(?:@[^/@\s]+/)?[^/@\s]+@\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
_PY_PIN = re.compile(r"(?:==|@)\s*\d+\.\d+(?:\.\d+)*(?:[-+][0-9A-Za-z.-]+)?$")
_SHA = re.compile(r"(?:[#@/]|/archive/)[0-9a-fA-F]{40}(?:\.tar\.gz)?$")
_MUTABLE_TAGS = {"latest", "main", "master", "edge", "nightly", "stable", "dev", "develop"}


def _base(command: str) -> str:
    name = re.split(r"[/\\]", command.strip())[-1].lower()
    return re.sub(r"\.(?:exe|cmd|bat)$", "", name)


def _container(args: list[str]) -> tuple[str, str] | None:
    if args[:2] == ["container", "run"]:
        rest = args[2:]
    elif args[:1] == ["run"]:
        rest = args[1:]
    else:
        return None
    takes_value = {
        "-e", "--env", "--env-file", "-v", "--volume", "--mount", "-p", "--publish",
        "-w", "--workdir", "-u", "--user", "--name", "--network", "--net", "--entrypoint",
        "--platform", "--pull", "-l", "--label", "--label-file", "--add-host", "--cap-add",
        "--cap-drop", "--security-opt", "--tmpfs", "--device", "--hostname", "-h",
        "--memory", "-m", "--cpus", "--restart", "--log-driver", "--log-opt", "--pid",
        "--ipc", "--ulimit", "--dns", "--volumes-from", "--cidfile", "--group-add",
        "--stop-timeout", "--shm-size", "--userns", "--runtime", "--secret",
    }
    i = 0
    while i < len(rest):
        a = rest[i]
        if a == "--":
            i += 1
            break
        if a == "--pull" and i + 1 < len(rest) and rest[i + 1] == "never":
            return None
        if a == "--pull=never":
            return None
        if a in takes_value:
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        break
    if i >= len(rest):
        return None
    image = rest[i]
    if not image or any(c in image for c in ("$", "{", "}", "<", ">")):
        return None
    if re.search(r"@sha256:[0-9a-fA-F]{64}$", image) or re.fullmatch(r"(?:sha256:)?[0-9a-fA-F]{64}", image):
        return None
    last = image.rsplit("/", 1)[-1]
    if ":" not in last or last.rsplit(":", 1)[1].lower() in _MUTABLE_TAGS:
        return image, "container"
    return None


def fixed_windows_launch(command: str, args: list[str]) -> list[str] | None:
    """Return the inner invocation for a fixed cmd /c launch without shell syntax."""
    base = re.split(r"[/\\]", command.strip())[-1].lower()
    if base not in {"cmd", "cmd.exe"} or len(args) < 2 or args[0].lower() != "/c":
        return None
    inner = list(args[1:])
    for value in inner:
        if not value or re.search(r"""[&|<>^%!$(){};*?"'\x60\x00-\x1f\x7f]""", value):
            return None
    if len(inner) == 1:
        inner = inner[0].split(" ")
        if any(not value for value in inner):
            return None
    elif any(any(ch.isspace() for ch in value) for value in inner):
        return None
    executable = inner[0].lower()
    allowed = {
        "npx", "npx.cmd", "node", "node.exe", "uvx", "uvx.exe", "pipx", "pipx.exe",
        "python", "python.exe", "python3", "python3.exe", "bun", "bun.exe",
        "bunx", "bunx.cmd", "deno", "deno.exe",
    }
    if executable not in allowed:
        return None
    nested = {
        "cmd", "cmd.exe", "sh", "sh.exe", "bash", "bash.exe", "zsh", "powershell",
        "powershell.exe", "pwsh", "pwsh.exe", "wscript", "cscript", "call", "start",
    }
    for value in inner[1:]:
        lower = value.lower()
        leaf = re.split(r"[/\\]", lower)[-1]
        if leaf in nested:
            return None
        option = lower.split("=", 1)[0]
        if option in {
            "-c", "--call", "-e", "--eval", "-p", "--print", "--interactive",
            "--inspect", "--inspect-brk", "--require", "-r", "--import", "--loader",
            "eval",
        }:
            return None
    return inner


def alternative_mcp_launch(command: str, args: list[str], depth: int = 0) -> tuple[str, str] | None:
    """Return (mutable package, launcher), or None for pinned, local, or unrelated launches."""
    if depth > 3 or not command:
        return None
    base = _base(command)
    args = list(args)
    if base == "cmd":
        fixed = fixed_windows_launch(command, args)
        if fixed is not None and len(args) == 2:
            args = ["/c", *fixed]
        for i, a in enumerate(args):
            if a.lower() in {"/c", "/k", "//c", "//k"}:
                if i + 1 < len(args):
                    inner, tail = args[i + 1], args[i + 2:]
                    ib = _base(inner)
                    if ib in {"npx", "uvx", "pipx"}:
                        return _package(inner, tail, ib, python=ib in {"uvx", "pipx"})
                    return alternative_mcp_launch(inner, tail, depth + 1)
                return None
        return None
    if base in {"docker", "podman"}:
        found = _container(args)
        return (found[0], base) if found else None
    if base in {"bunx", "pnpx"}:
        return _package(command, args, base)
    prefixes = {
        ("bun", "x"): False,
        ("pnpm", "dlx"): False,
        ("yarn", "dlx"): False,
        ("npm", "exec"): False,
        ("npm", "x"): False,
        ("uv", "tool"): True,
    }
    if len(args) >= 1 and (base, args[0]) in prefixes:
        python = prefixes[(base, args[0])]
        rest = args[1:]
        if python:
            if not rest or rest[0] != "run":
                return None
            rest = rest[1:]
        if base == "npm" and any(a in {"--no", "--offline", "--no-install", "--package-lock-only"} for a in rest):
            return None
        if any(a in {"--call", "-c"} or a.startswith("--call=") for a in rest) and base == "npm":
            return None
        return _package(command, rest, base + " " + args[0] + (" run" if python else ""), python=python)
    return None


def _package(command: str, args: list[str], launcher: str, python: bool = False) -> tuple[str, str] | None:
    value_flags = {
        "--prefix", "--cache", "--userconfig", "--registry", "--cwd", "--dir",
        "--python", "--index-url", "--extra-index-url", "--directory", "--project",
        "--with", "--with-requirements", "--filter", "-w",
    }
    selected: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a in {"-p", "--package", "--from"}:
            if i + 1 < len(args):
                selected.append(args[i + 1])
            i += 2
            continue
        if a.startswith(("--package=", "--from=")):
            selected.append(a.split("=", 1)[1])
            i += 1
            continue
        if a in value_flags:
            i += 2
            continue
        if a == "--":
            i += 1
            continue
        if a.startswith("-"):
            i += 1
            continue
        if not selected:
            selected.append(a)
        break

    for package in selected:
        if not package or package.startswith((".", "/", "~", "file:")) or re.match(r"^[A-Za-z]:[/\\]", package):
            continue
        if any(c in package for c in ("$", "{", "}", "<", ">")):
            continue
        if package.endswith(".whl") or _SHA.search(package):
            continue
        if _NPM_PIN.fullmatch(package) or (python and _PY_PIN.search(package)):
            continue
        if package.startswith("npm:") and _NPM_PIN.fullmatch(package[4:]):
            continue
        return package, launcher
    return None
