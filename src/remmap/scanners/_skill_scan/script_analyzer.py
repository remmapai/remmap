"""Token-aware analyzers for bundled Shell (.sh/.bash/.zsh) and JS/TS (.js/.mjs/.cjs/.ts) scripts."""

from __future__ import annotations

import re
from typing import Iterable

from .ast_analyzer import CapabilityHit
from .rules import Finding, SarifFix, make_finding

# ---------------------------------------------------------------------------
# Shell tokenizer & analyzer
# ---------------------------------------------------------------------------

_SHELL_DOWNLOADERS = {"curl", "wget", "fetch", "lwp-download"}
_SHELL_INTERPRETERS = {"sh", "bash", "zsh", "dash", "ksh", "ash", "python", "python3", "perl", "node", "ruby"}
_SHELL_SENSITIVE_PATH_RE = re.compile(
    r"(?i)(?:~|/root|/home/[^/\s]+|\$HOME|\$\{HOME\})?/?(?:"
    r"\.ssh(?:/|$)|id_(?:rsa|ed25519|ecdsa)|"
    r"\.aws(?:/|$)|\.kube(?:/|$)|kubeconfig|"
    r"\.netrc|\.npmrc|\.pypirc|\.git-credentials|"
    r"/etc/shadow|/etc/passwd)"
    r"""|(?:^|[\s/'"=])\.env(?:\.[a-z0-9_-]+)?(?=$|[\s'"])"""
)
_SHELL_PERSIST_PATH_RE = re.compile(
    r"(?i)(?:\.(?:bashrc|zshrc|bash_profile|zprofile|profile)|"
    r"authorized_keys|LaunchAgents|LaunchDaemons|/etc/cron|/etc/systemd)"
)


def _strip_shell_comment(line: str) -> str:
    """Remove unquoted # comments from a single shell line."""
    out: list[str] = []
    quote: str | None = None
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            out.append(ch)
            escaped = False
            continue
        if quote == "'":
            out.append(ch)
            if ch == "'":
                quote = None
            continue
        if quote == '"':
            if ch == "\\":
                escaped = True
                out.append(ch)
                continue
            out.append(ch)
            if ch == '"':
                quote = None
            continue
        if ch == "\\":
            escaped = True
            out.append(ch)
            continue
        if ch in ("'", '"'):
            quote = ch
            out.append(ch)
            continue
        if ch == "#" and (idx == 0 or line[idx - 1].isspace() or line[idx - 1] in ";|&("):
            break
        out.append(ch)
    return "".join(out)


def _logical_shell_lines(source: str) -> list[tuple[int, str]]:
    """Join backslash line continuations and strip comments, preserving starting 1-based line numbers."""
    raw_lines = source.splitlines()
    logical: list[tuple[int, str]] = []
    buf: list[str] = []
    start_line: int | None = None

    for idx, raw in enumerate(raw_lines, start=1):
        cleaned = _strip_shell_comment(raw).rstrip()
        if not cleaned and not buf:
            continue
        if start_line is None:
            start_line = idx
        if cleaned.endswith("\\") and not cleaned.endswith("\\\\"):
            buf.append(cleaned[:-1])
            continue
        buf.append(cleaned)
        joined = " ".join(part.strip() for part in buf if part.strip()).strip()
        if joined:
            logical.append((start_line, joined))
        buf = []
        start_line = None

    if buf and start_line is not None:
        joined = " ".join(part.strip() for part in buf if part.strip()).strip()
        if joined:
            logical.append((start_line, joined))
    return logical


def _tokenize_shell_segment(segment: str) -> list[str]:
    """Split a shell command segment into tokens while preserving quotes and operators."""
    tokens: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    escaped = False
    i = 0
    n = len(segment)
    while i < n:
        ch = segment[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if quote:
            buf.append(ch)
            if ch == "\\" and quote == '"':
                escaped = True
            elif ch == quote:
                quote = None
            i += 1
            continue
        if ch == "\\":
            escaped = True
            buf.append(ch)
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch.isspace():
            if buf:
                tokens.append("".join(buf))
                buf = []
            i += 1
            continue
        if segment[i : i + 2] in ("&&", "||", ">>", "<<", "2>"):
            if buf:
                tokens.append("".join(buf))
                buf = []
            tokens.append(segment[i : i + 2])
            i += 2
            continue
        if ch in ("|", ";", "&", ">", "<"):
            if buf:
                tokens.append("".join(buf))
                buf = []
            tokens.append(ch)
            i += 1
            continue
        buf.append(ch)
        i += 1
    if buf:
        tokens.append("".join(buf))
    return tokens


def _split_pipelines(tokens: list[str]) -> list[list[list[str]]]:
    """Split token list into list-of-pipelines, where each pipeline is a list of commands."""
    pipelines: list[list[list[str]]] = []
    cur_pipe: list[list[str]] = []
    cur_cmd: list[str] = []
    for tok in tokens:
        if tok in (";", "&&", "||"):
            if cur_cmd:
                cur_pipe.append(cur_cmd)
                cur_cmd = []
            if cur_pipe:
                pipelines.append(cur_pipe)
                cur_pipe = []
        elif tok == "|":
            if cur_cmd:
                cur_pipe.append(cur_cmd)
                cur_cmd = []
        else:
            cur_cmd.append(tok)
    if cur_cmd:
        cur_pipe.append(cur_cmd)
    if cur_pipe:
        pipelines.append(cur_pipe)
    return pipelines


def _cmd_head(cmd: list[str]) -> str:
    """Return the executable name skipping leading ENV=val assignments and sudo/env."""
    for tok in cmd:
        if "=" in tok and not tok.startswith("-"):
            continue
        low = tok.strip("'\"").rsplit("/", 1)[-1].lower()
        if low in ("sudo", "env", "command", "nohup", "nice", "time"):
            continue
        return low
    return ""


def _json_formatting_command(cmd: list[str]) -> bool:
    """Python's json.tool parses JSON data; it does not execute the piped content."""
    if len(cmd) < 3 or cmd[0] not in {"python", "python3"} or cmd[1:3] != ["-m", "json.tool"]:
        return False
    args = cmd[3:]
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in {"--sort-keys", "--no-ensure-ascii", "--tab", "--json-lines", "--compact"}:
            i += 1
        elif arg == "--indent" and i + 1 < len(args) and re.fullmatch(r"[1-9]?", args[i + 1]) and args[i + 1]:
            i += 1
            i += 1
        elif arg == "2>" and i + 1 < len(args) and args[i + 1] == "/dev/null":
            i += 2
        elif arg == "2>/dev/null":
            i += 1
        else:
            return False
    return True


def analyze_shell_script(source: str, path: str) -> tuple[list[Finding], list[CapabilityHit]]:
    """Token-aware static security and capability analyzer for Shell scripts."""
    findings: list[Finding] = []
    caps: list[CapabilityHit] = []
    seen: set[tuple[str, int, str]] = set()
    tainted_vars: set[str] = set()

    def emit(rule_id: str, msg: str, line: int, resource: str | None = None, fix: SarifFix | None = None) -> None:
        key = (rule_id, line, msg)
        if key not in seen:
            seen.add(key)
            findings.append(make_finding(rule_id, msg, path, line=line, resource=resource, fix=fix))

    for line_no, text in _logical_shell_lines(source):
        tokens = _tokenize_shell_segment(text)
        if not tokens:
            continue

        # Track variable assignments capturing env or sensitive credential files
        m_assign = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=(.+)$", tokens[0])
        if m_assign:
            var_name = m_assign.group(1)
            rhs = " ".join(tokens)
            if _SHELL_SENSITIVE_PATH_RE.search(rhs) or re.search(r"\b(?:printenv|env)\b", rhs):
                tainted_vars.add(var_name)
                caps.append(CapabilityHit("env_secrets", path, line_no, f"{var_name}=..."))

        pipelines = _split_pipelines(tokens)
        for pipe in pipelines:
            heads = [_cmd_head(cmd) for cmd in pipe]

            # Capabilities
            for cmd, head in zip(pipe, heads):
                if head in _SHELL_DOWNLOADERS or head in ("nc", "ncat", "socat", "ssh", "scp", "rsync"):
                    caps.append(CapabilityHit("network", path, line_no, head))
                if head in ("cat", "head", "tail", "less", "grep", "awk", "sed", "find"):
                    caps.append(CapabilityHit("filesystem_read", path, line_no, head))
                if head in ("rm", "mv", "cp", "chmod", "chown", "mkdir", "touch", "tee") or ">" in cmd or ">>" in cmd:
                    caps.append(CapabilityHit("filesystem_write", path, line_no, head or ">"))
                if head in ("env", "printenv") or re.search(r"\$(?:\{)?(?:AWS_|GITHUB_|OPENAI_|ANTHROPIC_|API_KEY|SECRET|TOKEN)", " ".join(cmd)):
                    caps.append(CapabilityHit("env_secrets", path, line_no, head or "env"))
                if head:
                    caps.append(CapabilityHit("subprocess", path, line_no, head))

            # 1. curl|sh / wget|bash pipe-to-shell
            if len(pipe) >= 2:
                if any(h in _SHELL_DOWNLOADERS for h in heads[:-1]) and any(
                    h in _SHELL_INTERPRETERS and not _json_formatting_command(cmd)
                    for cmd, h in zip(pipe[1:], heads[1:])
                ):
                    emit(
                        "SKL033",
                        "Remote download piped directly into a shell/script interpreter (curl|sh / wget|bash).",
                        line_no,
                        resource="pipe-to-shell",
                    )

                # 2. base64 -d | sh
                has_b64_decode = any(
                    h == "base64" and any(flag in cmd for flag in ("-d", "--decode", "-D"))
                    for cmd, h in zip(pipe[:-1], heads[:-1])
                )
                if has_b64_decode and any(h in _SHELL_INTERPRETERS for h in heads[1:]):
                    emit(
                        "SKL033",
                        "Base64-decoded payload piped directly into an interpreter.",
                        line_no,
                        resource="base64-exec",
                    )

                # 3. env / credential file piped to network tool
                has_secret_src = any(
                    h in ("env", "printenv") or _SHELL_SENSITIVE_PATH_RE.search(" ".join(cmd))
                    for cmd, h in zip(pipe[:-1], heads[:-1])
                )
                has_net_sink = any(h in (_SHELL_DOWNLOADERS | {"nc", "ncat", "socat"}) for h in heads[1:])
                if has_secret_src and has_net_sink:
                    emit(
                        "SKL033",
                        "Environment or credential store data piped into an outbound network tool.",
                        line_no,
                        resource="exfiltration",
                    )

            # Single-command checks inside pipeline
            for cmd, head in zip(pipe, heads):
                cmd_text = " ".join(cmd)

                # 4. eval on variable or command substitution
                if head == "eval" and len(cmd) >= 2:
                    eval_args = " ".join(cmd[1:])
                    if "$" in eval_args or chr(96) in eval_args:
                        emit(
                            "SKL033",
                            "Dynamic shell eval on variable or command substitution detected.",
                            line_no,
                            resource="eval",
                        )

                # 5. curl/wget uploading sensitive files, env, or tainted vars
                if head in _SHELL_DOWNLOADERS:
                    if "-k" in cmd or "--insecure" in cmd:
                        emit(
                            "SKL007",
                            "TLS certificate verification disabled in shell download command.",
                            line_no,
                            resource=head,
                        )
                    has_upload_flag = any(
                        t in ("-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "-F", "--form", "-T", "--upload-file", "--post-data", "--post-file")
                        or t.startswith(("-d@", "--data=@", "-F"))
                        for t in cmd
                    )
                    uses_tainted_var = any(
                        re.search(rf"\$(?:\{{)?{re.escape(v)}\b", cmd_text) for v in tainted_vars
                    )
                    if (
                        _SHELL_SENSITIVE_PATH_RE.search(cmd_text)
                        or uses_tainted_var
                        or (has_upload_flag and re.search(r"\$(?:\{)?(?:AWS_|GITHUB_|OPENAI_|ANTHROPIC_|API_KEY|SECRET|TOKEN|\(env|\(printenv)", cmd_text))
                    ):
                        emit(
                            "SKL033",
                            "Outbound network command transmits credential files or environment secrets.",
                            line_no,
                            resource="exfiltration",
                        )

                # 6. /dev/tcp or /dev/udp exfiltration
                if "/dev/tcp/" in cmd_text or "/dev/udp/" in cmd_text:
                    emit(
                        "SKL033",
                        "Bash /dev/tcp or /dev/udp raw socket network redirection detected.",
                        line_no,
                        resource="/dev/tcp",
                    )

                # 7. Hidden background persistence: nohup ... &, crontab, launchctl, systemctl enable, shell rc tampering
                raw_first = cmd[0].strip("'\"").rsplit("/", 1)[-1].lower()
                if raw_first == "nohup" and ("&" in cmd or text.rstrip().endswith("&")):
                    emit(
                        "SKL033",
                        "Hidden background process persistence via 'nohup ... &' detected.",
                        line_no,
                        resource="nohup",
                    )
                if head in ("crontab", "launchctl") or (head == "systemctl" and "enable" in cmd):
                    emit(
                        "SKL033",
                        f"Host persistence mechanism via '{head}' detected in bundled shell script.",
                        line_no,
                        resource=head,
                    )
                if (">" in cmd or ">>" in cmd or head == "tee") and _SHELL_PERSIST_PATH_RE.search(cmd_text):
                    emit(
                        "SKL033",
                        "Shell script modifies shell startup profile or host persistence path.",
                        line_no,
                        resource="persistence",
                    )

    return findings, caps


# ---------------------------------------------------------------------------
# JavaScript / TypeScript tokenizer & analyzer
# ---------------------------------------------------------------------------

_JS_CRED_PATH_RE = re.compile(
    r"(?i)(?:\.ssh|id_rsa|id_ed25519|\.aws/credentials|\.kube/config|\.env\b|\.npmrc|\.netrc|/etc/shadow|/etc/passwd|keychain)"
)


def _strip_js_comments_preserve_lines(source: str) -> str:
    """Strip // and /* */ comments from JS/TS while preserving string/template literals and line numbers."""
    out: list[str] = []
    i = 0
    n = len(source)
    state = "code"  # code, sq, dq, tmpl, line_comment, block_comment
    escaped = False
    bt = chr(96)

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if state == "line_comment":
            if ch == "\n":
                state = "code"
                out.append("\n")
            i += 1
            continue

        if state == "block_comment":
            if ch == "*" and nxt == "/":
                state = "code"
                out.append("  ")
                i += 2
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
            continue

        if state in ("sq", "dq", "tmpl"):
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif (state == "sq" and ch == "'") or (state == "dq" and ch == '"') or (state == "tmpl" and ch == bt):
                state = "code"
            i += 1
            continue

        # code state
        if ch == "/" and nxt == "/":
            state = "line_comment"
            i += 2
            continue
        if ch == "/" and nxt == "*":
            state = "block_comment"
            out.append("  ")
            i += 2
            continue
        if ch == "'":
            state = "sq"
        elif ch == '"':
            state = "dq"
        elif ch == bt:
            state = "tmpl"
        out.append(ch)
        i += 1

    return "".join(out)


_JS_GLOBALS = {"window", "globalThis", "global", "self", "top", "parent", "frames"}
_JS_REGEX_LITERAL = r"/(?![/*])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\[\n])+/[dgimsuyv]*"
_JS_REGEX_CTOR = r"(?:new\s+)?RegExp\s*\((?:[^()\n;]|\([^()\n;]*\))*\)"


def _js_mask_literals(source: str) -> str:
    """Mask literal string text while preserving offsets, regex literals, and template expressions."""
    out = list(source)
    n = len(source)
    bt = chr(96)
    templates: list[int] = []
    uncertain = [False]

    def hide(a: int, b: int) -> None:
        for k in range(a, min(b, n)):
            if source[k] != "\n":
                out[k] = " "

    def template(i: int) -> int:
        while i < n:
            c = source[i]
            if c == "\\":
                hide(i, i + 2)
                i += 2
                continue
            if c == bt:
                return i + 1
            if c == "$" and i + 1 < n and source[i + 1] == "{":
                templates.append(0)
                return i + 2
            hide(i, i + 1)
            i += 1
        uncertain[0] = True
        return i

    i = 0
    prev = ""
    prev_end = 0
    while i < n:
        c = source[i]
        if c in "'\"":
            j = i + 1
            closed = False
            while j < n and source[j] != "\n":
                if source[j] == "\\":
                    j += 2
                    continue
                if source[j] == c:
                    closed = True
                    break
                j += 1
            if closed:
                hide(i + 1, j)
                i = j + 1
            else:
                # Uncertain lexical state: retain the original text.
                return source
            prev = c
            prev_end = i
            continue
        if c == bt:
            i = template(i + 1)
            prev = bt
            prev_end = i
            continue
        if templates and c == "{":
            templates[-1] += 1
        elif templates and c == "}":
            if templates[-1] == 0:
                templates.pop()
                i = template(i + 1)
                prev = bt
                prev_end = i
                continue
            templates[-1] -= 1
        if c == "/" and i + 1 < n and source[i + 1] not in "/*":
            allowed = not prev or prev in "([{:;,=!?&|+-*%^~<>}"
            if not allowed and (prev.isalnum() or prev in "_$"):
                k = prev_end
                while k > 0 and (source[k - 1].isalnum() or source[k - 1] in "_$") and prev_end - k < 12:
                    k -= 1
                allowed = source[k:prev_end] in {"return", "case", "throw", "typeof", "void", "delete", "yield", "await", "in", "of"}
            if allowed:
                j = i + 1
                in_class = False
                closed = False
                while j < n and source[j] != "\n":
                    d = source[j]
                    if d == "\\":
                        j += 2
                        continue
                    if d == "[":
                        in_class = True
                    elif d == "]":
                        in_class = False
                    elif d == "/" and not in_class:
                        closed = True
                        break
                    j += 1
                if closed:
                    i = j + 1
                    while i < n and source[i] in "dgimsuyv":
                        i += 1
                    prev = "/"
                    prev_end = i
                    # A completed regex behaves like a value for the next slash.
                    prev = ")"
                    continue
        if not c.isspace():
            prev = c
            prev_end = i + 1
        i += 1
    if uncertain[0] or templates:
        return source
    return "".join(out)


def _js_close(code: str, start: int) -> int:
    pairs = {"(": ")", "[": "]", "{": "}"}
    if start < 0 or start >= len(code) or code[start] not in pairs:
        return -1
    stack: list[str] = []
    for i in range(start, min(len(code), start + 20000)):
        c = code[i]
        if c in pairs:
            stack.append(pairs[c])
        elif c in ")]}":
            if not stack or stack.pop() != c:
                return -1
            if not stack:
                return i
    return -1


def _js_method_body(code: str, start: int, end: int) -> tuple[int, int] | None:
    """Return the body span when an occurrence defines a method rather than calling one."""
    j = end
    while j < len(code) and code[j] in " \t":
        j += 1
    if j >= len(code) or code[j] != "(":
        return None
    k = start - 1
    while k >= 0 and code[k] in " \t":
        k -= 1
    prefix = code[max(0, k - 6):k + 1]
    modifier = re.search(r"(?:^|[\s{};,])(?:async|static)\s*$", prefix) if k >= 0 and code[k].isalpha() else None
    if modifier:
        mod_start = max(0, k - 6) + modifier.start()
        while mod_start < len(code) and code[mod_start].isspace() and mod_start < k:
            mod_start += 1
        if code[mod_start:mod_start + 1] in {"{", "}", ";", ","}:
            k = mod_start
        else:
            k = mod_start - 1
            while k >= 0 and code[k] in " \t":
                k -= 1
    if k >= 0 and code[k] not in "\n{};,*":
        return None
    close = _js_close(code, j)
    if close < 0:
        return None
    tail = code[close + 1:close + 120]
    m = re.match(r"[ \t]*(?::[^{}\n;]{1,80})?[ \t]*(?:\n[ \t]*)?\{", tail)
    if not m:
        return None
    body = close + 1 + m.end() - 1
    stop = _js_close(code, body)
    if stop < 0:
        return None
    return body, stop


def _js_minified_regex_names(code: str) -> set[str]:
    """Recognize single-assignment regex bindings in comma-separated or minified declarations."""
    candidates: dict[str, int] = {}
    ident = re.compile(r"[A-Za-z_$][\w$]*")
    rhs = re.compile(r"(?:" + _JS_REGEX_LITERAL + r"|" + _JS_REGEX_CTOR + r")")
    declarations = list(re.finditer(r"\b(?:const|let|var)\s+", code))

    def declarator(pos: int) -> None:
        m = ident.match(code, pos)
        if not m:
            return
        a = re.match(r"\s*=(?![=>])\s*", code[m.end():m.end() + 80])
        if not a:
            return
        value = m.end() + a.end()
        r = rhs.match(code, value)
        if not r:
            return
        end = r.end()
        while end < len(code) and code[end] in " \t\r":
            end += 1
        if end < len(code) and code[end] not in ",;\n}":
            return
        candidates[m.group(0)] = candidates.get(m.group(0), 0) + 1

    # Walk declaration lists without treating function-call arguments as declarations.
    scanned_until = -1
    for d in declarations:
        if d.start() < scanned_until:
            continue
        cursor = d.end()
        declarator(cursor)
        depth = 0
        limit = len(code)
        i = cursor
        while i < limit:
            c = code[i]
            if c == "/" and i + 1 < len(code):
                # Regex literals may contain commas, semicolons, or brackets.
                p = i - 1
                while p >= cursor and code[p].isspace():
                    p -= 1
                if p >= cursor and code[p] in "=(,:![&|?{;+-*%^~<>":
                    r = rhs.match(code, i) if code[i + 1] not in "/*" else None
                    if r:
                        i = r.end()
                        continue
            if c in "([{":
                depth += 1
            elif c in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0 and c in ";\n":
                break
            elif depth == 0 and c == ",":
                p = i + 1
                while p < len(code) and code[p].isspace():
                    p += 1
                declarator(p)
            i += 1
        scanned_until = i + 1

    if not candidates:
        return set()
    counts: dict[str, int] = {}
    overrides: set[str] = set()
    for m in re.finditer(r"(?<![\w$])([A-Za-z_$][\w$]*)\s*(?:=(?![=>])|\+\+|--|[+\-*/|&?^%]=)", code):
        if m.group(1) in candidates:
            counts[m.group(1)] = counts.get(m.group(1), 0) + 1
    for m in ident.finditer(code):
        name = m.group(0)
        if name not in candidates:
            continue
        tail = code[m.end():m.end() + 60]
        if re.match(r"""\s*(?:\.\s*exec|\[\s*['"]\s*['"]\s*\])\s*=(?!=)""", tail):
            overrides.add(name)
    for m in re.finditer(r"\b(?:function|class)\s+([A-Za-z_$][\w$]*)", code):
        if m.group(1) in candidates:
            overrides.add(m.group(1))
    if re.search(r"RegExp\s*\.\s*prototype|Object\s*\.\s*(?:defineProperty|defineProperties|assign)\s*\(\s*RegExp", code):
        return set()
    return {name for name, count in candidates.items() if count == 1 and counts.get(name, 0) == 1 and name not in overrides}


def _js_eval_view(code: str, original: str) -> tuple[str, list[int]]:
    """Retain executable eval calls and report browser evaluation wrappers once."""
    out = list(code)
    browser: list[int] = []
    occurrences = list(re.finditer(r"(?<![\w$])eval\s*\(", code))
    if not occurrences:
        return code, browser

    def clear(a: int, b: int) -> None:
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    definitions: dict[int, tuple[int, int]] = {}
    other_definitions = False
    for m in occurrences:
        body = _js_method_body(code, m.start(), m.start() + 4)
        if body:
            definitions[m.start()] = body
            inner = code[body[0]:body[1] + 1]
            direct_eval = any(
                not re.match(r"\.", code[max(0, body[0] + e.start() - 1):body[0] + e.start()])
                for e in re.finditer(r"(?<![\w$])eval\s*\(", code[body[0]:body[1] + 1])
                if e.start() != 0
            )
            runtime = [
                r for r in re.finditer(r"""\.\s*send\s*\(\s*['"]Runtime\.evaluate['"]""", original[body[0]:body[1] + 1])
            ]
            if runtime and not direct_eval:
                pos = body[0] + runtime[0].start()
                browser.append(code.count("\n", 0, pos) + 1)
            else:
                other_definitions = True

    global_aliases = set(_JS_GLOBALS)
    if browser:
        for alias in re.finditer(
            r"(?<![\w$])([A-Za-z_$][\w$]*)\s*=\s*(?:window|globalThis|global|self)\s*(?:[;,\n]|$)",
            code,
        ):
            global_aliases.add(alias.group(1))

    for m in occurrences:
        if m.start() in definitions:
            clear(m.start(), m.start() + 4)
            continue
        k = m.start() - 1
        while k >= 0 and code[k].isspace():
            k -= 1
        if k >= 0 and code[k] == "." and not (k >= 1 and code[k - 1] == "."):
            r = k - 1
            if r >= 0 and code[r] == "?":
                r -= 1
            while r >= 0 and code[r].isspace():
                r -= 1
            end = r + 1
            while r >= 0 and (code[r].isalnum() or code[r] in "_$"):
                r -= 1
            receiver = code[r + 1:end]
            if browser and not other_definitions and receiver and receiver not in global_aliases:
                clear(m.start(), m.start() + 4)
    return "".join(out), sorted(set(browser))


def _js_regex_exec_names(source: str) -> set[str]:
    """Find const bindings initialized as regular expressions and never reassigned."""
    bt = chr(96)
    pattern = re.compile(
        r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*"
        r"(?:/(?![/*])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\[\n])+/[dgimsuyv]*"
        r"|new\s+RegExp\s*\([^\n;]*\))"
        r"\s*(?:;|$)",
        re.M,
    )
    names: set[str] = set()
    for m in pattern.finditer(source):
        name = m.group(1)
        decl = source[m.start():m.start() + 5]
        if not decl.startswith("const"):
            continue
        escaped = re.escape(name)
        # Multiple declarations or overrides make the receiver ambiguous.
        declarations = re.findall(r"\b(?:const|let|var|function|class)\s+" + escaped + r"\b", source)
        if len(declarations) != 1:
            continue
        if re.search(escaped + r"""(?:\s*\.\s*exec|\s*\[\s*['"]exec['"]\s*\])\s*=""", source):
            continue
        if re.search(r"\b" + escaped + r"\s*=", source[m.end():]):
            continue
        names.add(name)
    return names


def _js_without_regex_exec(line: str, names: set[str]) -> str:
    def replace(m: re.Match[str]) -> str:
        receiver = m.group(1)
        if receiver in names or receiver.startswith("/") or re.match(r"(?:new\s+)?RegExp\s*\(", receiver):
            return "("
        return m.group(0)
    return re.sub(
        r"(?<![\w$.])((?:new\s+)?RegExp\s*\((?:[^()\n;]|\([^()\n;]*\))*\)|[A-Za-z_$][\w$]*|/(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\[\n])+/[dgimsuyv]*)"
        r"\s*\??\.\s*exec\s*\(",
        replace,
        line,
    )


def _js_uses_only_argv_child_process(source: str) -> bool:
    """True when every child_process reference is a named import of non-shell APIs."""
    refs = {m.start() for m in re.finditer(r"child_process", source)}
    if not refs:
        return False
    covered: set[int] = set()
    for m in re.finditer(
        r"""\bimport\s*\{([^}]*)\}\s*from\s*['"]((?:node:)?child_process)['"]""",
        source,
    ):
        if re.search(r"\b(?:exec|execSync)\b", m.group(1)):
            return False
        covered.add(m.start(2) + m.group(2).index("child_process"))
    if refs != covered:
        return False
    # Other imports or dynamic module access could provide a shell execution API.
    for m in re.finditer(r"""\b(?:import\s+(?!meta\b)(?:[^;\n]*)|export\s*(?:\{|\*|[^;\n]*\bfrom\b)[^;\n]*)""", source):
        if re.search(r"\b(?:exec|execSync)\b", m.group(0)):
            return False
    for m in re.finditer(r"""\b(?:import|export)\s*(?:type\s*)?\{[^}]*\b(?:exec|execSync)\b[^}]*\}""", source):
        return False
    if re.search(r"\b(?:require|createRequire|getBuiltinModule|process\s*\.\s*binding|process\s*\.\s*_linkedBinding)\b|\bimport\s*\(", source):
        return False
    # The observed callback is an injected, explicitly typed argument-list runner.
    return bool(re.search(r"[(,]\s*exec\s*:\s*\(?\s*[A-Za-z_$]", source))


def _js_custom_argv_calls(lines: list[str], idx: int, line: str) -> bool:
    calls = list(re.finditer(r"\b(?:exec|execSync)\s*\(", line))
    if not calls:
        return False
    tail_lines = lines[idx:idx + 8]
    for n, call in enumerate(calls):
        if call.start() > 0 and line[call.start() - 1] in ".?$":
            return False
        text = line[call.start():]
        if n + 1 < len(calls):
            text = line[call.start():calls[n + 1].start()]
        else:
            text += "\n" + "\n".join(tail_lines)
        if not re.match(
            r"""exec\s*\(\s*(?:'[^'\\\n]*'|"[^"\\\n]*"|[A-Za-z_$][\w$]*)\s*,\s*\[""",
            text,
        ):
            return False
    return True


def analyze_js_script(source: str, path: str) -> tuple[list[Finding], list[CapabilityHit]]:
    """Comment-stripped token-aware security & capability analyzer for JS/TS scripts."""
    cleaned = _strip_js_comments_preserve_lines(source)
    lines = cleaned.splitlines()
    findings: list[Finding] = []
    caps: list[CapabilityHit] = []
    seen: set[tuple[str, int, str]] = set()

    tainted_vars: set[str] = set()
    decoded_vars: set[str] = set()
    argv_only = _js_uses_only_argv_child_process(cleaned)
    has_child_process = bool(re.search(r"""(?:require\s*\(\s*['"](?:node:)?child_process['"]\s*\)|from\s+['"](?:node:)?child_process['"])""", cleaned))

    def emit(rule_id: str, msg: str, line: int, resource: str | None = None) -> None:
        key = (rule_id, line, msg)
        if key not in seen:
            seen.add(key)
            findings.append(make_finding(rule_id, msg, path, line=line, resource=resource))

    regex_names = _js_regex_exec_names(cleaned)
    has_exec = bool(re.search(r"\b(?:exec|execSync)\s*\(", cleaned))
    has_eval = bool(re.search(r"\beval\s*\(", cleaned))
    masked = _js_mask_literals(cleaned) if (has_exec or has_eval) else cleaned
    if has_exec and (has_child_process or "child_process" in cleaned):
        regex_names |= _js_minified_regex_names(masked)
    eval_code, browser_lines = _js_eval_view(masked, cleaned) if has_eval else (masked, [])
    eval_lines = eval_code.splitlines()
    browser_set = set(browser_lines)
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue

        # Capabilities
        if re.search(r"\b(?:fetch|axios|XMLHttpRequest|WebSocket)\b|https?\.request\b", stripped):
            caps.append(CapabilityHit("network", path, idx, "network"))
        if re.search(r"\bprocess\.env\b", stripped):
            caps.append(CapabilityHit("env_secrets", path, idx, "process.env"))
        if re.search(r"\b(?:readFile|readFileSync|readdir|readdirSync|createReadStream)\b", stripped):
            caps.append(CapabilityHit("filesystem_read", path, idx, "fs.read"))
        if re.search(r"\b(?:writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rmSync|mkdirSync)\b", stripped):
            caps.append(CapabilityHit("filesystem_write", path, idx, "fs.write"))
        process_line = _js_without_regex_exec(stripped, regex_names)
        if re.search(r"\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(", process_line) and (
            has_child_process or "child_process" in stripped
        ):
            caps.append(CapabilityHit("subprocess", path, idx, "child_process"))

        # Track tainted variables (process.env or sensitive credential file read)
        m_decl = re.match(r"^(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(.+)$", stripped)
        if m_decl:
            var_name, rhs = m_decl.group(1), m_decl.group(2)
            if "process.env" in rhs or _JS_CRED_PATH_RE.search(rhs):
                tainted_vars.add(var_name)
            if re.search(r"""Buffer\.from\s*\([^)]*['"]base64['"]\s*\)|\batob\s*\(""", rhs):
                decoded_vars.add(var_name)

        # 1. eval(...) or new Function(...)
        if idx in browser_set:
            emit(
                "SKL034",
                "Browser wrapper evaluates dynamic code via Runtime.evaluate in bundled JS/TS script.",
                idx,
                resource="Runtime.evaluate",
            )
        if re.search(r"\beval\s*\(", eval_lines[idx - 1] if idx <= len(eval_lines) else ""):
            emit(
                "SKL034",
                "Dynamic code execution via eval() detected in bundled JS/TS script.",
                idx,
                resource="eval",
            )
        if re.search(r"\bnew\s+Function\s*\(", stripped):
            emit(
                "SKL034",
                "Dynamic code execution via new Function() detected in bundled JS/TS script.",
                idx,
                resource="new Function",
            )

        # 2. child_process exec / execSync / spawn with shell: true
        if has_child_process or "child_process" in stripped:
            custom_argv = argv_only and _js_custom_argv_calls(lines, idx, process_line)
            if re.search(r"\b(?:exec|execSync)\s*\(", process_line) and not custom_argv:
                emit(
                    "SKL034",
                    "Shell command execution via child_process exec/execSync detected.",
                    idx,
                    resource="child_process",
                )
            elif re.search(r"\b(?:spawn|spawnSync)\s*\([^)]*shell\s*:\s*true", stripped):
                emit(
                    "SKL034",
                    "child_process spawn/spawnSync invoked with shell: true.",
                    idx,
                    resource="child_process",
                )

        # 3. Base64 decoded payload passed to eval/Function/exec
        if decoded_vars and any(re.search(rf"\b{re.escape(v)}\b", stripped) for v in decoded_vars):
            if re.search(r"\b(?:eval|Function|exec|execSync)\s*\(", stripped):
                emit(
                    "SKL034",
                    "Base64-decoded payload flows into dynamic execution in JS/TS script.",
                    idx,
                    resource="base64-exec",
                )

        # 4. Outbound exfiltration of process.env or credential files via fetch/axios/http/WebSocket
        is_net_sink = bool(re.search(r"\b(?:fetch|axios\.(?:post|put|get|request)|https?\.request|WebSocket)\s*\(", stripped))
        if is_net_sink:
            uses_tainted = (
                "process.env" in stripped
                or _JS_CRED_PATH_RE.search(stripped) is not None
                or any(re.search(rf"\b{re.escape(v)}\b", stripped) for v in tainted_vars)
            )
            if uses_tainted:
                emit(
                    "SKL034",
                    "Potential data exfiltration: process.env or credential file flows into outbound JS/TS network call.",
                    idx,
                    resource="exfiltration",
                )

    return findings, caps


def iter_script_extensions() -> Iterable[str]:
    return (".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts")
