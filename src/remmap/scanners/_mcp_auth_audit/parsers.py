"""Zero-dependency parsers for JSON, TOML (3.10+ fallback), YAML-subset, ENV, and JWT."""

from __future__ import annotations

import json
import re
from typing import Any

try:
    import tomllib as _tomllib  # Python 3.11+
except ImportError:
    _tomllib = None  # type: ignore[assignment]


class ParseError(ValueError):
    """Input could not be parsed."""


_JWT_RE = re.compile(r"^[A-Za-z0-9_-]+.[A-Za-z0-9_-]+.[A-Za-z0-9_-]*$")


def looks_like_jwt(text: str) -> bool:
    s = text.strip()
    if s.lower().startswith("bearer "):
        s = s[7:].strip()
    return bool(_JWT_RE.match(s))


def strip_bearer(text: str) -> str:
    s = text.strip()
    if s.lower().startswith("bearer "):
        return s[7:].strip()
    return s


def _parse_scalar(val: str) -> Any:
    s = val.strip()
    if not s:
        return ""
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        inner = s[1:-1]
        if s.startswith('"'):
            inner = inner.replace('\\"', '"').replace("\\n", "\n").replace("\\\\", "\\")
        return inner
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "none", "~"):
        return None
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in _split_csv(inner)]
    if s.startswith("{") and s.endswith("}"):
        try:
            return json.loads(s)
        except Exception:
            pass
    if re.fullmatch(r"-?d+", s):
        try:
            return int(s)
        except ValueError:
            pass
    if re.fullmatch(r"-?d+.d+", s):
        try:
            return float(s)
        except ValueError:
            pass
    return s


def _split_csv(text: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    quote: str | None = None
    for ch in text:
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = None
        elif ch in ('"', "'"):
            quote = ch
            cur.append(ch)
        elif ch == ",":
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())
    return [p for p in parts if p]


def _strip_comment(line: str) -> str:
    quote: str | None = None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote and (i == 0 or line[i - 1] != "\\"):
                quote = None
        elif ch in ('"', "'"):
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1].isspace()):
            return line[:i]
    return line


def parse_toml(text: str) -> dict[str, Any]:
    if _tomllib is not None:
        try:
            data = _tomllib.loads(text)
            if not isinstance(data, dict):
                raise ParseError("TOML root must be a table")
            return data
        except Exception as exc:
            raise ParseError(f"invalid TOML: {exc}") from exc
    # Minimal Python 3.10 fallback supporting tables, nested tables, arrays, strings, bools, numbers
    root: dict[str, Any] = {}
    current = root
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = _strip_comment(raw).strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            if line.startswith("[[") and line.endswith("]]"):
                path = [p.strip().strip('"').strip("'") for p in line[2:-2].split(".")]
                node = root
                for part in path[:-1]:
                    node = node.setdefault(part, {})
                arr = node.setdefault(path[-1], [])
                item: dict[str, Any] = {}
                arr.append(item)
                current = item
                continue
            path = [p.strip().strip('"').strip("'") for p in line[1:-1].split(".")]
            node = root
            for part in path:
                nxt = node.setdefault(part, {})
                if not isinstance(nxt, dict):
                    raise ParseError(f"invalid TOML table path at line {lineno}")
                node = nxt
            current = node
            continue
        if "=" not in line:
            raise ParseError(f"invalid TOML syntax at line {lineno}")
        key, val = line.split("=", 1)
        key = key.strip().strip('"').strip("'")
        if not key:
            raise ParseError(f"empty TOML key at line {lineno}")
        current[key] = _parse_scalar(val)
    return root



_BLOCK_HEADER = re.compile(r"([|>])(?:([1-9])([+-])?|([+-])([1-9])?|([+-]))?(?:\s+#.*)?")
_MAPPING_LINE = re.compile(
    r"""^(?P<prefix> *(?:- +)*)(?P<key>"(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s#'"\-\[\{][^:\n]*?|-(?:[^\s:][^:\n]*)?):(?:[ ]+(?P<value>.*))?$"""
)


def _fold_yaml(lines: list[str], folded: bool) -> str:
    if not folded:
        return "\n".join(lines)
    out = ""
    previous: str | None = None
    blanks = 0
    started = False
    for line in lines:
        if not line:
            blanks += 1
            continue
        if started:
            special = line.startswith((" ", "\t")) or bool(
                previous and previous.startswith((" ", "\t"))
            )
            if special:
                out += "\n" * (blanks + 1)
            elif blanks:
                out += "\n" * blanks
            else:
                out += " "
        else:
            out += "\n" * blanks
        out += line
        previous = line
        blanks = 0
        started = True
    return out


def _yaml_indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _quoted_closed(value: str) -> bool:
    quote = value[0]
    i = 1
    while i < len(value):
        ch = value[i]
        if quote == '"' and ch == "\\":
            i += 2
            continue
        if ch == quote:
            if quote == "'" and i + 1 < len(value) and value[i + 1] == "'":
                i += 2
                continue
            return True
        i += 1
    return False


def _expand_multiline_yaml(text: str) -> tuple[str, dict[str, str]]:
    """Replace multiline YAML scalars with tokens, preserving surrounding structure."""
    raw = text.splitlines()
    marker = "RemmapMultilineScalar"
    while marker in text:
        marker += "X"
    values: dict[str, str] = {}
    out: list[str] = []
    i = 0
    while i < len(raw):
        line = raw[i]
        stripped = line.strip()
        match = None
        if stripped and not stripped.startswith(("#", "---")) and "\t" not in line[:len(line)-len(line.lstrip(" \t"))]:
            match = _MAPPING_LINE.match(line)
        if match is None:
            out.append(line)
            i += 1
            continue
        prefix = match.group("prefix")
        value = (match.group("value") or "").rstrip()
        head = prefix + match.group("key") + ": "
        base = len(prefix)
        value_clean = _strip_comment(value).rstrip()
        block = _BLOCK_HEADER.fullmatch(value_clean) if value_clean.startswith(("|", ">")) else None
        j = i + 1
        parsed: str | None = None
        end = i + 1
        if block:
            while j < len(raw):
                nxt = raw[j]
                if nxt.strip() and _yaml_indent(nxt) <= base:
                    break
                j += 1
            segment = raw[i + 1:j]
            nonempty = [n for n in segment if n.strip()]
            explicit = block.group(2) or block.group(5)
            content_indent = base + int(explicit) if explicit else (_yaml_indent(nonempty[0]) if nonempty else base + 1)
            content = [n[content_indent:] if n.strip() else "" for n in segment]
            trailing = 0
            while content and not content[-1]:
                content.pop()
                trailing += 1
            mode = block.group(3) or block.group(4) or block.group(6) or ""
            if content:
                parsed = _fold_yaml(content, block.group(1) == ">")
                if mode != "-":
                    parsed += "\n"
                if mode == "+":
                    parsed += "\n" * trailing
            else:
                parsed = "\n" * trailing if mode == "+" else ""
            end = j
        elif value_clean and value_clean[0] not in "&*![{%@|>#,]}":
            quoted = value_clean[0] in ("'", '"')
            if not quoted or not _quoted_closed(value):
                parts = [value if quoted else value_clean]
                blanks = 0
                closed = False
                while j < len(raw):
                    nxt = raw[j]
                    ns = nxt.strip()
                    if not ns:
                        blanks += 1
                        j += 1
                        continue
                    if _yaml_indent(nxt) <= base:
                        break
                    if not quoted:
                        if ns.startswith("#"):
                            break
                        if re.match(r"""(?:[^\s#'"\[\{][^:\n]*|'[^']*'|"[^"]*"):(?:\s|$)""", ns) or ns.startswith("- "):
                            break
                    if blanks:
                        parts.extend([""] * blanks)
                        blanks = 0
                    parts.append(ns if quoted else _strip_comment(ns).rstrip())
                    j += 1
                    end = j
                    if quoted and _quoted_closed(" ".join(parts)):
                        closed = True
                        break
                if end > i + 1 and (not quoted or closed):
                    joined = _fold_yaml(parts, True)
                    if quoted:
                        decoded = _parse_scalar(_strip_comment(joined).rstrip())
                        parsed = str(decoded)
                    else:
                        parsed = joined
        if parsed is None:
            out.append(line)
            i += 1
            continue
        token = f"{marker}{len(values)}End"
        values[token] = parsed
        out.append(head + token)
        i = end
    return "\n".join(out), values


def _restore_multiline_yaml(data: Any, values: dict[str, str]) -> Any:
    todo = [data]
    while todo:
        node = todo.pop()
        if isinstance(node, dict):
            iterator = list(node.items())
        elif isinstance(node, list):
            iterator = list(enumerate(node))
        else:
            continue
        for key, value in iterator:
            if isinstance(value, str) and value in values:
                node[key] = values[value]
            elif isinstance(value, (dict, list)):
                todo.append(value)
    return data


def parse_yaml_subset(text: str) -> dict[str, Any]:
    """Parse YAML, retrying with multiline scalar support when needed."""
    try:
        return _parse_yaml_subset(text)
    except ParseError as original:
        expanded, values = _expand_multiline_yaml(text)
        if not values:
            raise
        try:
            result = _parse_yaml_subset(expanded)
        except ParseError:
            raise original
        _restore_multiline_yaml(result, values)
        return result


def _parse_yaml_subset(text: str) -> dict[str, Any]:
    """Parse a practical indentation-based YAML subset (mappings, lists, scalars)."""
    lines: list[tuple[int, int, str]] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        if "\t" in raw[: len(raw) - len(raw.lstrip(" \t"))]:
            raise ParseError(f"tabs are not allowed for YAML indentation at line {lineno}")
        stripped = _strip_comment(raw).rstrip()
        if not stripped.strip() or stripped.strip() in ("---", "..."):
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        lines.append((lineno, indent, stripped.strip()))

    if not lines:
        return {}

    def _parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        if idx >= len(lines):
            return {}, idx
        _, first_indent, first_content = lines[idx]
        if first_content.startswith("- ") or first_content == "-":
            items: list[Any] = []
            while idx < len(lines):
                _, ind, content = lines[idx]
                if ind < min_indent or ind != first_indent:
                    break
                if not (content.startswith("- ") or content == "-"):
                    break
                rest = content[2:].strip() if content.startswith("- ") else ""
                idx += 1
                if not rest:
                    if idx < len(lines) and lines[idx][1] > ind:
                        child, idx = _parse_block(idx, lines[idx][1])
                        items.append(child)
                    else:
                        items.append(None)
                elif ":" in rest and not (rest.startswith('"') or rest.startswith("'")):
                    k, v = rest.split(":", 1)
                    obj: dict[str, Any] = {k.strip().strip('"').strip("'"): _parse_scalar(v) if v.strip() else None}
                    if idx < len(lines) and lines[idx][1] > ind:
                        child, idx = _parse_block(idx, lines[idx][1])
                        if isinstance(child, dict):
                            obj.update(child)
                    items.append(obj)
                else:
                    items.append(_parse_scalar(rest))
            return items, idx

        mapping: dict[str, Any] = {}
        while idx < len(lines):
            lineno, ind, content = lines[idx]
            if ind < min_indent:
                break
            if ind > first_indent:
                raise ParseError(f"unexpected YAML indentation at line {lineno}")
            if content.startswith("- "):
                break
            if ":" not in content:
                raise ParseError(f"expected 'key: value' in YAML at line {lineno}")
            key_raw, val_raw = content.split(":", 1)
            key = key_raw.strip().strip('"').strip("'")
            val_str = val_raw.strip()
            idx += 1
            if val_str:
                mapping[key] = _parse_scalar(val_str)
            else:
                if idx < len(lines) and lines[idx][1] > ind:
                    child, idx = _parse_block(idx, lines[idx][1])
                    mapping[key] = child
                else:
                    mapping[key] = None
        return mapping, idx

    parsed, _ = _parse_block(0, lines[0][1])
    if not isinstance(parsed, dict):
        raise ParseError("YAML document root must be a mapping")
    return parsed


def parse_env(text: str) -> tuple[dict[str, Any], dict[str, int]]:
    """Parse dotenv / KEY=VALUE files, returning (values, key_to_line)."""
    out: dict[str, Any] = {}
    line_map: dict[str, int] = {}
    for lineno, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("export "):
            s = s[7:].strip()
        if "=" not in s:
            raise ParseError(f"invalid ENV line {lineno}: missing '='")
        k, v = s.split("=", 1)
        key = k.strip()
        if not key or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            raise ParseError(f"invalid ENV variable name at line {lineno}")
        v = _strip_comment(v).strip()
        out[key] = _parse_scalar(v)
        line_map[key] = lineno
    return out, line_map


def parse_document(text: str, path: str = "<input>") -> tuple[str, Any, dict[str, int]]:
    """Auto-detect and parse input text. Returns (format_name, data, line_map)."""
    stripped = text.strip()
    if not stripped:
        raise ParseError("input is empty")
    lower_path = path.lower()

    if lower_path.endswith((".jwt", ".token")) or looks_like_jwt(stripped):
        return "jwt", strip_bearer(stripped), {}

    if lower_path.endswith(".toml"):
        return "toml", parse_toml(text), {}

    if lower_path.endswith((".yml", ".yaml")):
        return "yaml", parse_yaml_subset(text), {}

    if lower_path.endswith(".env") or ".env." in lower_path or lower_path.rsplit("/", 1)[-1].startswith(".env"):
        data, lmap = parse_env(text)
        return "env", data, lmap

    if lower_path.endswith(".json") or stripped.startswith("{"):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ParseError(f"invalid JSON: {exc.msg} (line {exc.lineno})") from exc
        if not isinstance(data, dict):
            raise ParseError("JSON root must be an object")
        return "json", data, {}

    # Heuristic fallback for unlabeled text
    if any(re.match(r"^s*(exports+)?[A-Z][A-Z0-9_]*=", ln) for ln in stripped.splitlines()):
        data, lmap = parse_env(text)
        return "env", data, lmap
    if any(re.match(r"^s*[[A-Za-z0-9_.-]+]s*$", ln) for ln in stripped.splitlines()):
        return "toml", parse_toml(text), {}
    if ":" in stripped:
        return "yaml", parse_yaml_subset(text), {}

    raise ParseError("could not determine input format (expected JSON, YAML, TOML, ENV, or JWT)")


def _strip_jsonc(text: str) -> str:
    """Remove JSONC comments and trailing commas while preserving string contents."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c == '"':
            start = i
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                elif text[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            out.append(text[start:i])
        elif text.startswith("//", i):
            end = text.find("\n", i)
            if end < 0:
                end = n
            out.append(" " * (end - i))
            i = end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                raise json.JSONDecodeError("Unterminated JSONC comment", text, i)
            comment = text[i:end + 2]
            out.append("".join("\n" if ch == "\n" else " " for ch in comment))
            i = end + 2
        else:
            out.append(c)
            i += 1
    cleaned = "".join(out)
    result = list(cleaned)
    i = 0
    while i < len(cleaned):
        c = cleaned[i]
        if c == '"':
            i += 1
            while i < len(cleaned):
                if cleaned[i] == "\\":
                    i += 2
                elif cleaned[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            continue
        if c == ",":
            j = i + 1
            while j < len(cleaned) and cleaned[j].isspace():
                j += 1
            if j < len(cleaned) and cleaned[j] in "}]":
                previous = i - 1
                while previous >= 0 and cleaned[previous].isspace():
                    previous -= 1
                if previous >= 0 and cleaned[previous] not in "[{,:":
                    result[i] = " "
        i += 1
    return "".join(result)


def parse_json_collection(text: str, path: str) -> Any:
    """Parse file-level JSON, allowing JSONC for configuration formats that use it."""
    normalized = path.replace("\\", "/")
    name = normalized.rsplit("/", 1)[-1].lower()
    jsonc = (
        name.endswith((".jsonc", ".json5"))
        or name.startswith(("tsconfig", "jsconfig"))
        or name in (".eslintrc.json", ".oxlintrc.json", ".babelrc.json", "devcontainer.json", ".devcontainer.json",
                    "biome.json", "biome.jsonc", "bun.lock", "wrangler.jsonc")
        or "/.vscode/" in "/" + normalized.lower()
        or "/.devcontainer/" in "/" + normalized.lower()
    )
    source = text.lstrip("\ufeff")
    try:
        return json.loads(source)
    except json.JSONDecodeError as exc:
        if jsonc:
            try:
                return json.loads(_strip_jsonc(source))
            except json.JSONDecodeError:
                pass
        raise ParseError(f"invalid JSON: {exc.msg} (line {exc.lineno})") from exc


def detect_document_kind(doc: Any, fmt: str) -> str:
    """Classify a parsed document as jwt, jwks, protected-resource, oauth-as, or server-config."""
    if fmt == "jwt" or isinstance(doc, str):
        return "jwt"
    if not isinstance(doc, dict):
        return "unknown"
    keys = set(doc.keys())
    if "keys" in keys and isinstance(doc.get("keys"), list):
        return "jwks"
    as_markers = {
        "authorization_endpoint",
        "token_endpoint",
        "code_challenge_methods_supported",
        "grant_types_supported",
        "response_types_supported",
        "registration_endpoint",
    }
    if keys & as_markers:
        return "oauth-as"
    prm_markers = {
        "resource",
        "authorization_servers",
        "bearer_methods_supported",
        "scopes_supported",
        "resource_documentation",
    }
    if (keys & {"resource", "authorization_servers", "bearer_methods_supported"}) and "mcp" not in keys and "server" not in keys:
        return "protected-resource"
    if keys & prm_markers and not (keys & {"auth", "require_auth", "cors", "mcp", "a2a", "server", "security"}):
        return "protected-resource"
    return "server-config"
