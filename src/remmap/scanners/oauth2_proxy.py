"""CVE-2026-162896: OAuth2 Proxy in front of MCP servers and LLM gateways (GWY008)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from remmap.models import Severity
from remmap.rules import make_finding
from remmap.scanners.common import iter_files, rel_target, safe_read_text

RULE = "GWY008"
_SKIP = {"tests", "test", "__tests__", "fixtures", "fixture", "testdata", "__mocks__", "docs", "doc",
         "node_modules", ".git", ".venv", "venv", "vendor", "third_party", "site-packages", "dist", "build"}
_AI = re.compile(
    r"(?:^|[^a-z0-9])(?:mcp|mcps|mcpserver|litellm|llm|llms|open[-_]?webui|ollama|vllm|a2a|"
    r"langflow|langserve|langgraph|langchain|llama[-_]?cpp|portkey|openai|anthropic|dify|"
    r"anythingllm|sglang)(?:mcp)?(?=$|[^a-z])|"
    r"(?:^|[^a-z0-9])(?:ai|model)[-_]?gateway(?=$|[^a-z])", re.I)
_PROXY = re.compile(r"(?i)oauth2[-_]proxy")
_IMAGE = re.compile(
    r"(?i)(?<![\w.-])(?:[\w.-]+(?::\d+)?/)*oauth2[-_]proxy:"
    r"(?P<tag>v?\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?)(?:@sha256:[a-f0-9]+)?")
_SKIP_AUTH = re.compile(r"(?i)skip[-_]auth[-_](?:routes?|regex)")


def _ai(s: Any) -> bool:
    return bool(_AI.search(str(s)))


def _docker(p: Path) -> bool:
    n = p.name.lower()
    return n.startswith(("dockerfile", "containerfile")) or n.endswith((".dockerfile", ".containerfile"))


def _deployment(p: Path) -> bool:
    return p.suffix.lower() in {".yaml", ".yml", ".json"} or _docker(p)


def _walk(o: Any, p: tuple = ()):
    yield p, o
    if isinstance(o, dict):
        for k, v in o.items():
            yield from _walk(v, p + (str(k),))
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from _walk(v, p + (i,))


def _get(o: Any, p: tuple) -> Any:
    for k in p:
        if isinstance(o, dict):
            o = next((v for kk, v in o.items() if str(kk) == str(k)), None)
        elif isinstance(o, list) and isinstance(k, int) and 0 <= k < len(o):
            o = o[k]
        else:
            return None
    return o


def _version(tag: Any) -> str | None:
    t = str(tag).strip()
    m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)(?:-([A-Za-z0-9.-]+))?", t)
    if not m:
        return None
    v = tuple(int(m.group(i)) for i in (1, 2, 3))
    pre = bool(re.match(r"(?i)(?:rc|alpha|beta|pre|dev)", m.group(4) or ""))
    affected = (7, 5, 1) <= v < (7, 15, 5)
    if v == (7, 15, 5) and pre:
        affected = True
    if v == (7, 5, 1) and pre:
        affected = False
    return t if affected else None


def _scope(p: Path) -> Path:
    for parent in p.parents:
        if parent.name == "templates":
            return parent.parent
    return p.parent


def _enabled(v: Any) -> bool:
    if v is None or v is False:
        return False
    if isinstance(v, str):
        return v.strip().strip("'\"").strip().lower() not in {"", "[]", "null", "none", '""', "''"}
    if isinstance(v, list):
        return any(_enabled(x) for x in v)
    if isinstance(v, dict):
        return any(_enabled(x) for x in v.values())
    return True


def _settings(o: Any) -> tuple[list[str], bool]:
    upstreams: list[str] = []
    skip = False

    def add(v: Any) -> None:
        if isinstance(v, str):
            upstreams.extend(x.strip().strip("'\"") for x in v.split(",") if x.strip())
        elif isinstance(v, list):
            for x in v:
                add(x)
        elif isinstance(v, dict):
            for k in ("uri", "url"):
                if k in v:
                    add(v[k])

    def visit(x: Any) -> None:
        nonlocal skip
        if isinstance(x, dict):
            name = x.get("name")
            if isinstance(name, str):
                if re.fullmatch(r"(?i)OAUTH2_PROXY_UPSTREAMS?", name):
                    add(x.get("value"))
                if _SKIP_AUTH.search(name) and (_enabled(x.get("value")) or x.get("valueFrom")):
                    skip = True
            for k, v in x.items():
                norm = str(k).lower().replace("-", "_")
                if norm in {"upstream", "upstreams", "oauth2_proxy_upstream", "oauth2_proxy_upstreams"}:
                    add(v)
                elif _SKIP_AUTH.fullmatch(norm) or _SKIP_AUTH.fullmatch(norm.removeprefix("oauth2_proxy_")):
                    skip = skip or _enabled(v)
                else:
                    visit(v)
        elif isinstance(x, list):
            i = 0
            while i < len(x):
                v = x[i]
                if isinstance(v, str) and re.fullmatch(r"--(?:upstreams?|skip-auth-route|skip-auth-regex)", v) and i + 1 < len(x):
                    if v.startswith("--upstream"):
                        add(x[i + 1])
                    else:
                        skip = skip or _enabled(x[i + 1])
                    i += 2
                else:
                    visit(v)
                    i += 1
        elif isinstance(x, str):
            for m in re.finditer(r"""(?:--upstreams?|OAUTH2_PROXY_UPSTREAMS?|\bupstreams?)[ \t]*[= ][ \t]*(\[[^\]]*\]|["'][^"']*["']|[^\s"'\\\]]+)""", x):
                val = m.group(1)
                if val.startswith("["):
                    quoted = re.findall(r"""["']([^"']+)["']""", val)
                    add(quoted if quoted else val[1:-1])
                else:
                    add(val.strip("'\""))
            for m in re.finditer(r"""(?:--skip-auth-(?:route|regex)|OAUTH2_PROXY_SKIP_AUTH_(?:ROUTES?|REGEX)|\bskip_auth_(?:routes|regex))[ \t]*[= ][ \t]*([^\n]+)""", x):
                skip = skip or _enabled(m.group(1))
    visit(o)
    return list(dict.fromkeys(upstreams)), skip


class _DocFile:
    def __init__(self, path: Path, text: str):
        self.path = path
        self.text = text
        self.docs: list[tuple[int, Any]] = []

    def parse(self, values: dict) -> None:
        self.docs = []
        if self.path.suffix.lower() == ".json":
            try:
                self.docs = [(1, json.loads(self.text))]
            except (ValueError, RecursionError):
                pass
            return
        from remmap.scanners._k8s_iac_audit.yaml_parser import parse_yaml_documents

        def helm(m: re.Match) -> str:
            expr = m.group(1).strip()
            if re.match(r"(?:if|else|end|range|with|define|template|block)\b|/\*", expr):
                return ""
            ref = re.search(r"\.Values\.([\w.-]+)", expr)
            if ref:
                v: Any = values
                for part in ref.group(1).split("."):
                    v = v.get(part) if isinstance(v, dict) else None
                if isinstance(v, (str, int, float)) and not isinstance(v, bool):
                    return str(v)
            return "unresolved-helm-value"

        text = self.text
        if "{{" in text:
            text = re.sub(r"\{\{-?\s*(.*?)\s*-?\}\}", helm, text)
        chunks: list[tuple[int, list[str]]] = [(1, [])]
        for i, line in enumerate(text.splitlines(), 1):
            if re.match(r"^---(?:\s|$)", line):
                chunks.append((i + 1, []))
                rest = line[3:].strip()
                if rest and not rest.startswith("#"):
                    chunks[-1] = (i, [rest])
            else:
                chunks[-1][1].append(line)
        for start, lines in chunks:
            chunk = "\n".join(lines)
            if not chunk.strip():
                continue
            try:
                for d in parse_yaml_documents(chunk):
                    if d is not None:
                        self.docs.append((start, d))
            except Exception:
                continue


def _named_ai(name: str, obj: Any) -> bool:
    if _ai(name):
        return True
    if not isinstance(obj, dict):
        return False
    for key in ("name", "image", "build"):
        v = obj.get(key)
        if isinstance(v, str) and _ai(v):
            return True
        if isinstance(v, dict) and any(_ai(x) for _, x in _walk(v) if isinstance(x, str)):
            return True
    if obj.get("kind"):
        for p, v in _walk(obj):
            if p and p[-1] == "containers" and isinstance(v, list):
                for c in v:
                    if isinstance(c, dict) and not _PROXY.search(str(c.get("image", ""))) and _named_ai("", c):
                        return True
        if obj.get("kind") == "Service":
            spec = obj.get("spec")
            selector = spec.get("selector") if isinstance(spec, dict) else None
            if isinstance(selector, dict) and any(_ai(v) for v in selector.values()):
                return True
    return False


def _entities(group: list[_DocFile]) -> list[tuple[str, Any]]:
    out = []
    for f in group:
        for _, d in f.docs:
            if not isinstance(d, dict):
                continue
            services = d.get("services")
            if isinstance(services, dict):
                for name, svc in services.items():
                    out.append((str(name).lower(), svc))
                    if isinstance(svc, dict) and isinstance(svc.get("container_name"), str):
                        out.append((svc["container_name"].lower(), svc))
            elif d.get("kind"):
                meta = d.get("metadata")
                if isinstance(meta, dict) and meta.get("name"):
                    out.append((str(meta["name"]).lower(), d))
            else:
                for name, value in d.items():
                    if isinstance(value, dict) and _ai(name) and value.get("enabled") is not False:
                        out.append((str(name).lower(), value))
    return out


def _resolve(upstream: str, entities: list, pod: Any = None) -> bool:
    m = re.search(r"(?i)(?:https?|http2|h2c|wss?|file|static|unix)://", upstream)
    if m and m.group(0).lower() in {"file://", "static://", "unix://"}:
        return False
    s = upstream[m.start():] if m else upstream
    try:
        u = urlsplit(s if "://" in s else "//" + s)
        host = (u.hostname or "").lower()
        path = u.path
    except ValueError:
        return False
    if not host:
        return False
    if _ai(host) or re.search(r"(?i)(?:^|/)(?:mcp|a2a)(?:/|$)", path):
        return True
    if host in {"localhost", "127.0.0.1", "::1"}:
        if isinstance(pod, dict):
            return any(_named_ai("", c) for c in (pod.get("containers") or [])
                       if isinstance(c, dict) and not _PROXY.search(str(c.get("image", ""))) and not _PROXY.search(str(c.get("name", ""))))
        return False
    short = host.split(".")[0]
    return any(_named_ai(n, e) for n, e in entities if n in {host, short})


def _candidates(f: _DocFile):
    for start, doc in f.docs:
        for p, obj in _walk(doc):
            if not isinstance(obj, dict):
                continue
            for k, v in obj.items():
                key = str(k).lower()
                if not isinstance(v, str):
                    continue
                image = ""
                if key in {"image", "repository", "repo", "name"}:
                    m = _IMAGE.search(v)
                    if m and key != "name":
                        image = v
                        tag = m.group("tag")
                    elif key in {"repository", "repo", "name"} and "tag" in obj:
                        base = v.split("@", 1)[0].rsplit("/", 1)[-1]
                        if not _PROXY.fullmatch(base):
                            continue
                        tag = str(obj.get("tag"))
                        image = v + ":" + tag
                    else:
                        continue
                    version = _version(tag)
                    if version:
                        yield start, doc, p, obj, version


def _context(doc: Any, p: tuple, owner: dict):
    unit, pod = owner, None
    if isinstance(doc, dict) and isinstance(doc.get("services"), dict) and len(p) >= 2 and p[0] == "services":
        unit = _get(doc, p[:2])
    elif any(x in {"containers", "initContainers"} for x in p):
        for i, x in enumerate(p):
            if x in {"containers", "initContainers"} and i + 1 < len(p):
                unit = _get(doc, p[:i + 2])
                pod = _get(doc, p[:i])
                break
    elif isinstance(doc, dict) and doc.get("kind"):
        if p and p[-1] == "image":
            unit = _get(doc, p[:-1])
    elif p:
        # Helm values: choose the nearest enclosing proxy configuration.
        found = False
        for i in range(len(p), 0, -1):
            parent = _get(doc, p[:i])
            if isinstance(parent, dict) and (
                _PROXY.fullmatch(str(p[i - 1]))
                or any(str(k).lower() in {"extraargs", "extra_args", "config", "upstreams", "upstream",
                                          "environment", "env", "args", "command", "extraenv"} for k in parent)
            ):
                unit = parent
                found = True
                break
        if not found:
            unit = doc if p[0] == "image" else _get(doc, p[:1])
    else:
        unit = doc
    return (unit if isinstance(unit, dict) else owner), pod


def _line(f: _DocFile, start: int, version: str) -> int:
    fallback = 0
    for i, line in enumerate(f.text.splitlines(), 1):
        if i < start or line.lstrip().startswith("#"):
            continue
        if _PROXY.search(line):
            if version in line:
                return i
            fallback = fallback or i
        if fallback and version in line and "tag" in line:
            return i
    return fallback or start


def _safe_target(s: str) -> str:
    try:
        if "://" in s:
            m = re.search(r"[A-Za-z][A-Za-z0-9+.-]*://", s)
            u = urlsplit(s[m.start():] if m else s)
            return (u.hostname or "AI service") + u.path
    except ValueError:
        return "AI service"
    return s.rsplit("@", 1)[-1]


def _emit(result, root: Path, f: _DocFile, line: int, version: str, target: str, skip: bool, seen: set) -> None:
    if root.is_file() and f.path != root:
        return
    rel = rel_target(f.path, root)
    if (rel, line) in seen:
        return
    seen.add((rel, line))
    condition = ("Path-based authentication exemptions are configured." if skip else
                 "Exploitation requires path-based authentication exemptions; check this deployment's proxy configuration.")
    result.findings.append(make_finding(
        RULE, rel,
        f"OAuth2 Proxy {version} protecting AI service '{_safe_target(target)}' is affected by CVE-2026-162896 authentication bypass. "
        f"{condition} Upgrade to 7.15.5 or later.",
        line=line, evidence=f"oauth2-proxy {version}",
        metadata={"cve": "CVE-2026-162896", "fixed_version": "7.15.5", "skip_auth_configured": skip},
        severity=Severity.CRITICAL if skip else Severity.HIGH,
    ))


def _ingress(group: list[_DocFile], names: set[str], entities: list) -> str | None:
    for f in group:
        for _, d in f.docs:
            if not isinstance(d, dict) or d.get("kind") != "Ingress":
                continue
            meta = d.get("metadata") if isinstance(d.get("metadata"), dict) else {}
            ann = meta.get("annotations") if isinstance(meta.get("annotations"), dict) else {}
            auth = " ".join(str(v) for k, v in ann.items() if re.search(r"(?i)auth[-_.]?(?:url|signin)|ext[-_]?auth", str(k)))
            hosts = set()
            for item in auth.split():
                try:
                    hosts.add((urlsplit(item).hostname or "").split(".")[0].lower())
                except ValueError:
                    pass
            if not hosts.intersection(names):
                continue
            for p, v in _walk(d.get("spec") or {}):
                if isinstance(v, str) and p and p[-1] == "path" and re.match(r"(?i)^/(?:mcp|a2a)(?:/|$)", v):
                    return str(meta.get("name") or v)
                if isinstance(v, dict) and p and p[-1] in {"service", "backend"}:
                    name = v.get("name") or v.get("serviceName")
                    if isinstance(name, str) and (_ai(name) or any(n == name.lower() and _named_ai(n, e) for n, e in entities)):
                        return name
    return None


def _docker_scan(result, root, f: _DocFile, group: list[_DocFile], entities: list, seen: set) -> None:
    logical: list[tuple[int, str]] = []
    buf, start = "", 1
    for i, raw in enumerate(f.text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if not buf:
            start = i
        if s.endswith("\\"):
            buf += s[:-1] + " "
        else:
            logical.append((start, buf + s))
            buf = ""
    if buf:
        logical.append((start, buf))

    args: dict[str, str] = {}

    def expand(m: re.Match) -> str:
        name = m.group(1) or m.group(4)
        if name in args:
            return args[name]
        return m.group(3) if m.group(3) is not None else m.group(0)

    stages: list[dict] = []
    for line, raw in logical:
        m = re.match(r"(\w+)\s+(.*)", raw)
        if not m:
            continue
        op = m.group(1).upper()
        rest = re.sub(r"\$\{([A-Za-z_]\w*)(:-([^}]*))?\}|\$([A-Za-z_]\w*)", expand, m.group(2))
        if op == "FROM":
            parts = [x for x in rest.split() if not x.startswith("--")]
            stage = {"name": parts[2].lower() if len(parts) >= 3 and parts[1].upper() == "AS" else "",
                     "images": [], "config": []}
            if parts:
                parent = next((s for s in stages if s["name"] and s["name"] == parts[0].lower()), None)
                if parent:
                    stage["images"] = list(parent["images"])
                    stage["config"] = list(parent["config"])
            im = _IMAGE.search(rest)
            if im:
                stage["images"].append((line, im.group("tag")))
            stages.append(stage)
        if op in {"ARG", "ENV"}:
            for a in re.finditer(r"""([A-Za-z_]\w*)=(?:"([^"]*)"|'([^']*)'|([^\s]+))""", rest):
                args[a.group(1)] = next(x for x in a.groups()[1:] if x is not None)
            old = re.fullmatch(r"([A-Za-z_]\w*)\s+(.+)", rest)
            if old and "=" not in rest:
                args[old.group(1)] = old.group(2).strip().strip("'\"")
        if not stages:
            continue
        stage = stages[-1]
        if op == "COPY":
            cm = re.search(r"--from=([^\s]+)", rest)
            if cm:
                src = cm.group(1)
                im = _IMAGE.search(src)
                parent = next((s for s in stages[:-1] if s["name"] == src.lower()), None)
                if parent is None and src.isdigit() and int(src) < len(stages) - 1:
                    parent = stages[int(src)]
                if im:
                    stage["images"].append((line, im.group("tag")))
                elif parent:
                    stage["images"].extend(parent["images"])
        elif op in {"CMD", "ENTRYPOINT", "ENV"}:
            try:
                parsed = json.loads(rest)
            except ValueError:
                parsed = rest
            stage["config"].append(parsed)
    if not stages or not stages[-1]["images"]:
        return
    config = list(stages[-1]["config"])
    upstreams, _ = _settings(config)
    inherited = not upstreams
    linked = []
    for other in group:
        for _, doc in other.docs:
            if not isinstance(doc, dict) or not isinstance(doc.get("services"), dict):
                continue
            for svc in doc["services"].values():
                if not isinstance(svc, dict) or "build" not in svc:
                    continue
                build = svc["build"]
                context = build if isinstance(build, str) else build.get("context", ".") if isinstance(build, dict) else "."
                dockerfile = build.get("dockerfile", "Dockerfile") if isinstance(build, dict) else "Dockerfile"
                if not isinstance(context, str) or not isinstance(dockerfile, str) or "$" in context + dockerfile:
                    continue
                try:
                    if (other.path.parent / context / dockerfile).resolve() == f.path.resolve():
                        linked.append(svc)
                except OSError:
                    pass
    target = next((u for u in upstreams if _resolve(u, entities)), None)
    if inherited:
        for svc in linked:
            us, _ = _settings(svc)
            target = next((u for u in us if _resolve(u, entities)), None)
            if target:
                break
    if target:
        _, skip = _settings(config + linked)
        for line, tag in stages[-1]["images"]:
            version = _version(tag)
            if version:
                _emit(result, root, f, line, version, target, skip, seen)


def append_oauth2_proxy_findings(result, target: str | Path) -> None:
    root = Path(target)
    if not root.exists():
        return
    texts: dict[Path, str] = {}

    def load(p: Path) -> None:
        if p.is_file() and not p.is_symlink() and _deployment(p):
            t = safe_read_text(p)
            if t:
                texts[p] = t

    if root.is_file():
        load(root)
        scope = _scope(root)
        try:
            siblings = list(scope.iterdir())
            templates = scope / "templates"
            if templates.is_dir() and not templates.is_symlink():
                siblings += list(templates.iterdir())
            for p in siblings[:200]:
                load(p)
        except OSError:
            pass
    else:
        for p in iter_files(root):
            try:
                parts = p.relative_to(root).parts[:-1]
            except ValueError:
                continue
            if not any(x.lower() in _SKIP for x in parts) and _deployment(p) and not p.is_symlink():
                # Keep only deployment files later used as neighbors; avoid retaining unrelated large files.
                t = safe_read_text(p)
                if t and _PROXY.search(t):
                    texts[p] = t
        scopes = {_scope(p) for p, t in texts.items() if _PROXY.search(t)}
        for p in iter_files(root):
            if p not in texts and _scope(p) in scopes:
                try:
                    parts = p.relative_to(root).parts[:-1]
                except ValueError:
                    continue
                if not any(x.lower() in _SKIP for x in parts):
                    load(p)

    scopes = {_scope(p) for p, t in texts.items() if _PROXY.search(t)}
    if root.is_file():
        scopes = {_scope(root)} if _PROXY.search(texts.get(root, "")) else set()
    groups: dict[Path, list[_DocFile]] = {}
    for p, t in texts.items():
        if _scope(p) in scopes:
            groups.setdefault(_scope(p), []).append(_DocFile(p, t))

    seen: set = set()
    for scope, group in groups.items():
        values: dict = {}
        for f in group:
            if f.path == scope / "values.yaml":
                f.parse({})
                if f.docs and isinstance(f.docs[0][1], dict):
                    values = f.docs[0][1]
        for f in group:
            if not _docker(f.path) and f.path != scope / "values.yaml":
                if f.path.suffix.lower() == ".json" and not _PROXY.search(f.text) and '"services"' not in f.text and '"kind"' not in f.text:
                    continue
                f.parse(values)
        entities = _entities(group)
        for f in group:
            if not _PROXY.search(f.text):
                continue
            if _docker(f.path):
                _docker_scan(result, root, f, group, entities, seen)
                continue
            for start, doc, p, owner, version in _candidates(f):
                unit, pod = _context(doc, p, owner)
                if unit.get("enabled") is False or any(
                    isinstance(_get(doc, p[:i]), dict) and _get(doc, p[:i]).get("enabled") is False
                    for i in range(1, len(p) + 1)
                ):
                    continue
                configs = [unit]
                refs = set()
                sources = [unit]
                if isinstance(pod, dict):
                    mounts = {str(v.get("name")) for v in (unit.get("volumeMounts") or []) if isinstance(v, dict)}
                    sources += [v for v in (pod.get("volumes") or []) if isinstance(v, dict) and str(v.get("name")) in mounts]
                for source in sources:
                    for _, v in _walk(source):
                        if isinstance(v, dict):
                            for k in ("configMap", "configMapRef", "configMapKeyRef"):
                                cm = v.get(k)
                                if isinstance(cm, dict) and cm.get("name"):
                                    refs.add(str(cm["name"]))
                for other in group:
                    for _, d in other.docs:
                        if isinstance(d, dict) and d.get("kind") == "ConfigMap":
                            meta = d.get("metadata") if isinstance(d.get("metadata"), dict) else {}
                            if str(meta.get("name") or "") in refs:
                                configs.append(d.get("data") or {})

                upstreams, skip = _settings(configs)
                ai_target = next((u for u in upstreams if _resolve(u, entities, pod)), None)
                helm_values = not (isinstance(doc, dict) and (doc.get("kind") or isinstance(doc.get("services"), dict)))
                if not upstreams:
                    names = {"oauth2-proxy"}
                    if isinstance(unit.get("name"), str):
                        names.add(unit["name"].lower())
                    if isinstance(doc, dict):
                        meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
                        if doc.get("kind") and meta.get("name"):
                            workload = str(meta["name"]).lower()
                            names.update(n for n, e in entities if isinstance(e, dict) and e.get("kind") == "Service"
                                         and (n == workload or n.startswith(workload + "-")))
                    if len(p) >= 2 and p[0] == "services":
                        names.add(str(p[1]).lower())
                    ai_target = _ingress(group, names, entities)

                    if not ai_target and isinstance(pod, dict):
                        siblings = [c for c in (pod.get("containers") or []) if isinstance(c, dict) and c is not unit]
                        if len(siblings) == 1 and _named_ai("", siblings[0]):
                            ai_target = str(siblings[0].get("name") or siblings[0].get("image"))
                    if not ai_target and helm_values:
                        chart = scope / "Chart.yaml"
                        if chart.is_file() and not chart.is_symlink():
                            cm = re.search(r"(?m)^name:\s*['\"]?([^'\"\s#]+)", safe_read_text(chart) or "")
                            if cm and _ai(cm.group(1)):
                                ai_target = cm.group(1)
                if ai_target:
                    _emit(result, root, f, _line(f, start, version), version, ai_target, skip, seen)
