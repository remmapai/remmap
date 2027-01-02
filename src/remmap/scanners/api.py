"""OpenAPI / Swagger / API Security Auditor (API001 - API008)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from remmap.models import Finding, ScanResult
from remmap.rules import make_finding
from remmap.scanners.common import (
    deduplicate_findings,
    has_hardcoded_secret,
    is_placeholder_secret,
    iter_files,
    line_number_for_offset,
    line_snippet,
    rel_target,
    safe_read_text,
)

_URL_PARAM_RE = re.compile(r"(?:^|_)(?:url|uri|callback|webhook|redirect|endpoint|target_url|fetch_url)(?:$|_)", re.IGNORECASE)
_MUTATING_GET_RE = re.compile(r"/(?:delete|remove|destroy|drop|reset|exec|execute|shutdown|revoke)(?:/|$)", re.IGNORECASE)
_SIG_HEADER_RE = re.compile(r"(?:signature|hmac|x-hub-signature|x-webhook-signature|x-remmap-signature)", re.IGNORECASE)


_ID_PARAM_NAME_RE = re.compile(r"(?:^|_)(?:id|ids|uuid|guid)$", re.IGNORECASE)
_ID_DESC_RE = re.compile(r"\b(?:id|identifier|uuid)\b", re.IGNORECASE)


_FETCH_HINT_RE = re.compile(
    r"\b(?:fetch|proxy|download|retrieve|load|import|preview|unfurl|screenshot|crawl|scrape|forward|redirect|callback|request\s+the|ssrf)\b",
    re.IGNORECASE,
)
_FILTER_HINT_RE = re.compile(
    r"\b(?:filter|filters|filtered|filtering|part\s+of|substring|contains|containing|match(?:es|ing)?|search|narrow|list)\b",
    re.IGNORECASE,
)


def _is_get_filter_param(method: str, p_str: str, op: dict[str, Any], prm: dict) -> bool:
    """A GET query parameter that filters a list by URL text is not fetched by the server."""
    if method != "get" or str(prm.get("in", "")).lower() != "query":
        return False
    blob = " ".join(
        str(x or "")
        for x in (op.get("operationId"), op.get("summary"), op.get("description"), prm.get("description"), p_str)
    )
    if _FETCH_HINT_RE.search(blob):
        return False
    param_desc = str(prm.get("description") or "")
    if _FILTER_HINT_RE.search(param_desc):
        return True
    op_meta = " ".join(str(op.get(k) or "") for k in ("operationId", "summary"))
    return bool(re.search(r"\b(?:list|search|find|query)\w*", op_meta, re.IGNORECASE))


def _is_identifier_param(prm: dict, pname: str) -> bool:
    """Identifier parameters (webhook_id, a UUID subscription id) are not URLs."""
    if _ID_PARAM_NAME_RE.search(pname.strip()):
        return True
    schema = prm.get("schema") if isinstance(prm.get("schema"), dict) else {}
    fmt = str(schema.get("format") or prm.get("format") or "").lower()
    if fmt in ("uuid", "uuid4"):
        return True
    desc = str(prm.get("description") or "")
    if _ID_DESC_RE.search(desc) and not re.search(r"\burl\b|\buri\b|https?://", desc, re.IGNORECASE):
        return True
    return False


_YAML_SERVER_URL_RE = re.compile(r"(?:^|[-\s])url\s*:\s*['\"]?(http://(?!localhost|127\.0\.0\.1)[^\s'\"]+)", re.IGNORECASE)


def _yaml_servers_http_urls(text: str):
    """Yield (offset, url) for http:// URLs that are OpenAPI server URLs, not content links."""
    lines = text.splitlines(keepends=True)
    pos = 0
    in_servers = False
    servers_indent = 0
    for ln in lines:
        stripped = ln.strip()
        indent = len(ln) - len(ln.lstrip(" "))
        if re.match(r"^servers\s*:", ln):
            in_servers = True
            servers_indent = indent
            pos += len(ln)
            continue
        if in_servers and stripped and indent <= servers_indent and not stripped.startswith("-"):
            in_servers = False
        if in_servers:
            m = _YAML_SERVER_URL_RE.search(ln)
            if m:
                yield pos + m.start(1), m.group(1)
        pos += len(ln)


def _sequential_example_token(tok: str) -> bool:
    """Documentation examples such as sk-ant-12345678901234567890 or repeated characters."""
    body = re.sub(r"^(?:sk-ant-|sk-|gh[pousr]_|xox[baprs]-|AKIA|ASIA)", "", tok)
    if len(body) < 8:
        return False
    if len(set(body.lower())) <= 2:
        return True
    digits = re.sub(r"[^0-9]", "", body)
    if len(digits) >= 10 and len(digits) >= 0.8 * len(body):
        seq = "0123456789" * 4
        rev = "9876543210" * 4
        if digits in seq or digits in rev:
            return True
    return False


def _first_real_api_secret(text: str):
    from remmap.scanners.common import SECRET_PATTERNS
    best = None
    for pat in SECRET_PATTERNS:
        for m in pat.finditer(text):
            if _sequential_example_token(m.group(0)) or is_placeholder_secret(m.group(0)):
                continue
            if best is None or m.start() < best.start():
                best = m
            break
    return best


_OPENAPI_VER_RE = re.compile(r"^3\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9._-]+)?$")
_SWAGGER_VER_RE = re.compile(r"^2\.\d+(?:\.\d+)?$")
_YAML_SPEC_VER_RE = re.compile(
    r"""^(?:openapi\s*:\s*['"]?3\.\d+|swagger\s*:\s*['"]?2\.\d+)""",
    re.MULTILINE,
)
_JSON_SPEC_VER_RE = re.compile(
    r'(?:"openapi"\s*:\s*"3\.\d+|"swagger"\s*:\s*"2\.\d+)'
)
_WEBHOOK_RECV_RE = re.compile(
    r"\b(?:receive|ingest|handle|incoming|deliver(?:y|ies)?|inbound|callback|event(?:s)?)\b",
    re.IGNORECASE,
)
_WEBHOOK_MGMT_RE = re.compile(
    r"\b(?:create|register|subscribe|add|manage|update|rotate|renew|regenerate|refresh|test|list|delete|remove|configure|setup|provision)\w*",
    re.IGNORECASE,
)
_WEBHOOK_SUBRESOURCE_RE = re.compile(
    r"webhooks?/\{[^/}]+\}/(?:secrets?|rotate|renew|signing[-_]?secret|deliveries|attempts|logs|events|test|ping)\b",
    re.IGNORECASE,
)
_WEBHOOK_REG_FIELDS = {"url", "callback_url", "callbackurl", "target_url", "targeturl", "webhook_url", "webhookurl", "endpoint"}
_YAML_EXAMPLE_KEY_RE = re.compile(r"^(?:[ -]*)(?:example|examples|x-examples|x-codeSamples|x-code-samples|codeSamples)\s*:", re.IGNORECASE)


def _is_openapi_spec_dict(spec: dict[str, Any]) -> bool:
    """True only for actual OpenAPI 3.x / Swagger 2.x documents, not discovery docs linking to an OpenAPI URL."""
    oa = spec.get("openapi")
    sw = spec.get("swagger")
    valid_ver = (isinstance(oa, str) and bool(_OPENAPI_VER_RE.match(oa.strip()))) or (
        isinstance(sw, str) and bool(_SWAGGER_VER_RE.match(sw.strip()))
    )
    if not valid_ver:
        return False
    return any(isinstance(spec.get(k), dict) for k in ("info", "paths", "webhooks", "components"))


def _is_webhook_registration_endpoint(p_str: str, op: dict[str, Any], paths: dict[str, Any]) -> bool:
    """Distinguish outbound webhook subscription-registration endpoints from inbound webhook receivers."""
    op_id = str(op.get("operationId") or "")
    summary = str(op.get("summary") or "")
    desc = str(op.get("description") or "")
    meta = f"{op_id} {summary}"
    if _WEBHOOK_MGMT_RE.search(meta) and not _WEBHOOK_RECV_RE.search(meta):
        return True
    # Sub-resources of one webhook (/{id}/secret, /{id}/rotate, /{id}/deliveries) manage it; they do not receive events.
    if _WEBHOOK_SUBRESOURCE_RE.search(p_str):
        return True
    # REST collection pattern: POST /webhooks with sibling GET /webhooks or /webhooks/{id}
    norm = p_str.rstrip("/")
    if norm.lower().endswith(("/webhooks", "/webhook")):
        same_methods = paths.get(p_str)
        if isinstance(same_methods, dict) and any(m.lower() == "get" for m in same_methods):
            return True
        prefix = norm + "/{"
        if any(isinstance(k, str) and k.startswith(prefix) for k in paths):
            return True
    # Request body registers a callback URL (client subscribing to outbound webhooks)
    rb = op.get("requestBody")
    if isinstance(rb, dict):
        rb_txt = json.dumps(rb).lower()
        if any(f'"{fld}"' in rb_txt for fld in _WEBHOOK_REG_FIELDS):
            if not _WEBHOOK_RECV_RE.search(p_str):
                return True
    # Description explicitly documents registering a subscription or HMAC signing of deliveries
    if re.search(r"\bregister(?:s|ing)?\b[^.]{0,60}\bwebhook|\bwebhook\s+subscription\b", desc, re.IGNORECASE):
        return True
    return False


def _in_yaml_example_block(text: str, offset: int) -> bool:
    """True when offset lies inside an OpenAPI YAML example/examples block."""
    ls = text.rfind("\n", 0, offset) + 1
    le = text.find("\n", offset)
    cur_line = text[ls : le if le >= 0 else len(text)]
    if _YAML_EXAMPLE_KEY_RE.match(cur_line.lstrip()):
        return True
    cur_indent = len(cur_line) - len(cur_line.lstrip(" "))
    pos = ls
    checked = 0
    while pos > 0 and checked < 80:
        prev_end = pos - 1
        prev_start = text.rfind("\n", 0, prev_end) + 1
        prev = text[prev_start:prev_end]
        pos = prev_start
        stripped = prev.strip()
        if not stripped or stripped.startswith("#"):
            continue
        checked += 1
        indent = len(prev) - len(prev.lstrip(" "))
        if indent < cur_indent:
            if _YAML_EXAMPLE_KEY_RE.match(stripped):
                return True
            cur_indent = indent
            if indent == 0:
                break
    return False


def _first_real_api_secret_in_json(spec: dict[str, Any], raw_text: str) -> int | None:
    """Find a hardcoded secret in an OpenAPI JSON spec; skip documentation PEM key examples inside example/examples."""
    def _walk(obj: Any, in_example: bool = False) -> str | None:
        if isinstance(obj, str):
            m = _first_real_api_secret(obj)
            if m and not (in_example and m.group(0).startswith("-----BEGIN")):
                return m.group(0)
            return None
        if isinstance(obj, dict):
            for k, v in obj.items():
                child_ex = in_example or str(k).lower() in ("example", "examples", "x-examples", "x-codesamples", "x-code-samples", "codesamples")
                hit = _walk(v, child_ex)
                if hit:
                    return hit
        elif isinstance(obj, list):
            for item in obj:
                hit = _walk(item, in_example)
                if hit:
                    return hit
        return None

    tok = _walk(spec)
    if not tok:
        return None
    idx = raw_text.find(tok)
    return line_number_for_offset(raw_text, idx) if idx >= 0 else 1


def _first_real_api_secret_in_yaml(text: str):
    from remmap.scanners.common import SECRET_PATTERNS
    best = None
    for pat in SECRET_PATTERNS:
        for m in pat.finditer(text):
            if _sequential_example_token(m.group(0)) or is_placeholder_secret(m.group(0)):
                continue
            if m.group(0).startswith("-----BEGIN") and _in_yaml_example_block(text, m.start()):
                continue
            if best is None or m.start() < best.start():
                best = m
            break
    return best


def is_api_file(path: Path, text: str | None = None) -> bool:
    if path.suffix.lower() not in (".json", ".yaml", ".yml"):
        return False
    if text is None:
        text = safe_read_text(path)
    if not text:
        return False
    if path.suffix.lower() == ".json":
        return bool(_JSON_SPEC_VER_RE.search(text))
    return bool(_YAML_SPEC_VER_RE.search(text))


def _audit_openapi_json(spec: dict[str, Any], rel: str, raw_text: str) -> list[Finding]:
    findings: list[Finding] = []
    if not _is_openapi_spec_dict(spec):
        return findings

    for srv in spec.get("servers") or []:
        if isinstance(srv, dict) and isinstance(srv.get("url"), str):
            u = srv["url"]
            parsed = urlparse(u)
            if parsed.scheme == "http" and (parsed.hostname or "") not in ("localhost", "127.0.0.1", "::1"):
                findings.append(make_finding("API001", rel, f"OpenAPI server uses insecure HTTP: {u}", evidence=u))
    for scheme in spec.get("schemes") or []:
        if str(scheme).lower() == "http":
            findings.append(make_finding("API001", rel, "Swagger 2.0 spec enables plaintext 'http' scheme."))

    components = spec.get("components") or {}
    schemes = components.get("securitySchemes") or spec.get("securityDefinitions") or {}
    global_sec = spec.get("security")

    if isinstance(schemes, dict):
        for sname, scfg in schemes.items():
            if not isinstance(scfg, dict):
                continue
            stype = str(scfg.get("type", "")).lower()
            if stype == "apikey" and str(scfg.get("in", "")).lower() == "query":
                findings.append(
                    make_finding("API003", rel, f"Security scheme '{sname}' passes API key in URL query string.")
                )
            if stype == "http" and str(scfg.get("scheme", "")).lower() == "basic":
                findings.append(
                    make_finding("API004", rel, f"Security scheme '{sname}' uses weak HTTP Basic authentication.")
                )
            if stype == "basic":
                findings.append(
                    make_finding("API004", rel, f"Security scheme '{sname}' uses weak HTTP Basic authentication.")
                )
            if stype == "oauth2":
                flows = scfg.get("flows") or {}
                if isinstance(flows, dict) and ("implicit" in flows or "password" in flows):
                    findings.append(
                        make_finding("API004", rel, f"OAuth2 scheme '{sname}' uses deprecated implicit or password flow.")
                    )

    if not schemes and not global_sec:
        findings.append(make_finding("API002", rel, "OpenAPI specification defines no securitySchemes or global security."))

    paths = spec.get("paths") or {}
    if isinstance(paths, dict):
        for p_str, methods in paths.items():
            if not isinstance(methods, dict):
                continue
            for method, op in methods.items():
                ml = method.lower()
                if ml not in ("get", "post", "put", "patch", "delete") or not isinstance(op, dict):
                    continue
                if ml in ("post", "put", "patch", "delete") and op.get("security") == []:
                    findings.append(
                        make_finding("API002", rel, f"Mutating operation {ml.upper()} {p_str} explicitly disables authentication (security: []).")
                    )
                if ml == "get" and _MUTATING_GET_RE.search(p_str):
                    findings.append(
                        make_finding("API008", rel, f"Potentially state-changing path '{p_str}' exposed via HTTP GET.")
                    )
                params = op.get("parameters") or []
                has_sig_header = False
                if isinstance(params, list):
                    for prm in params:
                        if not isinstance(prm, dict):
                            continue
                        pname = str(prm.get("name", ""))
                        if str(prm.get("in", "")).lower() == "header" and _SIG_HEADER_RE.search(pname):
                            has_sig_header = True
                        if _URL_PARAM_RE.search(pname) and not _is_identifier_param(prm, pname) and not _is_get_filter_param(ml, p_str, op, prm):
                            schema = prm.get("schema") or {}
                            if isinstance(schema, dict) and not schema.get("pattern") and not schema.get("enum"):
                                findings.append(
                                    make_finding("API005", rel, f"Operation {ml.upper()} {p_str} accepts unconstrained URL parameter '{pname}'.")
                                )
                if "webhook" in p_str.lower() and ml == "post" and not has_sig_header and not _is_webhook_registration_endpoint(p_str, op, paths):
                    findings.append(
                        make_finding("API006", rel, f"Webhook endpoint POST {p_str} does not declare a signature verification header.")
                    )

    sec_ln = _first_real_api_secret_in_json(spec, raw_text)
    if sec_ln is not None:
        findings.append(make_finding("API007", rel, "Hardcoded credential or API key found in OpenAPI spec.", line=sec_ln))

    return findings


def _audit_openapi_yaml_text(text: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    if not _YAML_SPEC_VER_RE.search(text):
        return findings
    for off, url in _yaml_servers_http_urls(text):
        ln = line_number_for_offset(text, off)
        findings.append(make_finding("API001", rel, f"OpenAPI server uses insecure HTTP: {url}", line=ln, evidence=line_snippet(text, ln)))
    if re.search(r"^swagger\s*:\s*['\"]?2", text, re.MULTILINE):
        sm = re.search(r"^schemes\s*:\s*(?:\[[^\]]*\bhttp\b[^\]]*\]|(?:\n\s*-\s*http\b))", text, re.MULTILINE | re.IGNORECASE)
        if sm:
            ln = line_number_for_offset(text, sm.start())
            findings.append(make_finding("API001", rel, "Swagger 2.0 spec enables plaintext 'http' scheme.", line=ln))
    if not re.search(r"securitySchemes\s*:|securityDefinitions\s*:|\bsecurity\s*:", text):
        findings.append(make_finding("API002", rel, "OpenAPI YAML defines no securitySchemes or security requirements."))
    for m in re.finditer(r'''in\s*:\s*['"]?query['"]?''', text, re.IGNORECASE):
        window = text[max(0, m.start() - 120) : m.end() + 80]
        if re.search(r'''type\s*:\s*['"]?apiKey['"]?''', window, re.IGNORECASE):
            ln = line_number_for_offset(text, m.start())
            findings.append(make_finding("API003", rel, "OpenAPI apiKey securityScheme passed in URL query string.", line=ln))
    sec_m = _first_real_api_secret_in_yaml(text)
    if sec_m:
        ln = line_number_for_offset(text, sec_m.start())
        findings.append(make_finding("API007", rel, "Hardcoded credential found in OpenAPI YAML spec.", line=ln))
    return findings


def scan_api(target: str | Path) -> ScanResult:
    """Audit OpenAPI / Swagger API specifications."""
    result = ScanResult(subcommand="api", target=str(target), scanners_run=["api"])
    root = Path(target)
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    from remmap.models import Severity
    from remmap.scanners.api_context import (
        generated_variant, group_generated_variants, group_reference_findings,
        group_shared_findings, skill_reference_source,
    )
    variants: dict[str, tuple[str, str, str, str, bool]] = {}
    reference_sources: dict[str, str] = {}

    for path in iter_files(root):
        if path.suffix.lower() not in (".json", ".yaml", ".yml"):
            continue
        text = safe_read_text(path)
        if not text:
            continue
        if root.is_dir() and not is_api_file(path, text):
            continue
        result.files_scanned += 1
        rel = rel_target(path, root)
        if path.suffix.lower() == ".json":
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                result.findings.extend(_audit_openapi_json(parsed, rel, text))
        else:
            result.findings.extend(_audit_openapi_yaml_text(text, rel))

        # Deep OpenAPI/Swagger parity checks (API009-API036 from remmap-api-audit)
        try:
            from remmap.rules_wave1 import API_STANDALONE_TO_FLAGSHIP
            from remmap.scanners._api_audit.engine import audit_text as _deep_api_audit

            deep_res = _deep_api_audit(text, target=rel, base_dir=path.parent)
            variant = generated_variant(rel) if root.is_dir() else None
            candidate_reference = root.is_dir() and any(
                part.lower() in {"assets", "references", "reference", "resources", "schemas"}
                for part in Path(rel).parts[:-1]
            )
            if variant:
                folder, base, named = variant
                if not named and not any(
                    part.lower() in {"tsp-output", "generated", "openapi-output", "dist-openapi"}
                    or part.lower().endswith("-generated")
                    for part in Path(rel).parts[:-1]
                ):
                    if not any(
                        (path.parent / f"{path.name.split('.')[0]}.{kind}.{ext}").is_file()
                        for kind in ("public", "private", "internal", "external")
                        for ext in ("yaml", "yml", "json")
                    ):
                        variant = None
            if variant or candidate_reference:
                from remmap.scanners._api_audit.loader import load_spec_text
                loaded_spec = load_spec_text(text, target=rel, base_dir=path.parent).raw
                if variant:
                    info = loaded_spec.get("info") if isinstance(loaded_spec.get("info"), dict) else {}
                    title = str(info.get("title") or "").strip()
                    version = str(info.get("version") or "").strip()
                    if title:
                        variants[rel] = (variant[0], variant[1], title, version, variant[2])
                if candidate_reference:
                    reference = skill_reference_source(root, path, loaded_spec)
                    if reference:
                        reference_sources[rel] = reference
            for df in deep_res.findings:
                mapped_id = API_STANDALONE_TO_FLAGSHIP.get(df.rule_id)
                if not mapped_id:
                    continue
                shared = str(getattr(df, "shared_component", "") or "")
                bounded = (
                    mapped_id == "API011"
                    and df.severity == "info"
                    and df.message.endswith("accepts a documented length-bounded opaque identifier")
                )
                result.findings.append(
                    make_finding(
                        mapped_id,
                        rel,
                        df.message,
                        line=int(getattr(df, "line", 1) or 1),
                        evidence=str(getattr(df, "pointer", "") or "")[:200],
                        metadata={"shared_component": shared} if shared else None,
                        severity=Severity.INFO if bounded else None,
                    )
                )
        except Exception:
            pass

    result.findings = deduplicate_findings(result.findings)
    result.findings = group_shared_findings(result.findings)
    result.findings = group_generated_variants(result.findings, variants)
    result.findings = group_reference_findings(result.findings, reference_sources)
    from remmap.scanners.api_context import group_api_specification_findings

    result.findings = group_api_specification_findings(result.findings)
    return result
