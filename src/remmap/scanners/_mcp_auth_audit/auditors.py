"""Spec-grounded offline auditors for MCP/A2A OAuth 2.1 metadata, JWTs, JWKS, and server auth configs."""

from __future__ import annotations

import base64
import json
import re
import time
import urllib.parse
from typing import Any

from .parsers import strip_bearer
from .rules import Finding

_OVERBROAD_SCOPES = {
    "*",
    "all",
    "admin",
    "root",
    "superuser",
    "full",
    "full_access",
    "full-access",
    "readwrite",
    "any",
}
_DEPRECATED_GRANTS = {"implicit", "password"}
_IMPLICIT_RESPONSE_TOKENS = {"token"}
_SYMMETRIC_ALGS = {"HS256", "HS384", "HS512"}
_HEADER_INJECTION_KEYS = ("jku", "x5u", "jwk")
_PRIVATE_JWK_FIELDS = ("d", "p", "q", "dp", "dq", "qi", "oth", "k")
_SECRET_CLAIM_KEYWORDS = (
    "password",
    "passwd",
    "client_secret",
    "api_key",
    "apikey",
    "private_key",
    "secret_key",
    "aws_secret",
    "signing_key",
    "db_password",
    "secret",
)
_HARDCODED_SECRET_KEY_PATTERNS = (
    "bearer_token",
    "static_token",
    "api_key",
    "apikey",
    "access_token",
    "client_secret",
    "auth_token",
    "mcp_token",
    "a2a_token",
    "secret_key",
    "jwt_secret",
    "signing_secret",
    "shared_secret",
)
_KNOWN_SECRET_PREFIXES = ("sk-", "ghp_", "gho_", "github_pat_", "xoxb-", "xoxp-", "AKIA")
_ENV_REF_RE = re.compile(
    r"^(\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*|"
    r"(env|file|vault|kms|secret|aws-secrets|gcp-secret):.+)$"
)
_AUTH_DISABLE_TRUE_KEYS = {
    "allow_unauthenticated",
    "disable_auth",
    "auth_disabled",
    "mcp_auth_disabled",
    "a2a_auth_disabled",
    "no_auth",
    "skip_auth",
    "bypass_auth",
}
_AUTH_ENABLE_FALSE_KEYS = {
    "auth",
    "require_auth",
    "auth_required",
    "authentication",
    "enable_auth",
    "auth_enabled",
    "mcp_require_auth",
    "a2a_require_auth",
}
_VALIDATION_FALSE_KEYS = {
    "verify_iss",
    "validate_issuer",
    "verify_issuer",
    "verify_aud",
    "validate_audience",
    "verify_audience",
    "verify_signature",
    "verify_sig",
    "verify_exp",
    "validate_exp",
    "validate_jwks",
    "verify_jwks",
    "require_pkce",
}
_VALIDATION_TRUE_SKIP_KEYS = {
    "skip_issuer_check",
    "skip_audience_check",
    "skip_signature_verification",
    "insecure_skip_verify",
    "disable_jwt_validation",
    "allow_alg_none",
}


def _is_https_url(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    s = value.strip()
    if not s:
        return False
    parts = urllib.parse.urlsplit(s)
    return parts.scheme.lower() == "https" and bool(parts.hostname)


def _is_overbroad_scope(scope: str) -> bool:
    s = scope.strip().lower()
    if not s:
        return False
    if s in _OVERBROAD_SCOPES:
        return True
    if "*" in s:
        return True
    return False



_AUTH017_LOCALE_DIRS = {"i18n", "locale", "locales", "lang", "langs", "translations", "translation", "messages"}
_AUTH017_LABEL_SUFFIXES = (
    "label", "placeholder", "help", "hint", "title", "description", "tooltip", "text", "message", "caption",
)
_AUTH017_ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9]*_[A-Z0-9_]+$")
_AUTH017_AWS_RE = re.compile(r"^(?:AKIA|ASIA)[A-Z0-9]{16}$")
_AUTH017_PLACEHOLDER_RE = re.compile(
    r"(?i)^(?:your|example|sample|dummy|placeholder|insert|enter|replace)(?:[-_ ].*)?$"
    r"|^(?:changeme|change-me|change_me)(?:[-_].*)?$"
    r"|^(?:my|the|test|fake)[-_](?:api|key|token|secret|client|access|auth|password)(?:[-_][a-z]+)*$"
    r"|^<[^>]*>$|^\{\{.*\}\}$|^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$"
    r"|^\[[^\]]*\]$"
)


def _auth017_placeholder(value: str) -> bool:
    v = value.strip()
    if _AUTH017_PLACEHOLDER_RE.search(v):
        return True
    low = v.lower()
    if ("..." in v or chr(0x2026) in v) and len(v) < 80:
        return True
    return bool(re.fullmatch(r"(?i)(?:[a-z]+[-_])?x{4,}", low))


def _auth017_credential_like(value: str) -> bool:
    """True for values that look like actual credentials, regardless of context."""
    v = value.strip()
    if _auth017_placeholder(v):
        return False
    if re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", v):
        return True
    if _AUTH017_AWS_RE.match(v):
        return True
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]*:[^/\s@]+@", v):
        return True
    if any(ch.isspace() for ch in v) or not v.isascii():
        return False
    if v.startswith(_KNOWN_SECRET_PREFIXES) and len(v) >= 16 and re.fullmatch(r"[A-Za-z0-9_\-.]+", v):
        return True
    if v.startswith(("#/", "http://", "https://", "/", "./", "../")):
        return False
    if _AUTH017_ENV_NAME_RE.match(v):
        return False
    return bool(
        len(v) >= 16
        and re.fullmatch(r"[A-Za-z0-9_\-+/=.]+", v)
        and re.search(r"\d", v)
        and re.search(r"[A-Za-z]", v)
    )


def _auth017_is_non_secret(full_key: str, value: str, path: str) -> bool:
    """True when an AUTH017 candidate is a label, placeholder, env var name, URL, or schema pointer."""
    v = value.strip()
    bearer = re.match(r"(?i)^bearer\s+(\S+)$", v)
    if full_key.lower().endswith("authorization") and bearer:
        token = bearer.group(1)
        return (
            _auth017_placeholder(token)
            or _is_env_reference(token)
            or (bool(_AUTH017_ENV_NAME_RE.match(token)) and not _AUTH017_AWS_RE.match(token))
            or token.upper() in {"TOKEN", "REDACTED", "API_KEY", "YOUR", "***"}
            or bool(re.fullmatch(r"[*xX._-]+", token))
        )
    if _auth017_credential_like(v):
        return False
    if _auth017_placeholder(v):
        return True

    parts = [seg for seg in str(path).lower().replace(chr(92), "/").split("/") if seg]
    if any(seg in _AUTH017_LOCALE_DIRS for seg in parts[:-1]):
        return True
    leaf = re.split(r"[.\[]", full_key.lower())[-1].rstrip("]")
    if leaf.endswith(_AUTH017_LABEL_SUFFIXES) or "credential_labels" in full_key.lower():
        return True
    if leaf.endswith(("_env", "_env_var", "_env_name", "_url", "_endpoint", "_path", "_file")):
        return True
    if any(ch.isspace() for ch in v):
        return True
    if v.startswith(("#/", "http://", "https://", "/", "./", "../")):
        return True
    if _AUTH017_ENV_NAME_RE.match(v):
        return True
    # UI copy in non-Latin scripts (labels), which never appears in generated credentials.
    if any(ord(ch) > 0x2E80 for ch in v):
        return True
    return False


def _is_env_reference(value: str) -> bool:
    s = value.strip()
    if not s:
        return True
    return bool(_ENV_REF_RE.match(s))


def _b64url_decode(segment: str) -> bytes:
    rem = len(segment) % 4
    if rem == 1:
        raise ValueError("invalid base64url length")
    padded = segment + ("=" * ((4 - rem) % 4))
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _truthy_bool(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        return val.strip().lower() in ("true", "1", "yes", "on")
    return False


def _falsy_bool(val: Any) -> bool:
    if isinstance(val, bool):
        return not val
    if isinstance(val, str):
        return val.strip().lower() in ("false", "0", "no", "off")
    return False


def audit_protected_resource(doc: dict[str, Any], path: str) -> list[Finding]:
    """Audit RFC 9728 OAuth 2.0 Protected Resource Metadata for MCP/A2A servers."""
    findings: list[Finding] = []

    resource = doc.get("resource")
    if not isinstance(resource, str) or not resource.strip():
        findings.append(
            Finding("AUTH001", "error", path, "Protected Resource Metadata is missing required 'resource' URI")
        )
    elif not _is_https_url(resource):
        findings.append(
            Finding("AUTH002", "error", path, f"Protected Resource Metadata 'resource' must use https:// (got {resource!r})")
        )

    auth_servers = doc.get("authorization_servers")
    if not isinstance(auth_servers, list) or not auth_servers:
        findings.append(
            Finding("AUTH001", "error", path, "Protected Resource Metadata is missing non-empty 'authorization_servers' list")
        )
    else:
        for idx, srv in enumerate(auth_servers):
            if not _is_https_url(srv):
                findings.append(
                    Finding(
                        "AUTH002",
                        "error",
                        path,
                        f"authorization_servers[{idx}] must use https:// (got {srv!r})",
                    )
                )

    jwks_uri = doc.get("jwks_uri")
    if jwks_uri is not None and not _is_https_url(jwks_uri):
        findings.append(
            Finding("AUTH002", "error", path, f"Protected Resource Metadata 'jwks_uri' must use https:// (got {jwks_uri!r})")
        )

    scopes = doc.get("scopes_supported")
    if isinstance(scopes, list):
        bad_scopes = [str(s) for s in scopes if isinstance(s, str) and _is_overbroad_scope(s)]
        if bad_scopes:
            findings.append(
                Finding(
                    "AUTH003",
                    "warning",
                    path,
                    f"Overbroad or wildcard scopes declared in 'scopes_supported': {', '.join(bad_scopes)}",
                )
            )

    bearer_methods = doc.get("bearer_methods_supported")
    if isinstance(bearer_methods, list):
        insecure = [str(m) for m in bearer_methods if str(m).strip().lower() in ("query", "body")]
        if insecure:
            findings.append(
                Finding(
                    "AUTH004",
                    "error",
                    path,
                    f"Insecure bearer token transport method(s) in 'bearer_methods_supported': {', '.join(insecure)} (only 'header' is permitted)",
                )
            )

    return findings


def audit_oauth_as_metadata(doc: dict[str, Any], path: str) -> list[Finding]:
    """Audit RFC 8414 OAuth 2.1 Authorization Server Metadata."""
    findings: list[Finding] = []

    required_fields = ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri")
    for field in required_fields:
        val = doc.get(field)
        if not isinstance(val, str) or not val.strip():
            findings.append(
                Finding("AUTH008", "error", path, f"Authorization Server Metadata is missing required '{field}'")
            )
        elif not _is_https_url(val):
            findings.append(
                Finding("AUTH007", "error", path, f"Authorization Server Metadata '{field}' must use https:// (got {val!r})")
            )

    for opt_url in ("registration_endpoint", "revocation_endpoint", "introspection_endpoint", "userinfo_endpoint"):
        val = doc.get(opt_url)
        if val is not None and not _is_https_url(val):
            findings.append(
                Finding("AUTH007", "error", path, f"Authorization Server Metadata '{opt_url}' must use https:// (got {val!r})")
            )

    pkce = doc.get("code_challenge_methods_supported")
    if not isinstance(pkce, list) or not pkce:
        findings.append(
            Finding("AUTH005", "error", path, "Missing 'code_challenge_methods_supported'; OAuth 2.1 requires PKCE 'S256'")
        )
    else:
        normalized = [str(m).strip() for m in pkce]
        if "S256" not in normalized:
            findings.append(
                Finding("AUTH005", "error", path, "'code_challenge_methods_supported' does not include required 'S256'")
            )
        if any(m.lower() == "plain" for m in normalized):
            findings.append(
                Finding("AUTH005", "error", path, "'code_challenge_methods_supported' allows insecure PKCE method 'plain'")
            )

    grants = doc.get("grant_types_supported")
    if isinstance(grants, list):
        bad_grants = [str(g) for g in grants if str(g).strip().lower() in _DEPRECATED_GRANTS]
        if bad_grants:
            findings.append(
                Finding(
                    "AUTH006",
                    "error",
                    path,
                    f"Deprecated OAuth grant type(s) enabled in 'grant_types_supported': {', '.join(bad_grants)}",
                )
            )

    resp_types = doc.get("response_types_supported")
    if isinstance(resp_types, list):
        bad_resp = []
        for rt in resp_types:
            tokens = {t.strip().lower() for t in str(rt).split()}
            if tokens & _IMPLICIT_RESPONSE_TOKENS:
                bad_resp.append(str(rt))
        if bad_resp:
            findings.append(
                Finding(
                    "AUTH006",
                    "error",
                    path,
                    f"Deprecated Implicit response type(s) enabled in 'response_types_supported': {', '.join(bad_resp)}",
                )
            )

    scopes = doc.get("scopes_supported")
    if isinstance(scopes, list):
        bad_scopes = [str(s) for s in scopes if isinstance(s, str) and _is_overbroad_scope(s)]
        if bad_scopes:
            findings.append(
                Finding(
                    "AUTH003",
                    "warning",
                    path,
                    f"Overbroad or wildcard scopes declared in 'scopes_supported': {', '.join(bad_scopes)}",
                )
            )

    reg_endpoint = doc.get("registration_endpoint")
    if isinstance(reg_endpoint, str) and reg_endpoint.strip():
        reg_auth = doc.get("registration_endpoint_auth_methods_supported")
        requires_iat = doc.get("dcr_requires_initial_access_token")
        if reg_auth is None and requires_iat is not True:
            findings.append(
                Finding(
                    "AUTH009",
                    "info",
                    path,
                    "Dynamic Client Registration ('registration_endpoint') is advertised without 'registration_endpoint_auth_methods_supported' or initial access token policy",
                )
            )
        elif isinstance(reg_auth, list) and any(str(m).strip().lower() == "none" for m in reg_auth):
            findings.append(
                Finding(
                    "AUTH009",
                    "info",
                    path,
                    "Dynamic Client Registration permits unauthenticated ('none') client registration",
                )
            )

    return findings


def audit_jwt_token(
    token_text: str,
    path: str = "<token>",
    *,
    check_expiry: bool = False,
    max_ttl_seconds: int = 86400,
) -> list[Finding]:
    """Offline structural and claims inspection of a JWT (RFC 7519).

    Does NOT perform cryptographic signature verification without a trusted key.
    """
    raw = strip_bearer(token_text)
    parts = raw.split(".")
    if len(parts) != 3 or not parts[0] or not parts[1]:
        return [Finding("AUTH000", "error", path, "Malformed JWT: expected 3 dot-separated JWS segments")]

    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    except Exception as exc:
        return [Finding("AUTH000", "error", path, f"Malformed JWT header or payload encoding: {exc}")]

    if not isinstance(header, dict) or not isinstance(payload, dict):
        return [Finding("AUTH000", "error", path, "JWT header and payload must be JSON objects")]

    findings: list[Finding] = []

    alg = header.get("alg")
    if not isinstance(alg, str) or not alg.strip():
        findings.append(Finding("AUTH010", "error", path, "JWT header is missing 'alg'"))
    else:
        alg_clean = alg.strip()
        if alg_clean.lower() == "none":
            findings.append(Finding("AUTH010", "error", path, "JWT uses insecure 'alg: none' (unsigned token)"))
        elif alg_clean.upper() in _SYMMETRIC_ALGS:
            findings.append(
                Finding(
                    "AUTH011",
                    "warning",
                    path,
                    f"JWT uses symmetric algorithm '{alg_clean}'; prefer asymmetric signing (RS256, ES256, or EdDSA) with JWKS for MCP/OAuth",
                )
            )

    for inj_key in _HEADER_INJECTION_KEYS:
        if inj_key in header:
            findings.append(
                Finding(
                    "AUTH010",
                    "error",
                    path,
                    f"JWT header contains key-injection parameter '{inj_key}'",
                )
            )

    iss = payload.get("iss")
    if not isinstance(iss, str) or not iss.strip():
        findings.append(Finding("AUTH012", "error", path, "JWT payload is missing required 'iss' (issuer) claim"))

    aud = payload.get("aud")
    if aud is None or aud == "" or aud == []:
        findings.append(Finding("AUTH012", "error", path, "JWT payload is missing required 'aud' (audience) claim"))
    elif isinstance(aud, str):
        if aud.strip() == "*" or "*" in aud:
            findings.append(Finding("AUTH012", "error", path, f"JWT 'aud' claim uses wildcard value ({aud!r})"))
    elif isinstance(aud, list):
        if any(not isinstance(a, str) or not a.strip() or "*" in a for a in aud):
            findings.append(Finding("AUTH012", "error", path, "JWT 'aud' claim list contains empty or wildcard audience"))
    else:
        findings.append(Finding("AUTH012", "error", path, "JWT 'aud' claim must be a string or list of strings"))

    sub = payload.get("sub")
    if not isinstance(sub, str) or not sub.strip():
        findings.append(Finding("AUTH012", "error", path, "JWT payload is missing required 'sub' (subject) claim"))

    exp = payload.get("exp")
    iat = payload.get("iat")
    if not isinstance(exp, (int, float)) or isinstance(exp, bool) or exp <= 0:
        findings.append(Finding("AUTH012", "error", path, "JWT payload is missing a valid numeric 'exp' (expiration) claim"))
    else:
        if isinstance(iat, (int, float)) and not isinstance(iat, bool):
            ttl = exp - iat
            if ttl <= 0:
                findings.append(Finding("AUTH012", "error", path, "JWT 'exp' claim is not greater than 'iat'"))
            elif ttl > max_ttl_seconds:
                hours = ttl / 3600.0
                findings.append(
                    Finding(
                        "AUTH012",
                        "error",
                        path,
                        f"JWT access token TTL is excessive ({hours:.1f}h exceeds {max_ttl_seconds // 3600}h maximum)",
                    )
                )
        if check_expiry and exp < time.time():
            findings.append(Finding("AUTH012", "error", path, "JWT token is expired ('exp' is in the past)"))

    # Check scopes inside JWT if present
    scope_claim = payload.get("scope") or payload.get("scp")
    if isinstance(scope_claim, str):
        bad = [s for s in scope_claim.split() if _is_overbroad_scope(s)]
        if bad:
            findings.append(Finding("AUTH003", "warning", path, f"JWT contains overbroad scope(s): {', '.join(bad)}"))
    elif isinstance(scope_claim, list):
        bad = [str(s) for s in scope_claim if isinstance(s, str) and _is_overbroad_scope(s)]
        if bad:
            findings.append(Finding("AUTH003", "warning", path, f"JWT contains overbroad scope(s): {', '.join(bad)}"))

    # Check for secret-like keys in payload
    secret_keys = []
    for k in payload.keys():
        kl = str(k).lower()
        if any(kw in kl for kw in _SECRET_CLAIM_KEYWORDS):
            secret_keys.append(str(k))
    if secret_keys:
        findings.append(
            Finding(
                "AUTH013",
                "warning",
                path,
                f"JWT payload contains secret-like claim key(s): {', '.join(sorted(secret_keys))}",
            )
        )

    return findings


def audit_jwks(doc: dict[str, Any], path: str) -> list[Finding]:
    """Audit RFC 7517 JSON Web Key Set (JWKS) hygiene."""
    keys = doc.get("keys")
    if not isinstance(keys, list) or not keys:
        return [Finding("AUTH000", "error", path, "JWKS document must contain a non-empty 'keys' array")]

    findings: list[Finding] = []
    seen_kids: set[str] = set()

    for idx, jwk in enumerate(keys):
        if not isinstance(jwk, dict):
            findings.append(Finding("AUTH000", "error", path, f"JWKS keys[{idx}] must be a JSON object"))
            continue

        # CRITICAL: private or symmetric key material exposed
        leaked = [field for field in _PRIVATE_JWK_FIELDS if field in jwk]
        if leaked:
            findings.append(
                Finding(
                    "AUTH014",
                    "error",
                    path,
                    f"CRITICAL: JWKS keys[{idx}] exposes private/symmetric key parameter(s): {', '.join(leaked)}",
                )
            )
        if str(jwk.get("kty", "")).lower() == "oct" and not leaked:
            findings.append(
                Finding(
                    "AUTH014",
                    "error",
                    path,
                    f"CRITICAL: JWKS keys[{idx}] declares symmetric key type 'oct' in a public JWKS",
                )
            )

        kid = jwk.get("kid")
        if not isinstance(kid, str) or not kid.strip():
            findings.append(Finding("AUTH015", "warning", path, f"JWKS keys[{idx}] is missing a 'kid' (Key ID)"))
        else:
            if kid in seen_kids:
                findings.append(Finding("AUTH015", "warning", path, f"JWKS contains duplicate 'kid' value {kid!r}"))
            seen_kids.add(kid)

        if not jwk.get("use") and not jwk.get("key_ops"):
            findings.append(
                Finding("AUTH015", "warning", path, f"JWKS keys[{idx}] is missing both 'use' and 'key_ops'")
            )

        alg = jwk.get("alg")
        if isinstance(alg, str) and alg.strip():
            al = alg.strip()
            if al.lower() == "none" or al.upper() in _SYMMETRIC_ALGS or al.upper() == "RS1":
                findings.append(
                    Finding("AUTH015", "warning", path, f"JWKS keys[{idx}] uses insecure or deprecated 'alg': {al!r}")
                )

        if str(jwk.get("kty", "")).upper() == "RSA" and isinstance(jwk.get("n"), str):
            try:
                raw_n = _b64url_decode(jwk["n"])
                bits = int.from_bytes(raw_n, "big").bit_length()
                if bits < 2048:
                    findings.append(
                        Finding(
                            "AUTH015",
                            "warning",
                            path,
                            f"JWKS keys[{idx}] RSA modulus is too weak ({bits} bits; minimum 2048 bits required)",
                        )
                    )
            except Exception:
                findings.append(
                    Finding("AUTH015", "warning", path, f"JWKS keys[{idx}] has an unreadable RSA modulus 'n'")
                )

    return findings


def _walk_config(
    node: Any,
    prefix: str,
    path: str,
    line_map: dict[str, int],
    findings: list[Finding],
    state: dict[str, Any],
) -> None:
    if isinstance(node, dict):
        # Check CORS object at this level
        allow_origins = node.get("allow_origins") or node.get("origins") or node.get("allowed_origins")
        allow_creds = node.get("allow_credentials")
        if allow_creds is None:
            allow_creds = node.get("credentials")
        if allow_origins is not None and _truthy_bool(allow_creds):
            wildcard = (allow_origins == "*") or (isinstance(allow_origins, list) and "*" in allow_origins)
            if wildcard:
                findings.append(
                    Finding(
                        "AUTH018",
                        "error",
                        path,
                        f"Wildcard CORS ('*') with credentials enabled at '{prefix or 'cors'}'",
                    )
                )

        for key, val in node.items():
            k_str = str(key)
            k_low = k_str.lower()
            full_key = f"{prefix}.{k_str}" if prefix else k_str
            line = line_map.get(k_str)

            # Track presence of issuer / audience / jwks settings
            if k_low in ("issuer", "expected_issuer", "oauth_issuer", "jwt_issuer", "mcp_oauth_issuer", "oidc_issuer"):
                if isinstance(val, str) and val.strip():
                    state["has_issuer"] = True
                    if not _is_https_url(val) and not _is_env_reference(val):
                        findings.append(
                            Finding("AUTH018", "error", path, f"Configured issuer '{full_key}' must use https://", line=line)
                        )
            if k_low in ("audience", "expected_audience", "oauth_audience", "jwt_audience", "mcp_oauth_audience", "resource"):
                if isinstance(val, str) and val.strip():
                    state["has_audience"] = True
                    if "*" in val:
                        findings.append(
                            Finding("AUTH018", "error", path, f"Configured audience '{full_key}' uses wildcard value", line=line)
                        )
                elif isinstance(val, list) and val:
                    state["has_audience"] = True
                    if any("*" in str(v) for v in val):
                        findings.append(
                            Finding("AUTH018", "error", path, f"Configured audience list '{full_key}' contains wildcard", line=line)
                        )
            if k_low in ("jwks_uri", "jwks_url", "jwks_file", "jwks", "public_key_file", "mcp_jwks_uri"):
                if val:
                    state["has_jwks"] = True
                    if k_low in ("jwks_uri", "jwks_url", "mcp_jwks_uri") and isinstance(val, str) and not _is_env_reference(val):
                        if not _is_https_url(val):
                            findings.append(
                                Finding("AUTH018", "error", path, f"Configured JWKS URI '{full_key}' must use https://", line=line)
                            )

            # AUTH016: Auth disabled
            if k_low in _AUTH_DISABLE_TRUE_KEYS and _truthy_bool(val):
                state["auth_disabled"] = True
                findings.append(
                    Finding("AUTH016", "error", path, f"Authentication is explicitly disabled via '{full_key}'", line=line)
                )
            elif k_low in _AUTH_ENABLE_FALSE_KEYS:
                if _falsy_bool(val):
                    state["auth_disabled"] = True
                    findings.append(
                        Finding("AUTH016", "error", path, f"Authentication is disabled via '{full_key}: false'", line=line)
                    )
                elif _truthy_bool(val) or isinstance(val, dict):
                    state["auth_configured"] = True
                    state.setdefault("auth_location", (full_key, k_str, line))
            elif k_low in ("auth_mode", "authentication_mode", "mcp_auth_mode", "a2a_auth_mode"):
                if isinstance(val, str) and val.strip().lower() in ("none", "disabled", "off", "anonymous", "public"):
                    state["auth_disabled"] = True
                    findings.append(
                        Finding("AUTH016", "error", path, f"Authentication mode is set to '{val}' at '{full_key}'", line=line)
                    )
                elif isinstance(val, str) and val.strip():
                    state["auth_configured"] = True
                    state.setdefault("auth_location", (full_key, k_str, line))

            # AUTH004 / AUTH018: Token transport via query/body
            if k_low in ("bearer_methods", "bearer_methods_supported", "token_transport"):
                items = val if isinstance(val, list) else ([val] if isinstance(val, str) else [])
                insecure = [str(m) for m in items if str(m).strip().lower() in ("query", "body")]
                if insecure:
                    findings.append(
                        Finding(
                            "AUTH004",
                            "error",
                            path,
                            f"Insecure bearer token transport method(s) at '{full_key}': {', '.join(insecure)}",
                            line=line,
                        )
                    )
            if k_low in ("allow_query_token", "token_in_query", "accept_query_token", "mcp_allow_query_token") and _truthy_bool(val):
                findings.append(
                    Finding("AUTH018", "error", path, f"Access tokens accepted via URI query parameter at '{full_key}'", line=line)
                )

            # AUTH018: Validation disabled flags
            if k_low in _VALIDATION_FALSE_KEYS and _falsy_bool(val):
                findings.append(
                    Finding("AUTH018", "error", path, f"Token/PKCE validation check disabled at '{full_key}: false'", line=line)
                )
            if k_low in _VALIDATION_TRUE_SKIP_KEYS and _truthy_bool(val):
                findings.append(
                    Finding("AUTH018", "error", path, f"Security verification bypassed at '{full_key}: true'", line=line)
                )

            # Flat ENV CORS checks
            if k_low in ("cors_allow_origins", "cors_origins"):
                state["env_cors_origins"] = str(val)
                state["env_cors_line"] = line
            if k_low == "cors_allow_credentials":
                state["env_cors_creds"] = _truthy_bool(val)

            # AUTH003: Overbroad scopes
            if k_low in ("scopes", "scopes_supported", "allowed_scopes", "required_scopes", "default_scopes", "mcp_scopes"):
                sc_list = val if isinstance(val, list) else (str(val).replace(",", " ").split() if isinstance(val, str) else [])
                bad = [str(s) for s in sc_list if _is_overbroad_scope(str(s))]
                if bad:
                    findings.append(
                        Finding("AUTH003", "warning", path, f"Overbroad or wildcard scope(s) at '{full_key}': {', '.join(bad)}", line=line)
                    )

            # AUTH017: Hardcoded static tokens / API keys / secrets
            if isinstance(val, str) and val.strip() and not _is_env_reference(val):
                v_clean = val.strip()
                is_secret_key = any(pat in k_low for pat in _HARDCODED_SECRET_KEY_PATTERNS)
                is_auth_header = k_low == "authorization" and v_clean.lower().startswith("bearer ")
                has_known_prefix = v_clean.startswith(_KNOWN_SECRET_PREFIXES)
                if (is_secret_key and len(v_clean) >= 8) or is_auth_header or has_known_prefix:
                    if not _auth017_is_non_secret(full_key, v_clean, path):
                        findings.append(
                            Finding(
                                "AUTH017",
                                "error",
                                path,
                                f"Hardcoded static token, API key, or secret found at '{full_key}'",
                                line=line,
                            )
                        )

            if isinstance(val, (dict, list)):
                _walk_config(val, full_key, path, line_map, findings, state)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            if isinstance(item, (dict, list)):
                _walk_config(item, f"{prefix}[{idx}]", path, line_map, findings, state)


def _is_json_schema_document(doc: dict[str, Any], path: str) -> bool:
    if not isinstance(doc, dict):
        return False
    definitions = doc.get("$defs", doc.get("definitions"))
    structural = (
        (isinstance(definitions, dict) and any(isinstance(v, dict) for v in definitions.values()))
        or (isinstance(doc.get("properties"), dict) and doc.get("type") == "object")
    )
    dialect = doc.get("$schema")
    if isinstance(dialect, str) and re.match(r"https?://(?:json-schema\.org|json-schema\.net)/", dialect):
        return structural or isinstance(doc.get("$ref"), str) or isinstance(doc.get("anyOf"), list) or isinstance(doc.get("oneOf"), list)
    name = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    named = bool(re.search(r"(?:^schema(?:\.v?\d+)?\.(?:json|ya?ml)|\.schema\.(?:json|ya?ml))$", name))
    ref = doc.get("$ref")
    return named and structural and (
        isinstance(definitions, dict) or isinstance(ref, str) and ref.startswith("#/")
    )


_AUTH018_TRANSLATION_CONFIG_KEYS = {
    "issuer", "expected_issuer", "oauth_issuer", "jwt_issuer", "mcp_oauth_issuer",
    "oidc_issuer", "audience", "expected_audience", "oauth_audience", "jwt_audience",
    "mcp_oauth_audience", "jwks_uri", "jwks_url", "jwks_file", "jwks",
    "public_key_file", "mcp_jwks_uri", "auth_mode",
    "authentication_mode", "mcp_auth_mode", "a2a_auth_mode", "mcpservers",
    "bearer_methods_supported", "authorization_servers",
}
_AUTH018_LOCALE_NAME = re.compile(
    r"[a-z]{2,3}(?:[-_](?:[A-Z]{2}|[A-Z][a-z]{3}|[0-9]{3}|[a-z]{2}))*"
    r"\.(?:json|ya?ml)"
)


def _auth018_translation_labels(doc: dict[str, Any], path: str) -> bool:
    """Recognize locale catalogs containing only translated interface text."""
    parts = path.replace("\\", "/").split("/")
    if len(parts) < 2 or not _AUTH018_LOCALE_NAME.fullmatch(parts[-1]):
        return False
    if parts[-2].lower() not in _AUTH017_LOCALE_DIRS or not doc:
        return False
    stack: list[Any] = [doc]
    seen = 0
    while stack:
        current = stack.pop()
        if isinstance(current, dict):
            for key, value in current.items():
                k = str(key).lower()
                if k in _AUTH018_TRANSLATION_CONFIG_KEYS or k in _AUTH_DISABLE_TRUE_KEYS:
                    return False
                if (
                    k in _AUTH_ENABLE_FALSE_KEYS
                    and isinstance(value, str)
                    and (_truthy_bool(value) or _falsy_bool(value))
                ):
                    return False
                stack.append(value)
        elif isinstance(current, list):
            stack.extend(current)
        elif current is None or isinstance(current, str):
            seen += 1
        else:
            return False
    return seen > 0


def audit_server_config(
    doc: dict[str, Any],
    path: str,
    line_map: dict[str, int] | None = None,
) -> list[Finding]:
    """Audit MCP or A2A server authentication configuration (JSON, YAML, TOML, or ENV)."""
    findings: list[Finding] = []
    state: dict[str, Any] = {
        "auth_configured": False,
        "auth_disabled": False,
        "has_issuer": False,
        "has_audience": False,
        "has_jwks": False,
        "env_cors_origins": None,
        "env_cors_creds": False,
        "env_cors_line": None,
    }
    _walk_config(doc, "", path, line_map or {}, findings, state)
    schema_document = _is_json_schema_document(doc, path)

    if state["env_cors_origins"] and "*" in state["env_cors_origins"] and state["env_cors_creds"]:
        findings.append(
            Finding(
                "AUTH018",
                "error",
                path,
                "Wildcard CORS ('*') combined with CORS_ALLOW_CREDENTIALS=true",
                line=state["env_cors_line"],
            )
        )

    # If auth is enabled/configured, require issuer, audience, and JWKS validation settings
    if (
        state["auth_configured"]
        and not state["auth_disabled"]
        and not schema_document
        and not _auth018_translation_labels(doc, path)
    ):
        missing = []
        if not state["has_issuer"]:
            missing.append("issuer")
        if not state["has_audience"]:
            missing.append("audience")
        if not state["has_jwks"]:
            missing.append("jwks_uri/jwks")
        if missing:
            findings.append(
                Finding(
                    "AUTH018",
                    "error",
                    path,
                    f"Auth is enabled but missing token validation configuration for: {', '.join(missing)}",
                    line=state.get("auth_location", ("", "", None))[2],
                )
            )

    return findings
