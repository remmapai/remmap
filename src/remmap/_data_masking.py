"""Offline masking of sensitive values in agent tool data."""

from __future__ import annotations

import dataclasses
import datetime
import enum
import inspect
import json
import re
import uuid
from collections import Counter
from collections.abc import Iterable
from typing import Any

REDACTED = "[REDACTED]"
CATEGORIES = ("secret", "email", "ssn", "payment_card", "phone")


class MaskingError(ValueError):
    """Tool data could not be masked safely."""


def normalize_field(name: str) -> str:
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")


_FIELD_CATEGORIES: dict[str, str] = {}
for _category, _names in {
    "secret": (
        "password",
        "passwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "private_key",
        "authorization",
        "db_password",
    ),
    "email": ("email", "email_address", "emails"),
    "ssn": ("ssn", "social_security_number"),
    "payment_card": ("credit_card", "credit_card_number", "card_number"),
    "phone": ("phone", "phone_number", "mobile_phone", "telephone"),
}.items():
    for _name in _names:
        _FIELD_CATEGORIES[_name] = _category


_PEM = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)"
)
_TOKENS = re.compile(
    r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|(?:sk|rk|pk)-(?:live|test|proj|ant|or)-[A-Za-z0-9_-]{12,}"
    r"|sk-[A-Za-z0-9_-]{20,}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
)
_BEARER = re.compile(r"(?i)\b((?:Bearer|Basic)[ \t]+)([A-Za-z0-9_./+=-]{8,})")
_URL_PASSWORD = re.compile(
    r"(?i)\b([a-z][a-z0-9+.-]{0,30}://[^\s/:@]{1,256}:)([^\s/@]+)(@)"
)
_ASSIGNMENT = re.compile(
    r"""(?ix)
    (?P<prefix>(?<![A-Za-z0-9_])
      (?:api[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|
         private[_-]?key|db[_-]?password|password|passwd)
      ["']?\s*[:=]\s*)
    (?P<value>\[REDACTED\]|"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;&}\[]+)
    """
)
_EMAIL = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,8}[A-Za-z]{2,63}\b"
)
_SSN = re.compile(r"(?<![\w-])[0-9]{3}-[0-9]{2}-[0-9]{4}(?![\w-])")
_CARD = re.compile(r"(?<![A-Za-z0-9])[0-9](?:[ -]?[0-9]){12,18}(?![A-Za-z0-9-])")
_PHONE = re.compile(
    r"(?<![\w+])(?:"
    r"(?:\+1[ .-]?)?(?:\(\d{3}\)[ .-]?|\d{3}[.-])\d{3}[ .-]\d{4}"
    r"|\+\d{1,3}(?:[ .()-]{0,2}\d){7,13}"
    r")(?![\w])"
)


def _luhn(value: str) -> bool:
    digits = [int(c) for c in value if c in "0123456789"]
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    total = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def validate_categories(categories: Iterable[str]) -> frozenset[str]:
    if isinstance(categories, str):
        raise TypeError("sensitive data categories must be a collection of names")
    selected = frozenset(categories)
    if not selected or not selected.issubset(CATEGORIES):
        raise ValueError(
            "sensitive data categories must contain supported category names"
        )
    return selected


class Masker:
    """Create masked copies while counting replacements by category."""

    def __init__(
        self,
        categories: Iterable[str] = CATEGORIES,
        sensitive_fields: Iterable[str] = (),
    ) -> None:
        self.categories = validate_categories(categories)
        if isinstance(sensitive_fields, str):
            raise TypeError("sensitive_fields must be a collection of field names")
        self.fields = {
            name: category
            for name, category in _FIELD_CATEGORIES.items()
            if category in self.categories
        }
        for name in sensitive_fields:
            if not isinstance(name, str) or not normalize_field(name):
                raise ValueError("sensitive_fields must contain nonempty field names")
            self.fields[normalize_field(name)] = "custom_field"
        self.counts: Counter[str] = Counter()
        self._active: set[int] = set()
        self._nodes = 0

    def mask(self, value: Any, field_name: str | None = None) -> Any:
        self._nodes = 0
        self._active = set()
        try:
            forced = (
                self.fields.get(normalize_field(field_name)) if field_name else None
            )
            return self._walk(value, 0, forced)
        except MaskingError:
            raise
        except Exception:  # noqa: BLE001 - fail closed for errors raised by user-defined objects
            raise MaskingError("Tool data could not be masked safely.") from None
        finally:
            self._active.clear()

    def _replace(self, category: str, match: re.Match[str]) -> str:
        self.counts[category] += 1
        return REDACTED

    def _sub(self, pattern: re.Pattern[str], category: str, text: str) -> str:
        return pattern.sub(lambda m: self._replace(category, m), text)

    def _text(self, text: str) -> str:
        out = text
        if "secret" in self.categories:
            out = self._sub(_PEM, "secret", out)
            out = self._sub(_TOKENS, "secret", out)
            out = _BEARER.sub(self._authorization, out)
            out = _URL_PASSWORD.sub(
                lambda m: m.group(1) + self._replace("secret", m) + m.group(3), out
            )
            out = _ASSIGNMENT.sub(self._assignment, out)
        if "payment_card" in self.categories:
            out = _CARD.sub(
                lambda m: (
                    self._replace("payment_card", m)
                    if _luhn(m.group(0))
                    else m.group(0)
                ),
                out,
            )
        if "email" in self.categories:
            out = self._sub(_EMAIL, "email", out)
        if "ssn" in self.categories:
            out = self._sub(_SSN, "ssn", out)
        if "phone" in self.categories:
            out = self._sub(_PHONE, "phone", out)
        return out

    def _authorization(self, match: re.Match[str]) -> str:
        prefix, value = match.group(1), match.group(2)
        if prefix.lower().startswith("basic") and not any(
            c.isdigit() or c in "+/=" for c in value
        ):
            return match.group(0)
        return prefix + self._replace("secret", match)

    def _assignment(self, match: re.Match[str]) -> str:
        value = match.group("value")
        quote = value[0] if value[:1] in ("'", '"') and len(value) >= 2 else ""
        inner = value[1:-1] if quote else value
        if not inner or inner == REDACTED:
            return match.group(0)
        self.counts["secret"] += 1
        return match.group("prefix") + quote + REDACTED + quote

    def _field(self, key: Any, forced: str | None, depth: int, value: Any) -> Any:
        category = forced
        if category is None and isinstance(key, str):
            category = self.fields.get(normalize_field(key))
        return self._walk(value, depth + 1, category)

    def _walk(self, value: Any, depth: int, forced: str | None = None) -> Any:
        self._nodes += 1
        if depth > 40 or self._nodes > 100_000:
            raise MaskingError("Tool data exceeds masking limits.")
        if value is None or isinstance(value, bool):
            return value
        if forced and isinstance(value, (str, int, float, bytes, bytearray)):
            if value in ("", b"", REDACTED, REDACTED.encode()):
                return value
            self.counts[forced] += 1
            if isinstance(value, bytearray):
                return bytearray(REDACTED.encode())
            if isinstance(value, bytes):
                return REDACTED.encode()
            return REDACTED

        identity = id(value)
        if identity in self._active:
            raise MaskingError("Cyclic tool data cannot be masked.")
        self._active.add(identity)
        try:
            return self._container(value, depth, forced)
        finally:
            self._active.discard(identity)

    def _container(self, value: Any, depth: int, forced: str | None) -> Any:
        if isinstance(value, str):
            stripped = value.lstrip()
            if stripped.startswith(("{", "[")):
                try:
                    parsed = json.loads(value)
                except (ValueError, RecursionError):
                    parsed = None
                if isinstance(parsed, (dict, list)):
                    before = sum(self.counts.values())
                    masked = self._walk(parsed, depth + 1, forced)
                    if sum(self.counts.values()) != before:
                        return json.dumps(masked, ensure_ascii=False)
                    return value
            masked_text = self._text(value)
            return value if masked_text == value else masked_text
        if isinstance(value, (bytes, bytearray)):
            try:
                decoded = bytes(value).decode("utf-8")
            except UnicodeDecodeError:
                raise MaskingError("Binary tool data cannot be masked.") from None
            masked_text = self._walk(decoded, depth + 1, forced)
            if masked_text == decoded:
                return value
            encoded = masked_text.encode("utf-8")
            return bytearray(encoded) if isinstance(value, bytearray) else encoded
        if isinstance(value, (int, float, complex)):
            return value
        if isinstance(value, dict):
            result: dict[Any, Any] = {}
            changed = False
            for key, item in value.items():
                new_key = self._walk(key, depth + 1) if isinstance(key, str) else key
                new_item = self._field(key, forced, depth, item)
                if new_key in result:
                    raise MaskingError("Masking would merge distinct dictionary keys.")
                result[new_key] = new_item
                changed = changed or new_key is not key or new_item is not item
            return result if changed else value
        if isinstance(value, (list, tuple)):
            items = [self._walk(item, depth + 1, forced) for item in value]
            if not any(a is not b for a, b in zip(items, value)):
                return value
            if isinstance(value, list):
                return items
            if hasattr(value, "_fields") and hasattr(value, "_make"):
                return value._make(items)
            return tuple(items)
        if isinstance(value, (set, frozenset)):
            return self._set(value, depth, forced)
        if (
            inspect.isasyncgen(value)
            or inspect.isgenerator(value)
            or inspect.iscoroutine(value)
        ):
            raise MaskingError("Streaming tool data cannot be masked.")
        if dataclasses.is_dataclass(value) and not isinstance(value, type):
            changes: dict[str, Any] = {}
            for f in dataclasses.fields(value):
                item = getattr(value, f.name)
                masked = self._field(f.name, forced, depth, item)
                if masked is not item:
                    changes[f.name] = masked
            return dataclasses.replace(value, **changes) if changes else value
        model_fields = getattr(type(value), "model_fields", None)
        if isinstance(model_fields, dict) and callable(
            getattr(value, "model_copy", None)
        ):
            changes = {}
            extra = getattr(value, "model_extra", None)
            names = list(model_fields)
            if isinstance(extra, dict):
                names.extend(k for k in extra if k not in model_fields)
            for name in names:
                item = getattr(value, name)
                masked = self._field(name, forced, depth, item)
                if masked is not item:
                    changes[name] = masked
            return value.model_copy(update=changes) if changes else value
        if isinstance(
            value, (datetime.date, datetime.time, datetime.timedelta, uuid.UUID)
        ):
            return value
        if forced:
            raise MaskingError("Unsupported value in a sensitive field.")
        if isinstance(value, enum.Enum):
            masked = self._walk(value.value, depth + 1, forced)
            if masked is not value.value:
                return masked
            return value
        # Framework-owned objects (connections, contexts, method receivers)
        # retain their identity. See docs/TOOL-DATA-MASKING.md.
        return value

    def _set(self, value: Any, depth: int, forced: str | None) -> Any:
        before = sum(self.counts.values())
        items = [self._walk(item, depth + 1, forced) for item in value]
        if sum(self.counts.values()) == before:
            return value
        return type(value)(items)


def mask_sensitive_data(
    value: Any,
    *,
    categories: Iterable[str] = CATEGORIES,
    sensitive_fields: Iterable[str] = (),
) -> Any:
    """Return a masked copy of tool data without modifying the original value."""
    return Masker(categories, sensitive_fields).mask(value)
