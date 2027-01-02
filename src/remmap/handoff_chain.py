"""Create and verify offline hash-chained JSONL records exchanged between agents."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import os
import re
import stat
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

GENESIS = "0" * 64
MAX_BYTES = 50 * 1024 * 1024
MAX_LINE_BYTES = 1024 * 1024
_HEX = re.compile(r"[0-9a-f]{64}")


class HandoffError(ValueError):
    """The input file or command configuration cannot be used."""


class RecordError(ValueError):
    """A record is malformed or breaks the chain."""


def canonical(value: Any) -> bytes:
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
        ).encode("ascii")
    except (TypeError, ValueError, RecursionError) as exc:
        raise RecordError("record cannot be represented as canonical JSON") from exc


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise RecordError("duplicate JSON object key")
        result[key] = value
    return result


def _constant(value: str) -> Any:
    raise RecordError("non-finite JSON number")


def _float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise RecordError("non-finite JSON number")
    return number


def _parse(raw: bytes) -> Any:
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_pairs,
            parse_constant=_constant,
            parse_float=_float,
        )
    except RecordError:
        raise
    except (ValueError, RecursionError) as exc:
        raise RecordError("invalid JSON") from exc


def _read_file(path: str | Path) -> bytes:
    try:
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode):
            raise HandoffError("input must be a regular file, not a symbolic link")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise HandoffError("input must be a regular file")
            if info.st_size > MAX_BYTES:
                raise HandoffError("input file exceeds 50 MiB")
            data = handle.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise HandoffError("input file exceeds 50 MiB")
        return data
    except OSError as exc:
        raise HandoffError(f"cannot read input file: {exc.strerror or 'I/O error'}") from exc


def _lines(data: bytes) -> Iterator[tuple[int, bytes]]:
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    # Split only on newline; Unicode line separators can occur inside JSON strings.
    for number, raw in enumerate(data.split(b"\n"), 1):
        if not raw.strip():
            continue
        if len(raw) > MAX_LINE_BYTES:
            raise HandoffError(f"line {number} exceeds 1 MiB")
        yield number, raw


def _key(name: str | None) -> bytes | None:
    if name is None:
        return None
    value = os.environ.get(name)
    if not value:
        raise HandoffError("the HMAC key environment variable is unset or empty")
    key = value.encode("utf-8")
    if len(key) < 32:
        raise HandoffError("the HMAC key must contain at least 32 bytes")
    return key


def _body(record: dict[str, Any], seq: int, previous: str) -> bytes:
    return canonical({"record": record, "seq": seq, "prev_hash": previous})


def create_chain(path: str | Path, output: str | Path, key: bytes | None = None) -> dict[str, Any]:
    previous = GENESIS
    chunks: list[bytes] = []
    count = 0
    size = 0
    for number, raw in _lines(_read_file(path)):
        try:
            record = _parse(raw)
            if not isinstance(record, dict):
                raise RecordError("record must be a JSON object")
            body = _body(record, count, previous)
        except RecordError as exc:
            raise HandoffError(f"line {number}: {exc}") from exc
        digest = hashlib.sha256(body).hexdigest()
        entry: dict[str, Any] = {"record": record, "seq": count, "prev_hash": previous, "hash": digest}
        if key is not None:
            entry["hmac"] = hmac.new(key, body, hashlib.sha256).hexdigest()
        chunk = canonical(entry) + b"\n"
        if len(chunk) - 1 > MAX_LINE_BYTES:
            raise HandoffError(f"line {number}: output record exceeds 1 MiB")
        size += len(chunk)
        if size > MAX_BYTES:
            raise HandoffError("output file would exceed 50 MiB")
        chunks.append(chunk)
        previous = digest
        count += 1
    if not count:
        raise HandoffError("input contains no records")
    out = Path(output)
    created = False
    try:
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        created = True
        with os.fdopen(fd, "wb") as handle:
            for chunk in chunks:
                handle.write(chunk)
    except OSError as exc:
        if created:
            try:
                out.unlink()
            except OSError:
                pass
        raise HandoffError(f"cannot create output file: {exc.strerror or 'I/O error'}") from exc
    return {"ok": True, "records": count, "head": previous, "hmac_verified": key is not None, "errors": []}


def verify_chain(
    path: str | Path,
    key: bytes | None = None,
    expected_head: str | None = None,
    require_hmac: bool = False,
) -> dict[str, Any]:
    if require_hmac and key is None:
        raise HandoffError("--require-hmac needs --hmac-key-env")
    if expected_head is not None and not _HEX.fullmatch(expected_head):
        raise HandoffError("--expected-head must be a lowercase 64-character SHA-256 hash")
    previous = GENESIS
    count = 0
    signed_count = 0
    errors: list[dict[str, Any]] = []
    required = {"record", "seq", "prev_hash", "hash"}
    for number, raw in _lines(_read_file(path)):
        try:
            entry = _parse(raw)
            if not isinstance(entry, dict) or not required <= set(entry) or set(entry) - required - {"hmac"}:
                raise RecordError("entry must contain record, seq, prev_hash, hash, and optional hmac")
            record = entry["record"]
            if not isinstance(record, dict):
                raise RecordError("record must be a JSON object")
            if type(entry["seq"]) is not int or entry["seq"] != count:
                raise RecordError("sequence number does not match the expected position")
            if entry["prev_hash"] != previous:
                raise RecordError("previous hash does not match the preceding record")
            body = _body(record, count, previous)
            digest = hashlib.sha256(body).hexdigest()
            if not isinstance(entry["hash"], str) or not _HEX.fullmatch(entry["hash"]) or not hmac.compare_digest(entry["hash"], digest):
                raise RecordError("record hash does not match its content")
            if "hmac" in entry:
                signed_count += 1
                mac = entry["hmac"]
                if not isinstance(mac, str) or not _HEX.fullmatch(mac):
                    raise RecordError("invalid HMAC field")
                if key is not None:
                    expected = hmac.new(key, body, hashlib.sha256).hexdigest()
                    if not hmac.compare_digest(mac, expected):
                        raise RecordError("HMAC verification failed")
            elif key is not None or require_hmac or signed_count:
                raise RecordError("required HMAC is missing")
            if signed_count and signed_count != count + 1:
                raise RecordError("chain mixes records with and without HMAC")
            previous = digest
        except RecordError as exc:
            errors.append({"line": number, "message": str(exc)})
            break
        count += 1
    if not count and not errors:
        errors.append({"line": 1, "message": "file contains no records"})
    if not errors and expected_head is not None and previous != expected_head:
        errors.append({"line": 0, "message": "final hash does not match the expected head"})
    return {
        "ok": not errors,
        "records": count,
        "head": previous if not errors else None,
        "hmac_verified": bool(not errors and key is not None),
        "errors": errors,
    }


def add_parser(sub: Any) -> None:
    parser = sub.add_parser(
        "handoff",
        help="Create or verify offline hash-chained JSONL records between agents.",
        description="Create or verify offline hash-chained JSONL records between agents.",
    )
    actions = parser.add_subparsers(dest="handoff_action", required=True)
    create = actions.add_parser(
        "create",
        help="Create a new hash-chained JSONL file from JSON objects; never overwrite an existing file.",
        description="Wrap each JSON object in a new hash-chained JSONL file. Existing output files are never overwritten.",
    )
    create.add_argument("path", metavar="INPUT", help="Input JSONL file containing one JSON object per record.")
    create.add_argument("-o", "--output", required=True, metavar="OUTPUT", help="New output JSONL file.")
    verify = actions.add_parser(
        "verify",
        help="Verify hash-chained JSONL records and optional HMAC authentication.",
        description="Verify a JSONL file produced by 'remmap handoff create'. Exit 0 if valid, 1 if integrity fails, or 2 for unreadable input or invalid usage.",
        epilog="Store the final hash separately and pass it with --expected-head to detect removal of records from the end or a completely rewritten chain.",
    )
    verify.add_argument("path", metavar="FILE", help="Hash-chained JSONL file.")
    verify.add_argument("--expected-head", metavar="SHA256", default=None, help="Previously saved final hash to require.")
    verify.add_argument("--require-hmac", action="store_true", help="Require HMAC verification; use with --hmac-key-env.")
    for action in (create, verify):
        action.add_argument(
            "--hmac-key-env", metavar="NAME", default=None,
            help="Name of the environment variable containing an HMAC key of at least 32 bytes.",
        )
        action.add_argument("-f", "--format", choices=("text", "json"), default="text", help="Output format (default: text).")
    parser.set_defaults(_handoff_command=True)


def run(args: argparse.Namespace) -> int:
    try:
        key = _key(args.hmac_key_env)
        if args.handoff_action == "create":
            result = create_chain(args.path, args.output, key)
        else:
            result = verify_chain(args.path, key, args.expected_head, args.require_hmac)
    except HandoffError as exc:
        if args.format == "json":
            print(json.dumps({
                "ok": False, "records": 0, "head": None, "hmac_verified": False,
                "errors": [{"line": 0, "message": str(exc)}],
            }, indent=2))
        else:
            print(f"Error: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps(result, indent=2))
    elif not result["ok"]:
        for error in result["errors"]:
            location = f"line {error['line']}: " if error["line"] else ""
            print(f"Verification failed: {location}{error['message']}", file=sys.stderr)
    else:
        action = "Created" if args.handoff_action == "create" else "Verified"
        print(f"{action} {result['records']} hash-chained record(s). Head: {result['head']}")
        if result["hmac_verified"]:
            print("HMAC added." if args.handoff_action == "create" else "HMAC verified.")
        else:
            print("HMAC not verified; authenticity requires an HMAC key or a separately trusted head.")
    return 0 if result["ok"] else 1
