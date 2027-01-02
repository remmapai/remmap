"""ML Model Artifact Security Auditor (MDL001 - MDL010)."""

from __future__ import annotations

import ast
import json
import pickletools
import re
import struct
import zipfile
from pathlib import Path

from remmap._python_parse import parse_source as _parse_python_source
from remmap.models import Finding, ScanResult, Severity
from remmap.rules import make_finding
from remmap.scanners.common import deduplicate_findings, iter_files, line_snippet, rel_target, safe_read_text

MODEL_EXTS = {
    ".pkl",
    ".pickle",
    ".pt",
    ".pth",
    ".bin",
    ".ckpt",
    ".safetensors",
    ".gguf",
    ".onnx",
    ".h5",
    ".keras",
}
MODEL_CONFIG_NAMES = {"config.json", "tokenizer_config.json"}
_ML_CODE_MARKERS = ("trust_remote_code", "from_pretrained", "torch.load", "load_dataset")
_HF_REPO_ID_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_HF_REMOTE_CODE_FUNCS = {"from_pretrained", "load_dataset", "pipeline", "snapshot_download", "hf_hub_download"}

_DANGEROUS_PICKLE_MODS = {
    "os",
    "posix",
    "nt",
    "subprocess",
    "sys",
    "shutil",
    "socket",
    "http",
    "urllib",
    "webbrowser",
    "builtins",
    "__builtin__",
    "importlib",
}
_DANGEROUS_PICKLE_FUNCS = {
    "system",
    "popen",
    "Popen",
    "call",
    "run",
    "check_output",
    "eval",
    "exec",
    "__import__",
    "compile",
    "getattr",
}
_JINJA_DANGER_RE = re.compile(
    r"(?:__class__|__subclasses__|__globals__|__builtins__|__import__|cycler\.__init__|lipsum\.__globals__|popen\(|os\.system)",
    re.IGNORECASE,
)
_META_DANGER_RE = re.compile(
    r"(?:<script\b|os\.system|subprocess\.|curl\s+[^\s]+\s*\|\s*sh|ignore\s+previous\s+instructions)",
    re.IGNORECASE,
)
_MAX_SAFETENSORS_HEADER = 100 * 1024 * 1024


def is_model_file(path: Path, text: str | None = None) -> bool:
    if path.suffix.lower() in MODEL_EXTS:
        return True
    if path.name.lower() in MODEL_CONFIG_NAMES:
        return True
    if path.suffix.lower() == ".py":
        body = text if text is not None else (safe_read_text(path, max_bytes=65536) or "")
        return any(m in body for m in _ML_CODE_MARKERS)
    return False


def _audit_python_ml_code(text: str, rel: str) -> list[Finding]:
    """Static AST audit of Python ML model-loading calls (MDL038-MDL040)."""
    if not any(m in text for m in _ML_CODE_MARKERS):
        return []
    try:
        tree = _parse_python_source(text)
    except SyntaxError:
        return []

    torch_aliases: set[str] = {"torch"}
    direct_torch_load_names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "torch":
                    torch_aliases.add(alias.asname or "torch")
        elif isinstance(node, ast.ImportFrom) and node.module == "torch":
            for alias in node.names:
                if alias.name == "load":
                    direct_torch_load_names.add(alias.asname or "load")

    findings: list[Finding] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        lineno = getattr(node, "lineno", 1) or 1
        kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg is not None}

        func_name = ""
        receiver_name = ""
        if isinstance(node.func, ast.Attribute):
            func_name = node.func.attr
            if isinstance(node.func.value, ast.Name):
                receiver_name = node.func.value.id
        elif isinstance(node.func, ast.Name):
            func_name = node.func.id

        # MDL038: trust_remote_code=True
        if func_name in _HF_REMOTE_CODE_FUNCS and "trust_remote_code" in kw_map:
            trc_val = kw_map["trust_remote_code"]
            if isinstance(trc_val, ast.Constant) and trc_val.value is True:
                findings.append(
                    make_finding(
                        "MDL038",
                        rel,
                        f"{func_name}() enables trust_remote_code=True, allowing remote Python execution at model load time.",
                        line=lineno,
                        evidence=line_snippet(text, lineno),
                    )
                )

        # MDL039: Unpinned remote Hugging Face from_pretrained() without 40-char commit SHA revision=
        if func_name == "from_pretrained":
            repo_node = node.args[0] if node.args else kw_map.get("pretrained_model_name_or_path")
            if isinstance(repo_node, ast.Constant) and isinstance(repo_node.value, str):
                repo_id = repo_node.value.strip()
                is_local = (
                    repo_id.startswith(("/", "./", "../", "~"))
                    or repo_id.endswith((".pt", ".pth", ".bin", ".safetensors", ".json", ".gguf", ".onnx"))
                )
                if not is_local and _HF_REPO_ID_RE.match(repo_id):
                    rev_node = kw_map.get("revision")
                    if rev_node is None:
                        findings.append(
                            make_finding(
                                "MDL039",
                                rel,
                                f"Remote Hugging Face model '{repo_id}' loaded via from_pretrained() without pinning revision= to a 40-char commit SHA.",
                                line=lineno,
                                evidence=line_snippet(text, lineno),
                            )
                        )
                    elif isinstance(rev_node, ast.Constant) and isinstance(rev_node.value, str):
                        if not _COMMIT_SHA_RE.match(rev_node.value.strip()):
                            findings.append(
                                make_finding(
                                    "MDL039",
                                    rel,
                                    f"Remote Hugging Face model '{repo_id}' uses mutable revision='{rev_node.value}' instead of a 40-char commit SHA.",
                                    line=lineno,
                                    evidence=line_snippet(text, lineno),
                                )
                            )

        # MDL040: Insecure torch.load() with weights_only=False or missing weights_only=True
        is_torch_load = (
            (func_name == "load" and receiver_name in torch_aliases)
            or (not receiver_name and func_name in direct_torch_load_names)
        )
        if is_torch_load:
            wo_node = kw_map.get("weights_only")
            if wo_node is None:
                findings.append(
                    make_finding(
                        "MDL040",
                        rel,
                        "torch.load() called without explicit weights_only=True, risking arbitrary pickle deserialization.",
                        line=lineno,
                        evidence=line_snippet(text, lineno),
                    )
                )
            elif isinstance(wo_node, ast.Constant) and wo_node.value is False:
                findings.append(
                    make_finding(
                        "MDL040",
                        rel,
                        "torch.load() explicitly sets weights_only=False, permitting arbitrary pickle code execution.",
                        line=lineno,
                        evidence=line_snippet(text, lineno),
                    )
                )

    return findings


def _scan_pickle_bytes(data: bytes, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        ops = list(pickletools.genops(data[:2 * 1024 * 1024]))
    except Exception:
        return findings

    prev_strs: list[str] = []
    for op, arg, _pos in ops:
        name = op.name
        if name in ("SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "STRING", "SHORT_BINSTRING"):
            if isinstance(arg, str):
                prev_strs.append(arg)
                if len(prev_strs) > 4:
                    prev_strs.pop(0)
        elif name == "GLOBAL" and isinstance(arg, str):
            parts = arg.split()
            mod = parts[0] if parts else ""
            func = parts[1] if len(parts) > 1 else ""
            if mod in _DANGEROUS_PICKLE_MODS or func in _DANGEROUS_PICKLE_FUNCS:
                findings.append(
                    make_finding(
                        "MDL002",
                        rel,
                        f"Dangerous pickle GLOBAL opcode invokes '{mod}.{func}'.",
                        evidence=f"GLOBAL {arg}",
                    )
                )
        elif name == "STACK_GLOBAL" and len(prev_strs) >= 2:
            mod, func = prev_strs[-2], prev_strs[-1]
            if mod in _DANGEROUS_PICKLE_MODS or func in _DANGEROUS_PICKLE_FUNCS:
                findings.append(
                    make_finding(
                        "MDL002",
                        rel,
                        f"Dangerous pickle STACK_GLOBAL invokes '{mod}.{func}'.",
                        evidence=f"STACK_GLOBAL {mod}.{func}",
                    )
                )
    return findings


def _audit_safetensors(path: Path, raw: bytes, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    if len(raw) < 8:
        findings.append(make_finding("MDL004", rel, "SafeTensors file is smaller than 8-byte header."))
        return findings
    if raw[:4] in (b"PK\x03\x04", b"GGUF") or (raw[0:1] == b"\x80" and raw[1] in (2, 3, 4, 5)):
        findings.append(
            make_finding("MDL003", rel, "File with .safetensors extension has ZIP/GGUF/pickle magic bytes.")
        )
        return findings
    header_len = struct.unpack("<Q", raw[:8])[0]
    if header_len == 0 or header_len > _MAX_SAFETENSORS_HEADER or 8 + header_len > len(raw):
        findings.append(
            make_finding("MDL004", rel, f"Invalid or oversized SafeTensors header length ({header_len} bytes).")
        )
        return findings
    try:
        header = json.loads(raw[8 : 8 + header_len].decode("utf-8"))
    except Exception:
        findings.append(make_finding("MDL004", rel, "SafeTensors header is not valid UTF-8 JSON."))
        return findings
    if isinstance(header, dict) and isinstance(header.get("__metadata__"), dict):
        meta_str = json.dumps(header["__metadata__"])
        m = _META_DANGER_RE.search(meta_str)
        if m:
            findings.append(
                make_finding("MDL005", rel, f"Suspicious code/injection pattern '{m.group(0)}' in SafeTensors __metadata__.", evidence=m.group(0))
            )
    return findings


def _audit_gguf(raw: bytes, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    if len(raw) < 8:
        findings.append(make_finding("MDL006", rel, "GGUF file is truncated (<8 bytes)."))
        return findings
    if raw[:4] != b"GGUF":
        if raw[:4] == b"PK\x03\x04" or (raw[0:1] == b"\x80" and raw[1] in (2, 3, 4, 5)):
            findings.append(make_finding("MDL003", rel, "File with .gguf extension contains ZIP/pickle magic bytes."))
        else:
            findings.append(make_finding("MDL006", rel, f"Invalid GGUF magic bytes: {raw[:4]!r}."))
        return findings
    version = struct.unpack("<I", raw[4:8])[0]
    if version not in (1, 2, 3):
        findings.append(make_finding("MDL006", rel, f"Unsupported GGUF format version: {version}."))
    head_text = raw[:256 * 1024].decode("utf-8", errors="ignore")
    m = _JINJA_DANGER_RE.search(head_text)
    if m:
        findings.append(
            make_finding("MDL007", rel, f"Dangerous Jinja2 construct '{m.group(0)}' detected in GGUF metadata/chat_template.", evidence=m.group(0))
        )
    return findings


def _audit_onnx(raw: bytes, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    if raw[:4] == b"PK\x03\x04" or (raw[0:1] == b"\x80" and raw[1] in (2, 3, 4, 5)):
        findings.append(make_finding("MDL003", rel, "File with .onnx extension contains ZIP/pickle magic bytes."))
        return findings
    text_view = raw[:1024 * 1024].decode("latin-1", errors="ignore")
    if "location" in text_view and re.search(r"(?:\.\./|\.\.\\|/etc/|/root/|C:\\)", text_view):
        findings.append(
            make_finding("MDL008", rel, "ONNX artifact references external data path with traversal or absolute path.")
        )
    return findings


def _audit_keras_h5(path: Path, raw: bytes, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    text_view = raw[:1024 * 1024].decode("latin-1", errors="ignore")
    if '"class_name": "Lambda"' in text_view or '"class_name":"Lambda"' in text_view:
        findings.append(make_finding("MDL010", rel, "Keras/HDF5 model contains a Lambda layer with custom code."))
    if zipfile.is_zipfile(path):
        try:
            with zipfile.ZipFile(path) as zf:
                for member in zf.namelist():
                    if member.endswith(".json"):
                        content = zf.read(member).decode("utf-8", errors="ignore")
                        if '"Lambda"' in content:
                            findings.append(make_finding("MDL010", rel, f"Keras archive '{member}' contains a Lambda layer."))
        except Exception:
            pass
    return findings


def scan_model(target: str | Path) -> ScanResult:
    """Audit ML model artifacts and Hugging Face model config files."""
    result = ScanResult(subcommand="model", target=str(target), scanners_run=["model"])
    root = Path(target)
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    for path in iter_files(root):
        if root.is_dir() and not is_model_file(path):
            continue
        ext = path.suffix.lower()
        name_l = path.name.lower()
        rel = rel_target(path, root)

        if name_l in MODEL_CONFIG_NAMES:
            text = safe_read_text(path)
            if not text:
                continue
            result.files_scanned += 1
            try:
                cfg = json.loads(text)
            except json.JSONDecodeError:
                continue
            if isinstance(cfg, dict):
                if name_l == "config.json" and cfg.get("auto_map"):
                    result.findings.append(
                        make_finding("MDL009", rel, "Hugging Face config.json defines auto_map custom remote code hooks.")
                    )
                chat_tpl = cfg.get("chat_template")
                if isinstance(chat_tpl, str):
                    m = _JINJA_DANGER_RE.search(chat_tpl)
                    if m:
                        result.findings.append(
                            make_finding("MDL007", rel, f"Dangerous Jinja2 construct '{m.group(0)}' in tokenizer_config.json chat_template.", evidence=m.group(0))
                        )
            continue

        if ext == ".py":
            text = safe_read_text(path)
            if text and any(m in text for m in _ML_CODE_MARKERS):
                result.files_scanned += 1
                result.findings.extend(_audit_python_ml_code(text, rel))
            continue

        if ext not in MODEL_EXTS:
            continue

        try:
            with path.open("rb") as fh:
                raw = fh.read(2 * 1024 * 1024)
        except OSError:
            continue

        result.files_scanned += 1
        if ext in (".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt"):
            is_zip = raw[:4] == b"PK\x03\x04"
            is_pickle = len(raw) >= 2 and raw[0] == 0x80 and raw[1] in (2, 3, 4, 5)
            if is_pickle or ext in (".pkl", ".pickle"):
                result.findings.append(make_finding("MDL001", rel, f"Model artifact '{rel}' uses unsafe pickle format."))
                result.findings.extend(_scan_pickle_bytes(raw, rel))
            elif is_zip:
                try:
                    with zipfile.ZipFile(path) as zf:
                        for member in zf.namelist():
                            if member.endswith((".pkl", "data.pkl")):
                                result.findings.append(
                                    make_finding("MDL001", rel, f"PyTorch archive contains pickle payload '{member}'.")
                                )
                                result.findings.extend(_scan_pickle_bytes(zf.read(member), rel))
                except Exception:
                    pass
        elif ext == ".safetensors":
            result.findings.extend(_audit_safetensors(path, raw, rel))
        elif ext == ".gguf":
            result.findings.extend(_audit_gguf(raw, rel))
        elif ext == ".onnx":
            result.findings.extend(_audit_onnx(raw, rel))
        elif ext in (".h5", ".keras"):
            result.findings.extend(_audit_keras_h5(path, raw, rel))


    # Wave 3 deep ML model parity (MDL011-MDL037: pickle VM, TorchScript, Keras/HDF5, SafeTensors, GGUF, NumPy, ONNX)
    try:
        from remmap.rules import RULES
        from remmap.rules_wave3 import MODEL_STANDALONE_TO_FLAGSHIP
        from remmap.scanners._model_scan.engine import scan_paths as _deep_model_scan

        deep_results = [] if (root.is_file() and root.suffix.lower() == '.py') else _deep_model_scan([root])
        for fr in deep_results:
            fr_p = str(getattr(fr, 'file_path', '') or getattr(fr, 'path', '') or str(target))
            rel_m = rel_target(Path(fr_p), root) if Path(fr_p).exists() else fr_p
            if result.files_scanned == 0:
                result.files_scanned += 1
            for df in getattr(fr, "findings", []):
                raw_id = str(getattr(df, "rule_id", "") or "")
                fid = MODEL_STANDALONE_TO_FLAGSHIP.get(raw_id)
                if not fid or fid not in RULES:
                    continue
                if fid <= "MDL010" and any(f.rule_id == fid and f.target == rel_m for f in result.findings):
                    continue
                result.findings.append(
                    make_finding(
                        fid,
                        target=rel_m,
                        line=int(getattr(df, "line", 1) or 1),
                        message=str(getattr(df, "message", "") or getattr(df, "title", "")),
                        evidence=str(getattr(df, "evidence", "") or "")[:300],
                        severity=(
                            Severity.INFO
                            if fid == "MDL036" and (getattr(df, "metadata", None) or {}).get("provenance_url")
                            else None
                        ),
                    )
                )
    except Exception:
        pass

    from remmap.scanners.security_context import append_additional_security
    append_additional_security(result, root, "model")
    result.findings = deduplicate_findings(result.findings)
    return result
