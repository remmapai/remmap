"""Offline Network, Firewall & BGP Configuration Security Scanner."""

from __future__ import annotations

import re
from pathlib import Path

from remmap.models import ScanResult
from remmap.rules import make_finding
from remmap.scanners.common import (
    deduplicate_findings,
    iter_files,
    line_number_for_offset,
    line_snippet,
    rel_target,
    safe_read_text,
)

_NET_EXTENSIONS = {".cfg", ".conf", ".ios", ".junos", ".eos", ".nft", ".rules", ".pf", ".bgp"}
_NET_HINTS = (
    "router bgp ",
    "snmp-server community",
    "line vty ",
    "ip access-list ",
    "set system services ",
    "set protocols bgp ",
    "iptables ",
    ":INPUT ",
    "table inet ",
    "pass in quick ",
    "ip http server",
    "enable password ",
)

_TELNET_HTTP_RE = re.compile(
    r"(?im)^\s*(?:transport\s+input\s+(?:.*\btelnet\b|all)|ip\s+http\s+server\b|set\s+system\s+services\s+telnet\b|service\s+telnet\b)"
)
_WEAK_SNMP_RE = re.compile(
    r"(?im)^\s*(?:snmp-server\s+community\s+(?:public|private|\S+\s+RW)\b|set\s+snmp\s+community\s+(?:public|private)\b)"
)
_WEAK_PASS_RE = re.compile(
    r"(?im)^\s*(?:enable\s+password\s+(?:0\s+|7\s+)?\S+|username\s+\S+.*\bpassword\s+(?:0|7)\s+\S+|password\s+7\s+[0-9a-fA-F]{4,})"
)
_PERMISSIVE_FW_RE = re.compile(
    r"(?im)(?:permit\s+(?:ip|tcp|udp)\s+any\s+any\b|-A\s+INPUT\s+-j\s+ACCEPT\b|-s\s+0\.0\.0\.0/0\s+.*--dport\s+(?:22|3389|5432|3306|27017|6379)\b.*-j\s+ACCEPT|pass\s+in\s+(?:quick\s+)?(?:proto\s+\w+\s+)?from\s+any\s+to\s+any\b)"
)
_DEFAULT_ACCEPT_RE = re.compile(
    r"(?im)^\s*(?::(?:INPUT|FORWARD)\s+ACCEPT\b|type\s+filter\s+hook\s+input\b[^;]*\bpolicy\s+accept\b|default-action\s+accept\b)"
)
_BGP_BLOCK_RE = re.compile(r"(?im)^\s*(?:router\s+bgp\s+\d+|set\s+protocols\s+bgp\b)")
_BGP_NEIGHBOR_RE = re.compile(r"(?im)^\s*(?:neighbor\s+([0-9a-fA-F:.]+)\s+remote-as\s+\d+|set\s+protocols\s+bgp\s+.*neighbor\s+([0-9a-fA-F:.]+))")


def is_network_file(path: Path, text: str | None = None) -> bool:
    """Return True if path looks like a router, switch, BGP, or firewall configuration."""
    lname = path.name.lower()
    if lname in ("iptables.rules", "rules.v4", "rules.v6", "nftables.conf", "pf.conf", "bgpd.conf", "frr.conf", "bird.conf", "bird6.conf"):
        return True
    if text is None:
        return False
    low = text[:8192].lower()
    if path.suffix.lower() in _NET_EXTENSIONS or "network" in str(path).lower() or "firewall" in str(path).lower() or "bgp" in str(path).lower():
        return any(h.lower() in low for h in _NET_HINTS)
    # Strong structural markers even in .txt / extensionless router dumps
    strong = ("router bgp ", "protocol bgp ", "protocol ospf ", "line vty ", "snmp-server community ", "set protocols bgp ", ":input accept", "table inet ")
    return any(s in low for s in strong)


_DEVICE_CONFIG_RE = re.compile(
    r"(?im)^\s*(?:"
    r"hostname\s+[\w.-]+\s*$|"
    r"line\s+(?:vty|con|console|aux)\s+\d|"
    r"interface\s+(?:[A-Za-z][\w.-]*\d[\w./:-]*|[A-Za-z-]+)\s*$|"
    r"router\s+(?:bgp|ospf|ospfv3|eigrp|isis|rip)\b|"
    r"(?:no\s+)?service\s+password-encryption\b|"
    r"snmp-server\s+(?:community|group|user|host|location|contact)\b|"
    r"aaa\s+(?:new-model|authentication|authorization)\b|"
    r"enable\s+(?:secret|password)\s+(?:0|5|7|8|9)\s+\S+|"
    r"username\s+\S+\s+.*\b(?:password|secret)\s+(?:0|5|7|8|9)\s+\S+|"
    r"ip\s+(?:access-list|http\s+(?:secure-)?server|route|ssh|domain[- ]name)\b|"
    r"set\s+(?:system|interfaces|protocols|security|firewall|deviceconfig|network)\s+|"
    r"(?:system|interfaces|protocols|routing-options|policy-options|firewall|security)\s*\{\s*$|"
    r"ASA\s+Version\s+\d|nameif\s+\S+|security-level\s+\d+|"
    r"frr\s+(?:version|defaults)\b|"
    r"protocol\s+(?:bgp|ospf|static|kernel|device)\b[^\n]*\{|"
    r"router\s+id\s+\d+\.\d+\.\d+\.\d+\s*;|"
    r"config\s+system\s+\S+|set\s+allowaccess\s+|"
    r"version\s+\d+\.\d+(?:R\d+)?\s*$|"
    r"Current configuration\s*:|Building configuration\.\.\.|"
    r"crypto\s+(?:key|map|isakmp|ikev2)\b|"
    r"vrf\s+(?:definition|context)\s+\S+"
    r")"
)
_DEVICE_FILENAMES = {
    "running-config", "startup-config", "running-config.txt", "startup-config.txt",
    "frr.conf", "bgpd.conf", "ospfd.conf", "bird.conf", "bird6.conf",
    "juniper.conf", "junos.conf", "cisco.conf", "router.conf", "switch.conf",
}
_NON_DEVICE_EXTENSIONS = {
    ".md", ".mdx", ".markdown", ".rst", ".py", ".js", ".jsx", ".ts", ".tsx",
    ".java", ".go", ".rs", ".rb", ".php", ".c", ".cpp", ".cs", ".html", ".htm",
    ".yml", ".yaml", ".toml", ".ini", ".json", ".sh", ".ps1", ".env",
}


def is_network_device_config(path: Path, text: str) -> bool:
    """Recognize device configuration without relying on the deep parser's default vendor."""
    if path.suffix.lower() in _NON_DEVICE_EXTENSIONS:
        return False
    if path.name.lower() in _DEVICE_FILENAMES:
        return bool(text.strip())
    if path.suffix.lower() in {".ios", ".junos", ".eos"}:
        return bool(text.strip())
    return bool(_DEVICE_CONFIG_RE.search(text))


def _password_evidence(text: str, line: int, message: str = "") -> str:
    lines = text.splitlines()
    source = lines[line - 1].strip() if 1 <= line <= len(lines) else ""
    m = re.search(
        r"(?i)\b(enable\s+password|password|secret|authentication-key|phash)\b"
        r"(?:\s+([05789])\s+)?",
        source,
    )
    if m:
        prefix = source[:m.end()]
        return (prefix + "<redacted>")[:200]
    if message and "<redacted>" in message:
        return message[:200]
    return f"Network device password configuration at line {max(1, line)}"


def scan_network(target: str | Path) -> ScanResult:
    """Audit router, switch, firewall, and BGP configurations offline."""
    root = Path(target)
    result = ScanResult(subcommand="network", target=str(target), scanners_run=["network"])
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    for path in iter_files(root):
        text = safe_read_text(path)
        if text is None or not is_network_file(path, text):
            continue
        result.files_scanned += 1
        rel = rel_target(path, root)

        for rule_id, regex in (
            ("NET001", _TELNET_HTTP_RE),
            ("NET002", _WEAK_SNMP_RE),
            ("NET003", _WEAK_PASS_RE),
            ("NET004", _PERMISSIVE_FW_RE),
            ("NET005", _DEFAULT_ACCEPT_RE),
        ):
            if rule_id == "NET003" and not is_network_device_config(path, text):
                continue
            for m in regex.finditer(text):
                line_no = line_number_for_offset(text, m.start())
                result.findings.append(
                    make_finding(
                        rule_id,
                        target=(rel or path.name) if rule_id == "NET003" else rel,
                        line=line_no,
                        evidence=(
                            _password_evidence(text, line_no)
                            if rule_id == "NET003"
                            else line_snippet(text, line_no)
                        ),
                    )
                )

        # BGP session authentication & prefix-limit / RPKI checks
        if _BGP_BLOCK_RE.search(text):
            neighbors = []
            for nm in _BGP_NEIGHBOR_RE.finditer(text):
                ip = nm.group(1) or nm.group(2)
                if ip and ip not in neighbors:
                    neighbors.append((ip, line_number_for_offset(text, nm.start())))
            if neighbors:
                has_auth = bool(re.search(r"(?im)(?:neighbor\s+\S+\s+password\b|authentication-key\b|tcp-ao\b)", text))
                if not has_auth:
                    result.findings.append(
                        make_finding(
                            "NET006",
                            target=rel,
                            line=neighbors[0][1],
                            evidence=f"BGP neighbor(s) without MD5/TCP-AO authentication: {', '.join(ip for ip, _ in neighbors[:4])}",
                        )
                    )
                has_max_prefix = bool(re.search(r"(?im)(?:maximum-prefix\b|prefix-limit\b)", text))
                has_rpki = bool(re.search(r"(?im)(?:bgp\s+rpki\b|rpki\s+server\b|validation\s+group\b)", text))
                if not has_max_prefix or not has_rpki:
                    missing = []
                    if not has_max_prefix:
                        missing.append("maximum-prefix")
                    if not has_rpki:
                        missing.append("RPKI validation")
                    result.findings.append(
                        make_finding(
                            "NET007",
                            target=rel,
                            line=neighbors[0][1],
                            evidence=f"BGP config missing {' and '.join(missing)}",
                        )
                    )

        # Network device logging / AAA check (for router/switch configs)
        if re.search(r"(?im)^\s*(?:hostname\s+\S+|line\s+vty\b|set\s+system\s+host-name\b)", text):
            has_logging = bool(re.search(r"(?im)(?:logging\s+(?:host|server)\b|set\s+system\s+syslog\s+host\b)", text))
            if not has_logging:
                result.findings.append(
                    make_finding(
                        "NET008",
                        target=rel,
                        line=1,
                        evidence="Network device configuration has no remote syslog host configured.",
                    )
                )

    # Deep vendor-aware router/switch/ACL/OSPF/BGP/PQC parity via _netconfig_audit (NET001-NET030)
    from remmap.rules import RULES as _ALL_RULES
    from remmap.rules_wave2 import NETCONFIG_STANDALONE_TO_FLAGSHIP
    from remmap.scanners._netconfig_audit.engine import audit_paths as _nc_audit_paths
    from remmap.scanners._netconfig_audit.parser import detect_vendor as _nc_detect_vendor

    nc_paths: list[str] = []
    for path in iter_files(root):
        text = safe_read_text(path)
        if text is None:
            continue
        if _nc_detect_vendor(text) != "unknown":
            nc_paths.append(str(path))

    if nc_paths:
        nc_report = _nc_audit_paths(nc_paths)
        seen_files = result.files_scanned
        result.files_scanned = max(seen_files, len(nc_paths))
        for item in nc_report.get("findings", []):
            raw_id = str(item.get("rule_id", "") if isinstance(item, dict) else getattr(item, "rule_id", ""))
            msg = str(item.get("message", "") if isinstance(item, dict) else getattr(item, "message", ""))
            if raw_id == "NET000":
                result.errors.append(msg)
                continue
            rid = NETCONFIG_STANDALONE_TO_FLAGSHIP.get(raw_id, raw_id)
            if rid not in _ALL_RULES:
                continue
            fpath = str(item.get("file", "") if isinstance(item, dict) else getattr(item, "file", ""))
            if rid == "NET003":
                fpath = fpath or str(item.get("path", "") if isinstance(item, dict) else getattr(item, "path", ""))
            line = int((item.get("line") if isinstance(item, dict) else getattr(item, "line", 1)) or 1)
            ev = str((item.get("evidence") or item.get("snippet") or "") if isinstance(item, dict) else (getattr(item, "evidence", "") or ""))[:200]
            t = rel_target(Path(fpath), root) if fpath and Path(fpath).exists() else fpath
            if rid == "NET003":
                if not fpath:
                    continue
                device_path = Path(fpath)
                device_text = safe_read_text(device_path)
                if device_text is None or not is_network_device_config(device_path, device_text):
                    continue
                t = t or device_path.name
                ev = _password_evidence(device_text, line, msg)
            result.findings.append(
                make_finding(rule_id=rid, message=msg, target=t, line=line, evidence=ev)
            )

    result.findings = deduplicate_findings(result.findings)
    return result
