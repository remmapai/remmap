"""Wave 2 full rule-parity tests: BGP, NetConfig, Firewall, DNS, DMARC, DNSSEC, TLS, RPKI + SSRF blocking."""

from __future__ import annotations

import gzip
import json
from pathlib import Path

import pytest

from remmap import __version__
from remmap.cli import main as cli_main
from remmap.mcp_server import handle_jsonrpc_message
from remmap.modules import MODULES, resolve_modules
from remmap.rules import RULES
from remmap.rules_wave2 import WAVE2_RULES
from remmap.scanners.auto import scan_auto
from remmap.scanners.bgp import scan_bgp
from remmap.scanners.dmarc import scan_dmarc
from remmap.scanners.dns import scan_dns, scan_dns_live
from remmap.scanners.dnssec import scan_dnssec, scan_dnssec_live
from remmap.scanners.firewall import scan_firewall
from remmap.scanners.network import scan_network
from remmap.scanners.rpki import scan_rpki, scan_rpki_live
from remmap.scanners.tls import scan_tls, scan_tls_live


def test_v0110_version_rule_counts_and_network_module() -> None:
    try:
        import tomllib
    except ImportError:  # Python 3.10
        from remmap import _vendor_tomli as tomllib
    project = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    assert __version__ == tomllib.loads(project)["project"]["version"]
    assert len(RULES) == 1010
    assert len(WAVE2_RULES) == 181

    for rid, meta in WAVE2_RULES.items():
        assert meta.title and meta.title != rid, f"Missing title for {rid}"
        assert meta.description, f"Missing description for {rid}"
        assert meta.remediation, f"Missing remediation for {rid}"
        assert meta.scanner in MODULES["network"].scanners, f"{rid} scanner {meta.scanner} not in network module"

    for i in range(1, 9):
        assert f"NET00{i}" in RULES
    for i in range(1, 6):
        assert f"DMR00{i}" in RULES
    for i in range(1, 15):
        assert f"SIT{i:03d}" in RULES

    mods, scanners = resolve_modules(modules=["network"])
    assert mods == ["network"]
    assert {"network", "bgp", "firewall", "dns", "dmarc", "dnssec", "tls", "rpki", "site", "llms", "schema", "crawl_log"} == scanners

    _mods_no_net, scanners_no_net = resolve_modules(disable_modules=["network"])
    assert scanners_no_net.isdisjoint({"bgp", "firewall", "dns", "dnssec", "tls", "rpki"})


def test_bgp_scanner_findings_and_clean(tmp_path: Path) -> None:
    bad_bgp = tmp_path / "frr-bgp.conf"
    bad_bgp.write_text(
        "router bgp 65001\n"
        " no bgp ebgp-requires-policy\n"
        " neighbor 198.51.100.2 remote-as 65002\n"
        " network 10.0.0.0/8\n",
        encoding="utf-8",
    )
    res = scan_bgp(bad_bgp)
    ids = {f.rule_id for f in res.findings}
    assert res.files_scanned == 1
    assert {"BGP001", "BGP002", "BGP005", "BGP008", "BGP011", "BGP012"}.issubset(ids)

    clean_bgp = tmp_path / "clean-bgp.conf"
    clean_bgp.write_text(
        "rpki\n"
        " rpki polling_period 300\n"
        " rpki cache 198.51.100.50 323 ssh preference 1\n"
        "exit\n"
        "router bgp 64500\n"
        " bgp log-neighbor-changes\n"
        " bgp graceful-shutdown\n"
        " neighbor 198.51.100.2 remote-as 64501\n"
        " neighbor 198.51.100.2 local-role provider\n"
        " neighbor 198.51.100.2 password $6$hashedstrongsecret\n"
        " neighbor 198.51.100.2 ttl-security hops 1\n"
        " neighbor 198.51.100.2 bfd\n"
        " address-family ipv4 unicast\n"
        "  neighbor 198.51.100.2 maximum-prefix 5000\n"
        "  neighbor 198.51.100.2 prefix-list PL-IN in\n"
        "  neighbor 198.51.100.2 prefix-list PL-OUT out\n"
        "  neighbor 198.51.100.2 route-map RM-RPKI in\n"
        " exit-address-family\n"
        "route-map RM-RPKI deny 10\n"
        " match rpki invalid\n",
        encoding="utf-8",
    )
    clean_res = scan_bgp(clean_bgp)
    clean_ids = {f.rule_id for f in clean_res.findings}
    assert {"BGP001", "BGP002", "BGP003", "BGP005", "BGP008", "BGP011", "BGP012"}.isdisjoint(clean_ids)


def test_netconfig_deep_parity_rules(tmp_path: Path) -> None:
    cfg = tmp_path / "router.cfg"
    cfg.write_text(
        "hostname border-r1\n"
        "ip http server\n"
        "ip ssh version 1\n"
        "router ospf 1\n"
        " network 0.0.0.0 255.255.255.255 area 0\n"
        "line vty 0 4\n"
        " transport input ssh\n",
        encoding="utf-8",
    )
    res = scan_network(cfg)
    ids = {f.rule_id for f in res.findings}
    assert {"NET009", "NET010", "NET014", "NET019", "NET020", "NET021"}.issubset(ids)


def test_firewall_scanner_findings_and_clean(tmp_path: Path) -> None:
    bad_fw = tmp_path / "iptables.rules"
    bad_fw.write_text(
        "*filter\n"
        ":INPUT ACCEPT [0:0]\n"
        ":FORWARD DROP [0:0]\n"
        ":OUTPUT ACCEPT [0:0]\n"
        "-A INPUT -p tcp --dport 22 -j ACCEPT\n"
        "-A INPUT -p tcp --dport 3389 -j ACCEPT\n"
        "-A INPUT -p tcp --dport 5432 -j ACCEPT\n"
        "COMMIT\n",
        encoding="utf-8",
    )
    res = scan_firewall(bad_fw)
    ids = {f.rule_id for f in res.findings}
    assert res.files_scanned == 1
    assert {"FW001", "FW003", "FW005", "FW013"}.issubset(ids)

    clean_fw = tmp_path / "clean-iptables.rules"
    clean_fw.write_text(
        "*filter\n"
        ":INPUT DROP [0:0]\n"
        ":FORWARD DROP [0:0]\n"
        ":OUTPUT DROP [0:0]\n"
        "-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n"
        '-A INPUT -s 198.51.100.10/32 -p tcp --dport 22 -m comment --comment "bastion ssh" -j ACCEPT\n'
        '-A OUTPUT -p tcp --dport 443 -m comment --comment "https egress" -j ACCEPT\n'
        "COMMIT\n",
        encoding="utf-8",
    )
    clean_res = scan_firewall(clean_fw)
    clean_ids = {f.rule_id for f in clean_res.findings}
    assert {"FW001", "FW002", "FW003", "FW005", "FW009", "FW013"}.isdisjoint(clean_ids)


def test_dns_scanner_zone_and_bind_conf(tmp_path: Path) -> None:
    zone = tmp_path / "example.zone"
    zone.write_text(
        "$ORIGIN example.com.\n"
        "$TTL 3600\n"
        "@ IN SOA ns1.example.com. admin.example.com. 2026122801 3600 900 604800 300\n"
        "@ IN NS ns1.example.com.\n"
        "@ IN MX 10 mail.example.com.\n"
        "internal IN A 10.20.30.40\n",
        encoding="utf-8",
    )
    res = scan_dns(zone)
    ids = {f.rule_id for f in res.findings}
    assert {"DNS001", "DNS006", "DNS010", "DNS022", "DNS024"}.issubset(ids)

    named = tmp_path / "named.conf"
    named.write_text(
        "options {\n"
        "    recursion yes;\n"
        "    allow-query { any; };\n"
        "    allow-transfer { any; };\n"
        "    dnssec-validation no;\n"
        "};\n",
        encoding="utf-8",
    )
    named_res = scan_dns(named)
    named_ids = {f.rule_id for f in named_res.findings}
    assert {"DNS018", "DNS019", "DNS020"}.issubset(named_ids)


def test_dmarc_deep_30_rule_parity_and_tlsrpt(tmp_path: Path) -> None:
    xml_body = (
        '<?xml version="1.0"?>'
        "<feedback>"
        "<report_metadata><org_name>MailProv</org_name><report_id>r1</report_id>"
        "<date_range><begin>1735257600</begin><end>1735344000</end></date_range></report_metadata>"
        "<policy_published><domain>example.org</domain><adkim>r</adkim><aspf>r</aspf>"
        "<p>none</p><pct>50</pct></policy_published>"
        "<record><row><source_ip>203.0.113.9</source_ip><count>25</count>"
        "<policy_evaluated><disposition>none</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row>"
        "<identifiers><header_from>example.org</header_from></identifiers>"
        "<auth_results><spf><domain>evil.test</domain><result>fail</result></spf></auth_results></record>"
        "</feedback>"
    )
    gz_path = tmp_path / "mailprov!example.org!1735257600!1735344000.xml.gz"
    gz_path.write_bytes(gzip.compress(xml_body.encode("utf-8")))
    res = scan_dmarc(gz_path)
    ids = {f.rule_id for f in res.findings}
    assert {"DMARC001", "DMARC002", "DMARC003", "DMARC004", "DMARC008", "DMARC009"}.issubset(ids)

    tlsrpt = tmp_path / "tlsrpt-report.json"
    tlsrpt.write_text(
        json.dumps(
            {
                "organization-name": "MailReceiver",
                "date-range": {"start-datetime": "2026-12-27T00:00:00Z", "end-datetime": "2026-12-28T00:00:00Z"},
                "report-id": "tlsrpt-1",
                "policies": [
                    {
                        "policy": {"policy-type": "sts", "policy-domain": "example.org"},
                        "summary": {"total-successful-session-count": 5, "total-failure-session-count": 10},
                        "failure-details": [
                            {"result-type": "certificate-expired", "failed-session-count": 6},
                            {"result-type": "starttls-not-supported", "failed-session-count": 4},
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    tls_res = scan_dmarc(tlsrpt)
    tls_ids = {f.rule_id for f in tls_res.findings}
    assert {"DMARC019", "DMARC020", "DMARC021"}.issubset(tls_ids)


def test_dnssec_offline_snapshot(tmp_path: Path) -> None:
    snap = tmp_path / "dnssec-snapshot.json"
    snap.write_text(
        json.dumps(
            {
                "domain": "example.com",
                "responses": {
                    "dnskey": {"Status": 0, "AD": False, "Answer": []},
                    "ds": {"Status": 0, "AD": False, "Answer": []},
                    "caa": {"Status": 0, "AD": False, "Answer": []},
                    "txt": {"Status": 0, "AD": False, "Answer": []},
                },
            }
        ),
        encoding="utf-8",
    )
    res = scan_dnssec(snap)
    ids = {f.rule_id for f in res.findings}
    assert res.files_scanned == 1
    assert {"DNSSEC002", "DNSSEC003", "DNSSEC009", "DNSSEC013", "DNSSEC015", "DNSSEC016"}.issubset(ids)


def test_tls_config_audit_findings_and_clean(tmp_path: Path) -> None:
    bad_nginx = tmp_path / "nginx.conf"
    bad_nginx.write_text(
        "server {\n"
        "    listen 443 ssl;\n"
        "    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n"
        "    ssl_ciphers RC4:3DES:HIGH;\n"
        "    proxy_ssl_verify off;\n"
        "}\n",
        encoding="utf-8",
    )
    res = scan_tls(bad_nginx)
    ids = {f.rule_id for f in res.findings}
    assert res.files_scanned == 1
    assert {"TLS014", "TLS015", "TLS018", "TLS019"}.issubset(ids)

    clean_nginx = tmp_path / "clean-nginx.conf"
    clean_nginx.write_text(
        "server {\n"
        "    listen 443 ssl http2;\n"
        "    ssl_protocols TLSv1.3;\n"
        "    ssl_ecdh_curve X25519MLKEM768:X25519;\n"
        '    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;\n'
        "    proxy_ssl_verify on;\n"
        "}\n",
        encoding="utf-8",
    )
    clean_res = scan_tls(clean_nginx)
    clean_ids = {f.rule_id for f in clean_res.findings}
    assert {"TLS014", "TLS015", "TLS019", "TLS027"}.isdisjoint(clean_ids)


def test_rpki_offline_validation(tmp_path: Path) -> None:
    roas = tmp_path / "roas.json"
    roas.write_text(
        json.dumps(
            {
                "roas": [
                    {"asn": "AS13335", "prefix": "1.1.1.0/24", "maxLength": 24},
                ]
            }
        ),
        encoding="utf-8",
    )
    ann = tmp_path / "announcements.json"
    ann.write_text(
        json.dumps(
            {
                "announcements": [
                    {"prefix": "1.1.1.0/24", "asn": "AS13335"},
                    {"prefix": "1.1.1.0/24", "asn": "AS64512"},
                    {"prefix": "198.51.100.0/24", "asn": "AS15169"},
                    {"prefix": "10.0.0.0/8", "asn": "AS13335"},
                ]
            }
        ),
        encoding="utf-8",
    )
    res = scan_rpki(ann, roas=[str(roas)])
    ids = {f.rule_id for f in res.findings}
    assert {"RPKI001", "RPKI002", "RPKI003", "RPKI006"}.issubset(ids)


@pytest.mark.parametrize(
    "unsafe_host",
    ["127.0.0.1", "localhost", "10.0.0.1", "169.254.169.254", "100.100.100.100"],
)
def test_live_network_scanners_strict_ssrf_and_tailscale_blocking(unsafe_host: str) -> None:
    dns_res = scan_dns_live(unsafe_host, resolve_dns=False)
    assert dns_res.errors and "SSRF" in dns_res.errors[0]
    assert dns_res.files_scanned == 0

    dnssec_res = scan_dnssec_live(unsafe_host, resolve_dns=False)
    assert dnssec_res.errors and ("SSRF" in dnssec_res.errors[0] or "Invalid domain" in dnssec_res.errors[0])
    assert dnssec_res.files_scanned == 0

    dnssec_bad_resolver = scan_dnssec_live("example.com", resolver=f"https://{unsafe_host}/dns-query", resolve_dns=False)
    assert dnssec_bad_resolver.errors and "SSRF" in dnssec_bad_resolver.errors[0]

    tls_res = scan_tls_live(f"{unsafe_host}:443", resolve_dns=False)
    assert tls_res.errors and "SSRF" in tls_res.errors[0]
    assert tls_res.files_scanned == 0

    rpki_bad_svc = scan_rpki_live("1.1.1.0/24", "AS13335", service=f"https://{unsafe_host}/api", resolve_dns=False)
    assert rpki_bad_svc.errors and "SSRF" in rpki_bad_svc.errors[0]

    if unsafe_host != "localhost":
        rpki_bad_pfx = scan_rpki_live(f"{unsafe_host}/32", "AS13335", resolve_dns=False)
        assert rpki_bad_pfx.errors and "SSRF" in rpki_bad_pfx.errors[0]


def test_cli_and_mcp_audit_network_integration(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    fw = tmp_path / "iptables.rules"
    fw.write_text("*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n", encoding="utf-8")

    rc = cli_main(["firewall", str(fw), "--format", "json", "--fail-on", "none"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert any(f["rule_id"] == "FW001" for f in payload["findings"])

    rc2 = cli_main(["explain", "BGP001"])
    assert rc2 == 0
    assert "BGP001" in capsys.readouterr().out

    auto_res = scan_auto(tmp_path)
    assert "firewall" in auto_res.scanners_run

    mcp_resp = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {"name": "audit_network", "arguments": {"mode": "firewall", "target": str(fw)}},
        }
    )
    assert mcp_resp is not None
    mcp_data = json.loads(mcp_resp["result"]["content"][0]["text"])
    assert mcp_data["total_findings"] >= 1

    ssrf_resp = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 100,
            "method": "tools/call",
            "params": {"name": "audit_network", "arguments": {"mode": "tls", "target": "100.100.100.100:443", "live": True}},
        }
    )
    assert ssrf_resp is not None
    assert ssrf_resp["result"]["isError"] is True

