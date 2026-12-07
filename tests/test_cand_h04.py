"""Testes do lote H04 (rede e segurança operacional) — fixtures sintéticas, sem rede."""

import hashlib
import struct
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import dns_audit as dns_mod
from garbage_intel.modules import osint_dns_cand_h1 as edns_mod
from garbage_intel.modules import pcap_offline_cand_h1 as pcap_mod
from garbage_intel.modules import router_audit as router_mod
from garbage_intel.modules import vpn_audit as vpn_mod

UPNP_TEXT = """TCP 8080 -> 192.168.1.10:80 [servidor web]
UDP 5353 -> 192.168.1.5:5353 [mdns]
TCP 22 -> 192.168.1.20:22 [ssh]
"""

FORWARDS = [
    {"external_port": 3389, "protocol": "TCP", "internal_ip": "192.168.1.10",
     "internal_port": 3389, "description": "rdp", "enabled": True},
    {"external_port": 8080, "protocol": "TCP", "internal_ip": "192.168.1.10",
     "internal_port": 80, "description": "web", "enabled": True},
    {"external_port": 22022, "protocol": "TCP", "internal_ip": "192.168.1.20",
     "internal_port": 22, "description": "", "enabled": True},
]

DIG = """; <<>> DiG 9.18.1 <<>> exemplo.com A +dnssec
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 12345
;; flags: qr rd ra ad; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1
;; QUESTION SECTION:
;exemplo.com.			IN	A
;; ANSWER SECTION:
exemplo.com.		300	IN	A	93.184.216.34
exemplo.com.		300	IN	RRSIG	A 13 2 300 20261201000000 20261101000000 12345 exemplo.com. AQIDBA==
;; Query time: 12 msec
;; SERVER: 1.1.1.1#53(1.1.1.1)
;; MSG SIZE  rcvd: 128
"""

DMARC_XML = """<feedback>
<report_metadata><org_name>Google</org_name><email>noreply-dmarc-support@google.com</email>
<report_id>12345</report_id><date_range><begin>1764900000</begin><end>1764986400</end></date_range></report_metadata>
<policy_published><domain>exemplo.com</domain><adkim>r</adkim><aspf>r</aspf><p>reject</p><sp>reject</sp><pct>100</pct></policy_published>
<record><row><source_ip>203.0.113.10</source_ip><count>10</count>
<policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row>
<identifiers><header_from>exemplo.com</header_from></identifiers>
<auth_results><dkim><domain>exemplo.com</domain><selector>s1</selector><result>pass</result></dkim>
<spf><domain>exemplo.com</domain><scope>mfrom</scope><result>pass</result></spf></auth_results></record>
<record><row><source_ip>198.51.100.7</source_ip><count>4</count>
<policy_evaluated><disposition>quarantine</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row>
<identifiers><header_from>exemplo.com</header_from></identifiers>
<auth_results><dkim><domain>exemplo.com</domain><selector>s1</selector><result>fail</result></dkim>
<spf><domain>exemplo.com</domain><scope>mfrom</scope><result>fail</result></spf></auth_results></record>
</feedback>
"""


def pkt(ts, src="10.0.0.5", dst="192.0.2.10", sport=40000, dport=80, flags="SYN", ttl=64):
    """Pacote sintético em dict."""
    return {"timestamp": ts, "src": src, "dst": dst, "sport": sport,
            "dport": dport, "flags": flags, "ttl": ttl}


def raw_packet(ts, src="10.0.0.5", dst="192.0.2.10", sport=40000, dport=80,
               flags=0x02, ttl=64):
    """Pacote bruto (ts, linktype Ethernet, frame) para o caminho raw."""
    import ipaddress
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 40, 1, 0, ttl, 6, 0,
                     ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed)
    tcp = struct.pack(">HHIIBBHHH", sport, dport, 0, 0, 0x50, flags, 8192, 0, 0)
    frame = b"\xaa" * 6 + b"\xbb" * 6 + struct.pack(">H", 0x0800) + ip + tcp
    return (ts, 1, frame)


class RouterAuditTest(unittest.TestCase):
    def test_upnp_text(self):
        out = router_mod.upnp_mapping_inventory(UPNP_TEXT)
        self.assertEqual(out["totals"]["mappings"], 3)
        self.assertEqual(out["mappings"][0]["external_port"], 8080)
        self.assertEqual(out["mappings"][0]["internal_ip"], "192.168.1.10")
        self.assertEqual(out["mappings"][1]["protocol"], "UDP")

    def test_upnp_dict_and_risky(self):
        out = router_mod.upnp_mapping_inventory(FORWARDS)
        self.assertEqual(out["totals"]["risky_ports"], 2)  # 3389 crítico + 22 interno? só externo: 3389 e 8080 sensível
        self.assertEqual(len(out["risky_mappings"]), 2)

    def test_upnp_empty(self):
        out = router_mod.upnp_mapping_inventory([])
        self.assertEqual(out["totals"]["mappings"], 0)

    def test_nat_pmp_text(self):
        out = router_mod.nat_pmp_mapping_inventory(
            "TCP 8080 -> 192.168.1.5:80 lifetime 3600\nUDP 9999 -> 192.168.1.5:9999 lifetime 60\n")
        self.assertEqual(out["totals"]["mappings"], 2)
        self.assertEqual(out["mappings"][0]["lease_seconds"], 3600)
        self.assertEqual(out["mappings"][0]["kind"], "nat-pmp")

    def test_nat_pmp_bad_type(self):
        with self.assertRaises(TypeError):
            router_mod.nat_pmp_mapping_inventory(42)

    def test_port_forward_risk(self):
        out = router_mod.port_forward_risk_report(FORWARDS)
        self.assertEqual(out["forwards"][0]["external_port"], 3389)
        self.assertEqual(out["forwards"][0]["level"], "critical")
        self.assertGreaterEqual(out["totals"]["max_score"], 70)
        self.assertIn("CRITICAL_EXTERNAL_PORT", out["forwards"][0]["reasons"])

    def test_port_forward_low_risk(self):
        out = router_mod.port_forward_risk_report(
            [{"external_port": 50000, "protocol": "TCP", "internal_ip": "192.168.1.5",
              "internal_port": 50000, "description": "jogo", "lease_seconds": 3600}])
        self.assertEqual(out["forwards"][0]["level"], "low")

    def test_admin_exposure(self):
        out = router_mod.admin_interface_exposure_audit({
            "remote_admin_enabled": True, "admin_http_port": 80,
            "https_enabled": False, "default_password_changed": False})
        self.assertTrue(out["exposed"])
        self.assertIn("REMOTE_ADMIN_ENABLED", out["issues"])
        self.assertIn("ADMIN_HTTP_WITHOUT_TLS", out["issues"])
        self.assertIn("DEFAULT_PASSWORD_NOT_CHANGED", out["issues"])

    def test_admin_safe_text(self):
        out = router_mod.admin_interface_exposure_audit(
            "remote_admin_enabled: false\nhttps_enabled: true\ndefault_password_changed: true\nadmin_https_port: 443\n")
        self.assertFalse(out["exposed"])
        self.assertEqual(out["issues"], [])

    def test_admin_empty_config(self):
        with self.assertRaises(ValidationError):
            router_mod.admin_interface_exposure_audit("")

    def test_firmware_report(self):
        out = router_mod.router_firmware_version_report([
            {"model": " Archer C6 ", "vendor": "TP-Link", "firmware_version": "1.3.6",
             "release_date": "2024-01-01"},
            {"model": "X", "vendor": "TP-Link"}])
        self.assertEqual(out["totals"]["routers"], 2)
        self.assertEqual(out["totals"]["version_unknown"], 1)
        self.assertEqual(out["routers"][0]["version_tuple"], [1, 3, 6])

    def test_firmware_cve_match(self):
        fw = {"vendor": "TP-Link", "model": "Archer C6", "firmware_version": "1.3.6"}
        cves = [
            {"cve_id": "CVE-2024-0001", "vendor": "TP-Link", "model": "Archer C6",
             "version_before": "1.3.7", "severity": "high", "description": "x"},
            {"cve_id": "CVE-2024-0002", "vendor": "TP-Link", "model": "Archer C6",
             "version_before": "1.3.0", "severity": "critical"},
            {"cve_id": "CVE-2024-0003", "vendor": "Outro", "model": "Archer C6",
             "version_before": "9.9", "severity": "low"},
            {"cve_id": "CVE-2024-0004", "vendor": "TP-Link", "model": "Archer C6",
             "affected_versions": ["1.3.6"], "severity": "medium"},
        ]
        out = router_mod.router_firmware_cve_match(fw, cves)
        self.assertEqual(out["totals"]["matches"], 2)
        self.assertEqual({m["cve_id"] for m in out["matches"]},
                         {"CVE-2024-0001", "CVE-2024-0004"})

    def test_firmware_cve_missing_fields(self):
        with self.assertRaises(ValidationError):
            router_mod.router_firmware_cve_match({"vendor": "X"}, [])

    def test_tr069(self):
        out = router_mod.tr069_exposure_audit({
            "tr069_enabled": True, "tr069_port": 7547,
            "acs_url": "http://acs.exemplo.com/", "wan_reachable": True})
        self.assertTrue(out["exposed"])
        self.assertIn("TR069_WAN_EXPOSED", out["issues"])
        self.assertIn("ACS_URL_NOT_HTTPS", out["issues"])
        self.assertFalse(out["acs_uses_https"])

    def test_tr069_disabled(self):
        out = router_mod.tr069_exposure_audit({"tr069_enabled": False})
        self.assertFalse(out["exposed"])
        self.assertEqual(out["issues"], [])

    def test_wan_services(self):
        out = router_mod.wan_service_inventory(
            "80/tcp open http\n7547/tcp open tr069\n443/tcp open https\n")
        self.assertEqual(out["totals"]["services"], 3)
        self.assertEqual(out["totals"]["high_risk"], 1)
        self.assertEqual(out["high_risk"][0]["port"], 7547)

    def test_wan_services_bad_port(self):
        out = router_mod.wan_service_inventory([{"port": 99999, "service": "x"}])
        self.assertEqual(out["totals"]["services"], 0)

    def test_double_nat(self):
        out = router_mod.double_nat_detect("192.168.0.2", lan_gateway="192.168.1.1")
        self.assertTrue(out["double_nat"])
        self.assertTrue(out["wan_ip_private"])
        out2 = router_mod.double_nat_detect("93.184.216.34")
        self.assertFalse(out2["double_nat"])

    def test_double_nat_invalid(self):
        with self.assertRaises(ValidationError):
            router_mod.double_nat_detect("nao-ip")

    def test_cgnat(self):
        self.assertTrue(router_mod.cgnat_detect("100.64.12.34")["cgnat"])
        self.assertEqual(router_mod.cgnat_detect("100.64.12.34")["classification"], "cgnat")
        self.assertFalse(router_mod.cgnat_detect("93.184.216.34")["cgnat"])
        self.assertEqual(router_mod.cgnat_detect("192.168.1.1")["classification"], "private")
        with self.assertRaises(ValidationError):
            router_mod.cgnat_detect("x")


class DnsAuditTest(unittest.TestCase):
    def test_parse_dig(self):
        out = dns_mod.parse_dig_output(DIG)
        self.assertEqual(out["status"], "NOERROR")
        self.assertIn("ad", out["flags"])
        self.assertTrue(out["has_rrsig"])
        self.assertEqual(out["answer_count"], 2)
        self.assertEqual(out["answers"][0]["data"], "93.184.216.34")
        self.assertEqual(out["query_time_ms"], 12)
        self.assertEqual(out["server"], "1.1.1.1#53(1.1.1.1)")

    def test_parse_dig_bytes_and_error(self):
        out = dns_mod.parse_dig_output(DIG.encode())
        self.assertEqual(out["status"], "NOERROR")
        with self.assertRaises(ValidationError):
            dns_mod.parse_dig_output("")
        with self.assertRaises(ValidationError):
            dns_mod.parse_dig_output("texto qualquer sem dig")

    def test_resolver_audit(self):
        out = dns_mod.dns_resolver_audit("nameserver 1.1.1.1\nnameserver 192.168.1.1\nsearch lan\n")
        self.assertEqual(out["totals"]["nameservers"], 2)
        self.assertEqual(out["nameservers"][0]["provider"], "Cloudflare")
        self.assertEqual(out["nameservers"][1]["kind"], "private")
        self.assertIn("PRIVATE_RESOLVER_ROUTER_OR_LAN", out["issues"])

    def test_resolver_empty(self):
        out = dns_mod.dns_resolver_audit({})
        self.assertIn("NO_NAMESERVER", out["issues"])

    def test_dns_leak(self):
        out = dns_mod.dns_leak_indicator(
            {"nameservers": ["1.1.1.1"]}, observed=["1.1.1.1", "8.8.8.8"])
        self.assertTrue(out["leaked"])
        self.assertEqual(out["unexpected_resolvers"], ["8.8.8.8"])
        out2 = dns_mod.dns_leak_indicator({"nameservers": ["1.1.1.1"]}, observed=["1.1.1.1"])
        self.assertFalse(out2["leaked"])

    def test_doh(self):
        out = dns_mod.dns_over_https_audit(
            {"doh_enabled": True, "doh_url": "https://cloudflare-dns.com/dns-query"})
        self.assertTrue(out["enabled"])
        self.assertEqual(out["provider"], "cloudflare")
        self.assertTrue(out["uses_https"])
        out2 = dns_mod.dns_over_https_audit({"doh_enabled": False})
        self.assertIn("DOH_DISABLED", out2["issues"])

    def test_dot(self):
        out = dns_mod.dns_over_tls_audit(
            {"dot_enabled": True, "dot_mode": "strict", "dot_server": "1.1.1.1"})
        self.assertTrue(out["enabled"])
        self.assertEqual(out["mode"], "strict")
        self.assertEqual(out["port"], 853)
        out2 = dns_mod.dns_over_tls_audit({"dot_enabled": True, "dot_mode": "opportunistic"})
        self.assertIn("DOT_OPPORTUNISTIC_MODE", out2["issues"])

    def test_hosts_conflict(self):
        hosts = "93.184.216.34 exemplo.com\n127.0.0.1 ads.exemplo.com\n"
        dns = {"exemplo.com": ["93.184.216.99"], "ads.exemplo.com": ["93.184.216.1"]}
        out = dns_mod.hosts_file_conflict_report(hosts, dns)
        self.assertEqual(len(out["conflicts"]), 1)
        self.assertEqual(out["conflicts"][0]["hostname"], "exemplo.com")
        self.assertEqual(out["blocked_local"], ["ads.exemplo.com"])

    def test_hosts_no_conflict(self):
        out = dns_mod.hosts_file_conflict_report(
            {"exemplo.com": ["93.184.216.34"]}, {"exemplo.com": ["93.184.216.34"]})
        self.assertEqual(out["totals"]["conflicts"], 0)

    def test_forwarding(self):
        out = dns_mod.dns_forwarding_audit({
            "forwarders": ["1.1.1.1"], "local_domains": ["lan"],
            "split_dns": {"lan": ["192.168.1.1"]}})
        self.assertIn("LOCAL_DOMAIN_FORWARDED", out["issues"])
        self.assertEqual(out["local_domains_forwarded"], ["lan"])
        out2 = dns_mod.dns_forwarding_audit({})
        self.assertIn("NO_FORWARDER", out2["issues"])

    def test_dnssec_report(self):
        out = dns_mod.dnssec_validation_report(DIG)
        self.assertTrue(out["validated"])
        self.assertTrue(out["signed"])
        self.assertEqual(out["rrsig_count"], 1)
        out2 = dns_mod.dnssec_validation_report(
            ";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 1\n;; flags: qr rd ra; QUERY: 1, ANSWER: 0\n")
        self.assertIn("DNSSEC_VALIDATION_FAILURE", out2["issues"])

    def test_rebinding(self):
        out = dns_mod.dns_rebinding_guard_audit({
            "rebind_protection": True, "private_address_blocked": True,
            "rebind_domain_ok": ["intranet.local"]})
        self.assertTrue(out["protected"])
        self.assertIn("REBIND_EXCEPTIONS_CONFIGURED", out["issues"])
        out2 = dns_mod.dns_rebinding_guard_audit(
            {"rebind_protection": False, "private_address_blocked": False})
        self.assertIn("REBIND_PROTECTION_DISABLED", out2["issues"])
        self.assertFalse(out2["protected"])


class EmailDnsTest(unittest.TestCase):
    def test_spf_parse(self):
        out = edns_mod.spf_policy_parse(
            "v=spf1 ip4:203.0.113.0/24 include:_spf.google.com include:spf.exemplo.com -all")
        self.assertEqual(out["version"], "spf1")
        self.assertEqual(out["all_qualifier"], "-")
        self.assertEqual(out["includes"], ["_spf.google.com", "spf.exemplo.com"])
        self.assertEqual(out["ip4"], ["203.0.113.0/24"])

    def test_spf_parse_invalid(self):
        with self.assertRaises(ValidationError):
            edns_mod.spf_policy_parse("v=spf2 ip4:1.2.3.4 -all")

    def test_spf_evaluate(self):
        good = edns_mod.spf_policy_evaluate("v=spf1 ip4:203.0.113.0/24 -all")
        self.assertEqual(good["verdict"], "pass")
        self.assertEqual(good["lookup_count"], 0)
        bad = edns_mod.spf_policy_evaluate("v=spf1 +all")
        self.assertIn("PERMISSIVE_ALL", bad["issues"])
        self.assertEqual(bad["verdict"], "fail")
        many = edns_mod.spf_policy_evaluate(
            "v=spf1 " + " ".join(f"include:s{i}.exemplo.com" for i in range(11)) + " -all")
        self.assertIn("TOO_MANY_DNS_LOOKUPS", many["issues"])
        self.assertEqual(many["lookup_count"], 11)
        ptr = edns_mod.spf_policy_evaluate("v=spf1 ptr -all")
        self.assertIn("PTR_MECHANISM_DEPRECATED", ptr["issues"])
        noall = edns_mod.spf_policy_evaluate("v=spf1 ip4:203.0.113.1")
        self.assertIn("NO_ALL_MECHANISM", noall["issues"])

    def test_dkim(self):
        import base64
        key = base64.b64encode(b"\x00" * 128).decode()
        out = edns_mod.dkim_record_audit(f"v=DKIM1; k=rsa; p={key}", selector="s1", domain="exemplo.com")
        self.assertEqual(out["key_bits"], 1024)
        self.assertEqual(out["key_fingerprint_sha256"], hashlib.sha256(b"\x00" * 128).hexdigest())
        self.assertNotIn(key, str(out))
        self.assertEqual(out["issues"], [])
        weak = edns_mod.dkim_record_audit(
            "v=DKIM1; k=rsa; t=y; p=" + base64.b64encode(b"\x00" * 64).decode())
        self.assertIn("WEAK_KEY", weak["issues"])
        self.assertIn("TEST_MODE", weak["issues"])
        with self.assertRaises(ValidationError):
            edns_mod.dkim_record_audit("v=DKIM2; p=abc")

    def test_dmarc(self):
        out = edns_mod.dmarc_policy_audit(
            "v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@exemplo.com; ruf=mailto:forense@exemplo.com")
        self.assertEqual(out["policy"], "reject")
        self.assertEqual(out["verdict"], "pass")
        self.assertEqual(out["rua"], ["mailto:dmarc@exemplo.com"])
        weak = edns_mod.dmarc_policy_audit("v=DMARC1; p=none; pct=50")
        self.assertIn("POLICY_NONE", weak["issues"])
        self.assertIn("PARTIAL_PCT", weak["issues"])
        self.assertIn("NO_RUA", weak["issues"])
        with self.assertRaises(ValidationError):
            edns_mod.dmarc_policy_audit("v=DMARC2; p=reject")

    def test_dmarc_aggregate(self):
        out = edns_mod.dmarc_aggregate_report_parse(DMARC_XML)
        self.assertEqual(out["totals"]["messages"], 14)
        self.assertEqual(out["totals"]["sources"], 2)
        self.assertEqual(out["metadata"]["org_name"], "Google")
        self.assertEqual(out["policy_published"]["p"], "reject")
        self.assertAlmostEqual(out["totals"]["dkim_pass_pct"], 71.43, places=1)
        self.assertEqual(out["records"][0]["dkim_results"][0]["result"], "pass")

    def test_dmarc_aggregate_invalid(self):
        with self.assertRaises(ValidationError):
            edns_mod.dmarc_aggregate_report_parse("<nao-xml")
        with self.assertRaises(ValidationError):
            edns_mod.dmarc_aggregate_report_parse("<outro/>")

    def test_mta_sts(self):
        policy = "version: STSv1\nmode: enforce\nmx: mail.exemplo.com\nmx: mail2.exemplo.com\nmax_age: 86400\n"
        out = edns_mod.mta_sts_policy_audit(policy, "v=STSv1; id=20261207")
        self.assertTrue(out["enforced"])
        self.assertEqual(out["mx"], ["mail.exemplo.com", "mail2.exemplo.com"])
        self.assertTrue(out["sts_txt_present"])
        self.assertEqual(out["sts_txt_id"], "20261207")
        weak = edns_mod.mta_sts_policy_audit("version: STSv1\nmode: testing\nmax_age: 3600\n")
        self.assertIn("MODE_TESTING", weak["issues"])
        self.assertIn("MAX_AGE_TOO_SHORT", weak["issues"])
        self.assertIn("NO_MX", weak["issues"])
        with self.assertRaises(ValidationError):
            edns_mod.mta_sts_policy_audit("version: STSv2\nmode: enforce\n")

    def test_tls_rpt(self):
        out = edns_mod.tls_rpt_record_audit("v=TLSRPTv1; rua=mailto:tls@exemplo.com")
        self.assertTrue(out["configured"])
        self.assertEqual(out["issues"], [])
        out2 = edns_mod.tls_rpt_record_audit("v=TLSRPTv1; rua=https://exemplo.com/r")
        self.assertIn("RUA_NOT_MAILTO", out2["issues"])
        with self.assertRaises(ValidationError):
            edns_mod.tls_rpt_record_audit("v=TLSRPTv2; rua=mailto:x@y.z")

    def test_mx(self):
        out = edns_mod.mx_record_audit([
            {"preference": 20, "exchange": "mail2.exemplo.com.", "tls": True},
            {"preference": 10, "exchange": "mail.exemplo.com.", "tls": True}])
        self.assertEqual(out["mx"][0]["preference"], 10)
        self.assertEqual(out["mx"][0]["exchange"], "mail.exemplo.com")
        self.assertEqual(out["totals"]["mx_count"], 2)
        single = edns_mod.mx_record_audit("10 mail.exemplo.com.\n")
        self.assertIn("SINGLE_MX_NO_REDUNDANCY", single["issues"])
        dup = edns_mod.mx_record_audit([(10, "a.exemplo.com"), (10, "b.exemplo.com")])
        self.assertIn("DUPLICATE_PREFERENCE", dup["issues"])
        with self.assertRaises(ValidationError):
            edns_mod.mx_record_audit([{"preference": "x", "exchange": ""}])


class VpnAuditTest(unittest.TestCase):
    def test_kill_switch_rules(self):
        out = vpn_mod.vpn_kill_switch_audit([
            {"chain": "OUTPUT", "policy": "DROP"},
            {"action": "ACCEPT", "direction": "out", "interface": "tun0"},
            {"action": "DROP", "direction": "out", "interface": "eth0"}])
        self.assertTrue(out["kill_switch"])
        self.assertEqual(out["default_output_policy"], "DROP")
        self.assertEqual(out["issues"], [])

    def test_kill_switch_text(self):
        out = vpn_mod.vpn_kill_switch_audit(
            ":OUTPUT DROP [0:0]\n-A OUTPUT -o tun0 -j ACCEPT\n-A OUTPUT -o eth0 -j DROP\n")
        self.assertTrue(out["kill_switch"])

    def test_kill_switch_missing(self):
        out = vpn_mod.vpn_kill_switch_audit([{"chain": "OUTPUT", "policy": "ACCEPT"}])
        self.assertFalse(out["kill_switch"])
        self.assertIn("OUTPUT_POLICY_NOT_RESTRICTIVE", out["issues"])

    def test_split_tunnel(self):
        out = vpn_mod.vpn_split_tunnel_audit([
            {"destination": "0.0.0.0/0", "interface": "tun0"},
            {"destination": "192.168.1.0/24", "interface": "eth0"},
            {"destination": "203.0.113.0/24", "interface": "eth0"}])
        self.assertEqual(out["totals"]["bypass"], 2)
        self.assertEqual(out["totals"]["risky_bypass"], 1)
        self.assertEqual(out["risky_bypass"][0]["destination"], "192.168.1.0/24")

    def test_split_tunnel_text_and_invalid(self):
        out = vpn_mod.vpn_split_tunnel_audit("10.0.0.0/8 via 10.8.0.1 dev tun0\n")
        self.assertEqual(out["totals"]["tunneled"], 1)
        with self.assertRaises(ValidationError):
            vpn_mod.vpn_split_tunnel_audit([{"destination": "lixo"}])

    def test_vpn_dns_leak(self):
        out = vpn_mod.vpn_dns_leak_audit(
            {"vpn_active": True, "vpn_dns_servers": ["10.8.0.1"],
             "system_dns_servers": ["10.8.0.1", "8.8.8.8"]})
        self.assertTrue(out["leaked"])
        self.assertEqual(out["unexpected_resolvers"], ["8.8.8.8"])
        out2 = vpn_mod.vpn_dns_leak_audit(
            {"vpn_active": True, "vpn_dns_servers": ["10.8.0.1"]},
            observed=["10.8.0.1"])
        self.assertFalse(out2["leaked"])
        out3 = vpn_mod.vpn_dns_leak_audit({"vpn_active": False, "vpn_dns_servers": ["10.8.0.1"]})
        self.assertIn("VPN_NOT_ACTIVE", out3["issues"])

    def test_wireguard(self):
        cfg = """[Interface]
PrivateKey = SEGREDO
Address = 10.8.0.2/32
[Peer]
PublicKey = abcdef123456
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 203.0.113.1:51820
PresharedKey = SEGREDO2
"""
        out = vpn_mod.wireguard_peer_audit(cfg)
        self.assertEqual(out["totals"]["peers"], 1)
        peer = out["peers"][0]
        self.assertEqual(peer["public_key_fingerprint"],
                         hashlib.sha256(b"abcdef123456").hexdigest())
        self.assertNotIn("abcdef123456", str(out["peers"]))
        self.assertTrue(peer["has_preshared_key"])
        self.assertIn("ALLOWEDIPS_TOO_BROAD", peer["issues"])
        self.assertNotIn("SEGREDO", str(out))

    def test_wireguard_no_peer(self):
        out = vpn_mod.wireguard_peer_audit("[Interface]\nAddress = 10.8.0.2/32\n")
        self.assertEqual(out["totals"]["peers"], 0)
        out2 = vpn_mod.wireguard_peer_audit({"peers": [{"public_key": "k", "allowed_ips": ["10.0.0.0/24"]}]})
        self.assertEqual(out2["totals"]["peers"], 1)
        self.assertIn("NO_ENDPOINT", out2["peers"][0]["issues"])

    def test_openvpn(self):
        out = vpn_mod.openvpn_tls_auth_audit(
            "tls-crypt ta.key\ncipher AES-256-GCM\nauth SHA256\nremote-cert-tls server\nproto udp\nport 1194\n")
        self.assertTrue(out["tls_crypt"])
        self.assertEqual(out["cipher"], "aes-256-gcm")
        self.assertEqual(out["issues"], [])
        weak = vpn_mod.openvpn_tls_auth_audit("cipher BF-CBC\nauth MD5\n")
        self.assertIn("NO_TLS_AUTH_OR_CRYPT", weak["issues"])
        self.assertIn("WEAK_CIPHER", weak["issues"])
        self.assertIn("WEAK_AUTH_DIGEST", weak["issues"])

    def test_ipsec(self):
        out = vpn_mod.ipsec_config_audit(
            "ike=aes256-sha256-modp2048\nauthby=secret\ndpdaction=restart\n")
        self.assertIn("PSK_AUTHENTICATION", out["issues"])
        self.assertTrue(out["psk_present"] or "secret" in out["authby"])
        self.assertTrue(out["dpd_enabled"])
        weak = vpn_mod.ipsec_config_audit("ike=3des-md5-modp768\n")
        self.assertIn("WEAK_IKE_ESP_ALGORITHMS", weak["issues"])
        self.assertIn("DPD_DISABLED", weak["issues"])

    def test_proxy(self):
        out = vpn_mod.proxy_config_audit({
            "http_proxy": "http://user:senha@proxy.exemplo.com:8080",
            "https_proxy": "http://proxy.exemplo.com:8080",
            "no_proxy": "localhost,127.0.0.1"})
        self.assertTrue(out["proxies"]["http_proxy"]["has_auth"])
        self.assertNotIn("senha", str(out))
        self.assertIn("HTTP_PROXY_PLAINTEXT", out["issues"])
        out2 = vpn_mod.proxy_config_audit({})
        self.assertIn("NO_PROXY_CONFIGURED", out2["issues"])

    def test_tor(self):
        out = vpn_mod.tor_config_audit(
            "SocksPort 127.0.0.1:9050\nControlPort 9051\nUseBridges 1\n"
            "Bridge obfs4 203.0.113.9:443 cert=XYZ\nIsolateClientAddr 1\n")
        self.assertEqual(out["bridge_count"], 1)
        self.assertEqual(out["bridge_transports"], ["obfs4"])
        self.assertNotIn("203.0.113.9", str(out))
        self.assertIn("CONTROL_PORT_WITHOUT_AUTH", out["issues"])
        out2 = vpn_mod.tor_config_audit("SocksPort 0.0.0.0:9050\n")
        self.assertIn("SOCKS_PORT_ON_ALL_INTERFACES", out2["issues"])
        self.assertIn("NO_CIRCUIT_ISOLATION", out2["issues"])


class PcapOfflineTest(unittest.TestCase):
    def test_beaconing_dict(self):
        packets = [pkt(1000 + 60 * i, dport=443) for i in range(8)]
        out = pcap_mod.beaconing_detect(packets)
        self.assertEqual(len(out["beacons"]), 1)
        self.assertAlmostEqual(out["beacons"][0]["cv"], 0.0)
        self.assertEqual(out["beacons"][0]["mean_interval_seconds"], 60.0)

    def test_beaconing_irregular_and_raw(self):
        packets = [pkt(1000), pkt(1010), pkt(1030), pkt(1070), pkt(1200)]
        out = pcap_mod.beaconing_detect(packets)
        self.assertEqual(out["totals"]["beacons"], 0)
        raw = [raw_packet(1000 + 30 * i, dport=443) for i in range(6)]
        out2 = pcap_mod.beaconing_detect(raw)
        self.assertEqual(len(out2["beacons"]), 1)

    def test_beaconing_bad_params(self):
        with self.assertRaises(ValidationError):
            pcap_mod.beaconing_detect([], min_count=1)
        with self.assertRaises(TypeError):
            pcap_mod.beaconing_detect("nao-pacotes")

    def test_syn_scan(self):
        packets = []
        for i in range(12):
            packets.append(pkt(1000 + i, dport=1000 + i))
        packets.append(pkt(2000, src="10.0.0.9", dst="10.0.0.5", sport=80, dport=40000, flags="SYN+ACK"))
        out = pcap_mod.syn_scan_detect(packets)
        self.assertEqual(len(out["scanners"]), 1)
        self.assertEqual(out["scanners"][0]["distinct_ports"], 12)
        self.assertEqual(out["scanners"][0]["syn_count"], 12)

    def test_syn_scan_benign(self):
        packets = [pkt(1000 + i, dport=80) for i in range(3)]
        out = pcap_mod.syn_scan_detect(packets)
        self.assertEqual(out["totals"]["scanners"], 0)

    def test_slow_scan(self):
        packets = [pkt(1000 + 3600 * i, dport=2000 + i) for i in range(12)]
        out = pcap_mod.slow_scan_detect(packets, min_duration_seconds=600)
        self.assertEqual(len(out["slow_scanners"]), 1)
        self.assertAlmostEqual(out["slow_scanners"][0]["ports_per_hour"], 12 / 11, places=1)

    def test_slow_scan_fast_is_not_slow(self):
        packets = [pkt(1000 + i, dport=2000 + i) for i in range(12)]
        out = pcap_mod.slow_scan_detect(packets)
        self.assertEqual(out["totals"]["slow_scanners"], 0)

    def test_ttl_anomaly(self):
        packets = [pkt(1000 + i, ttl=64) for i in range(3)]
        packets += [pkt(2000 + i, src="10.0.0.6", ttl=200) for i in range(2)]
        out = pcap_mod.ttl_anomaly_detect(packets, os_ttl={"10.0.0.6": "linux"})
        self.assertEqual(len(out["anomalies"]), 1)
        self.assertEqual(out["anomalies"][0]["src"], "10.0.0.6")
        self.assertIn("TTL_ABOVE_INITIAL", out["anomalies"][0]["reasons"])

    def test_ttl_spread(self):
        packets = [pkt(1000, ttl=64), pkt(1001, ttl=64), pkt(1002, ttl=128)]
        out = pcap_mod.ttl_anomaly_detect(packets)
        self.assertEqual(len(out["anomalies"]), 1)
        self.assertIn("TTL_SPREAD", out["anomalies"][0]["reasons"])

    def test_ttl_consistent_ok(self):
        packets = [pkt(1000 + i, ttl=64) for i in range(3)]
        out = pcap_mod.ttl_anomaly_detect(packets, os_ttl={"10.0.0.5": "linux"})
        self.assertEqual(out["totals"]["anomalies"], 0)

    def test_rst_storm(self):
        packets = [pkt(1000 + i, flags="RST", dport=80) for i in range(25)]
        out = pcap_mod.tcp_reset_storm_detect(packets, window_seconds=60, min_rsts=20)
        self.assertEqual(len(out["storms"]), 1)
        self.assertEqual(out["storms"][0]["rst_count"], 25)
        self.assertEqual(out["totals"]["total_rsts"], 25)

    def test_rst_storm_below_threshold(self):
        packets = [pkt(1000 + i, flags="RST") for i in range(5)]
        out = pcap_mod.tcp_reset_storm_detect(packets)
        self.assertEqual(out["totals"]["storms"], 0)
        with self.assertRaises(ValidationError):
            pcap_mod.tcp_reset_storm_detect(packets, window_seconds=0)


if __name__ == "__main__":
    unittest.main()
