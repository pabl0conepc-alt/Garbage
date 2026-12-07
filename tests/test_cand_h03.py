"""Testes do lote H03 (rede e segurança operacional) — fixtures sintéticas, sem rede."""

import struct
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import capture_review_cand_h1 as cap_mod
from garbage_intel.modules import network_packets_cand_h1 as pkt_mod
from garbage_intel.modules import nmap_offline_cand_h1 as nmap_mod
from garbage_intel.modules import wifi_audit as wifi_mod

NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -oX - -sV -O 192.168.1.0/24" start="1764980000" startstr="Sat Dec 06 10:00:00 2025" version="7.94">
<scaninfo type="syn" protocol="tcp" numservices="1000" services="1-1000"/>
<host>
<status state="up" reason="arp-response"/>
<address addr="192.168.1.1" addrtype="ipv4"/>
<address addr="AA:BB:CC:DD:EE:01" addrtype="mac" vendor="Vendor Inc"/>
<hostnames><hostname name="router.local" type="user"/><hostname name="router.local" type="PTR"/></hostnames>
<ports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="8.9p1" extrainfo="Ubuntu"/></port>
<port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/><service name="http" product="Apache httpd" version="2.4.52"/><script id="http-title" output="Router Admin"/></port>
<port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="https" product="nginx" version="1.18.0"/><script id="ssl-cert" output="Subject: CN=router.local&#10;Issuer: CN=Test CA&#10;Not valid before: 2025-01-01T00:00:00&#10;Not valid after: 2026-01-01T00:00:00&#10;Signature Algorithm: sha256WithRSAEncryption&#10;Public Key Type: RSA&#10;Public Key Bits: 2048&#10;SHA-256: AA:BB:CC"/></port>
<port protocol="tcp" portid="445"><state state="open" reason="syn-ack"/><service name="microsoft-ds" product="Samba" version="4.15"/><script id="smb-security-mode" output="account_used: guest&#10;message_signing: required"/></port>
<port protocol="tcp" portid="23"><state state="filtered" reason="no-response"/><service name="telnet"/></port>
</ports>
<os><osmatch name="Linux 5.15" accuracy="98" line="12345"><osclass type="general purpose" vendor="Linux" osfamily="Linux" osgen="5.X" accuracy="98"/></osmatch></os>
<uptime seconds="864000" lastboot="Mon Nov 24 10:00:00 2025"/>
<trace port="80" proto="tcp"><hop ttl="1" ipaddr="192.168.1.1" host="router.local" rtt="1.23"/></trace>
<times srtt="1234" rttvar="100"/>
</host>
<host>
<status state="up" reason="syn-ack"/>
<address addr="192.168.1.5" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="8.9p1"/><script id="ssh-hostkey" output="2048 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99 (RSA)"/></port>
<port protocol="tcp" portid="8080"><state state="open" reason="syn-ack"/><service name="http-proxy" product="Squid" version="5.2"/><script id="http-vuln-cve2021-1234" output="VULNERABLE: CVE-2021-1234 found"/></port>
</ports>
<os><osmatch name="Linux 4.15" accuracy="70" line="999"><osclass type="general purpose" vendor="Linux" osfamily="Linux" osgen="4.X" accuracy="70"/></osmatch><osmatch name="Windows 10" accuracy="68" line="888"><osclass type="general purpose" vendor="Microsoft" osfamily="Windows" osgen="10" accuracy="68"/></osmatch></os>
<hostscript><script id="smb-vuln-ms17-010" output="VULNERABLE: MS17-010"/></hostscript>
</host>
<host>
<status state="down" reason="no-response"/>
<address addr="192.168.1.9" addrtype="ipv4"/>
</host>
<runstats><finished time="1764980100" timestr="Sat Dec 06 10:01:40 2025" elapsed="100.5" summary="Nmap done" exit="success"/><hosts up="2" down="1" total="3"/></runstats>
</nmaprun>
"""

NMAP_XML2 = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -oX - -sV -T4 192.168.1.0/24" start="1765066400" startstr="Sun Dec 07 10:00:00 2025" version="7.94">
<scaninfo type="syn" protocol="tcp" numservices="1000" services="1-1000"/>
<host>
<status state="up" reason="arp-response"/>
<address addr="192.168.1.1" addrtype="ipv4"/>
<hostnames><hostname name="router.local" type="user"/></hostnames>
<ports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="9.0p1"/></port>
<port protocol="tcp" portid="80"><state state="closed" reason="reset"/><service name="http"/></port>
<port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="https" product="nginx" version="1.20.0"/></port>
<port protocol="tcp" portid="3306"><state state="open" reason="syn-ack"/><service name="mysql" product="MySQL" version="8.0.30"/></port>
</ports>
<os><osmatch name="Linux 5.16" accuracy="95" line="12346"><osclass type="general purpose" vendor="Linux" osfamily="Linux" osgen="5.X" accuracy="95"/></osmatch></os>
</host>
<host>
<status state="up" reason="syn-ack"/>
<address addr="192.168.1.5" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="8.9p1"/><script id="ssh-hostkey" output="2048 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99 (RSA)"/></port>
</ports>
<os><osmatch name="Linux 4.15" accuracy="70" line="999"><osclass type="general purpose" vendor="Linux" osfamily="Linux" osgen="4.X" accuracy="70"/></osmatch></os>
</host>
<host>
<status state="up" reason="syn-ack"/>
<address addr="192.168.1.20" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/><service name="http" product="lighttpd" version="1.4.69"/></port>
</ports>
</host>
<runstats><finished time="1765066500" timestr="Sun Dec 07 10:01:40 2025" elapsed="100.0" summary="Nmap done" exit="success"/><hosts up="3" down="0" total="3"/></runstats>
</nmaprun>
"""

GREPABLE = """# Nmap 7.94 scan initiated Sat Dec 06 10:00:00 2025 as: nmap -oG - 192.168.1.0/24
Host: 192.168.1.1 (router.local)\tStatus: Up
Host: 192.168.1.1 (router.local)\tPorts: 22/open/tcp//ssh///, 80/open/tcp//http//Apache httpd 2.4.52/\tIgnored State: closed (998)
Host: 192.168.1.5 ()\tStatus: Up
Host: 192.168.1.5 ()\tPorts: 22/open/tcp//ssh///\tIgnored State: closed (999)
Host: 192.168.1.9 ()\tStatus: Down
# Nmap done at Sat Dec 06 10:01:40 2025 -- 3 IP addresses (2 hosts up) scanned in 100.50 seconds
"""

NORMAL = """Starting Nmap 7.94 ( https://nmap.org ) at 2025-12-06 10:00 -03
Nmap scan report for router.local (192.168.1.1)
Host is up (0.0012s latency).
Not shown: 997 closed tcp ports (reset)
PORT     STATE SERVICE
22/tcp   open  ssh
80/tcp   open  http
MAC Address: AA:BB:CC:DD:EE:01 (Vendor Inc)
Device type: general purpose
Running: Linux 5.X
OS details: Linux 5.15
Uptime guess: 10.000 days (since Mon Nov 24 10:00:00 2025)
Network Distance: 1 hop

Nmap scan report for 192.168.1.5
Host is up (0.0020s latency).
PORT     STATE SERVICE
22/tcp   open  ssh

Nmap scan report for 192.168.1.9
Host is down.

Nmap done: 3 IP addresses (2 hosts up) scanned in 100.50 seconds
"""

IW_SCAN = """BSS aa:bb:cc:dd:ee:01(on wlan0)
\tTSF: 123456789 usec (0d, 00:02:03)
\tfreq: 2412
\tbeacon interval: 100 TUs
\tcapability: ESS Privacy ShortPreamble (0x0431)
\tsignal: -45.00 dBm
\tSSID: RedeCasa
\tSupported rates: 1.0* 2.0* 5.5* 11.0*
\tDS Parameter set: channel 1
\tRSN:\t * Version: 1
\t\t * Group cipher: CCMP
\t\t * Pairwise ciphers: CCMP
\t\t * Authentication suites: PSK
\t\t * Capabilities: 0x000c [MFP capable]
\tWPS:\t * Version: 1.0
\t\t * Wi-Fi Protected Setup State: 2 (Configured)
BSS aa:bb:cc:dd:ee:02(on wlan0)
\tfreq: 2437
\tcapability: ESS Privacy (0x0011)
\tsignal: -70.00 dBm
\tSSID: RedeCasa
\tDS Parameter set: channel 6
\tRSN:\t * Version: 1
\t\t * Group cipher: CCMP
\t\t * Pairwise ciphers: CCMP
\t\t * Authentication suites: PSK
\t\t * Capabilities: 0x0000
BSS aa:bb:cc:dd:ee:03(on wlan0)
\tfreq: 5180
\tcapability: ESS (0x0001)
\tsignal: -60.00 dBm
\tSSID: CafeWifi
\tDS Parameter set: channel 36
BSS aa:bb:cc:dd:ee:04(on wlan0)
\tfreq: 2412
\tcapability: ESS (0x0001)
\tsignal: -80.00 dBm
\tSSID:
\tDS Parameter set: channel 1
"""

NM_PROFILES = """[connection]
id=RedeCasa
uuid=11111111-1111-1111-1111-111111111111
type=wifi

[wifi]
ssid=RedeCasa
mode=infrastructure

[wifi-security]
key-mgmt=wpa-psk
psk=segredo123

[connection]
id=CafeWifi
uuid=22222222-2222-2222-2222-222222222222
type=wifi

[wifi]
ssid=CafeWifi

[wifi-security]
key-mgmt=none
"""

WPA_CONF = """ctrl_interface=/run/wpa_supplicant
network={
\tssid="RedeCasa"
\tkey_mgmt=WPA-PSK
\tpsk="segredo123"
\tpriority=10
}
network={
\tssid="CorpNet"
\tkey_mgmt=WPA-EAP
\teap=PEAP
\tphase2="auth=MSCHAPV2"
\tidentity="pablo"
}
network={
\tssid="OpenNet"
\tkey_mgmt=NONE
}
"""

HOSTAPD_CONF = """interface=wlan0
ssid=MeuAP
hw_mode=g
channel=6
wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
ieee80211w=1
ap_isolate=1
wps_state=0
macaddr_acl=0
"""

SURVEY_CSV = """bssid,ssid,channel,frequency,signal,security,location
AA:BB:CC:DD:EE:01,RedeCasa,1,2412,-45,WPA2,Sala
AA:BB:CC:DD:EE:02,RedeCasa,6,2437,-70,WPA2,Quarto
AA:BB:CC:DD:EE:03,CafeWifi,36,5180,-60,open,Cafe
"""

STATION_DUMP = """Station aa:bb:cc:dd:ee:10 (on wlan0)
\tinactive time:\t100 ms
\trx bytes:\t12345
\ttx bytes:\t67890
\tsignal:\t-50 dBm
\tauthorized:\tyes
\tauthenticated:\tyes
\tassociated:\tyes
\tconnected time:\t3600 seconds
"""


def pkt(ts, src, dst, proto, sport, dport, payload, **kw):
    """Registro de pacote sintético."""
    rec = {"ts": ts, "src": src, "dst": dst, "proto": proto,
           "sport": sport, "dport": dport, "payload": payload}
    rec.update(kw)
    return rec


def dns_query(name, ts=1.0, src="192.168.1.10"):
    """Pacote UDP com uma consulta DNS."""
    qname = b"".join(bytes([len(label)]) + label.encode()
                     for label in name.split(".")) + b"\x00"
    payload = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname
    payload += struct.pack(">HH", 1, 1)
    return pkt(ts, src, "8.8.8.8", "udp", 5353, 53, payload)


def dns_name_bytes(name):
    """Nome DNS em formato wire."""
    return b"".join(bytes([len(label)]) + label.encode()
                    for label in name.split(".")) + b"\x00"


def tlv(tag, value):
    """Um TLV DER simples (comprimento curto)."""
    return bytes([tag, len(value)]) + value


def krb_error_packet(code=24, principal="alice", ts=1.0):
    """Pacote UDP 88 com KRB-ERROR DER sintético."""
    pvno = tlv(0xA0, tlv(0x02, b"\x05"))
    msgtype = tlv(0xA1, tlv(0x02, b"\x1e"))
    stime = tlv(0xA4, tlv(0x18, b"20260101120000Z"))
    susec = tlv(0xA5, tlv(0x02, b"\x00"))
    errcode = tlv(0xA6, tlv(0x02, bytes([code])))
    crealm = tlv(0xA7, tlv(0x1B, b"EXAMPLE.COM"))
    name_type = tlv(0xA0, tlv(0x02, b"\x01"))
    name_string = tlv(0xA1, tlv(0x30, tlv(0x1B, principal.encode())))
    cname = tlv(0xA8, tlv(0x30, name_type + name_string))
    body = pvno + msgtype + stime + susec + errcode + crealm + cname
    payload = tlv(0x7E, body)
    return pkt(ts, "192.168.1.10", "192.168.1.2", "udp", 50000, 88, payload)


def netbios_name_bytes(name):
    """Nome NetBIOS de 16 bytes codificado (pares A-P)."""
    padded = name.encode().ljust(16, b" ")[:16]
    out = bytearray()
    for byte in padded:
        out.append(ord("A") + (byte >> 4))
        out.append(ord("A") + (byte & 0x0F))
    return bytes(out)


def pcap_with_dns_query():
    """PCAP clássico mínimo com uma consulta DNS UDP."""
    dns = dns_query("www.example.com")["payload"]
    udp_len = 8 + len(dns)
    ip_total = 20 + udp_len
    ip_header = struct.pack(">BBHHHBBH4s4s", 0x45, 0, ip_total, 1, 0, 64, 17, 0,
                            bytes([192, 168, 1, 10]), bytes([8, 8, 8, 8]))
    udp_header = struct.pack(">HHHH", 5353, 53, udp_len, 0)
    frame = (bytes.fromhex("00112233445566778899aabb") + struct.pack(">H", 0x0800)
             + ip_header + udp_header + dns)
    global_header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    packet_header = struct.pack("<IIII", 1764980000, 0, len(frame), len(frame))
    return global_header + packet_header + frame


class TestNmapOffline(unittest.TestCase):
    """Nmap offline: parsers, comparação, NSE, traceroute, metadados."""

    def test_parse_nmap_grepable(self):
        result = nmap_mod.parse_nmap_grepable(GREPABLE)
        self.assertEqual(result["totals"]["hosts"], 3)
        host = result["hosts"][0]
        self.assertEqual(host["host"], "192.168.1.1")
        self.assertEqual(host["status"]["state"], "up")
        self.assertEqual(len(host["ports"]), 2)
        self.assertEqual(host["ports"][0]["port"], 22)
        self.assertEqual(host["ports"][1]["version"], "Apache httpd 2.4.52")
        self.assertEqual(result["hosts"][2]["status"]["state"], "down")

    def test_parse_nmap_grepable_empty(self):
        with self.assertRaises(ValidationError):
            nmap_mod.parse_nmap_grepable("nada aqui\n")

    def test_parse_nmap_normal_output(self):
        result = nmap_mod.parse_nmap_normal_output(NORMAL)
        self.assertEqual(result["totals"]["hosts"], 3)
        host = result["hosts"][0]
        self.assertEqual(host["host"], "192.168.1.1")
        self.assertEqual(len(host["ports"]), 2)
        self.assertEqual(host["ports"][0]["service"], "ssh")
        self.assertEqual(host["os"][0]["name"], "Linux 5.15")
        self.assertEqual(host["uptime"]["seconds"], 864000)
        self.assertEqual(host["addresses"][1]["vendor"], "Vendor Inc")
        self.assertEqual(result["hosts"][2]["status"]["state"], "down")

    def test_parse_nmap_normal_output_empty(self):
        with self.assertRaises(ValidationError):
            nmap_mod.parse_nmap_normal_output("sem relatorios\n")

    def test_nmap_os_fingerprint_compare(self):
        result = nmap_mod.nmap_os_fingerprint_compare(NMAP_XML, NMAP_XML2)
        by_host = {c["host"]: c for c in result["compared"]}
        self.assertTrue(by_host["192.168.1.1"]["changed"])
        self.assertEqual(by_host["192.168.1.1"]["left_os"], "Linux 5.15")
        self.assertEqual(by_host["192.168.1.1"]["right_os"], "Linux 5.16")
        self.assertFalse(by_host["192.168.1.5"]["changed"])
        self.assertTrue(by_host["192.168.1.20"]["in_right"])
        self.assertFalse(by_host["192.168.1.20"]["in_left"])

    def test_nmap_service_drift_report(self):
        result = nmap_mod.nmap_service_drift_report(NMAP_XML, NMAP_XML2)
        kinds = {(c["host"], c["port"]): c["change"] for c in result["changes"]}
        self.assertEqual(kinds[("192.168.1.1", 22)], "changed")
        self.assertEqual(kinds[("192.168.1.1", 3306)], "added")
        self.assertEqual(kinds[("192.168.1.5", 8080)], "removed")
        self.assertEqual(result["totals"]["changes"], len(result["changes"]))

    def test_nmap_port_state_timeline(self):
        result = nmap_mod.nmap_port_state_timeline(
            [("2025-12-06", NMAP_XML), ("2025-12-07", NMAP_XML2)])
        by_key = {(e["host"], e["port"]): e for e in result["timeline"]}
        self.assertEqual(by_key[("192.168.1.1", 80)]["points"][1]["state"], "closed")
        self.assertTrue(by_key[("192.168.1.1", 80)]["changed"])
        self.assertFalse(by_key[("192.168.1.5", 22)]["changed"])
        self.assertEqual(result["scans"], ["2025-12-06", "2025-12-07"])

    def test_nmap_port_state_timeline_bad_input(self):
        with self.assertRaises(ValidationError):
            nmap_mod.nmap_port_state_timeline([])

    def test_nmap_scan_coverage_audit(self):
        result = nmap_mod.nmap_scan_coverage_audit(
            NMAP_XML, ["192.168.1.1", "192.168.1.5", "192.168.1.99"])
        self.assertEqual(result["missing"], ["192.168.1.99"])
        self.assertIn("192.168.1.9", result["unexpected"])
        self.assertEqual(result["totals"]["coverage_pct"], 66.67)

    def test_nmap_scan_coverage_audit_empty_inventory(self):
        with self.assertRaises(ValidationError):
            nmap_mod.nmap_scan_coverage_audit(NMAP_XML, [])

    def test_nmap_script_result_extract(self):
        result = nmap_mod.nmap_script_result_extract(NMAP_XML)
        ids = {r["script"] for r in result["scripts"]}
        self.assertIn("http-title", ids)
        self.assertIn("ssl-cert", ids)
        self.assertIn("smb-vuln-ms17-010", ids)
        hostscript = [r for r in result["scripts"] if r["port"] is None]
        self.assertEqual(len(hostscript), 1)

    def test_nmap_vuln_script_summary(self):
        result = nmap_mod.nmap_vuln_script_summary(NMAP_XML)
        by_host = {h["host"]: h for h in result["hosts"]}
        self.assertEqual(by_host["192.168.1.5"]["vulnerable"], 2)
        self.assertEqual(result["totals"]["vulnerable"], 2)

    def test_nmap_traceroute_path_extract(self):
        result = nmap_mod.nmap_traceroute_path_extract(NMAP_XML)
        self.assertEqual(len(result["paths"]), 1)
        self.assertEqual(result["paths"][0]["hops"][0]["ip"], "192.168.1.1")
        self.assertEqual(result["paths"][0]["hops"][0]["rtt_ms"], 1.23)

    def test_nmap_traceroute_topology(self):
        result = nmap_mod.nmap_traceroute_topology(NMAP_XML)
        ips = {n["ip"] for n in result["nodes"]}
        self.assertIn("192.168.1.1", ips)
        self.assertEqual(result["totals"]["edges"], 1)

    def test_nmap_uptime_estimate_report(self):
        result = nmap_mod.nmap_uptime_estimate_report(NMAP_XML)
        by_host = {h["host"]: h for h in result["hosts"]}
        self.assertEqual(by_host["192.168.1.1"]["uptime_days"], 10.0)
        self.assertFalse(by_host["192.168.1.5"]["known"])
        self.assertEqual(result["totals"]["unknown"], 2)

    def test_nmap_os_confidence_report(self):
        result = nmap_mod.nmap_os_confidence_report(NMAP_XML)
        by_host = {h["host"]: h for h in result["hosts"]}
        self.assertEqual(by_host["192.168.1.5"]["reason"], "low_accuracy")
        self.assertEqual(by_host["192.168.1.9"]["reason"], "no_os_detected")
        self.assertNotIn("192.168.1.1", by_host)

    def test_nmap_os_confidence_report_bad_threshold(self):
        with self.assertRaises(ValidationError):
            nmap_mod.nmap_os_confidence_report(NMAP_XML, low_accuracy=150)

    def test_nmap_filtered_port_report(self):
        result = nmap_mod.nmap_filtered_port_report(NMAP_XML)
        self.assertEqual(len(result["hosts"]), 1)
        self.assertEqual(result["hosts"][0]["filtered_ports"][0]["port"], 23)
        self.assertEqual(result["totals"]["filtered_ports"], 1)

    def test_nmap_open_port_census(self):
        result = nmap_mod.nmap_open_port_census(NMAP_XML)
        ssh = [s for s in result["services"] if s["port"] == 22][0]
        self.assertEqual(ssh["hosts"], 2)
        self.assertEqual(result["totals"]["open_ports"], 6)

    def test_nmap_service_banner_inventory(self):
        result = nmap_mod.nmap_service_banner_inventory(NMAP_XML)
        banners = {(b["host"], b["port"]): b["banner"] for b in result["banners"]}
        self.assertIn("OpenSSH 8.9p1", banners[("192.168.1.1", 22)])
        self.assertIn("nginx 1.18.0", banners[("192.168.1.1", 443)])

    def test_nmap_banner_change_detect(self):
        result = nmap_mod.nmap_banner_change_detect(NMAP_XML, NMAP_XML2)
        by_key = {(c["host"], c["port"]): c for c in result["changes"]}
        self.assertEqual(by_key[("192.168.1.1", 22)]["right_banner"], "OpenSSH 9.0p1")
        self.assertEqual(by_key[("192.168.1.1", 443)]["right_banner"], "nginx 1.20.0")

    def test_nmap_discovery_method_audit(self):
        result = nmap_mod.nmap_discovery_method_audit(NMAP_XML)
        self.assertEqual(result["methods"]["arp"], 1)
        self.assertEqual(result["methods"]["tcp/udp"], 1)
        self.assertEqual(result["scan_types"], ["syn"])

    def test_nmap_scan_metadata_audit(self):
        result = nmap_mod.nmap_scan_metadata_audit(NMAP_XML)
        self.assertTrue(result["valid"])
        self.assertEqual(result["version"], "7.94")
        self.assertEqual(result["hosts_total"], 3)
        self.assertEqual(result["elapsed"], 100.5)

    def test_nmap_scan_metadata_audit_bad_input(self):
        with self.assertRaises(ValidationError):
            nmap_mod.nmap_scan_metadata_audit(GREPABLE)

    def test_nmap_timing_template_report(self):
        result = nmap_mod.nmap_timing_template_report(NMAP_XML2)
        self.assertEqual(result["timing_template"], "T4")
        self.assertEqual(result["elapsed_seconds"], 100.0)
        self.assertIsNone(nmap_mod.nmap_timing_template_report(NMAP_XML)["timing_template"])

    def test_nmap_dns_resolution_report(self):
        result = nmap_mod.nmap_dns_resolution_report(NMAP_XML)
        self.assertEqual(len(result["resolved"]), 1)
        self.assertIn("192.168.1.5", result["unresolved"])
        self.assertEqual(result["totals"]["resolved"], 1)

    def test_nmap_mac_vendor_report(self):
        result = nmap_mod.nmap_mac_vendor_report(NMAP_XML)
        self.assertEqual(result["vendors"][0]["vendor"], "Vendor Inc")
        self.assertEqual(result["vendors"][0]["ouis"], ["AA:BB:CC"])

    def test_nmap_ssl_cert_extract(self):
        result = nmap_mod.nmap_ssl_cert_extract(NMAP_XML)
        self.assertEqual(len(result["certificates"]), 1)
        cert = result["certificates"][0]
        self.assertEqual(cert["subject"], "CN=router.local")
        self.assertEqual(cert["issuer"], "CN=Test CA")
        self.assertEqual(cert["not_after"], "2026-01-01T00:00:00")
        self.assertEqual(cert["public_key_bits"], "2048")
        self.assertEqual(cert["sha256"], "AA:BB:CC")

    def test_nmap_http_title_inventory(self):
        result = nmap_mod.nmap_http_title_inventory(NMAP_XML)
        self.assertEqual(result["titles"][0]["title"], "Router Admin")
        self.assertEqual(result["titles"][0]["port"], 80)

    def test_nmap_smb_signing_report(self):
        result = nmap_mod.nmap_smb_signing_report(NMAP_XML)
        self.assertEqual(result["hosts"][0]["status"], "required")
        self.assertEqual(result["totals"]["required"], 1)

    def test_nmap_ssh_hostkey_inventory(self):
        result = nmap_mod.nmap_ssh_hostkey_inventory(NMAP_XML)
        self.assertEqual(len(result["keys"]), 1)
        key = result["keys"][0]
        self.assertEqual(key["bits"], 2048)
        self.assertEqual(key["key_type"], "RSA")
        self.assertEqual(key["host"], "192.168.1.5")

    def test_nmap_invalid_xml(self):
        with self.assertRaises(ValidationError):
            nmap_mod.nmap_open_port_census("<nmaprun><host>")


class TestWifiAudit(unittest.TestCase):
    """Wi-Fi: parsers, detecção de APs e auditorias de configuração."""

    def test_parse_iw_scan_export(self):
        result = wifi_mod.parse_iw_scan_export(IW_SCAN)
        self.assertEqual(result["totals"]["networks"], 4)
        first = result["networks"][0]
        self.assertEqual(first["ssid"], "RedeCasa")
        self.assertEqual(first["channel"], 1)
        self.assertEqual(first["band"], "2.4GHz")
        self.assertEqual(first["signal_dbm"], -45.0)
        self.assertEqual(first["security"], "WPA2")
        self.assertEqual(first["pmf"], "capable")
        self.assertTrue(first["wps"])
        self.assertEqual(result["networks"][2]["security"], "open")
        self.assertEqual(result["networks"][2]["band"], "5GHz")
        self.assertTrue(result["networks"][3]["ssid_hidden"])

    def test_parse_iw_scan_export_empty(self):
        with self.assertRaises(ValidationError):
            wifi_mod.parse_iw_scan_export("sem BSS aqui\n")

    def test_parse_nm_wifi_profiles(self):
        result = wifi_mod.parse_nm_wifi_profiles(NM_PROFILES)
        self.assertEqual(result["totals"]["profiles"], 2)
        casa = result["profiles"][0]
        self.assertEqual(casa["security"], "WPA2")
        self.assertTrue(casa["has_psk"])
        self.assertNotIn("psk", casa)
        self.assertNotIn("segredo123", str(casa))
        cafe = result["profiles"][1]
        self.assertEqual(cafe["security"], "open")
        self.assertIn("OPEN_NETWORK", cafe["issues"])

    def test_parse_wpa_supplicant_config(self):
        result = wifi_mod.parse_wpa_supplicant_config(WPA_CONF)
        self.assertEqual(result["totals"]["networks"], 3)
        corp = [n for n in result["networks"] if n["ssid"] == "CorpNet"][0]
        self.assertEqual(corp["security"], "WPA2-Enterprise")
        self.assertIn("EAP_NO_CA_CERT", corp["issues"])
        self.assertNotIn("segredo123", str(result))

    def test_parse_wpa_supplicant_config_empty(self):
        with self.assertRaises(ValidationError):
            wifi_mod.parse_wpa_supplicant_config("ctrl_interface=/run/x\n")

    def test_parse_hostapd_config_audit(self):
        result = wifi_mod.parse_hostapd_config_audit(HOSTAPD_CONF)
        self.assertEqual(result["ssid"], "MeuAP")
        self.assertEqual(result["channel"], 6)
        codes = {f["code"] for f in result["findings"]}
        self.assertIn("NO_WPA3", codes)
        self.assertIn("PMF_OPTIONAL", codes)
        self.assertNotIn("NO_CLIENT_ISOLATION", codes)

    def test_parse_hostapd_config_audit_open(self):
        result = wifi_mod.parse_hostapd_config_audit({"ssid": "Aberta", "wpa": "0"})
        codes = {f["code"] for f in result["findings"]}
        self.assertIn("NO_ENCRYPTION", codes)

    def test_parse_wifi_survey_csv(self):
        result = wifi_mod.parse_wifi_survey_csv(SURVEY_CSV)
        self.assertEqual(result["totals"]["networks"], 3)
        self.assertEqual(result["networks"][0]["band"], "2.4GHz")
        self.assertEqual(result["networks"][2]["channel"], 36)
        self.assertEqual(result["skipped"], 0)

    def test_parse_wifi_survey_csv_missing_bssid_column(self):
        with self.assertRaises(ValidationError):
            wifi_mod.parse_wifi_survey_csv("ssid,channel\nRedeCasa,1\n")

    def test_rogue_ap_detect(self):
        result = wifi_mod.rogue_ap_detect(IW_SCAN, ["AA:BB:CC:DD:EE:01"])
        self.assertEqual(result["totals"]["rogue"], 3)
        self.assertEqual(result["totals"]["known_seen"], 1)

    def test_rogue_ap_detect_empty_known(self):
        with self.assertRaises(ValidationError):
            wifi_mod.rogue_ap_detect(IW_SCAN, [])

    def test_evil_twin_indicator(self):
        result = wifi_mod.evil_twin_indicator(IW_SCAN)
        self.assertEqual(result["totals"]["suspects"], 1)
        self.assertEqual(result["suspects"][0]["ssid"], "RedeCasa")
        self.assertEqual(result["suspects"][0]["reason"], "multiple_bssid")

    def test_wifi_channel_utilization_report(self):
        result = wifi_mod.wifi_channel_utilization_report(IW_SCAN)
        by_channel = {c["channel"]: c for c in result["channels"]}
        self.assertEqual(by_channel[1]["networks"], 2)
        self.assertEqual(by_channel[1]["congestion"], "low")
        self.assertEqual(by_channel[36]["band"], "5GHz")

    def test_wifi_channel_overlap_audit(self):
        networks = wifi_mod.parse_iw_scan_export(IW_SCAN)["networks"]
        networks[1]["channel"] = 3  # RedeCasa no canal 3 sobrepõe o canal 1
        result = wifi_mod.wifi_channel_overlap_audit(networks, own_ssids=["RedeCasa"])
        self.assertEqual(result["totals"]["off_standard"], 1)
        self.assertEqual(result["totals"]["overlapping_pairs"], 1)

    def test_wifi_security_census(self):
        result = wifi_mod.wifi_security_census(IW_SCAN)
        census = {c["security"]: c["count"] for c in result["census"]}
        self.assertEqual(census["WPA2"], 2)
        self.assertEqual(census["open"], 2)
        self.assertEqual(result["totals"]["weak"], 2)

    def test_wifi_open_network_report(self):
        result = wifi_mod.wifi_open_network_report(IW_SCAN)
        ssids = {n["ssid"] for n in result["open_networks"]}
        self.assertIn("CafeWifi", ssids)
        self.assertEqual(result["totals"]["open"], 2)

    def test_wifi_pmf_audit(self):
        result = wifi_mod.wifi_pmf_audit(IW_SCAN, own_ssids=["RedeCasa"])
        self.assertEqual(result["totals"]["capable"], 1)
        self.assertEqual(result["totals"]["unknown"], 1)

    def test_wifi_wps_status_audit(self):
        result = wifi_mod.wifi_wps_status_audit(IW_SCAN, own_ssids=["RedeCasa"])
        self.assertEqual(result["totals"]["wps_enabled"], 1)

    def test_wifi_guest_isolation_audit(self):
        result = wifi_mod.wifi_guest_isolation_audit(HOSTAPD_CONF)
        self.assertFalse(result["isolated"])
        self.assertIn("NO_GUEST_SEPARATION", result["issues"])
        isolated = wifi_mod.wifi_guest_isolation_audit(
            {"ap_isolate": "1", "guest_ssid": "Convidados"})
        self.assertTrue(isolated["isolated"])

    def test_wifi_bssid_history_report(self):
        survey1 = wifi_mod.parse_iw_scan_export(IW_SCAN)["networks"]
        survey2 = [dict(n) for n in survey1]
        survey2[0]["bssid"] = "AA:BB:CC:DD:EE:99"
        result = wifi_mod.wifi_bssid_history_report(
            [("jan", survey1), ("fev", survey2)])
        by_ssid = {s["ssid"]: s for s in result["ssids"]}
        self.assertTrue(by_ssid["RedeCasa"]["changed"])
        self.assertFalse(by_ssid["CafeWifi"]["changed"])

    def test_wifi_signal_heatmap(self):
        result = wifi_mod.wifi_signal_heatmap(SURVEY_CSV)
        cells = {c["cell"]: c for c in result["cells"]}
        self.assertEqual(cells["loc:Sala"]["avg_signal_dbm"], -45.0)
        self.assertEqual(result["totals"]["samples"], 3)

    def test_wifi_client_inventory(self):
        result = wifi_mod.wifi_client_inventory(STATION_DUMP)
        self.assertEqual(result["totals"]["stations"], 1)
        station = result["stations"][0]
        self.assertEqual(station["mac"], "AA:BB:CC:DD:EE:10")
        self.assertEqual(station["rx_bytes"], 12345)
        self.assertEqual(station["connected_seconds"], 3600)
        self.assertTrue(station["authorized"])

    def test_wifi_client_inventory_empty(self):
        with self.assertRaises(ValidationError):
            wifi_mod.wifi_client_inventory("nada de estacoes\n")

    def test_wifi_deauth_detect(self):
        frames = [{"ts": float(i), "src": "AA:BB:CC:DD:EE:01",
                   "dst": "FF:FF:FF:FF:FF:FF", "subtype": "deauth", "reason": 7}
                  for i in range(12)]
        result = wifi_mod.wifi_deauth_detect(frames)
        self.assertEqual(result["totals"]["deauth_frames"], 12)
        self.assertEqual(result["totals"]["bursts"], 1)
        self.assertEqual(result["bursts"][0]["src"], "AA:BB:CC:DD:EE:01")

    def test_wifi_deauth_detect_text(self):
        text = "\n".join(
            f"{i}.0 AA:BB:CC:DD:EE:01 -> FF:FF:FF:FF:FF:FF Deauthentication reason=7"
            for i in range(3))
        result = wifi_mod.wifi_deauth_detect(text)
        self.assertEqual(result["totals"]["deauth_frames"], 3)
        self.assertEqual(result["totals"]["bursts"], 0)

    def test_wifi_hidden_ssid_report(self):
        result = wifi_mod.wifi_hidden_ssid_report(IW_SCAN)
        self.assertEqual(result["totals"]["hidden"], 1)
        self.assertEqual(result["hidden"][0]["bssid"], "AA:BB:CC:DD:EE:04")

    def test_wifi_known_network_hygiene(self):
        result = wifi_mod.wifi_known_network_hygiene(NM_PROFILES)
        flagged = {f["ssid"]: f for f in result["flagged"]}
        self.assertIn("CafeWifi", flagged)
        self.assertNotIn("RedeCasa", flagged)

    def test_wifi_enterprise_config_audit(self):
        result = wifi_mod.wifi_enterprise_config_audit(WPA_CONF)
        self.assertEqual(result["totals"]["enterprise"], 1)
        self.assertIn("EAP_NO_CA_CERT", result["profiles"][0]["issues"])

    def test_wifi_band_steering_audit(self):
        result = wifi_mod.wifi_band_steering_audit(IW_SCAN)
        by_ssid = {s["ssid"]: s for s in result["ssids"]}
        self.assertTrue(by_ssid["RedeCasa"]["only_2ghz"])
        self.assertEqual(result["totals"]["only_2ghz"], 1)

    def test_wifi_tx_power_audit(self):
        result = wifi_mod.wifi_tx_power_audit(
            [{"ssid": "MeuAP", "txpower_dbm": 25},
             {"ssid": "OutroAP", "txpower_dbm": 15}], max_dbm=20)
        self.assertEqual(result["totals"]["flagged"], 1)
        self.assertTrue(result["aps"][0]["above_limit"])

    def test_wifi_tx_power_audit_text(self):
        result = wifi_mod.wifi_tx_power_audit("wlan0 txpower=30 dBm\n")
        self.assertEqual(result["totals"]["flagged"], 1)

    def test_wifi_mac_filter_audit(self):
        result = wifi_mod.wifi_mac_filter_audit(HOSTAPD_CONF)
        self.assertFalse(result["enabled"])
        self.assertEqual(result["mode"], "disabled")
        self.assertIn("spoofed", result["notes"][0])

    def test_wifi_captive_portal_detect(self):
        probes = [
            {"ssid": "CafeWifi", "bssid": "AA:BB:CC:DD:EE:03", "security": "open",
             "probe": {"http_status": 302, "redirect_url": "http://portal.cafe/login",
                       "expected_url": "http://example.com/"}},
            {"ssid": "RedeCasa", "bssid": "AA:BB:CC:DD:EE:01", "security": "WPA2",
             "probe": {"http_status": 200, "redirect_url": "",
                       "expected_url": "http://example.com/"}},
            {"ssid": "SemSonda", "bssid": "AA:BB:CC:DD:EE:09", "security": "open",
             "probe": {}},
        ]
        result = wifi_mod.wifi_captive_portal_detect(probes)
        self.assertEqual(result["totals"]["captive"], 1)
        self.assertEqual(result["totals"]["unknown"], 1)
        self.assertIn("HTTP_REDIRECT", result["networks"][0]["reasons"])


class TestNetworkPackets(unittest.TestCase):
    """Pacotes: DNS, credenciais em claro, túneis, Kerberos, FTP, MQTT."""

    def test_dns_tunnel_indicator(self):
        packets = [
            dns_query("Xk9Qw2Rt7Yu4Io1Pz8As3Df6Gh0Jk2Lm5.example.com"),
            dns_query("a" * 52 + ".example.com"),
            dns_query("www.example.com"),
        ]
        result = pkt_mod.dns_tunnel_indicator(packets)
        self.assertEqual(result["totals"]["queries"], 3)
        self.assertEqual(result["totals"]["flagged"], 2)
        reasons = {f["name"]: f["reasons"] for f in result["flagged"]}
        self.assertIn("HIGH_ENTROPY", reasons["Xk9Qw2Rt7Yu4Io1Pz8As3Df6Gh0Jk2Lm5.example.com"])
        self.assertIn("LONG_NAME", reasons["a" * 52 + ".example.com"])

    def test_dns_tunnel_indicator_bad_threshold(self):
        with self.assertRaises(ValidationError):
            pkt_mod.dns_tunnel_indicator([dns_query("www.example.com")],
                                         entropy_threshold=0)

    def test_dns_query_entropy_report(self):
        packets = [dns_query("www.example.com", ts=1.0),
                   dns_query("Xk9Qw2Rt7Yu4Io1Pz8As3Df6Gh0Jk2Lm5.example.com", ts=2.0)]
        result = pkt_mod.dns_query_entropy_report(packets)
        self.assertEqual(result["totals"]["queries"], 2)
        host = result["hosts"][0]
        self.assertEqual(host["queries"], 2)
        self.assertGreater(host["max_entropy"], 4.0)

    def test_dns_from_pcap_bytes(self):
        result = pkt_mod.dns_query_entropy_report(pcap_with_dns_query())
        self.assertEqual(result["totals"]["queries"], 1)
        self.assertEqual(result["hosts"][0]["src"], "192.168.1.10")

    def test_cleartext_credential_detect(self):
        packets = [
            pkt(1.0, "192.168.1.10", "192.168.1.1", "tcp", 40000, 80,
                b"GET / HTTP/1.1\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n"),
            pkt(2.0, "192.168.1.10", "192.168.1.1", "tcp", 40001, 21,
                b"USER alice\r\nPASS segredo\r\n"),
            pkt(3.0, "192.168.1.10", "192.168.1.1", "tcp", 40002, 23,
                b"login: "),
        ]
        result = pkt_mod.cleartext_credential_detect(packets)
        evidences = {f["evidence"] for f in result["findings"]}
        self.assertIn("HTTP_BASIC_AUTH", evidences)
        self.assertIn("FTP_USER", evidences)
        self.assertIn("FTP_PASS", evidences)
        self.assertIn("TELNET_LOGIN_PROMPT", evidences)
        self.assertNotIn("segredo", str(result))
        self.assertNotIn("dXNlcjpwYXNz", str(result))

    def test_icmp_tunnel_indicator(self):
        packets = [pkt(float(i), "192.168.1.10", "8.8.8.8", "icmp", None, None,
                       b"X" * 200, icmp_type=8, icmp_code=0) for i in range(12)]
        packets.append(pkt(20.0, "192.168.1.11", "8.8.8.8", "icmp", None, None,
                           b"small", icmp_type=8, icmp_code=0))
        result = pkt_mod.icmp_tunnel_indicator(packets)
        by_src = {e["src"]: e for e in result["sources"]}
        self.assertTrue(by_src["192.168.1.10"]["flagged"])
        self.assertIn("LARGE_PAYLOAD", by_src["192.168.1.10"]["reasons"])
        self.assertIn("REGULAR_SIZE", by_src["192.168.1.10"]["reasons"])
        self.assertFalse(by_src["192.168.1.11"]["flagged"])

    def test_ntp_amplification_indicator(self):
        packets = [
            pkt(1.0, "192.168.1.10", "192.168.1.1", "udp", 40000, 123,
                b"\x17\x00\x03\x2a" + b"\x00" * 8),
            pkt(1.1, "192.168.1.1", "192.168.1.10", "udp", 123, 40000,
                b"\x17\x00\x03\x2a" + b"\x00" * 196),
        ]
        result = pkt_mod.ntp_amplification_indicator(packets)
        self.assertEqual(result["totals"]["monlist_requests"], 1)
        self.assertEqual(result["totals"]["flagged"], 1)
        self.assertAlmostEqual(result["responses"][0]["amplification_factor"], 16.7, places=1)

    def test_smb_lateral_indicator(self):
        payload = "\\\\C$".encode("utf-16-le")
        ascii_payload = b"tree connect \\\\ADMIN$"
        packets = [
            pkt(1.0, "192.168.1.10", "192.168.1.1", "tcp", 40000, 445, payload),
            pkt(2.0, "192.168.1.10", "192.168.1.1", "tcp", 40001, 445, ascii_payload),
            pkt(3.0, "192.168.1.10", "192.168.1.1", "tcp", 40002, 445, b"normal smb"),
        ]
        result = pkt_mod.smb_lateral_indicator(packets)
        shares = {f["share"] for f in result["findings"]}
        self.assertEqual(shares, {"C$", "ADMIN$"})
        self.assertEqual(result["totals"]["findings"], 2)

    def test_kerberos_anomaly_report(self):
        packets = [krb_error_packet(code=24, principal="alice", ts=1.0),
                   krb_error_packet(code=24, principal="alice", ts=2.0),
                   krb_error_packet(code=18, principal="bob", ts=3.0)]
        result = pkt_mod.kerberos_anomaly_report(packets)
        self.assertEqual(result["totals"]["preauth_failures"], 2)
        self.assertEqual(result["error_codes"][24], 2)
        alice = [a for a in result["accounts"] if a["account"] == "alice"][0]
        self.assertEqual(alice["preauth_failures"], 2)

    def test_netbios_exposure_detect(self):
        encoded = netbios_name_bytes("TESTHOST")
        question = bytes([32]) + encoded + b"\x00"
        header = struct.pack(">HHHHHH", 0x1234, 0x8500, 1, 0, 0, 0)
        payload = header + question + struct.pack(">HH", 0x20, 0x01)
        llmnr = dns_query("myhost", ts=2.0, src="192.168.1.11")
        llmnr["sport"] = 5355
        llmnr["dport"] = 5355
        packets = [pkt(1.0, "192.168.1.10", "192.168.1.255", "udp", 137, 137, payload),
                   llmnr]
        result = pkt_mod.netbios_exposure_detect(packets)
        names = {f["name"] for f in result["findings"]}
        self.assertIn("TESTHOST", names)
        self.assertIn("myhost", names)
        self.assertEqual(result["totals"]["responses"], 1)

    def test_ftp_session_inventory(self):
        packets = [
            pkt(1.0, "192.168.1.10", "192.168.1.1", "tcp", 40000, 21, b"USER alice\r\n"),
            pkt(1.1, "192.168.1.10", "192.168.1.1", "tcp", 40000, 21, b"PASS segredo\r\n"),
            pkt(1.2, "192.168.1.10", "192.168.1.1", "tcp", 40000, 21, b"PASV\r\n"),
            pkt(1.3, "192.168.1.1", "192.168.1.10", "tcp", 21, 40000,
                b"227 Entering Passive Mode (192,168,1,1,195,80)\r\n"),
        ]
        result = pkt_mod.ftp_session_inventory(packets)
        self.assertEqual(result["totals"]["sessions"], 1)
        session = result["sessions"][0]
        self.assertEqual(session["mode"], "passive")
        self.assertEqual(session["data_port"], 195 * 256 + 80)
        self.assertEqual(session["user_masked"], "a****")
        self.assertNotIn("alice", str(result))

    def test_telnet_session_detect(self):
        packets = [
            pkt(1.0, "192.168.1.10", "192.168.1.1", "tcp", 40000, 23, b"\xff\xfb\x01"),
            pkt(1.1, "192.168.1.1", "192.168.1.10", "tcp", 23, 40000, b"login: "),
        ]
        result = pkt_mod.telnet_session_detect(packets)
        self.assertEqual(result["totals"]["sessions"], 1)
        session = result["sessions"][0]
        self.assertTrue(session["has_iac"])
        self.assertTrue(session["login_prompt"])

    def test_smtp_cleartext_detect(self):
        packets = [
            pkt(1.0, "192.168.1.1", "192.168.1.10", "tcp", 25, 40000,
                b"220 mail.example.com ESMTP\r\n"),
            pkt(1.1, "192.168.1.10", "192.168.1.1", "tcp", 40000, 25, b"EHLO client\r\n"),
            pkt(1.2, "192.168.1.1", "192.168.1.10", "tcp", 25, 40000,
                b"250-mail.example.com\r\n250 STARTTLS\r\n"),
            pkt(1.3, "192.168.1.10", "192.168.1.1", "tcp", 40000, 25, b"AUTH LOGIN\r\n"),
        ]
        result = pkt_mod.smtp_cleartext_detect(packets)
        self.assertEqual(result["totals"]["findings"], 1)
        self.assertIn("AUTH_BEFORE_STARTTLS", result["findings"][0]["reasons"])

    def test_fragment_overlap_detect(self):
        packets = [
            pkt(1.0, "192.168.1.10", "192.168.1.1", "udp", 40000, 53, b"A" * 80,
                frag_id=1234, frag_offset=0, frag_more=True, ip_len=100),
            pkt(1.1, "192.168.1.10", "192.168.1.1", "udp", 40000, 53, b"B" * 80,
                frag_id=1234, frag_offset=40, frag_more=False, ip_len=100),
            pkt(2.0, "192.168.1.10", "192.168.1.1", "udp", 40000, 53, b"C" * 80,
                frag_id=5678, frag_offset=0, frag_more=True, ip_len=100),
            pkt(2.1, "192.168.1.10", "192.168.1.1", "udp", 40000, 53, b"D" * 80,
                frag_id=5678, frag_offset=80, frag_more=False, ip_len=100),
        ]
        result = pkt_mod.fragment_overlap_detect(packets)
        self.assertEqual(result["totals"]["fragmented_datagrams"], 2)
        self.assertEqual(result["totals"]["overlapping"], 1)
        self.assertEqual(result["findings"][0]["frag_id"], 1234)

    def test_mqtt_inventory(self):
        connect_body = (b"\x00\x04MQTT\x04\x02\x00\x3c\x00\x05cli01")
        connect = b"\x10" + bytes([len(connect_body)]) + connect_body
        publish_body = b"\x00\x0bsensors/tmp23.5"
        publish = b"\x30" + bytes([len(publish_body)]) + publish_body
        subscribe_body = b"\x00\x01\x00\x09sensors/#\x00"
        subscribe = b"\x82" + bytes([len(subscribe_body)]) + subscribe_body
        packets = [
            pkt(1.0, "192.168.1.10", "192.168.1.1", "tcp", 40000, 1883, connect),
            pkt(1.1, "192.168.1.10", "192.168.1.1", "tcp", 40000, 1883, publish),
            pkt(1.2, "192.168.1.10", "192.168.1.1", "tcp", 40000, 1883, subscribe),
        ]
        result = pkt_mod.mqtt_inventory(packets)
        self.assertEqual(result["totals"]["brokers"], 1)
        broker = result["brokers"][0]
        self.assertEqual(broker["clients"], ["cli01"])
        self.assertIn("sensors/tmp", broker["topics"])
        self.assertIn("sensors/#", broker["topics"])

    def test_packets_bad_input(self):
        with self.assertRaises(TypeError):
            pkt_mod.dns_query_entropy_report("not packets")


def flow(src, dst, sport, dport, proto="tcp", sent=0, recv=0, packets=1,
         duration=None, **kw):
    """Fluxo sintético."""
    rec = {"src": src, "dst": dst, "sport": sport, "dport": dport,
           "proto": proto, "bytes_sent": sent, "bytes_recv": recv,
           "packets": packets, "duration": duration}
    rec.update(kw)
    return rec


def mdns_ptr_response(src="192.168.1.5"):
    """Resposta mDNS PTR anunciando _ssh._tcp.local."""
    answer_name = dns_name_bytes("_ssh._tcp.local")
    rdata = dns_name_bytes("myhost._ssh._tcp.local")
    header = struct.pack(">HHHHHH", 0, 0x8400, 0, 1, 0, 0)
    answer = answer_name + struct.pack(">HHIH", 12, 1, 120, len(rdata)) + rdata
    return pkt(1.0, src, "224.0.0.251", "udp", 5353, 5353, header + answer)


class TestCaptureReview(unittest.TestCase):
    """Revisão de captura: exfiltração, texto claro, JA3, UPnP, mDNS, churn."""

    def test_exfiltration_volume_report(self):
        flows = [
            flow("192.168.1.10", "8.8.8.8", 40000, 443, sent=100000, recv=5000),
            flow("192.168.1.11", "1.1.1.1", 40001, 443, sent=50000, recv=2000),
            flow("192.168.1.10", "192.168.1.1", 40002, 80, sent=999999, recv=0),
            flow("192.168.1.12", "10.0.0.5", 40003, 22, sent=777, recv=0),
        ]
        result = cap_mod.exfiltration_volume_report(flows)
        self.assertEqual(len(result["ranking"]), 2)
        self.assertEqual(result["ranking"][0]["host"], "192.168.1.10")
        self.assertEqual(result["ranking"][0]["bytes_out"], 100000)
        self.assertEqual(result["totals"]["bytes_out"], 150000)

    def test_exfiltration_volume_report_bad_network(self):
        with self.assertRaises(ValidationError):
            cap_mod.exfiltration_volume_report(
                [flow("192.168.1.10", "8.8.8.8", 40000, 443, sent=10)],
                internal_networks=["not-a-network"])

    def test_cleartext_protocol_inventory(self):
        flows = [
            flow("192.168.1.10", "192.168.1.1", 40000, 23, sent=1000, recv=2000),
            flow("192.168.1.10", "192.168.1.1", 40001, 80, sent=3000, recv=4000),
            flow("192.168.1.10", "192.168.1.1", 40002, 443, sent=5000, recv=6000),
        ]
        result = cap_mod.cleartext_protocol_inventory(flows)
        protocols = {p["protocol"]: p for p in result["protocols"]}
        self.assertEqual(protocols["telnet"]["flows"], 1)
        self.assertEqual(protocols["http"]["bytes"], 7000)
        self.assertNotIn("https", protocols)
        self.assertEqual(result["totals"]["flows"], 2)

    def test_ja3_anomaly_report(self):
        flows = [
            flow("192.168.1.10", "8.8.8.8", 40000, 443, sent=100, recv=100,
                 ja3="knownhash", ja3s="knownserver"),
            flow("192.168.1.11", "1.2.3.4", 40001, 443, sent=100, recv=100,
                 ja3="unknownhash", ja3s="unknownserver"),
        ]
        result = cap_mod.ja3_anomaly_report(flows, {"ja3": ["knownhash"],
                                                    "ja3s": ["knownserver"]})
        self.assertEqual(result["totals"]["anomalies"], 1)
        anomaly = result["anomalies"][0]
        self.assertEqual(anomaly["src"], "192.168.1.11")
        self.assertIn("UNKNOWN_JA3", anomaly["reasons"])
        self.assertIn("UNKNOWN_JA3S", anomaly["reasons"])

    def test_ja3_anomaly_report_bad_input(self):
        with self.assertRaises(TypeError):
            cap_mod.ja3_anomaly_report([], "not-a-list")

    def test_upnp_exposure_detect(self):
        payload = (b"NOTIFY * HTTP/1.1\r\n"
                   b"HOST: 239.255.255.250:1900\r\n"
                   b"NT: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
                   b"NTS: ssdp:alive\r\n"
                   b"LOCATION: http://192.168.1.1:1900/desc.xml\r\n"
                   b"SERVER: Linux/1.0 UPnP/1.0\r\n"
                   b"USN: uuid:xxx::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n")
        packets = [pkt(1.0, "192.168.1.1", "239.255.255.250", "udp", 1900, 1900, payload)]
        result = cap_mod.upnp_exposure_detect(packets)
        self.assertEqual(result["totals"]["findings"], 1)
        self.assertEqual(result["totals"]["wan_exposed"], 1)
        self.assertEqual(result["findings"][0]["location"],
                         "http://192.168.1.1:1900/desc.xml")

    def test_mdns_exposure_report(self):
        packets = [mdns_ptr_response()]
        result = cap_mod.mdns_exposure_report(packets)
        self.assertEqual(result["totals"]["sensitive"], 1)
        self.assertEqual(result["sensitive"][0]["service"], "_ssh._tcp.local")
        self.assertEqual(result["sensitive"][0]["value"], "myhost._ssh._tcp.local")

    def test_connection_churn_report(self):
        flows = [
            flow("192.168.1.10", "8.8.8.8", 40000 + i, 443, sent=100, recv=100,
                 duration=0.5) for i in range(8)
        ]
        flows.append(flow("192.168.1.10", "8.8.8.8", 50000, 443,
                          sent=1000, recv=2000, duration=120.0))
        flows.append(flow("192.168.1.11", "8.8.8.8", 40000, 443,
                          sent=100, recv=100, duration=60.0))
        result = cap_mod.connection_churn_report(flows, short_seconds=5.0)
        self.assertEqual(len(result["ranking"]), 1)
        self.assertEqual(result["ranking"][0]["host"], "192.168.1.10")
        self.assertEqual(result["ranking"][0]["short_flows"], 8)
        self.assertAlmostEqual(result["ranking"][0]["short_pct"], 88.89, places=1)

    def test_connection_churn_report_bad_window(self):
        with self.assertRaises(ValidationError):
            cap_mod.connection_churn_report([], short_seconds=0)


if __name__ == "__main__":
    unittest.main()
