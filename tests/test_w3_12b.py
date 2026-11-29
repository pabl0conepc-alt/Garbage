"""Offline tests for G-0576..G-0600, using only synthetic data."""

import hashlib
import struct
import unittest

from garbage_intel import industrial_net as mod
from garbage_intel.errors import ValidationError


# --- Synthetic builders ----------------------------------------------------

def _ethernet(payload: bytes, ethertype: int = 0x0800) -> bytes:
    return bytes.fromhex("00112233445566778899aabb") + struct.pack(">H", ethertype) + payload


def _udp_frame(payload: bytes, sport: int, dport: int, src: str = "192.0.2.10", dst: str = "192.0.2.1") -> bytes:
    udp = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack(
        ">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0,
        bytes(int(part) for part in src.split(".")),
        bytes(int(part) for part in dst.split(".")),
    )
    return _ethernet(ip + udp)


def _tcp_frame(payload: bytes, sport: int, dport: int) -> bytes:
    tcp = struct.pack(">HHIIBBHHH", sport, dport, 1, 1, 5 << 4, 0x18, 8192, 0, 0) + payload
    ip = struct.pack(
        ">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0,
        bytes((192, 0, 2, 10)), bytes((192, 0, 2, 1)),
    )
    return _ethernet(ip + tcp)


def _pcap(frames) -> bytes:
    capture = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for index, frame in enumerate(frames):
        capture += struct.pack("<IIII", 1_700_000_000 + index, 0, len(frame), len(frame)) + frame
    return capture


def _s7(function: int = 0x04, items: int = 1, message_type: int = 1) -> bytes:
    header = struct.pack(">BBHHHH", 0x32, message_type, 0, 7, 2, 2)
    parameter = bytes([function, items, 0x12, 0x0A, 2, 0x10, 2, 0, 1])
    return struct.pack(">BBH", 3, 0, 7 + len(header) + len(parameter)) + bytes.fromhex("02f080") + header + parameter


def _enip(service: int = 0x0A, command: int = 0x006F) -> bytes:
    cip = bytes([service, 1, 0])
    item = struct.pack("<HH", 0x00B2, len(cip)) + cip
    return (
        struct.pack("<HHIIQI", command, len(item) + 8, 5, 0, 0, 0)
        + struct.pack("<IHH", 0, 0, 1)
        + item
    )


def _dcp(service: int = 5, name: bytes = b"PLC1") -> bytes:
    block = bytes([1, 1]) + struct.pack(">H", len(name)) + name
    payload = struct.pack(">HBBIHH", 0xFEFE, service, 0, 42, 0, len(block)) + block
    return bytes.fromhex("010ecf000000001122334455") + struct.pack(">H", 0x8892) + payload


def _ptp(message_type: int = 0, sequence: int = 7, seconds: int = 1000, nanos: int = 500) -> bytes:
    header = (
        bytes([message_type, 2])
        + struct.pack(">HBBHq", 44, 0, 0, 0, 0)
        + b"\x00" * 4
        + bytes.fromhex("0011223344556677")
        + struct.pack(">HH", 1, sequence)
        + bytes([0, 0xEC])
    )
    return header + seconds.to_bytes(6, "big") + nanos.to_bytes(4, "big")


def _ntp(mode: int = 4, stratum: int = 2, reference: bytes = b"GPS ", transmit: int = 1_700_000_000) -> bytes:
    first = (0 << 6) | (4 << 3) | mode
    return (
        bytes([first, stratum, 6, 0xFA])
        + struct.pack(">ii", 0, 0)
        + reference
        + b"\x00" * 24
        + struct.pack(">II", transmit + 2_208_988_800, 0)
    )


# --- G-0576 / G-0577 / G-0578 / G-0579 ------------------------------------

class IndustrialProtocolTests(unittest.TestCase):
    def test_s7comm_reads_and_writes_are_identified_not_reproduced(self):
        read = mod.parse_s7comm(_s7(0x04, 2))
        write = mod.parse_s7comm(_s7(0x05, 1))
        self.assertEqual(read["operation"], "read")
        self.assertEqual(read["function"], "Read Var")
        self.assertEqual(read["item_count"], 2)
        self.assertEqual(write["operation"], "write")
        self.assertEqual(write["function_code"], 5)
        self.assertEqual(read["header_offset"], 7)
        summary = mod.s7comm_operations([_s7(0x04), _s7(0x05), b"garbage", _s7(0x09)])
        self.assertEqual((summary["reads"], summary["writes"], summary["other"]), (1, 1, 1))
        self.assertEqual(summary["functions"]["Stop"], 1)
        self.assertFalse(any(name.startswith(("build", "craft", "send")) for name in dir(mod)))

    def test_s7comm_ignores_non_pdus(self):
        self.assertIsNone(mod.parse_s7comm(b""))
        self.assertIsNone(mod.parse_s7comm(b"\x03\x00\x00\x04\x02\xf0\x80"))
        self.assertEqual(mod.s7comm_operations([])["observed"], 0)

    def test_enip_encapsulation_and_cip_service(self):
        parsed = mod.parse_enip(_enip(0x0A))
        self.assertEqual(parsed["command"], "Send RR Data")
        self.assertEqual(parsed["session_handle"], 5)
        self.assertEqual(parsed["cip_service"], "Get_Attribute_Single")
        self.assertEqual(parsed["cip_operation"], "read")
        self.assertEqual(parsed["cip_path_size"], 2)
        written = mod.parse_enip(_enip(0x4D, command=0x0070))
        self.assertEqual(written["cip_operation"], "write")
        summary = mod.enip_summary([_enip(), _enip(0x10), b"short"])
        self.assertEqual(summary["observed"], 2)
        self.assertEqual(summary["cip_operations"]["read"], 1)
        self.assertEqual(summary["cip_operations"]["write"], 1)
        self.assertIsNone(mod.parse_enip(b"\x00" * 8))

    def test_profinet_dcp_metadata_and_packet_reference(self):
        frame = _dcp()
        parsed = mod.parse_profinet_dcp(frame)
        self.assertEqual(parsed["protocol"], "PROFINET-DCP")
        self.assertEqual(parsed["service"], "Identify.Get")
        self.assertEqual(parsed["service_type"], "Request")
        self.assertEqual(parsed["transaction_id"], 42)
        self.assertEqual(parsed["station_name"], "PLC1")
        self.assertEqual(parsed["src_mac"], "00:11:22:33:44:55")
        capture = _pcap([frame])
        observations = mod.profinet_dcp_inventory(capture)
        self.assertEqual(len(observations), 1)
        self.assertEqual(observations[0]["packet_index"], 0)
        self.assertEqual(observations[0]["timestamp"], 1_700_000_000.0)
        cyclic = frame[:12] + struct.pack(">H", 0x8000) + frame[14:]
        self.assertIsNone(mod.parse_profinet_dcp(cyclic))

    def test_ethertype_recognition_and_inventory(self):
        info = mod.classify_ethertype("0x8892")
        self.assertEqual(info["name"], "PROFINET")
        self.assertTrue(info["industrial"])
        self.assertFalse(mod.classify_ethertype(0x0800)["industrial"])
        self.assertFalse(mod.classify_ethertype(0x1234)["recognized"])
        capture = _pcap([_dcp(), _udp_frame(b"x" * 8, 123, 123)])
        report = mod.ethertype_inventory(capture)
        self.assertEqual(report["total_frames"], 2)
        self.assertEqual(report["protocols"]["0x8892"]["name"], "PROFINET")
        self.assertEqual(report["protocols"]["0x0800"]["count"], 1)
        self.assertEqual(report["industrial_protocols"], ["PROFINET"])


# --- G-0580 / G-0581 / G-0582 ---------------------------------------------

class TimingProtocolTests(unittest.TestCase):
    def test_ptp_header_and_reported_offsets(self):
        sync = mod.parse_ptp(_ptp(0x00, 9, seconds=1000, nanos=500))
        self.assertEqual(sync["message_type"], "Sync")
        self.assertEqual(sync["version"], 2)
        self.assertEqual(sync["origin_timestamp_ns"], 1_000_000_000_500)
        self.assertEqual(sync["source_clock_id"], "0011223344556677")
        follow_up = mod.parse_ptp(_ptp(0x02, 9, seconds=1000, nanos=1500))
        request = mod.parse_ptp(_ptp(0x01, 3, seconds=500, nanos=0))
        response = mod.parse_ptp(_ptp(0x03, 3, seconds=500, nanos=250))
        offsets = mod.ptp_offsets([sync, follow_up, request, response])
        self.assertEqual(offsets[0]["pair"], "Delay_Req/Delay_Resp")
        self.assertEqual(offsets[0]["offset_ns"], 250)
        self.assertEqual(offsets[1]["pair"], "Sync/Follow_Up")
        self.assertEqual(offsets[1]["offset_ns"], 1000)
        self.assertTrue(all(item["reported"] for item in offsets))
        summary = mod.ptp_summary([_ptp(0x00, 9), _ptp(0x02, 9, nanos=1500)])
        self.assertEqual(summary["message_types"]["Sync"], 1)
        self.assertEqual(summary["reported_offsets"][0]["offset_ns"], 1000)
        self.assertIsNone(mod.parse_ptp(b"\x00" * 12))

    def test_ntp_mode_stratum_and_declared_source(self):
        parsed = mod.parse_ntp(_ntp(mode=4, stratum=2, reference=b"GPS "))
        self.assertEqual(parsed["mode"], "server")
        self.assertEqual(parsed["mode_code"], 4)
        self.assertEqual(parsed["stratum"], 2)
        self.assertEqual(parsed["reference_id"], "GPS ")
        self.assertAlmostEqual(parsed["transmit_timestamp"], 1_700_000_000.0, places=3)
        self.assertEqual(mod.parse_ntp(_ntp(mode=3))["mode"], "client")
        self.assertIsNone(mod.parse_ntp(b"\x00" * 16))

    def test_inconsistent_ntp_servers_in_one_capture(self):
        capture = _pcap([
            _udp_frame(_ntp(stratum=2, reference=b"GPS "), 123, 123, src="192.0.2.1"),
            _udp_frame(_ntp(stratum=4, reference=b"NIST", transmit=1_700_000_010), 123, 123, src="192.0.2.1"),
        ])
        observations = mod.ntp_observations(capture)
        self.assertEqual(len(observations), 2)
        self.assertTrue(all(item["server"] == "192.0.2.1" for item in observations))
        findings = mod.detect_inconsistent_ntp_servers(observations)
        self.assertEqual(len(findings), 1)
        self.assertIn("conflicting_strata", findings[0]["reasons"])
        self.assertIn("conflicting_reference_ids", findings[0]["reasons"])
        self.assertIn("transmit_time_spread", findings[0]["reasons"])
        self.assertEqual(mod.detect_inconsistent_ntp_servers(None), [])


# --- G-0583 / G-0584 / G-0585 / G-0586 ------------------------------------

class LogAdapterTests(unittest.TestCase):
    def test_firewall_adapters_are_separate_and_normalised(self):
        lines = {
            "iptables": "Jan 1 10:00:00 fw kernel: iptables denied: IN=eth0 OUT= SRC=192.0.2.1 DST=198.51.100.2 PROTO=TCP SPT=1234 DPT=80",
            "pfsense": "Jan 1 10:00:00 fw filterlog: 5,,,1000000103,em0,match,block,in,4,0x0,,64,1234,0,none,6,tcp,60,192.0.2.1,198.51.100.2,1234,80,0,",
            "fortinet": "date=2026-01-01 time=10:00:00 devname=FW1 logid=0000000013 srcip=192.0.2.1 dstip=198.51.100.2 srcport=1234 dstport=80 proto=6 action=deny",
            "cisco_asa": 'Jan 1 10:00:00 : %ASA-4-106023: Deny tcp src outside:192.0.2.1/1234 dst inside:198.51.100.2/80 by access-group "OUT"',
        }
        for vendor, line in lines.items():
            with self.subTest(vendor=vendor):
                events = mod.parse_firewall_log(line, vendor)
                self.assertEqual(len(events), 1)
                self.assertEqual(events[0]["vendor"], vendor)
                self.assertEqual(events[0]["src_ip"], "192.0.2.1")
                self.assertEqual(events[0]["dst_port"], 80)
                self.assertEqual(events[0]["offset"], 0)
                self.assertEqual(mod.parse_firewall_log(line, "auto")[0]["vendor"], vendor)
        self.assertEqual(mod.parse_firewall_log("", "auto"), [])
        with self.assertRaises(ValidationError):
            mod.parse_firewall_log("anything", "unknown")

    def test_ipsec_events(self):
        text = (
            "Jan 1 10:00:00 fw charon: 06[IKE] <tunnelA|1> established IKE SA\n"
            "Jan 1 10:01:00 fw charon: 07[IKE] <tunnelA|1> authentication of 'peer' with pre-shared key successful\n"
            "Jan 1 10:02:00 fw %IPSEC-5: deleting SA for 192.0.2.9\n"
        )
        events = mod.parse_ipsec_log(text)
        self.assertEqual([item["event"] for item in events][:2], ["ike_sa_established", "authentication_success"])
        self.assertEqual(events[0]["connection"], "tunnelA")
        self.assertEqual(events[0]["vendor"], "strongswan")
        self.assertEqual(events[2]["vendor"], "cisco")
        summary = mod.ipsec_summary(events)
        self.assertEqual(summary["observed"], 3)
        self.assertEqual(summary["by_event"]["ike_sa_established"], 1)
        self.assertIn("192.0.2.9", summary["peers"])

    def test_openvpn_and_wireguard_logs(self):
        openvpn = (
            "Jan 1 10:00:00 vpn openvpn[1]: VERIFY OK: depth=1, CN=client01\n"
            "Jan 1 10:00:01 vpn openvpn[1]: Peer Connection Initiated with [AF_INET]192.0.2.5:1194\n"
        )
        wireguard = (
            "Jan 1 10:00:00 host kernel: wireguard: interface: wg0\n"
            "Jan 1 10:00:01 host kernel: wireguard: peer: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= allowed ips: 10.0.0.2/32\n"
            "Jan 1 10:00:02 host kernel: wireguard: Receiving keepalive packet from peer 1\n"
        )
        vpn_events = mod.parse_openvpn_log(openvpn)
        self.assertEqual(vpn_events[0]["event"], "certificate_verified")
        self.assertEqual(vpn_events[0]["common_name"], "client01")
        self.assertEqual(vpn_events[1]["peer"], "192.0.2.5")
        wg_events = mod.parse_wireguard_log(wireguard)
        self.assertEqual(wg_events[0]["interface"], "wg0")
        self.assertLessEqual(len(wg_events[1]["peer_key"]), 9)
        self.assertEqual(wg_events[2]["event"], "keepalive")
        summary = mod.vpn_log_summary(openvpn, wireguard)
        self.assertEqual(summary["OpenVPN"]["observed"], 2)
        self.assertEqual(summary["WireGuard"]["observed"], 3)

    def test_wlan_controller_metadata(self):
        text = (
            "Jan 1 10:00:00 wlc Cisco WLC: Client 0011.2233.4455 associated with SSID Guest on AP 'lab-ap'\n"
            "Jan 1 10:01:00 wlc Cisco WLC: AP 'lab-ap' radio channel 36 5 GHz\n"
        )
        events = mod.parse_wlan_controller_log(text)
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0]["event"], "associated")
        self.assertEqual(events[0]["ssid"], "Guest")
        self.assertEqual(events[0]["client_mac"], "00:11:22:33:44:55")
        self.assertEqual(events[0]["vendor"], "cisco_wlc")
        summary = mod.wlan_metadata_summary(events)
        self.assertEqual(summary["channels"], [36])
        self.assertEqual(summary["bands"], ["5 GHz"])
        self.assertEqual(summary["ssids"], ["Guest"])


# --- G-0587 / G-0588 / G-0589 / G-0590 / G-0591 ---------------------------

class RoutingLogTests(unittest.TestCase):
    def test_syslog_facility_severity_and_stp_changes(self):
        text = (
            "<134>Jan 1 10:00:00 sw1 STP: Topology Change detected on Gi0/1, vlan 10\n"
            "<165>1 2026-01-01T10:00:00Z r1 ospf 123 - %OSPF-5-ADJCHG: Nbr 192.0.2.2 on Gi0/0 from FULL to DOWN\n"
        )
        events = mod.parse_syslog(text)
        self.assertEqual([item["facility"] for item in events], ["local0", "local4"])
        self.assertEqual([item["severity"] for item in events], ["informational", "notice"])
        self.assertEqual(events[1]["format"], "rfc5424")
        grouped = mod.group_syslog(events)
        self.assertEqual(grouped["total"], 2)
        self.assertEqual(grouped["facilities"]["local0"]["total"], 1)
        self.assertEqual(grouped["severity_totals"]["notice"], 1)
        changes = mod.stp_topology_changes(text)
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0]["event"], "topology_change")
        self.assertEqual(changes[0]["port"], "Gi0/1")
        self.assertEqual(changes[0]["vlan"], 10)

    def test_bgp_session_view(self):
        text = (
            "Jan 1 10:00:00 r1 %BGP-5-ADJCHANGE: neighbor 192.0.2.2 state change from Active to Established\n"
            "Jan 1 10:05:00 r1 %BGP-5-ADJCHANGE: neighbor 192.0.2.2 Down\n"
        )
        states = mod.bgp_session_states(text)
        self.assertEqual(states["192.0.2.2"]["current_state"], "DOWN")
        self.assertEqual(states["192.0.2.2"]["changes"], 2)
        self.assertEqual(states["192.0.2.2"]["transitions"][0]["to_state"], "ESTABLISHED")
        view = mod.render_bgp_sessions(states)
        self.assertIn("192.0.2.2", view)
        self.assertIn("CHANGES", view)

    def test_bgp_prefix_snapshots(self):
        before = "*> 10.0.0.0/24 192.0.2.1 0 100 200 i\n*> 10.1.0.0/24 192.0.2.1 0 100 i\n"
        after = "*> 10.0.0.0/24 192.0.2.9 0 300 200 i\n*> 10.2.0.0/24 192.0.2.1 0 100 i\n"
        result = mod.compare_bgp_prefixes(before, after)
        self.assertEqual(list(result["added"]), ["10.2.0.0/24"])
        self.assertEqual(list(result["removed"]), ["10.1.0.0/24"])
        self.assertIn("as_path", result["changed"]["10.0.0.0/24"])
        self.assertEqual(result["changed"]["10.0.0.0/24"]["next_hop"]["to"], "192.0.2.9")
        self.assertEqual(result["common"], 1)

    def test_ospf_adjacency_changes(self):
        text = "Jan 1 10:00:00 r1 %OSPF-5-ADJCHG: Process 1, Nbr 192.0.2.2 on Gi0/0 from FULL to DOWN, Neighbor Down\n"
        events = mod.ospf_adjacency_changes(text)
        self.assertEqual(len(events), 1)
        self.assertEqual((events[0]["from_state"], events[0]["to_state"]), ("FULL", "DOWN"))
        self.assertEqual(events[0]["interface"], "Gi0/0")
        self.assertEqual(mod.ospf_summary(events)["states"]["DOWN"], 1)


# --- G-0592 / G-0593 / G-0594 ---------------------------------------------

class NeighborAndSwitchTests(unittest.TestCase):
    def test_lldp_cdp_inventory_and_neighbor_graph(self):
        lldp = "Gi0/1        switch01       Gi0/2          S,I      Cisco Catalyst\nGi0/2        router01       Te1/1          R        Cisco ISR"
        cdp = "switch01      Gi0/1          150  S I      Cisco Catalyst 2960      Gi0/2\nrouter01      Gi0/2          142  R        Cisco ISR 4331           Te1/1"
        lldp_rows = mod.parse_lldp_inventory(lldp)
        cdp_rows = mod.parse_cdp_inventory(cdp)
        self.assertEqual(lldp_rows[0]["peer_device"], "switch01")
        self.assertEqual(lldp_rows[0]["capabilities"], "S,I")
        self.assertEqual(cdp_rows[0]["peer_port"], "Gi0/2")
        graph = mod.reconstruct_neighbors(lldp, cdp)
        self.assertEqual(graph["peer_count"], 2)
        self.assertEqual(graph["sources"], ["CDP", "LLDP"])
        self.assertEqual(len(graph["adjacency"]["Gi0/1"]), 2)

    def test_arp_mac_table_comparison(self):
        arp = (
            "Internet 192.0.2.1 5 0011.2233.4455 ARPA FastEthernet0/1\n"
            "Internet 192.0.2.2 5 0011.2233.4466 ARPA FastEthernet0/2\n"
        )
        mac = "  10    0011.2233.4455    DYNAMIC     Fa0/1\n  20    0011.2233.4466    DYNAMIC     Fa0/9"
        result = mod.compare_network_segments(arp, mac)
        self.assertEqual(len(result["matches"]), 1)
        self.assertEqual(len(result["interface_mismatches"]), 1)
        self.assertEqual(result["interface_mismatches"][0]["ip"], "192.0.2.2")
        self.assertEqual(len(mod.parse_arp_table("? (192.0.2.3) at 00:11:22:33:44:77 [ether] on eth0")), 1)

    def test_dhcp_snooping_and_dai(self):
        text = (
            "Jan 1 10:00 sw DHCP_SNOOPING: binding added 192.0.2.5 0011.2233.4455 vlan 10 port Gi0/3\n"
            "Jan 1 10:01 sw %DAI-4-DROP: vlan 10 port Gi0/3 sender 192.0.2.5/0011.2233.4455 target 192.0.2.1 mismatch\n"
        )
        dhcp = mod.parse_dhcp_snooping_log(text)
        dai = mod.parse_dai_log(text)
        self.assertEqual(dhcp[0]["event"], "binding_added")
        self.assertEqual(dhcp[0]["vlan"], 10)
        self.assertEqual(dai[0]["action"], "deny")
        self.assertEqual(dai[0]["event"], "binding_mismatch")
        combined = mod.switch_security_events(text)
        self.assertEqual([item["protocol"] for item in combined], ["DHCP-snooping", "DAI"])


# --- G-0595 / G-0596 / G-0597 / G-0598 / G-0599 ---------------------------

class ConfigurationAndPrivacyTests(unittest.TestCase):
    def test_aaa_logs_mask_identifiers_by_default(self):
        radius = "Jan 1 10:00:00 nas radius: Access-Accept User-Name=alice Calling-Station-Id=00:11:22:33:44:55 NAS-IP-Address=192.0.2.1 Session-Id=abc123def456"
        tacacs = "Jan 1 10:01:00 nas tacacs+: authentication passed for user=bob address=192.0.2.9 task_id=12"
        radius_events = mod.parse_radius_log(radius)
        tacacs_events = mod.parse_tacacs_log(tacacs)
        self.assertEqual(radius_events[0]["user"], "***")
        self.assertEqual(radius_events[0]["mac"], "00:11:22:**:**:**")
        self.assertEqual(radius_events[0]["nas_ip"], "192.0.2.***")
        self.assertEqual(tacacs_events[0]["user"], "***")
        serialized = repr(radius_events) + repr(tacacs_events)
        for secret in ("alice", "bob", "192.0.2.9", "abc123def456", "00:11:22:33:44:55"):
            self.assertNotIn(secret, serialized)
        raw = mod.parse_radius_log(radius, mask=False)[0]
        self.assertEqual(raw["user"], "alice")
        self.assertFalse(raw["masked"])
        self.assertEqual(mod.aaa_log_summary(radius_events)["masked_records"], 1)
        self.assertNotIn("192.0.2.77", mod.mask_identifiers("host 192.0.2.77"))

    def test_qos_config_mapping(self):
        config = (
            "class-map match-any VOICE\n match dscp ef\n!\n"
            "policy-map WAN\n class VOICE\n  priority 100\n!\n"
            "interface Gi0/0\n service-policy output WAN\n"
        )
        result = mod.parse_qos_config(config)
        self.assertEqual(result["class_maps"]["VOICE"]["matches"], ["match dscp ef"])
        self.assertEqual(result["policy_maps"]["WAN"]["classes"]["VOICE"]["actions"], ["priority 100"])
        self.assertEqual(result["service_policies"], [
            {"interface": "Gi0/0", "direction": "output", "policy": "WAN"}
        ])

    def test_acl_comparison_across_vendors(self):
        cisco = "permit tcp host 192.0.2.1 host 198.51.100.2 eq 80\ndeny ip any any"
        iptables = "-A INPUT -s 192.0.2.1 -d 198.51.100.2 -p tcp --dport 80 -j ACCEPT"
        result = mod.compare_acls(cisco, "cisco", iptables, "iptables")
        self.assertEqual(len(result["common"]), 1)
        self.assertEqual(result["common"][0]["action"], "allow")
        self.assertEqual(len(result["only_a"]), 1)
        self.assertFalse(result["equivalent"])
        equivalent = mod.compare_acls(
            cisco.splitlines()[0], "cisco", iptables, "iptables"
        )
        self.assertTrue(equivalent["equivalent"])
        juniper = "term web {\n from source-address 192.0.2.1/32;\n from destination-address 198.51.100.2/32;\n from protocol tcp;\n from destination-port 80;\n then accept;\n}"
        rules = mod.parse_acl(juniper, "juniper")
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["vendor"], "juniper")

    def test_syslog_field_dictionary(self):
        self.assertIn("cisco_asa", mod.SYSLOG_FIELD_DICTIONARY)
        self.assertEqual(mod.syslog_field_map("fortinet")["srcip"], "src_ip")
        normalized = mod.normalize_syslog_fields("cisco_asa", {"src": "192.0.2.1", "action": "deny", "custom": "x"})
        self.assertEqual(normalized["src_ip"], "192.0.2.1")
        self.assertEqual(normalized["action"], "deny")
        self.assertEqual(normalized["unmapped"], {"custom": "x"})
        self.assertIn("timestamp", normalized)

    def test_truncated_syslog_byte_offsets(self):
        text = b"10 hello world\n5 short\nlast line no newline"
        report = mod.detect_truncated_syslog(text)
        self.assertEqual(report["total_lines"], 3)
        self.assertEqual(report["complete_lines"], 2)
        finding = report["truncated"][0]
        self.assertEqual(finding["reason"], "missing_final_newline")
        self.assertEqual(finding["byte_offset"], 43)
        self.assertEqual(finding["line_offset"], 23)
        counted = mod.detect_truncated_syslog(b"9 ab\n")
        self.assertEqual(counted["by_reason"]["octet_count_mismatch"], 1)
        nul = mod.detect_truncated_syslog(b"hello\x00world\n")
        self.assertEqual(nul["by_reason"]["nul_terminated"], 1)


# --- G-0600 and offline guarantees ----------------------------------------

class InventoryAndOfflineTests(unittest.TestCase):
    def test_inventory_references_original_capture(self):
        capture = _pcap([_tcp_frame(_s7(), 102, 102), _dcp(), _udp_frame(_ntp(), 123, 123)])
        inventory = mod.protocol_inventory(capture, capture_name="lab.pcap")
        reference = inventory["reference"]
        self.assertEqual(reference["name"], "lab.pcap")
        self.assertEqual(reference["sha256"], hashlib.sha256(capture).hexdigest())
        self.assertEqual(reference["packets"], 3)
        self.assertEqual(inventory["summary"]["S7comm"], 1)
        self.assertEqual(inventory["summary"]["PROFINET-DCP"], 1)
        self.assertEqual(inventory["summary"]["NTP"], 1)
        evidence = inventory["protocols"]["S7comm"]["evidence"][0]
        self.assertEqual(evidence["packet_index"], 0)
        self.assertEqual(evidence["detail"], "read: Read Var")
        self.assertEqual(inventory["protocols"]["S7comm"]["details"]["operation"], {"read": 1})
        self.assertIn("lab.pcap", mod.render_protocol_inventory(inventory))

    def test_inventory_bounds_evidence_but_keeps_counts(self):
        capture = _pcap([_udp_frame(_ntp(), 123, 123) for _ in range(mod.MAX_EVIDENCE + 5)])
        inventory = mod.protocol_inventory(capture)
        record = inventory["protocols"]["NTP"]
        self.assertEqual(record["observations"], mod.MAX_EVIDENCE + 5)
        self.assertEqual(len(record["evidence"]), mod.MAX_EVIDENCE)
        self.assertTrue(record["evidence_truncated"])

    def test_malformed_capture_and_inputs_are_bounded(self):
        with self.assertRaises(ValidationError):
            mod.protocol_inventory(b"not a pcap")
        with self.assertRaises(ValidationError):
            list(mod.iter_frames("not bytes"))
        self.assertEqual(mod.parse_syslog(""), [])
        self.assertEqual(mod.detect_truncated_syslog("")["total_lines"], 0)
        self.assertEqual(mod.parse_profinet_dcp(b"garbage"), None)

    def test_module_is_stdlib_only_and_passive(self):
        for forbidden in ("socket", "http", "urllib", "subprocess", "scapy"):
            self.assertNotIn(forbidden, mod.__dict__)
        self.assertTrue(any(item.startswith("no active discovery") for item in
                            mod.protocol_inventory(_pcap([]))["non_goals"]))


if __name__ == "__main__":
    unittest.main()
