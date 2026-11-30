"""Regressions for the G-0576..G-0600 gaps found in w10-w3-12b."""

import ast
import pathlib
import unittest

from garbage_intel import industrial_net as mod
from garbage_intel.errors import ValidationError


class GapTests(unittest.TestCase):
    def test_g0579_malformed_ethertype_is_reported_not_raised(self):
        for value in ("0xZZ", "0x889g", "-0x1", "not-a-number"):
            with self.subTest(value=value):
                info = mod.classify_ethertype(value)
                self.assertFalse(info["recognized"])
                self.assertFalse(info["industrial"])

    def test_g0583_firewall_adapters_normalize_actions(self):
        lines = {
            "iptables": "Jan 1 10:00:00 fw kernel: iptables denied: IN=eth0 OUT= SRC=192.0.2.1 DST=198.51.100.2 PROTO=TCP SPT=1 DPT=80",
            "pfsense": "Jan 1 10:00:00 fw filterlog: 5,,,1000000103,em0,match,block,in,4,0x0,,64,1,0,none,6,tcp,60,192.0.2.1,198.51.100.2,1,80,0,",
            "fortinet": "date=2026-01-01 time=10:00:00 devname=FW1 logid=0000000013 srcip=192.0.2.1 dstip=198.51.100.2 action=deny",
            "cisco_asa": 'Jan 1 10:00:00 : %ASA-4-106023: Deny tcp src outside:192.0.2.1/1 dst inside:198.51.100.2/80',
        }
        for vendor, line in lines.items():
            with self.subTest(vendor=vendor):
                self.assertEqual(mod.parse_firewall_log(line, vendor)[0]["action"], "deny")
        allowed = (
            "Jan 1 10:00:00 fw kernel: iptables accepted: IN=eth0 OUT= "
            "SRC=192.0.2.1 DST=198.51.100.2 PROTO=TCP SPT=1 DPT=80"
        )
        self.assertEqual(mod.parse_firewall_log(allowed, "iptables")[0]["action"], "allow")

    def test_g0594_switch_security_actions_are_canonical(self):
        denied = (
            "Jan 1 10:00 sw DHCP_SNOOPING: denied binding 192.0.2.5 "
            "0011.2233.4455 vlan 10 port Gi0/3"
        )
        self.assertEqual(mod.parse_dhcp_snooping_log(denied)[0]["action"], "deny")
        allowed = (
            "Jan 1 10:01 sw DHCP_SNOOPING: permitted binding 192.0.2.5 "
            "0011.2233.4455 vlan 10 port Gi0/3"
        )
        self.assertEqual(mod.parse_dhcp_snooping_log(allowed)[0]["action"], "allow")
        dai = "Jan 1 10:02 sw %DAI-4-ACL: denied vlan 10 port Gi0/3 sender 192.0.2.5/0011.2233.4455"
        self.assertEqual(mod.parse_dai_log(dai)[0]["action"], "deny")

    def test_g0595_tacacs_command_is_masked_by_default(self):
        line = (
            "Jan 1 10:00:00 nas tacacs+: authentication passed for "
            "user=bob address=192.0.2.9 task_id=12 cmd=reload now"
        )
        events = mod.parse_tacacs_log(line)
        self.assertEqual(events[0]["command"], "***")
        self.assertIn("command", events[0]["masked_fields"])
        self.assertNotIn("reload", repr(events))
        self.assertNotIn("bob", repr(events))
        raw = mod.parse_tacacs_log(line, mask=False)[0]
        self.assertIn("reload", raw["command"])
        self.assertFalse(raw["masked"])

    def test_g0597_cisco_acl_ports_stay_on_declared_side(self):
        rules = mod.parse_acl("permit tcp 192.0.2.1 eq 80 any", "cisco")
        self.assertEqual(rules[0]["src"], "192.0.2.1")
        self.assertEqual(rules[0]["src_port"], "80")
        self.assertEqual(rules[0]["dst"], "any")
        self.assertEqual(rules[0]["dst_port"], "")
        rules = mod.parse_acl("permit tcp host 192.0.2.1 eq 80 host 198.51.100.2", "cisco")
        self.assertEqual(rules[0]["src_port"], "80")
        self.assertEqual(rules[0]["dst"], "198.51.100.2")
        self.assertEqual(rules[0]["dst_port"], "")
        rules = mod.parse_acl("permit tcp host 192.0.2.1 host 198.51.100.2 eq 443", "cisco")
        self.assertEqual(rules[0]["src_port"], "")
        self.assertEqual(rules[0]["dst_port"], "443")

    def test_module_remains_stdlib_only_and_passive(self):
        path = pathlib.Path(mod.__file__)
        tree = ast.parse(path.read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                imported.add(node.module.split(".")[0])
        self.assertTrue(imported <= {
            "__future__", "hashlib", "ipaddress", "re", "struct", "collections", "typing",
        })
        self.assertTrue(all(not name.startswith(("build_", "craft_", "send_"))
                            for name in dir(mod)))
        with self.assertRaises(ValidationError):
            mod.protocol_inventory("not bytes")


if __name__ == "__main__":
    unittest.main()
