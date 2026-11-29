"""Synthetic in-memory tests for garbage_intel.unix_artifacts_ext (G-0176..G-0200).

No path is opened, no command is run and no dump is loaded. Every fixture is
plain text or bytes built here.
"""

import ast
import unittest
from pathlib import Path

from garbage_intel import unix_artifacts_ext as ux

ELF_CORE = b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + b"\x04\x00"


class RotationTests(unittest.TestCase):
    def test_numeric_generations_and_compression(self):
        report = ux.parse_log_rotations([
            {"name": "syslog", "mtime": 1_700_000_000, "size": 10},
            {"name": "syslog.1", "mtime": 1_699_999_000},
            "syslog.2.gz",
            "syslog.3.xz",
        ])
        self.assertEqual(report.summary["series"], 1)
        series = report.items[0]
        self.assertEqual(series["base"], "syslog")
        self.assertEqual([item["generation"] for item in series["files"]], [0, 1, 2, 3])
        self.assertEqual(series["files"][0]["timestamp"], "2023-11-14T22:13:20Z")
        self.assertEqual(series["files"][2]["compression"], "gz")
        self.assertEqual(series["compressed"], ["gz", "xz"])

    def test_dated_rotations_are_newest_first_and_bad_dates_noted(self):
        report = ux.parse_log_rotations([
            "auth.log-20231112.gz", "auth.log-20231114", "auth.log-20231113",
            "auth.log-20239999", "",
        ])
        self.assertEqual(report.summary["files"], 3)
        self.assertEqual([item["date"] for item in report.items[0]["files"]],
                         ["20231114", "20231113", "20231112"])
        self.assertTrue(any("invalid rotation date" in note for note in report.notes))
        self.assertTrue(any("without a name" in note for note in report.notes))

    def test_limits_and_text_inputs(self):
        limited = ux.parse_log_rotations(["a", "b", "c"], max_files=1)
        self.assertTrue(any("file limit" in note for note in limited.notes))
        self.assertTrue(any("unsupported entry" in note for note in
                            ux.parse_log_rotations([Path("/etc/syslog")]).notes))


class UdevTests(unittest.TestCase):
    def test_device_blocks(self):
        data = (
            "P: /devices/pci0000:00/0000:00:14.0/usb1\n"
            "N: usb1\n"
            "E: SUBSYSTEM=usb\n"
            "E: DEVTYPE=usb_device\n"
            "\n"
            "P: /devices/virtual/mem/null\nN: null\nE: SUBSYSTEM=mem\n"
        )
        report = ux.parse_udev_inventory(data)
        self.assertEqual(report.summary["devices"], 2)
        self.assertEqual(report.items[0]["node"], "usb1")
        self.assertEqual(report.items[0]["properties"]["DEVTYPE"], "usb_device")
        self.assertEqual(report.summary["by_subsystem"]["usb"], 1)
        self.assertEqual(report.items[1]["properties"].get("DEVTYPE"), None)

    def test_bytes_and_bad_lines(self):
        report = ux.parse_udev_inventory(b"garbage\nP: /devices/x\nQ: odd\nE: broken\n")
        self.assertEqual(len(report.items), 1)
        self.assertTrue(any("unrecognised udev line" in note for note in report.notes))
        self.assertTrue(any("unknown udev record" in note for note in report.notes))


class NetworkDeclarationTests(unittest.TestCase):
    def test_compare_networkmanager_and_networkd(self):
        nm = "[connection]\ntype=ethernet\n[ipv4]\nmethod=auto\ndns=1.1.1.1\n"
        nd = "[Match]\nName=eth0\n[DHCP]\nDHCP=yes\n[Network]\nDNS=8.8.8.8\n"
        report = ux.compare_network_configs(nm, nd)
        statuses = {item["field"]: item["status"] for item in report.items}
        self.assertEqual(statuses["dhcp"], "conflict")
        self.assertEqual(statuses["dns"], "conflict")
        self.assertEqual(statuses["type"], "only_networkmanager")
        self.assertEqual(statuses["name"], "only_networkd")
        self.assertEqual(ux.parse_network_declarations(nd).summary["format"], "systemd-networkd")

    def test_sections_and_invalid_lines(self):
        report = ux.parse_network_declarations("[ipv6]\nmethod=manual\nnot-a-pair\n", source="networkmanager")
        self.assertEqual(report.items[0]["fields"]["ipv6.method"], "manual")
        self.assertTrue(any("invalid declaration" in note for note in report.notes))


class IpSnapshotTests(unittest.TestCase):
    def test_routes_and_rules(self):
        routes = ux.parse_ip_routes(
            "default via 192.0.2.1 dev eth0 proto static metric 100\n"
            "10.0.0.0/8 dev eth0 proto kernel scope link src 10.0.0.5\n"
            "blackhole 203.0.113.0/24\n"
        )
        self.assertEqual(routes.items[0]["destination"], "default")
        self.assertEqual(routes.items[0]["metric"], 100)
        self.assertEqual(routes.items[1]["scope"], "link")
        self.assertEqual(routes.items[2]["type"], "blackhole")
        rules = ux.parse_ip_rules(
            "0: from all lookup local\n100: from 10.0.0.0/8 lookup 100\n"
        )
        self.assertEqual(rules.items[1]["priority"], 100)
        self.assertEqual(rules.items[1]["from"], "10.0.0.0/8")

    def test_compare_snapshots_reports_changes(self):
        before = "default via 192.0.2.1 dev eth0 metric 100\n"
        after = "default via 192.0.2.1 dev eth0 metric 200\n10.0.0.0/8 dev eth0\n"
        report = ux.compare_ip_snapshots({"routes": before}, {"routes": after})
        statuses = [item["status"] for item in report.items]
        self.assertIn("changed", statuses)
        self.assertIn("added", statuses)
        changed = [item for item in report.items if item["status"] == "changed"][0]
        self.assertEqual(changed["changes"]["metric"]["after"], 200)

    def test_interfaces_and_comparison(self):
        before = ux.parse_ip_interfaces("lo UNKNOWN 127.0.0.1/8 ::1/128\neth0 UP 192.0.2.10/24\n")
        self.assertEqual(before.summary["interfaces"], 2)
        by_name = {item["name"]: item for item in before.items}
        self.assertEqual(by_name["eth0"]["addresses"], ["192.0.2.10/24"])
        after = "lo UNKNOWN 127.0.0.1/8 ::1/128\neth0 DOWN 192.0.2.10/24\n"
        diff = ux.compare_interface_snapshots(before, after)
        self.assertEqual(diff.summary["changed"], 1)
        self.assertEqual(diff.items[0]["changes"]["state"]["after"], "DOWN")

    def test_ip_link_full_format(self):
        report = ux.parse_ip_interfaces(
            "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP "
            "link/ether 02:00:00:00:00:01\n    inet 192.0.2.10/24 scope global eth0\n"
        )
        self.assertEqual(report.items[0]["mtu"], 1500)
        self.assertEqual(report.items[0]["mac"], "02:00:00:00:00:01")


class FirewallTests(unittest.TestCase):
    def test_nftables_tables_chains_sets_and_rules(self):
        ruleset = (
            "table inet filter {\n"
            "  set blocked {\n    type ipv4_addr\n    elements = { 192.0.2.1 }\n  }\n"
            "  chain input {\n"
            "    type filter hook input priority 0; policy accept;\n"
            "    ct state established accept\n"
            "    ip saddr 192.0.2.0/24 drop\n"
            "  }\n"
            "}\n"
        )
        report = ux.parse_nftables_ruleset(ruleset)
        self.assertEqual(report.summary, {"tables": 1, "chains": 1, "rules": 2})
        table = report.items[0]
        self.assertEqual(table["family"], "inet")
        self.assertEqual(table["sets"][0]["name"], "blocked")
        chain = table["chains"][0]
        self.assertEqual((chain["hook"], chain["policy"]), ("input", "accept"))
        self.assertEqual(chain["rules"], ["ct state established accept", "ip saddr 192.0.2.0/24 drop"])

    def test_iptables_save(self):
        data = (
            "# Generated\n*filter\n:INPUT ACCEPT [0:0]\n"
            "-A INPUT -i lo -j ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\n"
            "-P FORWARD DROP\nCOMMIT\n"
        )
        report = ux.parse_iptables_save(data)
        self.assertEqual(report.summary["rules"], 2)
        chains = report.items[0]["chains"]
        self.assertEqual(chains["INPUT"]["policy"], "ACCEPT")
        self.assertEqual(chains["FORWARD"]["policy"], "DROP")
        self.assertIn("-i lo -j ACCEPT", chains["INPUT"]["rules"][0])

    def test_pf_config(self):
        data = (
            "set skip on lo0\n"
            "table <blocked> persist { 192.0.2.0/24 }\n"
            "block in quick on egress from <blocked> to any\n"
            "pass out on egress proto tcp from any to any port 443\n"
        )
        report = ux.parse_pf_config(data)
        self.assertEqual(report.summary["tables"], 1)
        rules = report.items[0]["entries"]
        self.assertEqual(rules[0]["action"], "block")
        self.assertEqual(rules[0]["source"], "<blocked>")
        self.assertEqual(rules[1]["direction"], "out")
        self.assertEqual(rules[1]["port"], "443")


class KernelTests(unittest.TestCase):
    def test_lsmod_and_proc_modules(self):
        lsmod = "Module                  Size  Used by\nnf_tables             311296  1 xt_tcpudp,xt_conntrack\n"
        report = ux.parse_kernel_modules(lsmod)
        self.assertEqual(report.items[0]["dependencies"], ["xt_tcpudp", "xt_conntrack"])
        self.assertEqual(report.items[0]["source"], "lsmod")
        proc = "xt_tcpudp 16384 0 - Live 0xffffffffc0100000\n"
        second = ux.parse_kernel_modules(proc)
        self.assertEqual(second.items[0]["state"], "Live")
        self.assertEqual(second.items[0]["dependencies"], [])

    def test_cmdline_comparison(self):
        diff = ux.compare_kernel_cmdlines(
            "BOOT_IMAGE=/vmlinuz root=/dev/sda1 ro quiet",
            "BOOT_IMAGE=/vmlinuz root=/dev/sdb1 rw quiet",
        )
        statuses = {item["key"]: item["status"] for item in diff.items}
        self.assertEqual(statuses["root"], "changed")
        self.assertEqual(statuses["quiet"], "match")
        self.assertEqual(statuses["ro"], "removed")
        self.assertEqual(statuses["rw"], "added")

    def test_sysctl_baseline(self):
        config = "net.ipv4.ip_forward = 0\nnet.ipv4.conf.all.rp_filter=2\n"
        report = ux.check_sysctl_baseline(config, {
            "net.ipv4.ip_forward": 1,
            "net.ipv4.conf.all.rp_filter": "2",
            "vm.swappiness": "10",
        })
        statuses = {item["key"]: item["status"] for item in report.items}
        self.assertEqual(statuses["net.ipv4.ip_forward"], "deviation")
        self.assertEqual(statuses["net.ipv4.conf.all.rp_filter"], "match")
        self.assertEqual(statuses["vm.swappiness"], "missing")
        self.assertEqual(report.summary["deviation"], 1)

    def test_dmesg(self):
        report = ux.parse_dmesg(
            "[    1.234567] EXT4-fs (sda1): mounted filesystem\n"
            "<3>[    2.000000] Kernel panic - not syncing\n"
            "2023-11-14T22:13:20+00:00 kernel: [usb] new device\n"
        )
        self.assertEqual(report.items[0]["uptime"], 1.234567)
        self.assertEqual(report.items[0]["tag"], None)
        self.assertEqual(report.items[1]["level"], "error")
        self.assertEqual(report.items[2]["tag"], "usb")
        self.assertEqual(report.summary["events"], 3)


class CrashTests(unittest.TestCase):
    def test_debug_plan_is_a_description_only(self):
        plan = ux.build_crash_debug_plan(ELF_CORE, debugger="gdb", label="core.sshd").items[0]
        self.assertEqual(plan["format"], "elf_core")
        self.assertEqual(plan["size"], len(ELF_CORE))
        self.assertEqual(len(plan["sha256"]), 64)
        self.assertFalse(plan["executed"])
        self.assertEqual(plan["argv_template"][0], "gdb")
        self.assertIn("<working-copy>", plan["argv_template"])

    def test_debugger_identifier_is_validated(self):
        report = ux.build_crash_debug_plan(b"junk", debugger="gdb; rm -rf /")
        self.assertIsNone(report.items[0]["debugger"])
        self.assertEqual(report.items[0]["argv_template"], [])
        self.assertTrue(any("debugger identifier rejected" in note for note in report.notes))

    def test_classify_and_inventory_without_execution(self):
        self.assertEqual(ux.classify_core_dump(ELF_CORE), "elf_core")
        self.assertEqual(ux.classify_core_dump(None, "core.4242"), "name_candidate")
        self.assertEqual(ux.classify_core_dump(b"\x1f\x8b\x08"), "compressed_gzip")
        report = ux.inspect_core_dumps([ELF_CORE, {"name": "core.4242", "size": 12}, "bad"])
        self.assertEqual(report.summary["dumps"], 2)
        self.assertEqual(report.summary["executed"], 0)
        self.assertEqual(report.items[0]["classification"], "elf_core")
        self.assertEqual(report.items[1]["sha256"], None)

    def test_coredumpctl_json_and_info_text(self):
        data = '[{"exe":"/usr/bin/sshd","signal":"SIGSEGV",' \
               '"timestamp":"2023-11-14T22:13:20Z","core_file":"/var/lib/coredump/core"}]'
        report = ux.parse_coredumpctl_info(data, [{"name": "sshd", "version": "9.0"}])
        self.assertEqual(report.items[0]["exe"], "sshd")
        self.assertEqual(report.items[0]["timestamp"], "2023-11-14T22:13:20Z")
        self.assertEqual(report.items[0]["package"]["version"], "9.0")
        info = "PID: 4242\nSignal: 11 (SIGSEGV)\nExe: /usr/bin/prog\nCore file: /var/lib/coredump/core.prog\n"
        text_report = ux.parse_coredumpctl_info(info)
        self.assertEqual(text_report.items[0]["signal"], "11 (SIGSEGV)")
        self.assertTrue(text_report.items[0]["has_core_file"])


class ServiceLogTests(unittest.TestCase):
    def test_ssh_openvpn_wireguard_and_redaction(self):
        data = (
            'Nov 14 sshd[10]: Accepted publickey for alice from 192.0.2.1 port 22 ssh2\n'
            'Nov 14 sshd[10]: Failed password for bob from 192.0.2.2 port 22 ssh2\n'
            'Nov 14 openvpn[20]: Initialization Sequence Completed\n'
            'Nov 14 wireguard: wg0: Receiving handshake initiation from peer 3\n'
            'Nov 14 unrelated: nothing to classify\n'
        )
        report = ux.parse_service_logs(data)
        self.assertEqual(report.summary["events"], 4)
        self.assertEqual(report.items[0]["detail"], "publickey")
        self.assertEqual(report.items[1]["event"], "auth_failure")
        self.assertEqual(report.items[2]["event"], "tunnel_ready")
        self.assertEqual(report.items[3]["service"], "wireguard")
        samples = " ".join(item["sample"] for item in report.items)
        self.assertNotIn("alice", samples)
        self.assertNotIn("bob", samples)


class ResolverTests(unittest.TestCase):
    def test_resolv_conf_and_systemd_resolved(self):
        resolv = ux.parse_dns_resolver_config(
            "# generated\nnameserver 1.1.1.1\nnameserver 9.9.9.9\nsearch example.internal\noptions timeout:2\n"
        )
        self.assertEqual(resolv.items[0]["nameservers"], ["1.1.1.1", "9.9.9.9"])
        self.assertEqual(resolv.items[0]["search_domains"], ["example.internal"])
        resolved = ux.parse_dns_resolver_config(
            "[Resolve]\nDNS=8.8.8.8\nFallbackDNS=1.0.0.1\nDomains=example.internal\nDNSStubListener=no\n",
            source="systemd-resolved",
        )
        self.assertEqual(resolved.items[0]["features"]["Resolve.DNSStubListener"], "no")
        diff = ux.compare_resolver_snapshots(resolv, resolv)
        self.assertEqual(diff.summary["added"], 0)


class PolicyTests(unittest.TestCase):
    def test_pam_baseline(self):
        data = "auth required pam_unix.so\n@include common-account\nsession [success=1 default=ignore] pam_succeed_if.so\n"
        report = ux.check_pam_baseline(data, {
            "auth:pam_unix.so": "required",
            "account:pam_unix.so": "requisite",
        })
        statuses = {item["key"]: item["status"] for item in report.items}
        self.assertEqual(statuses["auth:pam_unix.so"], "match")
        self.assertEqual(statuses["account:pam_unix.so"], "missing")
        self.assertEqual(statuses["session:pam_succeed_if.so"], "unspecified")
        self.assertEqual(ux.parse_pam_config(data).summary["includes"], 1)

    def test_sudoers_include_graph_and_cycle(self):
        files = {
            "/etc/sudoers": "#include /etc/sudoers.d/00-admin\nCmnd_Alias RESTART = /usr/bin/systemctl\nDefaults env_reset\n",
            "/etc/sudoers.d/00-admin": "#include /etc/sudoers\n#includedir /etc/sudoers.d\nALL ALL=(ALL) ALL\n",
        }
        report = ux.map_sudoers(files)
        self.assertEqual(report.summary["files"], 2)
        self.assertEqual(report.summary["unresolved"], 1)
        self.assertEqual(len(report.summary["cycles"]), 1)
        self.assertEqual(report.items[0]["aliases"][0]["name"], "RESTART")
        self.assertEqual(report.items[0]["rules_count"], 0)
        self.assertEqual(report.items[0]["defaults"], ["env_reset"])
        self.assertNotIn("ALL ALL", str(report.to_dict()))


class MetadataTests(unittest.TestCase):
    def test_setid_detection(self):
        report = ux.find_setid_files([
            "-rwsr-xr-x 1 root root /usr/bin/suid",
            "-rwxr-sr-x 1 root tty /usr/bin/sgid",
            {"path": "/usr/bin/both", "mode": 0o6755},
            {"path": "/usr/bin/plain", "mode": "-rwxr-xr-x"},
        ])
        self.assertEqual([item["kind"] for item in report.items], ["setuid", "setgid", "both"])
        self.assertEqual(report.summary["setid_files"], 3)

    def test_acl_parse_and_snapshot_diff(self):
        acl_text = (
            "# file: srv/data\n# owner: root\n# group: staff\n"
            "user::rwx\nuser:daemon:r-x\ngroup::r--\nmask::r-x\nother::---\n"
            "default:user::rwx\n"
        )
        parsed = ux.parse_posix_acl(acl_text)
        self.assertEqual(parsed.items[0]["path"], "srv/data")
        self.assertTrue(parsed.items[0]["entries"][-1]["default"])
        before = {"srv/data": {"mode": "0755", "owner": "root", "group": "staff", "acl": parsed.items[0]["entries"]}}
        after = {"srv/data": {"mode": "0775", "owner": "root", "group": "staff", "acl": parsed.items[0]["entries"]}}
        diff = ux.compare_directory_snapshots(before, after)
        self.assertEqual(diff.items[0]["status"], "changed")
        self.assertEqual(diff.items[0]["changes"]["mode"]["after"], "0775")

    def test_extended_attributes(self):
        report = ux.parse_extended_attributes(
            "----i-------------- ./etc/sudoers\n"
            "# file: srv/data\nsystem.immutable=\"true\"\nuser.tag=\"x\"\n"
        )
        by_path = {item["path"]: item for item in report.items}
        self.assertTrue(by_path["./etc/sudoers"]["immutable"])
        self.assertTrue(by_path["srv/data"]["immutable"])
        self.assertEqual(report.summary["immutable"], 2)


class MandatoryAccessTests(unittest.TestCase):
    def test_selinux_avc_grouping(self):
        data = (
            'Nov 14 22:13:20 host kernel: audit: avc: denied { read } for pid=1 comm="cat" '
            'name="shadow" scontext=system_u:system_r:init_t:s0 '
            'tcontext=system_u:object_r:shadow_t:s0 tclass=file permissive=0\n'
            'Nov 14 22:13:21 host kernel: audit: avc: denied { write } for pid=1 comm="cat" '
            'name="shadow" scontext=system_u:system_r:init_t:s0 '
            'tcontext=system_u:object_r:shadow_t:s0 tclass=file permissive=0\n'
        )
        report = ux.parse_selinux_avc(data)
        self.assertEqual(report.summary["denials"], 2)
        grouped = ux.group_avc_denials(report.items)
        self.assertEqual(grouped.items[0]["domain"], "system_u:system_r:init_t:s0")
        self.assertEqual(grouped.items[0]["count"], 2)
        self.assertEqual(grouped.items[0]["permissions"], ["read", "write"])

    def test_apparmor_profiles_and_redaction(self):
        logs = 'Nov 14 host kernel: audit: apparmor="DENIED" operation="open" profile="/usr/sbin/sshd" name="/home/pablo/.ssh/id_rsa" denied_mask="r"\n'
        profiles = 'profile /usr/sbin/sshd flags=(attach_disconnected) {\n  /etc/ssh/sshd_config r,\n}\n'
        report = ux.parse_apparmor_logs(logs, profiles)
        item = report.items[0]
        self.assertEqual(item["event"], "DENIED")
        self.assertTrue(item["declared"])
        self.assertEqual(item["resource"], "<redacted>/id_rsa")
        self.assertNotIn("pablo", str(report.to_dict()))


class ChecklistTests(unittest.TestCase):
    def test_checklist_by_family(self):
        report = ux.build_artifact_checklist(
            {"debian": ["/var/log/auth.log", "/var/log/apt/history.log"]}, family="debian"
        )
        statuses = {item["id"]: item["status"] for item in report.items}
        self.assertEqual(statuses["auth-log"], "present")
        self.assertEqual(statuses["apt-history"], "present")
        self.assertEqual(statuses["dpkg-log"], "missing")
        self.assertEqual(report.summary["present"], 2)

    def test_all_families_are_covered(self):
        report = ux.build_artifact_checklist()
        self.assertEqual(set(report.summary["families"]), set(ux.FAMILY_ARTIFACTS))
        self.assertEqual(report.summary["missing"], report.summary["artifacts"])
        with self.assertRaises(KeyError):
            ux.checklist_for_family("plan9")


class SafetyTests(unittest.TestCase):
    def test_all_exports_importable_and_reports_serializable(self):
        for name in ux.__all__:
            self.assertTrue(hasattr(ux, name), name)
        report = ux.parse_ip_routes("default via 192.0.2.1 dev eth0\n")
        self.assertEqual(ux.ArtifactReport().to_dict()["items"], [])
        self.assertEqual(report.to_dict()["summary"]["routes"], 1)

    def test_only_stdlib_imports_and_no_execution_apis(self):
        source = Path(ux.__file__).read_text(encoding="utf-8")
        tree = ast.parse(source)
        modules = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                modules.add(node.module.split(".")[0])
        self.assertTrue(modules <= {"__future__", "hashlib", "json", "re", "dataclasses", "datetime", "typing"})
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = node.func.id if isinstance(node.func, ast.Name) else (
                    node.func.attr if isinstance(node.func, ast.Attribute) else "")
                self.assertNotIn(name, {"open", "exec", "eval", "system", "popen", "Popen", "run"})

    def test_text_inputs_refuse_paths(self):
        for function in (ux.parse_udev_inventory, ux.parse_ip_routes, ux.parse_dmesg,
                         ux.parse_sysctl_config, ux.parse_selinux_avc):
            with self.assertRaises(TypeError, msg=function.__name__):
                function(Path("/var/log/messages"))


if __name__ == "__main__":
    unittest.main()
