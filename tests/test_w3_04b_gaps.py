"""W10 gap-audit regressions for G-0176 -- G-0200 (W3-04B block).

The original ``tests/test_w3_04b.py`` exercised every parser with synthetic,
self-consistent fixtures, but did not assert the audit dimensions (per-ID
documentation, offline boundary, no duplicate module, non-goals) and let two
confirmed bugs through: numbered rotations always preceded dated ones and
``mtime`` was ignored (G-0176), and SELinux AVC timestamps were always ``None``
(G-0198). Three public helpers and five public constants had no nominal test.

All fixtures below are built in memory. The module under test opens no path,
runs no command and executes no dump.

Regression targets:
* G-0176 -- unified newest-first rotation key (mtime > file-name date >
  generation), with the precedence declared in ``notes``.
* G-0198 -- auditd ``audit(<epoch>...)`` timestamps and year-less syslog
  prefixes preserved verbatim as ``raw_timestamp``.
* G-0190 -- ``ruser=`` account tokens redacted in service-log samples.
* G-0194 -- scoped ``Defaults@host`` / ``Defaults:user`` selectors never
  reproduced as principals or commands.
* G-0199 -- AppArmor profiles under user directories redacted on both the
  log side and the declaration side (so ``declared`` still matches).
"""

import ast
import pathlib
import unittest

from garbage_intel import unix_artifacts, unix_artifacts_ext as ux

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "garbage_intel" / "unix_artifacts_ext.py").read_text(encoding="utf-8")
W3_DOC = (ROOT / "docs" / "W3_04B.md").read_text(encoding="utf-8")
AUDIT_DOC = ROOT / "docs" / "W10_GAP_04B.md"
IDS = [f"G-{number:04d}" for number in range(176, 201)]

ELF_CORE = b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + b"\x04\x00"


class DocumentationCoverageTests(unittest.TestCase):
    def test_all_ids_documented_in_source_doc(self):
        for identifier in IDS:
            with self.subTest(identifier=identifier):
                self.assertIn(identifier, W3_DOC)

    def test_audit_document_covers_all_ids(self):
        self.assertTrue(AUDIT_DOC.is_file())
        text = AUDIT_DOC.read_text(encoding="utf-8")
        for identifier in IDS:
            with self.subTest(identifier=identifier):
                self.assertIn(identifier, text)

    def test_audit_document_has_a_non_goal_for_every_id(self):
        text = AUDIT_DOC.read_text(encoding="utf-8")
        rows = [line for line in text.splitlines() if line.startswith("| G-")]
        self.assertEqual(len(rows), len(IDS))
        for row in rows:
            with self.subTest(row=row):
                cells = [cell.strip() for cell in row.strip("|").split("|")]
                self.assertEqual(len(cells), 7)
                self.assertTrue(cells[5], "non-objective cell is empty")


class NoDuplicateModuleTests(unittest.TestCase):
    def test_public_api_is_not_duplicated_from_unix_artifacts(self):
        overlap = set(ux.__all__) & set(unix_artifacts.__all__)
        self.assertEqual(overlap, set())

    def test_function_definitions_are_unique_between_the_two_modules(self):
        def definitions(module):
            tree = ast.parse(pathlib.Path(module.__file__).read_text(encoding="utf-8"))
            return {
                node.name
                for node in tree.body
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and not node.name.startswith("_")
            }

        self.assertEqual(definitions(ux) & definitions(unix_artifacts), set())

    def test_no_second_copy_of_the_module_exists(self):
        copies = sorted(
            path.name
            for path in (ROOT / "garbage_intel").glob("unix_artifacts_ext*.py")
        )
        self.assertEqual(copies, ["unix_artifacts_ext.py"])


class OfflineBoundaryTests(unittest.TestCase):
    def test_imports_are_standard_library_only(self):
        allowed = {"__future__", "hashlib", "json", "re", "dataclasses", "datetime", "typing"}
        tree = ast.parse(SOURCE)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertTrue(imported)
        self.assertLessEqual(imported, allowed)

    def test_no_files_network_processes_or_dumps_are_used(self):
        forbidden_calls = {
            "open", "exec", "eval", "system", "popen", "Popen", "run",
            "check_output", "urlopen", "load_module", "__import__",
        }
        forbidden_names = {"socket", "subprocess", "urllib", "requests", "shutil", "pathlib"}
        tree = ast.parse(SOURCE)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                function = node.func
                name = function.id if isinstance(function, ast.Name) else getattr(function, "attr", "")
                self.assertNotIn(name, forbidden_calls, f"forbidden call at line {node.lineno}")
            if isinstance(node, ast.Name):
                self.assertNotIn(node.id, forbidden_names, f"forbidden name at line {node.lineno}")

    def test_text_inputs_refuse_paths_and_streams(self):
        parsers = (
            ux.parse_udev_inventory, ux.parse_network_declarations, ux.parse_ip_routes,
            ux.parse_ip_rules, ux.parse_nftables_ruleset, ux.parse_iptables_save,
            ux.parse_pf_config, ux.parse_kernel_modules, ux.parse_kernel_cmdline,
            ux.parse_sysctl_config, ux.parse_dmesg, ux.parse_coredumpctl_info,
            ux.parse_service_logs, ux.parse_ip_interfaces, ux.parse_dns_resolver_config,
            ux.parse_pam_config, ux.parse_sudoers_text, ux.parse_posix_acl,
            ux.parse_extended_attributes, ux.parse_selinux_avc, ux.parse_apparmor_logs,
        )
        for parser in parsers:
            with self.subTest(parser=parser.__name__):
                with self.assertRaises(TypeError):
                    parser(pathlib.Path("/var/log/messages"))


class ReportContractTests(unittest.TestCase):
    def test_every_public_function_returns_the_uniform_report(self):
        arguments = {
            "parse_log_rotations": ([],),
            "parse_udev_inventory": (b"",),
            "parse_network_declarations": ("",),
            "compare_network_configs": ("", ""),
            "parse_ip_routes": (b"",),
            "parse_ip_rules": ("",),
            "compare_ip_snapshots": ("", ""),
            "parse_nftables_ruleset": ("",),
            "parse_iptables_save": ("",),
            "parse_pf_config": ("",),
            "parse_kernel_modules": ("",),
            "parse_kernel_cmdline": ("",),
            "compare_kernel_cmdlines": ("", ""),
            "parse_sysctl_config": ("",),
            "check_sysctl_baseline": ("", {}),
            "parse_dmesg": ("",),
            "build_crash_debug_plan": (b"",),
            "inspect_core_dumps": ([],),
            "parse_coredumpctl_info": ("",),
            "parse_service_logs": ("",),
            "parse_ip_interfaces": ("",),
            "compare_interface_snapshots": ("", ""),
            "parse_dns_resolver_config": ("",),
            "compare_resolver_snapshots": ("", ""),
            "parse_pam_config": ("",),
            "check_pam_baseline": ("", {}),
            "parse_sudoers_text": ("",),
            "map_sudoers": ({},),
            "find_setid_files": ([],),
            "parse_posix_acl": ("",),
            "compare_directory_snapshots": ({}, {}),
            "parse_extended_attributes": ("",),
            "parse_selinux_avc": ("",),
            "group_avc_denials": ([],),
            "parse_apparmor_logs": ("",),
            "build_artifact_checklist": (),
            "compare_snapshot_items": ([], []),
        }
        non_reports = {"classify_core_dump", "checklist_for_family"}
        functions = set(ux.__all__) - {
            "ArtifactReport", "MAX_ITEMS", "CRASH_DUMP_MAGICS", "FAMILY_ARTIFACTS",
            "LSATTR_FLAGS", "SERVICE_LOG_PATTERNS", "NETWORK_FIELD_ALIASES",
        }
        self.assertEqual(set(arguments) | non_reports, functions)
        for name, args in arguments.items():
            with self.subTest(function=name):
                report = getattr(ux, name)(*args)
                self.assertIsInstance(report, ux.ArtifactReport)
                self.assertIsInstance(report.items, list)
                self.assertIsInstance(report.summary, dict)
                self.assertIsInstance(report.notes, list)
                self.assertEqual(set(report.to_dict()), {"items", "summary", "notes"})


class GapRegressionTests(unittest.TestCase):
    def test_g0176_newest_first_across_dates_generations_and_mtime(self):
        report = ux.parse_log_rotations([
            "app.log", "app.log.1", "app.log-20260101", "app.log-20251231",
        ])
        names = [entry["name"] for entry in report.items[0]["files"]]
        self.assertEqual(names, ["app.log", "app.log-20260101", "app.log-20251231", "app.log.1"])
        self.assertTrue(any("rotation order: mtime, then file-name date" in note for note in report.notes))

        with_mtime = ux.parse_log_rotations([
            {"name": "app.log.1", "mtime": 1_767_225_600},  # 2026-01-02
            {"name": "app.log-20260101", "mtime": 1_766_908_800},  # 2025-12-30
            "app.log",
        ])
        dated = [entry["name"] for entry in with_mtime.items[0]["files"]]
        self.assertEqual(dated[0], "app.log")
        self.assertEqual(dated[1], "app.log.1")  # mtime overrides the name date
        self.assertEqual(dated[2], "app.log-20260101")

    def test_g0198_auditd_epoch_and_yearless_syslog_timestamps(self):
        audit = ux.parse_selinux_avc(
            'type=AVC msg=audit(1700000000.123:45): avc: denied { read } for name="shadow" '
            'scontext=system_u:system_r:init_t:s0 tclass=file permissive=0\n'
        )
        self.assertEqual(audit.items[0]["timestamp"], "2023-11-14T22:13:20Z")
        self.assertIsNone(audit.items[0]["raw_timestamp"])

        syslog = ux.parse_selinux_avc(
            'Nov 14 22:13:20 host kernel: audit: avc: denied { read } for name="shadow" '
            'scontext=system_u:system_r:init_t:s0 tclass=file permissive=0\n'
        )
        self.assertIsNone(syslog.items[0]["timestamp"])
        self.assertEqual(syslog.items[0]["raw_timestamp"], "Nov 14 22:13:20")
        self.assertTrue(any("no year; kept verbatim" in note for note in syslog.notes))

    def test_g0190_ruser_token_is_redacted(self):
        report = ux.parse_service_logs(
            "Nov 14 sshd[1]: pam_unix(sshd:auth): authentication failure; ruser=carol user=dave\n"
        )
        sample = report.items[0]["sample"]
        self.assertNotIn("carol", sample)
        self.assertNotIn("dave", sample)
        self.assertIn("redacted", sample)

    def test_g0194_defaults_selectors_are_not_reproduced(self):
        report = ux.parse_sudoers_text(
            "Defaults:alice env_reset\nDefaults@bob secure_path=\"/usr/bin\"\n"
            "Defaults!RESTART env_reset\nDefaults>ops env_reset\n"
        )
        defaults = " ".join(report.items[0]["defaults"])
        for principal in ("alice", "bob", "RESTART", "ops"):
            self.assertNotIn(principal, defaults)
        self.assertIn("env_reset", defaults)
        self.assertIn("secure_path", defaults)
        self.assertEqual(len(report.notes), 4)
        self.assertTrue(all("selector redacted" in note for note in report.notes))

    def test_g0199_user_profile_is_redacted_and_declared_match_survives(self):
        logs = (
            'Nov 14 host kernel: apparmor="DENIED" operation="open" '
            'profile="/home/pablo/bin/tool" name="/home/pablo/.ssh/id_rsa" denied_mask="r"\n'
        )
        profiles = 'profile /home/pablo/bin/tool flags=(attach_disconnected) {\n  /etc/ssh/sshd_config r,\n}\n'
        report = ux.parse_apparmor_logs(logs, profiles)
        item = report.items[0]
        self.assertEqual(item["profile"], "<redacted>/tool")
        self.assertTrue(item["declared"])
        self.assertEqual(item["resource"], "<redacted>/id_rsa")
        self.assertNotIn("pablo", str(report.to_dict()))

    def test_orphan_public_helpers_have_direct_contracts(self):
        cmdline = ux.parse_kernel_cmdline('BOOT_IMAGE=/vmlinuz root=/dev/sda1 quiet')
        self.assertEqual(cmdline.summary["parameters"], 3)
        self.assertEqual([item["key"] for item in cmdline.items],
                         ["BOOT_IMAGE", "root", "quiet"])
        self.assertTrue(cmdline.items[-1]["flag"])

        sudoers = ux.parse_sudoers_text("#include /etc/sudoers.d/x\nCmnd_Alias RESTART = /usr/bin/systemctl\nALL ALL=(ALL) ALL\n")
        self.assertEqual(sudoers.summary["includes"], 1)
        self.assertEqual(sudoers.items[0]["aliases"][0]["name"], "RESTART")
        self.assertEqual(sudoers.items[0]["rules_count"], 1)
        self.assertNotIn("ALL ALL", str(sudoers.to_dict()))

        diff = ux.compare_snapshot_items(
            [{"id": "a", "value": 1}], [{"id": "a", "value": 2}, {"id": "b"}], keys=("id",)
        )
        self.assertEqual(
            {item["status"] for item in diff.items}, {"changed", "added"}
        )
        self.assertEqual(diff.summary["changed"], 1)
        changed = [item for item in diff.items if item["status"] == "changed"][0]
        self.assertEqual(changed["changes"]["value"]["after"], 2)

    def test_public_constants_have_direct_contracts(self):
        self.assertEqual(ux.MAX_ITEMS, 20_000)
        self.assertEqual(ux.CRASH_DUMP_MAGICS["elf"], b"\x7fELF")
        self.assertEqual(ux.classify_core_dump(ELF_CORE), "elf_core")
        self.assertEqual(ux.LSATTR_FLAGS["i"], "immutable")
        self.assertEqual(ux.LSATTR_FLAGS["a"], "append_only")
        self.assertTrue(ux.parse_extended_attributes("----i-------------- ./f\n").items[0]["immutable"])
        self.assertEqual(set(ux.SERVICE_LOG_PATTERNS), {"openssh", "openvpn", "wireguard"})
        self.assertEqual(ux.parse_service_logs("sshd[1]: error: bad").summary["events"], 1)
        self.assertEqual(ux.NETWORK_FIELD_ALIASES["method"], "dhcp")
        statuses = {
            item["field"]: item["status"]
            for item in ux.compare_network_configs("[ipv4]\nmethod=auto\n", "[DHCP]\nDHCP=yes\n").items
        }
        self.assertEqual(statuses["dhcp"], "conflict")

    def test_safety_non_goals_are_observable_per_id(self):
        plan = ux.build_crash_debug_plan(ELF_CORE, debugger="gdb").items[0]
        self.assertFalse(plan["executed"])
        self.assertTrue(plan["requires_operator_review"])
        self.assertIn("<working-copy>", plan["argv_template"])
        self.assertEqual(ux.inspect_core_dumps([ELF_CORE]).summary["executed"], 0)
        self.assertTrue(all(not item["loaded"] for item in ux.inspect_core_dumps([ELF_CORE]).items))
        self.assertIsNone(ux.parse_coredumpctl_info(
            '[{"exe":"/home/pablo/bin/sshd","signal":"SIGSEGV","username":"pablo"}]'
        ).items[0]["package"])
        self.assertNotIn("pablo", str(ux.parse_coredumpctl_info(
            '[{"exe":"/home/pablo/bin/sshd","signal":"SIGSEGV","username":"pablo"}]'
        ).to_dict()))
        checklist = ux.build_artifact_checklist({"debian": ["/var/log/auth.log"]}, family="debian")
        self.assertTrue(all(item["family"] == "debian" for item in checklist.items))
        self.assertTrue(any("labels only" in note for note in checklist.notes))


if __name__ == "__main__":
    unittest.main()
