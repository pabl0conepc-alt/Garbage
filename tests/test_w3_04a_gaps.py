"""W10 gap audit regressions for G-0151 -- G-0175 (W3-04A block).

The original W3-04A suite exercised the parsers but did not assert four
verification dimensions required by the W10 audit: per-ID documentation, the
offline/stdlib boundary, no duplicate implementation of the three IDs already
present in ``linux_artifacts``, and explicit non-goals. It also codified the
pre-fix behaviour of the source limit (``ValueError``) instead of the documented
truncation-with-note contract.

All fixtures are synthetic and built in memory; the module under test never
reads a file, opens a socket or starts a process.

Regression targets:
* G-0154 -- profile and operator patterns are honoured (W5-02 #6).
* G-0158 -- the account is redacted in ``account`` and ``message`` (W5-11 #3).
* G-0162 -- an empty dpkg entry is noted, not an ``IndexError`` (W5-02 #7).
* G-0160/0161/0169/0170/0173/0175 -- excess sources are truncated with a note
  instead of raising (W5-02 #14).
* G-0171/G-0172 -- every public function returns a ``notes`` list stating its
  non-goal.
"""

import ast
import json
import pathlib
import unittest

from garbage_intel import linux_artifacts as la
from garbage_intel import unix_artifacts as ua

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "garbage_intel" / "unix_artifacts.py").read_text(encoding="utf-8")
W3_DOC = (ROOT / "docs" / "W3_04A.md").read_text(encoding="utf-8")
AUDIT_DOC = (ROOT / "docs" / "W10_GAP_04A.md").read_text(encoding="utf-8")

IDS = [f"G-{number:04d}" for number in range(151, 176)]
SKIPPED_IDS = IDS[:3]
IMPLEMENTED_IDS = IDS[3:]

# One minimal in-memory call per public function of unix_artifacts.__all__.
CALLS = {
    "parse_auth_log": ("",),
    "parse_audit_log": ("",),
    "group_audit_by_serial": ([],),
    "parse_sudo_log": ("",),
    "parse_ssh_auth_log": ("",),
    "group_ssh_by_method": ([],),
    "analyze_sshd_config": ("",),
    "parse_authorized_keys": ("",),
    "summarize_authorized_keys": ({},),
    "parse_known_hosts": ("",),
    "compare_known_hosts": ({"a": "h ssh-rsa AAAAB3NzaC1yc2E\n",
                             "b": "h ssh-rsa AAAAB3NzaC1yc2E\n"},),
    "parse_dpkg_log": ("",),
    "parse_apt_history": ("",),
    "parse_unattended_upgrades": ("",),
    "parse_apt_log": ("",),
    "parse_dnf_log": ("",),
    "parse_rpm_log": ("",),
    "parse_pacman_log": ("",),
    "parse_pacman_desc": ("",),
    "parse_zypper_log": ("",),
    "parse_apk_history": ("",),
    "parse_pkg_add_log": ("",),
    "parse_openbsd_pkg_meta": ("",),
    "parse_freebsd_pkg_log": ("",),
    "parse_pkg_info": ("",),
    "inventory_openrc": ({},),
    "inventory_systemd_units": ({},),
    "systemd_dependency_graph": ({},),
    "describe_calendar": ("",),
    "parse_systemd_timers": ({},),
    "parse_crontab": ("",),
    "parse_anacron": ("",),
    "inventory_cron_sources": ({},),
    "parse_at_queue": ("",),
    "parse_at_log": ("",),
    "parse_logrotate_config": ("",),
    "associate_logrotate_rules": ({}, []),
}


class DocumentationCoverageTests(unittest.TestCase):
    def test_all_ids_are_documented_in_both_documents(self):
        for identifier in IDS:
            with self.subTest(identifier=identifier):
                self.assertIn(identifier, W3_DOC)
                self.assertIn(identifier, AUDIT_DOC)

    def test_skipped_ids_are_marked_as_skipped(self):
        for identifier in SKIPPED_IDS:
            with self.subTest(identifier=identifier):
                self.assertIn(f"| {identifier} |", W3_DOC)
                self.assertIn(f"| {identifier} |", AUDIT_DOC)
                row = next(line for line in W3_DOC.splitlines()
                           if line.startswith(f"| {identifier} |"))
                self.assertIn("**pulado**", row)

    def test_every_implemented_id_states_a_non_goal_in_the_matrix(self):
        rows = {}
        for line in AUDIT_DOC.splitlines():
            if line.startswith("| G-") and "|" in line[5:]:
                identifier = line.split("|")[1].strip()
                rows[identifier] = [cell.strip() for cell in line.strip("|").split("|")]
        self.assertEqual(set(rows), set(IDS))
        for identifier in IDS:
            with self.subTest(identifier=identifier):
                cells = rows[identifier]
                self.assertGreaterEqual(len(cells), 6)
                self.assertTrue(cells[5], f"missing non-goal for {identifier}")


class NoDuplicateModuleTests(unittest.TestCase):
    """G-0151..G-0153 stay in linux_artifacts; unix_artifacts does not copy them."""

    def test_skipped_ids_are_absent_from_unix_artifacts(self):
        for name in ("parse_journal_export", "group_by_boot", "summarize_boot",
                     "read_utmp_records", "parse_wtmp", "parse_btmp",
                     "parse_lastlog", "reconstruct_boots", "utmp_type_name"):
            with self.subTest(name=name):
                self.assertTrue(callable(getattr(la, name)))
                self.assertNotIn(name, ua.__all__)
                self.assertFalse(hasattr(ua, name))

    def test_skipped_parsers_keep_their_notes_and_offline_guards(self):
        self.assertEqual(la.parse_journal_export("").notes, [])
        self.assertEqual(la.read_utmp_records(b"").notes, [])
        self.assertEqual(la.parse_wtmp(b"").notes, [])
        self.assertEqual(la.parse_lastlog(b"").notes, [])
        with self.assertRaises(TypeError):
            la.parse_journal_export(pathlib.Path("/proc/kmsg"))
        with self.assertRaises(TypeError):
            la.parse_wtmp(pathlib.Path("/var/log/wtmp"))
        self.assertEqual(la.reconstruct_boots(), [])


class OfflineBoundaryTests(unittest.TestCase):
    def test_imports_are_standard_library_only(self):
        allowed = {
            "__future__", "base64", "binascii", "fnmatch", "hashlib", "re",
            "shlex", "struct", "collections", "collections.abc", "datetime",
            "typing",
        }
        tree = ast.parse(SOURCE)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module or "")
        self.assertTrue(imported)
        self.assertLessEqual(imported, allowed)

    def test_no_files_network_or_processes(self):
        forbidden_calls = {"open", "urlopen", "system", "popen", "Popen", "run",
                           "check_output", "exec", "eval"}
        forbidden_names = {"socket", "subprocess", "urllib", "requests",
                           "shutil", "pathlib"}
        tree = ast.parse(SOURCE)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                function = node.func
                name = function.id if isinstance(function, ast.Name) else getattr(function, "attr", "")
                self.assertNotIn(name, forbidden_calls, f"forbidden call at line {node.lineno}")
            if isinstance(node, ast.Name):
                self.assertNotIn(node.id, forbidden_names, f"forbidden name at line {node.lineno}")


class NotesContractTests(unittest.TestCase):
    def test_every_public_function_returns_a_notes_list(self):
        constants = {"AUTH_PROFILES", "DEFAULT_SSHD_BASELINE", "MAX_EVENTS",
                     "MAX_LINES", "MAX_NOTES", "MAX_SOURCES"}
        self.assertEqual(set(CALLS), set(ua.__all__) - constants)
        for name, arguments in CALLS.items():
            with self.subTest(function=name):
                result = getattr(ua, name)(*arguments)
                self.assertIsInstance(result, dict)
                self.assertIsInstance(result.get("notes"), list)
                json.dumps(result)

    def test_g0171_graph_declares_declarations_only(self):
        result = ua.systemd_dependency_graph({})
        self.assertIn("no unit was queried or started", " ".join(result["notes"]))
        self.assertEqual(result["note"], result["notes"][0])

    def test_g0172_calendar_does_not_compute_next_run(self):
        result = ua.describe_calendar("daily")
        self.assertIn("next run time is not computed", " ".join(result["notes"]))
        self.assertEqual(result["expanded"], "*-*-* 00:00:00")


class RegressedBugTests(unittest.TestCase):
    def test_g0154_profile_ignores_other_profiles_and_honours_patterns(self):
        debian_only = "Nov 14 22:13:20 host unix_chkpwd[123]: check password\n"
        self.assertEqual(ua.parse_auth_log(debian_only, profile="debian")["events"], [])
        custom = "Nov 14 22:13:20 host nginx[42]: GET /index.html\n"
        result = ua.parse_auth_log(custom, patterns={"web": [r"GET\s+(?P<path>\S+)"]})
        self.assertEqual(len(result["events"]), 1, result["notes"])
        self.assertEqual(result["events"][0]["category"], "web")
        self.assertEqual(result["events"][0]["fields"]["path"], "/index.html")

    def test_g0158_ssh_account_is_redacted_everywhere(self):
        text = ("Nov 14 22:13:20 h sshd[1]: Accepted password for ALICE_SSH_W5 "
                "from 192.0.2.5 port 22\n")
        event = ua.parse_ssh_auth_log(text)["events"][0]
        self.assertEqual(event["account"], "<redacted>")
        self.assertNotIn("ALICE_SSH_W5", event["message"])
        self.assertNotIn("ALICE_SSH_W5", json.dumps(event))
        self.assertEqual(event["method"], "password")
        self.assertEqual(event["address"], "192.0.2.5")

    def test_g0162_empty_dpkg_entry_is_a_note(self):
        result = ua.parse_dpkg_log("2026-01-01 00:00:00  \n")
        self.assertEqual(result["operations"], [])
        self.assertTrue(any("empty dpkg entry" in note for note in result["notes"]))

    def test_excess_sources_are_truncated_with_a_note(self):
        sources = {str(index): "" for index in range(ua.MAX_SOURCES + 3)}
        for name in ("summarize_authorized_keys", "inventory_openrc",
                     "inventory_systemd_units", "inventory_cron_sources",
                     "associate_logrotate_rules"):
            with self.subTest(function=name):
                arguments = (sources, []) if name == "associate_logrotate_rules" else (sources,)
                result = getattr(ua, name)(*arguments)
                self.assertTrue(any("truncated sources" in note for note in result["notes"]),
                                result["notes"])
        compared = ua.compare_known_hosts({**sources, "a": "h ssh-rsa AAAAB3NzaC1yc2E\n",
                                           "b": "h ssh-rsa AAAAB3NzaC1yc2E\n"})
        self.assertTrue(any("truncated sources" in note for note in compared["notes"]))

    def test_source_limit_is_still_enforced_on_malformed_pairs(self):
        with self.assertRaises(TypeError):
            ua._sources([("only-one",)])
        with self.assertRaises(TypeError):
            ua._sources(pathlib.Path("/etc/passwd"))


if __name__ == "__main__":
    unittest.main()
