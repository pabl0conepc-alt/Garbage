"""Offline osquery/Fleet host inventory (backlog stage 006, Inventário endpoint)."""

from __future__ import annotations

import ast
import json
import tempfile
import unittest
from pathlib import Path

from garbage_intel import endpoint_offline as ep

ROOT = Path(__file__).resolve().parents[1]

FLEET = {
    "hosts": [
        {
            "id": 1, "hostname": "web-01", "uuid": "AAAA-0001", "hardware_serial": "SN-1",
            "platform": "ubuntu", "os_version": "Ubuntu 22.04.1 LTS", "osquery_version": "5.10.2",
            "cpu_brand": "Example CPU", "memory": 8589934592, "primary_ip": "192.0.2.10",
            "primary_mac": "02:00:00:00:00:01",
            "software": [
                {"name": "openssl", "version": "3.0.2", "source": "deb_packages"},
                {"name": "nginx", "version": "1.18.0", "source": "deb_packages"},
            ],
            "users": [{"username": "alice", "uid": 1000}],
            "device_mapping": [{"email": "alice@example.com"}],
        },
        {
            "id": 2, "hostname": "mac-02", "uuid": "AAAA-0002", "platform": "darwin",
            "os_version": "macOS 14.2", "osquery_version": "5.10.2", "primary_ip": "192.0.2.11",
            "software": [{"name": "openssl", "version": "3.0.2", "source": "homebrew_packages"}],
        },
    ]
}

SNAPSHOT = {
    "host": {"hostname": "db-01"},
    "tables": {
        "system_info": [{"hostname": "db-01", "uuid": "BBBB-0001", "hardware_serial": "SN-9",
                         "cpu_brand": "Example CPU", "physical_memory": "17179869184", "cpu_type": "x86_64"}],
        "os_version": [{"name": "Debian GNU/Linux", "version": "12 (bookworm)", "platform": "debian",
                        "arch": "x86_64"}],
        "osquery_info": [{"version": "5.11.0"}],
        "deb_packages": [{"name": "postgresql-15", "version": "15.5-0+deb12u1"},
                         {"name": "openssl", "version": "3.0.11-1"}],
        "listening_ports": [{"port": 5432, "protocol": 6, "address": "0.0.0.0", "pid": 77},
                            {"port": 6379, "protocol": 6, "address": "127.0.0.1"}],
        "users": [{"username": "bob", "uid": "1001", "directory": "/home/bob"}],
        "shell_history": [{"command": "psql -U bob"}],
    },
}


def log_lines(*lines: dict) -> str:
    return "\n".join(json.dumps(line) for line in lines)


LOG = log_lines(
    {"name": "pack_inv_system_info", "hostIdentifier": "edge-7", "unixTime": 1764547200,
     "action": "snapshot", "snapshot": [{"hostname": "edge-7", "uuid": "CCCC-0007"}]},
    {"name": "pack_inv_deb_packages", "hostIdentifier": "edge-7", "unixTime": 1764547260,
     "action": "snapshot", "snapshot": [{"name": "curl", "version": "7.88.1"}]},
    {"name": "pack_inv_deb_packages", "hostIdentifier": "edge-7", "unixTime": 1764547320,
     "action": "added", "columns": {"name": "wget", "version": "1.21"}},
    {"name": "pack_inv_deb_packages", "hostIdentifier": "edge-7", "unixTime": 1764547380,
     "action": "removed", "columns": {"name": "curl", "version": "7.88.1"}},
    {"name": "pack_inv_logged_in_users", "hostIdentifier": "edge-7", "unixTime": 1764547390,
     "action": "snapshot", "snapshot": [{"user": "carol", "host": "198.51.100.4"}]},
)


class ReaderTests(unittest.TestCase):
    def test_fleet_hosts_export(self):
        parsed = ep.parse_endpoint_export(json.dumps(FLEET))
        self.assertEqual(parsed["format"], "fleet")
        self.assertEqual(parsed["totals"]["hosts"], 2)
        web = next(h for h in parsed["hosts"] if h["hostname"] == "web-01")
        self.assertEqual(web["identity"], {"kind": "uuid", "value": "AAAA-0001"})
        self.assertEqual((web["os_name"], web["os_version"], web["os_family"]), ("Ubuntu", "22.04.1 LTS", "linux"))
        self.assertEqual(web["memory_bytes"], 8589934592)
        self.assertEqual(web["provenance"]["hostname"], "hosts[0].hostname")
        self.assertEqual([s["name"] for s in web["software"]], ["nginx", "openssl"])

    def test_out_of_range_unix_time_is_dropped_not_fatal(self):
        # A unixTime past year 9999 (or negative) used to raise OverflowError
        # out of the reader and turn the HTTP route into a 500.
        lines = [json.loads(line) for line in LOG.splitlines()]
        lines[0]["unixTime"] = 10 ** 18
        lines[1]["unixTime"] = -5
        lines[2]["unixTime"] = "9" * 400
        host = ep.parse_endpoint_export(log_lines(*lines))["hosts"][0]
        self.assertEqual(host["observed"], {"first": "2025-12-01T00:03:00Z", "last": "2025-12-01T00:03:10Z"})

    def test_single_fleet_host(self):
        parsed = ep.parse_endpoint_export({"host": FLEET["hosts"][1]})
        self.assertEqual(parsed["hosts"][0]["os_family"], "macos")

    def test_osquery_snapshot(self):
        parsed = ep.parse_endpoint_export(json.dumps(SNAPSHOT).encode())
        self.assertEqual(parsed["format"], "osquery-snapshot")
        host = parsed["hosts"][0]
        self.assertEqual(host["identity"]["kind"], "uuid")
        self.assertEqual((host["os_name"], host["osquery_version"]), ("Debian GNU/Linux", "5.11.0"))
        self.assertEqual(host["provenance"]["os_version"], "$.tables.os_version[0].version")
        self.assertEqual([(p["protocol"], p["port"]) for p in host["listening_ports"]],
                         [("tcp", "5432"), ("tcp", "6379")])
        self.assertNotIn("users", host["tables"])
        self.assertEqual(parsed["totals"]["people_tables_omitted"], 2)

    def test_osquery_results_log_applies_differentials(self):
        parsed = ep.parse_endpoint_export(LOG)
        self.assertEqual(parsed["format"], "osquery-log")
        host = parsed["hosts"][0]
        self.assertEqual(host["identity"]["kind"], "uuid")
        self.assertEqual([s["name"] for s in host["software"]], ["wget"])
        self.assertEqual(host["observed"], {"first": "2025-12-01T00:00:00Z", "last": "2025-12-01T00:03:10Z"})
        self.assertTrue(any(i["code"] == "PEOPLE_TABLE_OMITTED" for i in parsed["issues"]))

    def test_log_latest_values_win_and_ports_can_close(self):
        log = log_lines(
            {"name": "os_version", "hostIdentifier": "h1", "unixTime": 1, "action": "snapshot",
             "snapshot": [{"name": "Ubuntu", "version": "22.04", "platform": "ubuntu"}]},
            {"name": "os_version", "hostIdentifier": "h1", "unixTime": 2, "action": "snapshot",
             "snapshot": [{"name": "Ubuntu", "version": "24.04", "platform": "ubuntu"}]},
            {"name": "listening_ports", "hostIdentifier": "h1", "unixTime": 3, "action": "added",
             "columns": {"port": "22", "protocol": "6", "address": "0.0.0.0"}},
            {"name": "listening_ports", "hostIdentifier": "h1", "unixTime": 4, "action": "added",
             "columns": {"port": "80", "protocol": "6", "address": "0.0.0.0"}},
            {"name": "listening_ports", "hostIdentifier": "h1", "unixTime": 5, "action": "removed",
             "columns": {"port": "22", "protocol": "6", "address": "0.0.0.0"}},
        )
        host = ep.parse_endpoint_export(log)["hosts"][0]
        self.assertEqual(host["os_version"], "24.04")
        self.assertEqual([p["port"] for p in host["listening_ports"]], ["80"])

    def test_fleet_os_string_split(self):
        self.assertEqual(ep.split_os_version("Microsoft Windows 11 Pro 23H2"),
                         ("Microsoft Windows", "11 Pro 23H2"))
        self.assertEqual(ep.split_os_version("Debian GNU/Linux 12"), ("Debian GNU/Linux", "12"))
        self.assertEqual(ep.split_os_version("Arch Linux"), ("Arch Linux", ""))
        self.assertEqual(ep.split_os_version(None), ("", ""))

    def test_people_never_leave_the_reader(self):
        for source in (FLEET, SNAPSHOT, LOG):
            text = json.dumps(ep.parse_endpoint_export(source if isinstance(source, str) else json.dumps(source)))
            for marker in ("alice", "bob", "carol", "example.com", "psql", "/home/"):
                self.assertNotIn(marker, text)

    def test_hostname_only_is_a_weak_identity(self):
        parsed = ep.parse_endpoint_export({"hosts": [{"hostname": "lab-3", "platform": "windows"}]})
        self.assertEqual(parsed["hosts"][0]["identity"]["kind"], "hostname")
        self.assertTrue(any(i["code"] == "WEAK_IDENTITY" for i in parsed["issues"]))
        parsed = ep.parse_endpoint_export({"hosts": [{"platform": "windows"}]})
        self.assertEqual(parsed["hosts"], [])
        self.assertTrue(any(i["code"] == "NO_IDENTITY" for i in parsed["issues"]))

    def test_same_host_twice_is_merged(self):
        twice = {"hosts": [FLEET["hosts"][1], dict(FLEET["hosts"][1], software=[
            {"name": "curl", "version": "8.4.0", "source": "homebrew_packages"}])]}
        parsed = ep.parse_endpoint_export(twice)
        self.assertEqual(len(parsed["hosts"]), 1)
        self.assertEqual(len(parsed["hosts"][0]["software"]), 2)
        self.assertTrue(any(i["code"] == "DUPLICATE_HOST_MERGED" for i in parsed["issues"]))

    def test_malformed_input(self):
        with self.assertRaisesRegex(ep.EndpointError, "JSON_INVALID"):
            ep.parse_endpoint_export("{not json\n{also not}")
        with self.assertRaisesRegex(ep.EndpointError, "UNKNOWN_FORMAT"):
            ep.parse_endpoint_export({"something": 1})
        with self.assertRaisesRegex(ep.EndpointError, "TOO_LARGE"):
            ep.coerce_source(b" " * (ep.MAX_BYTES + 1))
        # Depth is bounded by MAX_DEPTH, not by the interpreter's C stack:
        # 200 levels parse on every CPython, so only the explicit bound
        # can refuse them.
        with self.assertRaisesRegex(ep.EndpointError, "JSON_INVALID: nesting"):
            ep.coerce_source("[" * 200 + "]" * 200)
        with self.assertRaisesRegex(ep.EndpointError, "JSON_INVALID"):
            ep.coerce_source("[" * 100000 + "]" * 100000)
        with self.assertRaisesRegex(ep.EndpointError, "JSON_INVALID: nesting"):
            ep.coerce_source("\n".join(['{"hostIdentifier": "h", "x": ' + "[" * 200 + "]" * 200 + "}"]))
        with self.assertRaises(TypeError):
            ep.coerce_source(3.5)
        bad = ep.parse_endpoint_export({"hosts": ["x", {"uuid": "U", "software": "nope"}]})
        codes = {i["code"] for i in bad["issues"]}
        self.assertTrue({"ROW_NOT_OBJECT", "TABLE_NOT_LIST"} <= codes)

    def test_text_is_never_treated_as_a_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fleet.json"
            path.write_text(json.dumps(FLEET), encoding="utf-8")
            with self.assertRaises(ep.EndpointError):
                ep.parse_endpoint_export(str(path))
            self.assertEqual(ep.parse_endpoint_export(path)["totals"]["hosts"], 2)

    def test_input_not_mutated(self):
        before = json.dumps(FLEET, sort_keys=True)
        ep.inventory_endpoint(FLEET)
        self.assertEqual(json.dumps(FLEET, sort_keys=True), before)

    def test_host_limit(self):
        many = {"hosts": [{"uuid": f"U-{i}"} for i in range(ep.MAX_HOSTS + 1)]}
        with self.assertRaisesRegex(ep.EndpointError, "HOST_LIMIT"):
            ep.parse_endpoint_export(many)


class VerbTests(unittest.TestCase):
    def setUp(self):
        self.hosts = ep.inventory_endpoint(FLEET)

    def test_inventory_stable_and_key_order_independent(self):
        reordered = json.loads(json.dumps(FLEET), object_pairs_hook=lambda p: dict(reversed(p)))
        self.assertEqual(ep.inventory_endpoint(reordered), self.hosts)
        self.assertEqual(ep.inventory_endpoint(self.hosts), self.hosts)

    def test_validate(self):
        self.assertTrue(ep.validate_endpoint(FLEET)["valid"])
        bad = [dict(self.hosts[0], listening_ports=[{"port": "70000", "protocol": "tcp"}]), self.hosts[0]]
        result = ep.validate_endpoint(bad)
        self.assertFalse(result["valid"])
        self.assertEqual({i["code"] for i in result["issues"]} & {"PORT_INVALID", "DUPLICATE_ID"},
                         {"PORT_INVALID", "DUPLICATE_ID"})
        warn = ep.validate_endpoint({"hosts": [{"uuid": "U", "software": [{"name": "x"}]}]})
        self.assertTrue(warn["valid"])
        self.assertIn("SOFTWARE_WITHOUT_VERSION", {i["code"] for i in warn["issues"]})

    def test_classify(self):
        rows = {r["hostname"]: r for r in ep.classify_endpoint(SNAPSHOT)}
        self.assertEqual(rows["db-01"]["exposure"], "exposes-services")
        self.assertIn("OS_FAMILY_LINUX", rows["db-01"]["reason_codes"])
        fleet_rows = {r["hostname"]: r for r in ep.classify_endpoint(FLEET)}
        self.assertEqual(fleet_rows["mac-02"]["exposure"], "no-port-data")
        loop = json.loads(json.dumps(SNAPSHOT))
        loop["tables"]["listening_ports"] = [{"port": 6379, "protocol": 6, "address": "127.0.0.1"}]
        self.assertEqual(ep.classify_endpoint(loop)[0]["exposure"], "loopback-only")

    def test_compare_reports_field_software_and_port_changes(self):
        newer = json.loads(json.dumps(FLEET))
        newer["hosts"][0]["os_version"] = "Ubuntu 22.04.4 LTS"
        newer["hosts"][0]["software"][0]["version"] = "3.0.13"
        newer["hosts"][0]["software"].append({"name": "redis", "version": "7.2", "source": "deb_packages"})
        newer["hosts"].pop(1)
        newer["hosts"].append({"uuid": "AAAA-0003", "hostname": "new-03"})
        diff = ep.compare_endpoint(FLEET, newer)
        self.assertEqual(diff["totals"], {"added": 1, "removed": 1, "changed": 1})
        change = diff["changed"][0]
        self.assertEqual(change["fields"], {"os_version": ["22.04.1 LTS", "22.04.4 LTS"]})
        self.assertEqual([s["name"] for s in change["software"]["added"]], ["redis"])
        self.assertEqual(change["software"]["version_changed"],
                         [{"source": "fleet:deb_packages", "name": "openssl", "before": "3.0.2", "after": "3.0.13"}])
        verdicts = ep.detect_endpoint_changes(FLEET, newer)["totals"]
        self.assertEqual(verdicts, {"added": 1, "removed": 1, "field_changed": 1,
                                    "software_added": 1, "software_version_changed": 1})
        self.assertEqual(ep.compare_endpoint(FLEET, FLEET)["totals"], {"added": 0, "removed": 0, "changed": 0})

    def test_port_changes(self):
        newer = json.loads(json.dumps(SNAPSHOT))
        newer["tables"]["listening_ports"].append({"port": 22, "protocol": 6, "address": "0.0.0.0"})
        changes = ep.detect_endpoint_changes(SNAPSHOT, newer)
        self.assertEqual(changes["totals"], {"port_opened": 1})

    def test_track(self):
        self.assertEqual(ep.track_endpoint(FLEET, FLEET)["status"], "unchanged")
        newer = json.loads(json.dumps(FLEET))
        newer["hosts"][1]["osquery_version"] = "5.12.0"
        self.assertEqual(ep.track_endpoint(FLEET, newer)["status"], "changed")

    def test_correlate(self):
        result = ep.correlate_endpoint(FLEET)
        self.assertTrue(all(link["provenance"] for link in result["links"]))
        self.assertIn("openssl@3.0.2", result["shared_software"])
        self.assertEqual(len(result["shared_software"]["openssl@3.0.2"]), 2)
        self.assertEqual(result["shared_primary_ip"], {})

    def test_integrity(self):
        good = ep.verify_endpoint_integrity(FLEET)
        self.assertTrue(ep.verify_endpoint_integrity(FLEET, good["head"])["valid"])
        self.assertTrue(ep.verify_endpoint_integrity(FLEET, good["item_digests"])["valid"])
        tampered = json.loads(json.dumps(FLEET))
        tampered["hosts"][1]["os_version"] = "macOS 15.0"
        result = ep.verify_endpoint_integrity(tampered, good["item_digests"])
        self.assertFalse(result["valid"])
        position = [h["hostname"] for h in self.hosts].index("mac-02")
        self.assertEqual(result["first_mismatch"], position)
        self.assertFalse(ep.verify_endpoint_integrity(FLEET, "0" * 64)["valid"])

    def test_index(self):
        idx = ep.index_endpoint(FLEET)
        self.assertEqual(idx["schema"], "endpoint-index/v1")
        self.assertEqual(len(idx["by_package"]["openssl"]), 2)
        self.assertEqual(set(idx["by_os_family"]), {"linux", "macos"})
        json.dumps(idx)

    def test_explain(self):
        statements = ep.explain_endpoint(FLEET)["statements"]
        self.assertEqual(len(statements), 2)
        self.assertTrue(all(s["evidence_refs"] for s in statements))
        self.assertNotIn("caused", json.dumps(statements).lower())

    def test_export_formats(self):
        for fmt in ep.FORMATS:
            out = ep.export_endpoint(FLEET, fmt)
            self.assertTrue(out)
            self.assertNotIn("alice", out)
        markdown = ep.export_endpoint(FLEET, "markdown").splitlines()
        self.assertEqual(len(markdown), 4)
        self.assertEqual(ep.export_endpoint(FLEET, "html").count("<td>"), 2 * len(ep.EXPORT_COLUMNS))
        formula = {"hosts": [{"uuid": "U", "hostname": "=cmd()"}]}
        self.assertIn("'=cmd()", ep.export_endpoint(formula, "csv"))
        with self.assertRaisesRegex(ep.EndpointError, "INVALID_FORMAT"):
            ep.export_endpoint(FLEET, "xml")

    def test_report(self):
        report = ep.report_endpoint(FLEET)
        for section in ep.REPORT_SECTIONS:
            self.assertIn(section, report)
        self.assertIn("no endpoint contacted", report["method"])
        self.assertEqual(set(ep.report_endpoint(FLEET, ["classify"])) - {"method", "notes"}, {"classify"})
        with self.assertRaisesRegex(ep.EndpointError, "INVALID_SECTION"):
            ep.report_endpoint(FLEET, ["users"])

    def test_host_lists_fail_closed(self):
        with self.assertRaises(TypeError):
            ep.inventory_endpoint([3])
        with self.assertRaisesRegex(ep.EndpointError, "NO_IDENTITY"):
            ep.inventory_endpoint([{"hostname": "x"}])
        scrubbed = ep.inventory_endpoint([{"id": "h", "owner": "dave", "software": []}])
        self.assertNotIn("dave", json.dumps(scrubbed))


class ContractTests(unittest.TestCase):
    def test_no_network_subprocess_or_eval(self):
        tree = ast.parse((ROOT / "garbage_intel" / "endpoint_offline.py").read_text(encoding="utf-8"))
        imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import)
                    for alias in node.names}
        imported |= {(node.module or "").split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        self.assertFalse(imported & {"socket", "subprocess", "urllib", "http", "requests", "ssl", "ctypes"})
        calls = {node.func.id for node in ast.walk(tree)
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertFalse(calls & {"eval", "exec", "compile", "__import__"})


class HttpBoundaryTests(unittest.TestCase):
    """POST /api/endpoint/* takes the export in the body and never opens a path."""

    def setUp(self):
        import threading

        from garbage_intel import api
        from garbage_intel.store import initialize

        self.temp = tempfile.TemporaryDirectory()
        database = Path(self.temp.name) / "intel.sqlite3"
        initialize(database)
        self.server = api.create_server(database, port=0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.secret = Path(self.temp.name) / "fleet.json"
        self.secret.write_text(json.dumps(FLEET), encoding="utf-8")

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.temp.cleanup()

    def post(self, path, payload):
        import http.client

        port = self.server.server_port
        connection = http.client.HTTPConnection("127.0.0.1", port)
        connection.request("POST", path, body=json.dumps(payload).encode(),
                           headers={"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"})
        response = connection.getresponse()
        body = json.loads(response.read() or b"null")
        connection.close()
        return response.status, body

    def test_every_verb_answers(self):
        text = json.dumps(FLEET)
        for verb in ("inventory", "validate", "classify", "correlate", "explain", "index", "integrity",
                     "report", "export"):
            with self.subTest(verb=verb):
                status, body = self.post(f"/api/endpoint/{verb}", {"export": text})
                self.assertEqual(status, 200, body)
                self.assertNotIn("alice", json.dumps(body))
        for verb in ("compare", "detect-changes", "track"):
            with self.subTest(verb=verb):
                status, body = self.post(f"/api/endpoint/{verb}", {"left": text, "right": text})
                self.assertEqual(status, 200, body)

    def test_a_filesystem_path_is_never_opened(self):
        for path, payload in (
            ("/api/endpoint/inventory", {"export": str(self.secret)}),
            ("/api/endpoint/compare", {"left": str(self.secret), "right": str(self.secret)}),
        ):
            with self.subTest(path=path):
                status, body = self.post(path, payload)
                self.assertEqual(status, 400)
                self.assertNotIn("web-01", json.dumps(body))

    def test_bad_fields_are_refused(self):
        text = json.dumps(FLEET)
        for path, payload in (
            ("/api/endpoint/inventory", {"export": text, "path": "/etc"}),
            ("/api/endpoint/inventory", {"export": 5}),
            ("/api/endpoint/inventory", ["x"]),
            ("/api/endpoint/export", {"export": text, "format": "xml"}),
            ("/api/endpoint/report", {"export": text, "sections": ["users"]}),
            ("/api/endpoint/report", {"export": text, "sections": "inventory"}),
            ("/api/endpoint/integrity", {"export": text, "declared_digest": 7}),
            ("/api/endpoint/compare", {"left": text}),
            ("/api/endpoint/inventory", {"export": "{\"unknown\": 1}"}),
        ):
            with self.subTest(path=path, payload=payload):
                status, _ = self.post(path, payload)
                self.assertEqual(status, 400)


if __name__ == "__main__":
    unittest.main()
