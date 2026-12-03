"""Offline tests for the Nmap XML analysis module."""
import json
import re
import unittest

from garbage_intel import nmap_offline as nmap

XML = b"""<?xml version="1.0" encoding="utf-8"?>
<nmaprun scanner="nmap" args="nmap -sV 192.0.2.10">
<host><status state="up"/>
<address addr="192.0.2.10" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
<port protocol="tcp" portid="80"><state state="closed"/><service name="http"/></port>
</ports></host>
<host><status state="up"/>
<address addr="192.0.2.11" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports>
</host>
</nmaprun>
"""


class ReaderTests(unittest.TestCase):
    def test_parse_and_bounds(self):
        result = nmap.parse_nmap_xml(XML)
        self.assertEqual(result["totals"]["hosts"], 2)
        self.assertEqual(result["totals"]["ports"], 3)
        self.assertTrue(all(h["id"] for h in result["hosts"]))

    def test_text_bytes_path_equivalence(self):
        self.assertEqual(nmap.inventory_nmap(XML), nmap.inventory_nmap(XML.decode()))
        self.assertEqual(set(nmap.inventory_nmap(XML)[0].keys()),
                         {"id", "addresses", "ports", "provenance"})

    def test_dtd_and_oversize_refused(self):
        with self.assertRaisesRegex(nmap.NmapError, "DTD_FORBIDDEN"):
            nmap.parse_nmap_xml(b'<!DOCTYPE nmaprun [<!ENTITY x "y">]><nmaprun/>')
        with self.assertRaises(nmap.NmapError):
            nmap.coerce_source(b"a" * (nmap.MAX_XML_BYTES + 1))

    def test_invalid_xml_and_types(self):
        with self.assertRaises(nmap.NmapError):
            nmap.parse_nmap_xml(b"<nmaprun>")
        with self.assertRaises(TypeError):
            nmap.coerce_source(123)

    def test_input_not_mutated(self):
        data = bytearray(XML)
        before = bytes(data)
        nmap.parse_nmap_xml(data)
        self.assertEqual(bytes(data), before)

    def test_host_limit(self):
        hosts = "".join(f'<host><address addr="10.{i // 256}.{i % 256}.1" addrtype="ipv4"/></host>'
                        for i in range(nmap.MAX_HOSTS + 5))
        result = nmap.parse_nmap_xml(f"<nmaprun>{hosts}</nmaprun>".encode())
        self.assertEqual(len(result["hosts"]), nmap.MAX_HOSTS)
        self.assertTrue(any("HOST_LIMIT" in issue for issue in result["issues"]))


class VerbTests(unittest.TestCase):
    def test_inventory_stable_and_deduplicated(self):
        a = nmap.inventory_nmap(XML)
        b = nmap.inventory_nmap(XML)
        self.assertEqual(a, b)
        self.assertEqual(len(a), len({h["id"] for h in a}))
        twice = XML.replace(b"</nmaprun>", XML.split(b"<nmaprun", 1)[1].split(b">", 1)[1])
        merged = nmap.inventory_nmap(twice)
        self.assertEqual([h["id"] for h in merged], [h["id"] for h in a])
        self.assertEqual(merged, a)

    def test_validate(self):
        result = nmap.validate_nmap(XML)
        self.assertTrue(result["valid"])
        bad = [{"ports": [{"protocol": "tcp"}]}]
        self.assertFalse(nmap.validate_nmap(bad)["valid"])

    def test_classify(self):
        labels = {row["class"] for row in nmap.classify_nmap(XML)}
        self.assertIn("open-host", labels)

    def test_compare_and_detect(self):
        smaller = XML.replace(b'<port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>', b"")
        diff = nmap.compare_nmap(smaller, XML)
        # Same host, one more port: a change, not a removal plus an addition.
        self.assertEqual((diff["added"], diff["removed"]), ([], []))
        self.assertEqual(len(diff["changed"]), 1)
        changes = nmap.detect_nmap_changes(smaller, XML)
        self.assertEqual(changes["totals"]["changed"], 1)
        diff = nmap.compare_nmap(XML, nmap.inventory_nmap(XML)[:1])
        self.assertEqual(len(diff["removed"]), 1)

    def test_correlate_provenance(self):
        links = nmap.correlate_nmap(XML)["links"]
        self.assertTrue(links)
        self.assertTrue(all(link["provenance"] for link in links))

    def test_integrity_tamper(self):
        good = nmap.verify_nmap_integrity(XML, nmap.verify_nmap_integrity(XML)["head"])
        self.assertTrue(good["valid"])
        other = nmap.verify_nmap_integrity(XML, "0" * 64)
        self.assertFalse(other["valid"])
        self.assertEqual(other["reason_codes"], ["DIGEST_MISMATCH"])
        self.assertIsNone(other["first_mismatch"])  # one head cannot say which host
        self.assertIn("not a digital signature", " ".join(other["notes"]))
        items = good["item_digests"]
        self.assertTrue(nmap.verify_nmap_integrity(XML, items)["valid"])
        tampered = [items[0], "f" * 64]
        self.assertEqual(nmap.verify_nmap_integrity(XML, tampered)["first_mismatch"], 1)
        self.assertEqual(nmap.verify_nmap_integrity(XML, items[:1])["first_mismatch"], 1)
        with self.assertRaises(TypeError):
            nmap.verify_nmap_integrity(XML, 5)

    def test_index(self):
        idx = nmap.index_nmap(XML)
        self.assertEqual(idx["schema"], "nmap-index/v1")
        self.assertIn("22", idx["by_port"])
        shared = XML.replace(b'portid="443"', b'portid="22"')
        self.assertEqual(len(nmap.index_nmap(shared)["by_port"]["22"]), 2)

    def test_explain_no_causal(self):
        statements = nmap.explain_nmap(XML)["statements"]
        self.assertTrue(statements)
        joined = json.dumps(statements).lower()
        self.assertNotIn("caused by", joined)
        self.assertIn("no_causal_inference", joined)

    def test_export_formats(self):
        for fmt in nmap.FORMATS:
            out = nmap.export_nmap(XML, fmt)
            self.assertIsInstance(out, str)
            self.assertTrue(out)
        with self.assertRaises(nmap.NmapError):
            nmap.export_nmap(XML, "xml")

    def test_export_tables_keep_three_columns(self):
        hosts = len(nmap.inventory_nmap(XML))
        markdown = nmap.export_nmap(XML, "markdown").splitlines()
        self.assertEqual(len(markdown), hosts + 2)
        for line in markdown:
            cells = [c for c in re.split(r"(?<!\\)\|", line)[1:-1]]
            self.assertEqual(len(cells), 3, line)
        html_out = nmap.export_nmap(XML, "html")
        self.assertEqual(html_out.count("<tr>"), hosts + 1)
        self.assertEqual(html_out.count("<td>"), hosts * 3)
        self.assertNotIn('""', html_out)
        piped = [{"id": "a|b", "addresses": [], "ports": []}]
        self.assertIn("a\\|b", nmap.export_nmap(piped, "markdown"))
        self.assertIn("&lt;x&gt;", nmap.export_nmap([{"id": "<x>", "addresses": [], "ports": []}], "html"))

    def test_non_object_records_raise_type_error(self):
        for fn in (nmap.inventory_nmap, nmap.validate_nmap, nmap.classify_nmap):
            with self.assertRaises(TypeError):
                fn([3])

    def test_export_csv_formula_safety(self):
        payload = [{"id": "=HYPERLINK(1)", "addresses": [], "ports": []}]
        out = nmap.export_nmap(payload, "csv")
        self.assertIn("'=HYPERLINK", out)

    def test_report_sections(self):
        report = nmap.report_nmap(XML)
        self.assertEqual(set(report["method"]) > set(), True)
        for key in ("inventory", "validate", "classify", "correlate", "explain", "integrity"):
            self.assertIn(key, report)
        subset = nmap.report_nmap(XML, ["inventory", "validate"])
        self.assertNotIn("explain", subset)
        with self.assertRaises(nmap.NmapError):
            nmap.report_nmap(XML, ["unknown"])

    def test_track(self):
        smaller = XML.replace(b'<port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>', b"")
        self.assertEqual(nmap.track_nmap(XML, XML)["status"], "unchanged")
        self.assertEqual(nmap.track_nmap(smaller, XML)["status"], "changed")

    def test_people_fields_omitted(self):
        payload = [{"id": "x", "author": "alice", "email": "a@b.c",
                    "extensions": {"username": "bob"},
                    "addresses": [{"value": "192.0.2.1"}], "ports": []}]
        out = json.dumps(nmap.inventory_nmap(payload))
        for marker in ("alice", "a@b.c", "bob"):
            self.assertNotIn(marker, out)

    def test_verbs_fail_closed(self):
        for fn in (nmap.inventory_nmap, nmap.validate_nmap, nmap.classify_nmap,
                   nmap.correlate_nmap, nmap.explain_nmap, nmap.index_nmap):
            with self.assertRaises((TypeError, nmap.NmapError)):
                fn(3.14)


if __name__ == "__main__":
    unittest.main()


class HttpBoundaryTests(unittest.TestCase):
    """The HTTP layer takes XML in the body and never opens a caller path."""

    def setUp(self):
        import tempfile
        import threading
        from pathlib import Path

        from garbage_intel import api
        from garbage_intel.store import initialize

        self.temp = tempfile.TemporaryDirectory()
        database = Path(self.temp.name) / "intel.sqlite3"
        initialize(database)
        self.server = api.create_server(database, port=0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.secret = Path(self.temp.name) / "secret.xml"
        self.secret.write_bytes(XML)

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

    def test_xml_in_the_body_is_analysed(self):
        status, body = self.post("/api/nmap/inventory", {"xml": XML.decode()})
        self.assertEqual(status, 200)
        self.assertIn("192.0.2.10", json.dumps(body))

    def test_a_filesystem_path_is_never_opened(self):
        for path, payload in (
            ("/api/nmap/inventory", {"xml": str(self.secret)}),
            ("/api/nmap/compare", {"left": str(self.secret), "right": str(self.secret)}),
        ):
            with self.subTest(path=path):
                status, body = self.post(path, payload)
                self.assertEqual(status, 400)
                self.assertNotIn("192.0.2.10", json.dumps(body))

    def test_non_text_fields_are_refused(self):
        status, _ = self.post("/api/nmap/compare", {"left": 1, "right": None})
        self.assertEqual(status, 400)


class DoctypeTests(unittest.TestCase):
    def test_plain_nmap_doctype_is_accepted(self):
        real = XML.replace(b"<nmaprun", b"<!DOCTYPE nmaprun>\n<nmaprun", 1)
        self.assertEqual(nmap.parse_nmap_xml(real)["totals"]["hosts"], 2)

    def test_external_or_internal_dtd_is_refused(self):
        for text in (b'<!DOCTYPE x SYSTEM "file:///etc/passwd"><nmaprun/>',
                     b'<!DOCTYPE x PUBLIC "a" "b"><nmaprun/>', b'<!ENTITY x "y"><nmaprun/>'):
            with self.subTest(text=text):
                with self.assertRaisesRegex(nmap.NmapError, "DTD_FORBIDDEN"):
                    nmap.coerce_source(text)
