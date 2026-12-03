"""Offline firmware partitions and strings (backlog stage 008, Firmware)."""

from __future__ import annotations

import ast
import base64
import gzip
import json
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from garbage_intel import firmware_offline as fw

ROOT = Path(__file__).resolve().parents[1]


def uimage(payload: bytes, name: bytes = b"Linux-5.10", image_type: int = 2, corrupt_data: bool = False) -> bytes:
    dcrc = zlib.crc32(payload) & 0xFFFFFFFF
    if corrupt_data:
        dcrc ^= 1
    fields = [0x27051956, 0, 1700000000, len(payload), 0x80008000, 0x80008000, dcrc, 5, 2, image_type, 1,
              name.ljust(32, b"\x00")]
    header = struct.pack(">IIIIIIIBBBB32s", *fields)
    fields[1] = zlib.crc32(header) & 0xFFFFFFFF
    return struct.pack(">IIIIIIIBBBB32s", *fields) + payload


def squashfs(body: bytes) -> bytes:
    total = 96 + len(body)
    sb = struct.pack("<5I6H8Q", 0x73717368, 12, 1700000000, 131072, 0, 4, 17, 0, 1, 4, 0,
                     0, total, 0, 0, 0, 0, 0, 0)
    return sb + body


def fdt() -> bytes:
    return struct.pack(">10I", 0xD00DFEED, 64, 40, 56, 40, 17, 16, 0, 8, 16) + b"\x00" * 24


def pad(data: bytes, boundary: int = 0x1000) -> bytes:
    return data + b"\xff" * (-len(data) % boundary)


KERNEL = gzip.compress(b"x" * 64, mtime=0) + b"Linux version 5.10.0 (build@host) #1\x00https://update.example.org/fw\x00"
ROOTFS = (b"BusyBox v1.36.1 (2026-01-01)\x00/etc/init.d/rcS\x00admin_password=hunter22\x00"
          b"contact dev@example.com\x00-----BEGIN RSA PRIVATE KEY-----\x00192.0.2.55\x00"
          + "Firmware OEM".encode("utf-16-le") + b"\x00\x00")


def image(kernel: bytes = KERNEL, rootfs: bytes = ROOTFS, corrupt: bool = False) -> bytes:
    return pad(uimage(kernel, corrupt_data=corrupt)) + pad(squashfs(rootfs)) + fdt()


IMG = image()


class ReaderTests(unittest.TestCase):
    def test_partitions_follow_declared_extents(self):
        parsed = fw.parse_firmware(IMG)
        kinds = [(p["kind"], p["offset"]) for p in parsed["partitions"]]
        self.assertEqual(kinds, [("uimage", 0), ("padding", 64 + len(KERNEL)), ("squashfs", 0x1000),
                                 ("padding", 0x1000 + 96 + len(ROOTFS)), ("fdt", 0x2000)])
        self.assertEqual(parsed["image"]["size"], len(IMG))
        kernel = parsed["partitions"][0]
        self.assertEqual(kernel["header"]["name"], "Linux-5.10")
        self.assertEqual(kernel["header"]["image_type"], "kernel")
        self.assertEqual([n["kind"] for n in kernel["nested"]], ["gzip"])
        squash = parsed["partitions"][2]
        self.assertEqual((squash["header"]["version"], squash["header"]["compression"]), ("4.0", "xz"))

    def test_strings_are_categorised_and_attached(self):
        strings = fw.parse_firmware(IMG)["strings"]
        by_category = {}
        for item in strings:
            by_category.setdefault(item["category"], []).append(item)
        self.assertIn("Linux version 5.10.0 (build@host) #1", [s["value"] for s in by_category["version"]])
        self.assertEqual([s["value"] for s in by_category["url"]], ["https://update.example.org/fw"])
        self.assertEqual([s["value"] for s in by_category["path"]], ["/etc/init.d/rcS"])
        self.assertEqual([s["value"] for s in by_category["ipv4"]], ["192.0.2.55"])
        self.assertEqual([s["value"] for s in by_category["private-key-marker"]],
                         ["-----BEGIN RSA PRIVATE KEY-----"])
        self.assertEqual([s["value"] for s in by_category["credential-marker"]], ["admin_password=****"])
        oem = next(s for s in strings if s["encoding"] == "utf-16le")
        self.assertEqual(oem["value"], "Firmware OEM")
        self.assertTrue(all(s["partition"] is not None for s in strings))
        self.assertEqual(fw.parse_firmware(IMG)["partitions"][0]["index"],
                         next(s for s in strings if s["category"] == "url")["partition"])

    def test_people_and_secret_values_never_leave(self):
        text = json.dumps(fw.parse_firmware(IMG))
        for marker in ("dev@example.com", "hunter22"):
            self.assertNotIn(marker, text)
        self.assertEqual(fw.parse_firmware(IMG)["totals"]["emails_omitted"], 1)

    def test_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fw.bin"
            path.write_bytes(IMG)
            self.assertEqual(fw.parse_firmware(path)["image"]["sha256"], fw.parse_firmware(IMG)["image"]["sha256"])
        with self.assertRaises(TypeError):
            fw.parse_firmware(str(ROOT))
        with self.assertRaisesRegex(fw.FirmwareError, "TOO_LARGE"):
            fw.parse_firmware(b"\x00" * (fw.MAX_IMAGE_BYTES + 1))
        with self.assertRaisesRegex(fw.FirmwareError, "EMPTY"):
            fw.parse_firmware(b"")
        data = bytearray(IMG)
        fw.parse_firmware(data)
        self.assertEqual(bytes(data), IMG)

    def test_unknown_blob_and_truncation(self):
        blob = fw.parse_firmware(bytes(range(256)) * 4)
        self.assertEqual([p["kind"] for p in blob["partitions"]], ["unknown"])
        truncated = IMG[:0x1000 + 50]
        parsed = fw.parse_firmware(truncated)
        codes = {i["code"] for i in parsed["issues"]}
        self.assertIn("TRUNCATED", codes)

    def test_signature_inside_strings_is_not_a_partition(self):
        noisy = image(rootfs=ROOTFS + b"hsqs" + b"\x00" * 8)
        kinds = [p["kind"] for p in fw.parse_firmware(noisy)["partitions"]]
        self.assertEqual(kinds.count("squashfs"), 1)


class VerbTests(unittest.TestCase):
    def test_validate_and_integrity_check_embedded_crcs(self):
        self.assertTrue(fw.validate_firmware(IMG)["valid"])
        bad = image(corrupt=True)
        result = fw.validate_firmware(bad)
        self.assertFalse(result["valid"])
        self.assertIn("UIMAGE_DATA_CRC_MISMATCH", {i["code"] for i in result["issues"]})
        checks = fw.verify_firmware_integrity(bad)["embedded_checks"]
        self.assertEqual(checks[0], {"partition": 0, "check": "uimage-data-crc32", "status": "mismatch"})
        good = fw.verify_firmware_integrity(IMG)
        self.assertTrue(fw.verify_firmware_integrity(IMG, good["item_digests"])["valid"])
        self.assertFalse(fw.verify_firmware_integrity(bad, good["item_digests"])["valid"])

    def test_trx_crc(self):
        body = b"\x00" * 16 + b"payload-bytes" * 8
        length = 28 + len(body)
        rest = struct.pack("<HH3I", 0, 1, 28, 0, 0) + body
        crc = zlib.crc32(rest) ^ 0xFFFFFFFF
        trx = b"HDR0" + struct.pack("<II", length, crc) + rest
        parsed = fw.parse_firmware(trx)
        self.assertEqual(parsed["partitions"][0]["kind"], "trx")
        self.assertEqual(fw.verify_firmware_integrity(trx)["embedded_checks"][0]["status"], "verified")
        broken = trx[:-1] + b"!"
        self.assertEqual(fw.verify_firmware_integrity(broken)["embedded_checks"][0]["status"], "mismatch")

    def test_classify(self):
        rows = {r["key"]: r for r in fw.classify_firmware(IMG)}
        self.assertEqual(rows["uimage#0"]["role"], "kernel-image")
        self.assertEqual(rows["squashfs#0"]["role"], "filesystem")
        self.assertEqual(rows["fdt#0"]["role"], "device-tree")
        self.assertIn("CREDENTIAL_MARKER", rows["squashfs#0"]["reason_codes"])
        self.assertIn("PRIVATE_KEY_MARKER", rows["squashfs#0"]["reason_codes"])
        noise = fw.classify_firmware(bytes((i * 7919) % 251 for i in range(65536)))
        self.assertEqual(noise[0]["role"], "high-entropy-blob")

    def test_compare_detect_track(self):
        newer_root = ROOTFS.replace(b"BusyBox v1.36.1", b"BusyBox v1.37.0") + b"/usr/sbin/telnetd\x00"
        newer = image(rootfs=newer_root)
        diff = fw.compare_firmware(IMG, newer)
        self.assertEqual((diff["added"], diff["removed"]), ([], []))
        changed = {c["key"]: c for c in diff["changed"]}
        self.assertEqual(set(changed), {"squashfs#0"})
        self.assertIn("/usr/sbin/telnetd", changed["squashfs#0"]["strings"]["added"])
        self.assertEqual(changed["squashfs#0"]["versions"],
                         {"added": ["BusyBox v1.37.0 (2026-01-01)"], "removed": ["BusyBox v1.36.1 (2026-01-01)"]})
        totals = fw.detect_firmware_changes(IMG, newer)["totals"]
        self.assertEqual(totals["version_added"], 1)
        self.assertEqual(fw.track_firmware(IMG, IMG)["status"], "unchanged")
        self.assertEqual(fw.track_firmware(IMG, newer)["status"], "changed")

    def test_correlate_index_explain(self):
        links = fw.correlate_firmware(IMG)
        self.assertTrue(all(link["provenance"].startswith("offset 0x") for link in links["links"]))
        self.assertEqual(links["by_partition"]["squashfs#0"]["credential-marker"], 1)
        idx = fw.index_firmware(IMG)
        self.assertEqual(idx["schema"], "firmware-index/v1")
        self.assertEqual(idx["by_kind"]["padding"], ["padding#0", "padding#1"])
        self.assertIn("url", idx["by_category"])
        statements = fw.explain_firmware(IMG)["statements"]
        self.assertEqual(len(statements), 5)
        self.assertIn("CRC", statements[0]["statement"])

    def test_export_and_report(self):
        for fmt in fw.FORMATS:
            out = fw.export_firmware(IMG, fmt)
            self.assertTrue(out)
            self.assertNotIn("hunter22", out)
        self.assertEqual(len(fw.export_firmware(IMG, "markdown").splitlines()), 2 + 5)
        with self.assertRaisesRegex(fw.FirmwareError, "INVALID_FORMAT"):
            fw.export_firmware(IMG, "bin")
        report = fw.report_firmware(IMG)
        self.assertTrue(set(fw.REPORT_SECTIONS) <= set(report))
        with self.assertRaisesRegex(fw.FirmwareError, "INVALID_SECTION"):
            fw.report_firmware(IMG, ["exec"])


class ContractTests(unittest.TestCase):
    def test_no_network_subprocess_decompression_or_eval(self):
        tree = ast.parse((ROOT / "garbage_intel" / "firmware_offline.py").read_text(encoding="utf-8"))
        imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import)
                    for alias in node.names}
        imported |= {(node.module or "").split(".")[0] for node in ast.walk(tree)
                     if isinstance(node, ast.ImportFrom)}
        self.assertFalse(imported & {"socket", "subprocess", "urllib", "http", "ssl", "ctypes", "gzip",
                                     "lzma", "bz2", "tarfile", "zipfile"})
        calls = {node.func.id for node in ast.walk(tree)
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertFalse(calls & {"eval", "exec", "compile", "__import__"})


class HttpBoundaryTests(unittest.TestCase):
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
        encoded = base64.b64encode(IMG).decode()
        for verb in ("inventory", "validate", "classify", "correlate", "explain", "index", "integrity",
                     "report", "export"):
            with self.subTest(verb=verb):
                status, body = self.post(f"/api/firmware/{verb}", {"image_b64": encoded})
                self.assertEqual(status, 200, body)
                self.assertNotIn("hunter22", json.dumps(body))
        for verb in ("compare", "detect-changes", "track"):
            with self.subTest(verb=verb):
                status, body = self.post(f"/api/firmware/{verb}", {"left_b64": encoded, "right_b64": encoded})
                self.assertEqual(status, 200, body)

    def test_bad_input_is_refused(self):
        encoded = base64.b64encode(IMG).decode()
        for path, payload in (
            ("/api/firmware/inventory", {"image_b64": "not base64!"}),
            ("/api/firmware/inventory", {"image_b64": encoded, "path": "/dev/mtd0"}),
            ("/api/firmware/inventory", {"export": encoded}),
            ("/api/firmware/inventory", {"image_b64": ""}),
            ("/api/firmware/compare", {"left_b64": encoded}),
        ):
            with self.subTest(payload=list(payload)):
                status, _ = self.post(path, payload)
                self.assertEqual(status, 400)


if __name__ == "__main__":
    unittest.main()
