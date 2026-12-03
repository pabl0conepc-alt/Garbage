"""W3-17C: static triage helpers for catalogue ideas G-0835 to G-0850.

All samples are synthetic bytes created in this file or in memory. Nothing is
executed, opened by an application or fetched over the network.
"""

from __future__ import annotations

import os
import struct
import tempfile
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.static_triage import (
    approved_yara_scan,
    benign_corpus,
    check_parser_false_positives,
    compare_scanner_results,
    hash_reference,
    html_event_handlers,
    import_clamav_result,
    iso_boot_autorun,
    manual_review_regions,
    open_warnings,
    separate_signals,
    static_coverage_report,
    static_indicator_catalog,
    store_sample,
    validate_yara_for_bulk,
    yara_rule_metadata,
)

RULES = """
rule sample : tag {
    meta:
        version = "1.2"
        description = "synthetic test rule"
    strings:
        $a = "hello"
    condition:
        $a
}
rule other {
    strings:
        $b = "bye"
    condition:
        $b
}
"""


def _make_iso(autorun: bytes) -> bytes:
    """Build a tiny ISO 9660 image: PVD, boot descriptor, root dir, autorun.inf."""

    logical = 2048
    sectors = 24
    data = bytearray(sectors * logical)
    pvd = 16 * logical
    data[pvd] = 1
    data[pvd + 1 : pvd + 6] = b"CD001"
    data[pvd + 6] = 1
    struct.pack_into("<H", data, pvd + 128, logical)
    root = bytearray(34)
    root[0] = 34
    struct.pack_into("<I", root, 2, 19)
    struct.pack_into("<I", root, 10, logical)
    root[25] = 2
    data[pvd + 156 : pvd + 190] = root
    boot = 17 * logical
    data[boot] = 0
    data[boot + 1 : boot + 6] = b"CD001"
    data[boot + 6] = 1
    data[boot + 7 : boot + 30] = b"EL TORITO SPECIFICATION"
    struct.pack_into("<I", data, boot + 71, 20)
    terminator = 18 * logical
    data[terminator] = 255
    data[terminator + 1 : terminator + 6] = b"CD001"
    name = b"AUTORUN.INF;1"
    length = 33 + len(name)
    if length % 2:
        length += 1
    record = bytearray(length)
    record[0] = length
    struct.pack_into("<I", record, 2, 21)
    struct.pack_into("<I", record, 10, len(autorun))
    record[32] = len(name)
    record[33 : 33 + len(name)] = name
    directory = 19 * logical
    data[directory : directory + length] = record
    data[21 * logical : 21 * logical + len(autorun)] = autorun
    return bytes(data)


class G0835HtmlEvents(unittest.TestCase):
    def test_detects_handlers_without_loading_page(self):
        markup = (
            b"<!doctype html><html><body>"
            b'<img src="x.gif" onerror="alert(1)">'
            b'<div ONCLICK="run()">text</div>'
            b'<a href="javascript:evil()">link</a>'
            b'<script src="https://example.invalid/s.js"></script>'
            b"</body></html>"
        )
        result = html_event_handlers(markup)
        self.assertTrue(result["not_executed"])
        kinds = {(item["tag"], item["attribute"], item["kind"]) for item in result["event_handlers"]}
        self.assertIn(("img", "onerror", "event-handler"), kinds)
        self.assertIn(("div", "onclick", "event-handler"), kinds)
        self.assertTrue(result["javascript_urls"])
        self.assertTrue(result["external_scripts"])
        self.assertGreaterEqual(result["count"], 2)

    def test_plain_html_has_no_handlers(self):
        result = html_event_handlers(b"<html><body><p>notes</p></body></html>")
        self.assertEqual(result["event_handlers"], [])
        self.assertEqual(result["count"], 0)

    def test_rejects_non_bytes(self):
        with self.assertRaises(ValidationError):
            html_event_handlers("<html></html>")


class G0836LnkAlreadyCovered(unittest.TestCase):
    def test_existing_lnk_parser_is_the_canonical_implementation(self):
        # G-0836 is implemented by legacy_formats.analyse_lnk (declared target,
        # arguments, string data, extra blocks, target ID list). W3-17C does not
        # duplicate it; this assertion documents the intentional skip.
        from garbage_intel.modules.legacy_formats import analyse_lnk

        self.assertTrue(callable(analyse_lnk))


class G0837IsoAutorun(unittest.TestCase):
    def test_reports_boot_and_declared_autorun(self):
        image = _make_iso(b"[AUTORUN]\nopen=setup.exe\nshellexecute=setup.exe\nuseautoplay=1\n")
        result = iso_boot_autorun(image)
        self.assertTrue(result["boot"])
        self.assertTrue(result["not_executed"])
        self.assertTrue(any(item.startswith("AUTORUN.INF") for item in result["autorun_files"]))
        keys = {item["key"] for item in result["autorun_directives"]}
        self.assertTrue({"open", "shellexecute", "useautoplay"} <= keys)
        self.assertTrue(any(item["declares_execution"] for item in result["autorun_directives"]))

    def test_rejects_non_iso(self):
        with self.assertRaises(ValidationError):
            iso_boot_autorun(b"not an image at all" * 1000)


class G0838YaraMetadata(unittest.TestCase):
    def test_preserves_rule_hash_and_version(self):
        result = yara_rule_metadata(RULES)
        self.assertEqual(result["rule_count"], 2)
        self.assertEqual(len(result["source_sha256"]), 64)
        sample = next(item for item in result["rules"] if item["name"] == "sample")
        self.assertEqual(sample["version"], "1.2")
        self.assertEqual(len(sample["sha256"]), 64)
        self.assertEqual(sample["tags"], ["tag"])

    def test_attaches_scan_metadata(self):
        result = yara_rule_metadata(RULES, scan={"match_count": 3, "timed_out": False, "engine": "local"})
        self.assertEqual(result["scan"]["match_count"], 3)
        self.assertNotIn("matches", result["scan"])
        with self.assertRaises(ValidationError):
            yara_rule_metadata(RULES, scan=["bad"])


class G0839ApprovedYara(unittest.TestCase):
    def test_only_approved_rules_run_on_bounded_copy(self):
        data = b"hello" + b"x" * 200
        result = approved_yara_scan(RULES, approved=["sample"], data=data, max_bytes=5)
        self.assertEqual(result["approved"], ["sample"])
        self.assertIn("other", result["excluded"])
        self.assertEqual([match["rule"] for match in result["matches"]], ["sample"])
        self.assertTrue(result["truncated"])
        self.assertEqual(result["scanned_bytes"], 5)
        self.assertTrue(result["not_executed"])

    def test_unknown_names_reported_and_no_rule_selected(self):
        result = approved_yara_scan(RULES, approved=["missing"], data=b"hello")
        self.assertEqual(result["matches"], [])
        self.assertTrue(any("Unknown approved" in note for note in result["notes"]))


class G0840BenignGate(unittest.TestCase):
    def test_clean_corpus_allows_bulk(self):
        result = validate_yara_for_bulk(RULES, benign={"plain": b"nothing relevant"})
        self.assertTrue(result["valid"])
        self.assertTrue(result["allowed"])
        self.assertEqual(result["sample_count"], 1)

    def test_matching_benign_sample_blocks_bulk(self):
        result = validate_yara_for_bulk(RULES, benign={"hit": b"hello"})
        self.assertFalse(result["allowed"])
        self.assertEqual(result["false_positives"][0]["rules"], ["sample"])

    def test_requires_non_empty_corpus(self):
        with self.assertRaises(ValidationError):
            validate_yara_for_bulk(RULES, benign={})


class G0841SeparateSignals(unittest.TestCase):
    def test_fields_are_independent(self):
        analysis = {
            "findings": [
                {"level": "warning", "code": "high-entropy", "message": "entropy"},
                {"level": "warning", "code": "yara-match", "message": "yara"},
                {"level": "warning", "code": "antivirus-detection", "message": "av"},
            ],
            "yara": {"rulesets": [{"ruleset": "set", "matches": [{"rule": "sample"}]}]},
            "antivirus": {"status": "infected", "signature": "TestSig", "engine": "ClamAV"},
        }
        result = separate_signals(analysis)
        self.assertEqual(result["yara"]["match_count"], 1)
        self.assertEqual(result["yara"]["matches"], ["set:sample"])
        self.assertEqual(result["heuristic"]["score"], 2)
        self.assertEqual([item["code"] for item in result["heuristic"]["reasons"]], ["high-entropy"])
        self.assertEqual(result["antivirus"]["status"], "infected")
        self.assertEqual(result["antivirus"]["signature"], "TestSig")


class G0842ClamavImport(unittest.TestCase):
    def test_structured_result_preserves_signature_version(self):
        result = import_clamav_result(
            {"status": "infected", "signature": "Eicar-Test-Signature", "mode": "clamd", "elapsed_ms": 12},
            engine={"version": "ClamAV 1.3.0/27123/Thu Nov 27 09:00:00 2025"},
        )
        self.assertEqual(result["scanner"], "ClamAV")
        self.assertEqual(result["status"], "infected")
        self.assertEqual(result["signature"], "Eicar-Test-Signature")
        self.assertEqual(result["signature_version"], "27123")
        self.assertTrue(result["engine_version"].startswith("ClamAV"))

    def test_rejects_unknown_status(self):
        with self.assertRaises(ValidationError):
            import_clamav_result({"status": "maybe"})


class G0843ScannerComparison(unittest.TestCase):
    def test_disagreement_has_no_winner(self):
        result = compare_scanner_results(
            [
                {"scanner": "A", "verdict": "infected", "signature": "X"},
                {"scanner": "B", "verdict": "clean"},
            ]
        )
        self.assertFalse(result["agreement"])
        self.assertTrue(result["conflicting"])
        self.assertIsNone(result["winner"])
        self.assertEqual(result["positions"]["infected"], ["A"])
        self.assertEqual(result["positions"]["clean"], ["B"])

    def test_agreement_is_reported(self):
        result = compare_scanner_results([{"scanner": "A", "verdict": "infected"}, {"scanner": "B", "verdict": "infected"}])
        self.assertTrue(result["agreement"])
        self.assertIsNone(result["winner"])


class G0844IndicatorCatalog(unittest.TestCase):
    def test_catalog_by_family(self):
        full = static_indicator_catalog()
        self.assertGreaterEqual(full["family_count"], 10)
        subset = static_indicator_catalog("lnk")
        self.assertEqual(set(subset["families"]), {"lnk"})
        item = subset["families"]["lnk"][0]
        self.assertTrue({"code", "meaning", "signal", "not"} <= set(item))

    def test_unknown_family_rejected(self):
        with self.assertRaises(ValidationError):
            static_indicator_catalog("unknown-family")


class G0845ManualReview(unittest.TestCase):
    def test_regions_carry_reason_and_tool(self):
        result = manual_review_regions(
            {
                "findings": [{"level": "warning", "code": "high-entropy", "message": "packed bytes"}],
                "embedded": {"items": [{"offset": 16, "label": "PE header"}]},
            }
        )
        self.assertEqual(result["count"], 2)
        for region in result["regions"]:
            self.assertTrue(region["area"])
            self.assertTrue(region["tool"])
            self.assertIn("no tool was run", result["note"])


class G0846Coverage(unittest.TestCase):
    def test_explicitly_lists_unexamined_areas(self):
        result = static_coverage_report({"format": "html", "hashes": {}, "limitations": ["custom limit"]})
        self.assertTrue(result["explicit"])
        joined = " ".join(result["not_examined"]).lower()
        self.assertIn("not executed", joined)
        self.assertIn("network", joined)
        self.assertIn("custom limit", result["not_examined"])
        self.assertIn("format", result["examined"])


class G0847SampleStorage(unittest.TestCase):
    def test_explicit_directory_size_cap_and_permissions(self):
        with tempfile.TemporaryDirectory() as folder:
            result = store_sample(b"sample bytes", directory=folder, filename="case.bin")
            self.assertTrue(os.path.isfile(result["path"]))
            self.assertEqual(result["sha256"], hash_reference(b"sample bytes")["sha256"])
            if os.name == "posix":
                # Windows reports no POSIX bits; the file is protected by ACLs.
                self.assertEqual(oct(os.stat(result["path"]).st_mode & 0o777), "0o600")
            with self.assertRaises(ValidationError):
                store_sample(b"again", directory=folder, filename="case.bin")
            with self.assertRaises(ValidationError):
                store_sample(b"x", directory="")  # no implicit directory
            with self.assertRaises(ValidationError):
                store_sample(b"x" * 10, directory=folder, max_bytes=4)
            with self.assertRaises(ValidationError):
                store_sample(b"x", directory=folder, filename="../escape.bin")

    def test_input_cap(self):
        with self.assertRaises(ValidationError):
            store_sample(b"x" * (1024 * 1024 + 1), directory="/tmp")


class G0848HashReference(unittest.TestCase):
    def test_hash_only_from_bytes(self):
        result = hash_reference(b"abc")
        self.assertEqual(result["mode"], "hash-only")
        self.assertFalse(result["bytes_stored"])
        self.assertEqual(len(result["sha256"]), 64)
        self.assertEqual(len(result["sha1"]), 40)

    def test_hash_only_from_digest(self):
        digest = hash_reference(b"abc")["sha256"]
        result = hash_reference(sha256=digest)
        self.assertEqual(result["sha256"], digest)
        self.assertIsNone(result["sha1"])

    def test_rejects_both_or_invalid(self):
        with self.assertRaises(ValidationError):
            hash_reference(b"abc", sha256="0" * 64)
        with self.assertRaises(ValidationError):
            hash_reference(sha256="not-a-digest")


class G0849BenignCorpus(unittest.TestCase):
    def test_corpus_is_usable(self):
        corpus = benign_corpus()
        self.assertGreaterEqual(len(corpus), 5)
        for name, data in corpus.items():
            self.assertIsInstance(name, str)
            self.assertIsInstance(data, bytes)

    def test_clean_parser_has_no_findings(self):
        result = check_parser_false_positives(lambda data: {"findings": [], "flags": []})
        self.assertEqual(result["sample_count"], len(benign_corpus()))
        self.assertEqual(result["failures"], [])
        self.assertEqual(result["flagged"], [])
        self.assertEqual(result["clean"], result["sample_count"])

    def test_crash_and_flags_are_reported(self):
        def crash(data: bytes) -> dict:
            raise RuntimeError("parser broke")

        self.assertEqual(len(check_parser_false_positives(crash)["failures"]), len(benign_corpus()))
        flagged = check_parser_false_positives(lambda data: {"findings": [{"code": "x"}]})
        self.assertEqual(len(flagged["flagged"]), len(benign_corpus()))
        self.assertEqual(flagged["clean"], 0)


class G0850OpenWarnings(unittest.TestCase):
    def test_high_risk_file_warns_against_common_apps(self):
        result = open_warnings(
            "suspicious.iso",
            analysis={
                "findings": [{"code": "iso-executable-content", "level": "warning", "message": "executables listed"}],
                "antivirus": {"status": "infected"},
                "yara": {"match_count": 1},
            },
        )
        self.assertEqual(result["risk_level"], "high")
        self.assertTrue(result["warnings"])
        self.assertTrue(result["do_not_open_with"])
        self.assertTrue(result["not_opened"])
        self.assertIn("isolated", " ".join(result["guidance"]).lower())

    def test_no_analysis_is_advisory_only(self):
        result = open_warnings()
        self.assertEqual(result["risk_level"], "unknown")
        self.assertFalse(result["not_opened"] is False)
        self.assertTrue(result["warnings"])


if __name__ == "__main__":
    unittest.main()
