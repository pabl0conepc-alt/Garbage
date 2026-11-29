"""Testes da área 17 (W3-17A): triagem estática e documental.

Todos os artefatos são construídos em memória. Nenhum arquivo é aberto,
nenhuma amostra é executada/descompactada e nenhuma rede é acessada.
"""

import struct
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.malware_triage import (
    analyze_timestamp_anomalies,
    associate_offsets_with_sections,
    audit_declared_extensions,
    classify_sensitive_imports,
    classify_strings,
    detect_magic_family,
    detect_packer_markers,
    extract_build_metadata,
    fuzzy_distance_report,
    group_apis_by_subsystem,
    import_floss_json,
    import_malwarebazaar_metadata,
    import_public_sample_metadata,
    parse_pe_imports,
    parse_pe_resources,
)


def _utf16(value):
    return value.encode("utf-16-le") + b"\0\0"


def _version_node(key, value=b"", kind=0, children=()):
    """Nó VS_VERSIONINFO sintético, alinhado a 4 bytes como o formato real."""
    key_bytes = _utf16(key)
    if kind == 1:
        value_bytes = _utf16(value)
        value_length = len(value)
    else:
        value_bytes = value
        value_length = len(value)
    position = 6 + len(key_bytes)
    value_offset = position + (-position % 4)
    child_start = value_offset + len(value_bytes)
    child_offset = child_start + (-child_start % 4)
    payload = (
        b"\0" * (value_offset - position)
        + value_bytes
        + b"\0" * (child_offset - child_start)
        + b"".join(children)
    )
    payload += b"\0" * (-(6 + len(key_bytes) + len(payload)) % 4)
    total = 6 + len(key_bytes) + len(payload)
    return struct.pack("<HHH", total, value_length, kind) + key_bytes + payload


def _version_blob():
    fixed = struct.pack(
        "<13I",
        0xFEEF04BD,
        0x00010000,
        (1 << 16) | 2,
        (3 << 16) | 4,
        (1 << 16) | 2,
        (3 << 16) | 4,
        0x3F,
        0x3F,
        0x00040004,
        1,
        0,
        0,
        0,
    )
    description = _version_node("FileDescription", "Synthetic Test File", 1)
    table = _version_node("040904B0", children=[description])
    strings = _version_node("StringFileInfo", children=[table])
    translation = _version_node("Translation", struct.pack("<HH", 0x0409, 0x04B0))
    variables = _version_node("VarFileInfo", children=[translation])
    return _version_node("VS_VERSION_INFO", fixed, 0, [strings, variables])


def _directory(blob, offset, entries):
    struct.pack_into("<IIHHHH", blob, offset, 0, 0, 0, 0, 0, len(entries))
    for index, (identifier, target, subdirectory) in enumerate(entries):
        flag = 0x80000000 if subdirectory else 0
        struct.pack_into("<II", blob, offset + 16 + 8 * index, identifier, target | flag)


def build_synthetic_pe():
    """PE32 mínimo e fictício: seção .rdata com importações e recursos."""
    section = bytearray(0x1000)

    def ascii_at(offset, value):
        raw = value.encode("ascii") + b"\0"
        section[offset:offset + len(raw)] = raw

    # Tabela de importações: uma DLL, quatro funções por nome.
    struct.pack_into("<IIIII", section, 0, 0x1100, 0, 0, 0x1040, 0x1120)
    ascii_at(0x40, "KERNEL32.DLL")
    for offset, name in (
        (0x80, "CreateFileW"),
        (0xA0, "RegOpenKeyExW"),
        (0xC0, "VirtualAllocEx"),
        (0xE0, "socket"),
    ):
        struct.pack_into("<H", section, offset, 0x1234)
        ascii_at(offset + 2, name)
    for index, value in enumerate((0x1080, 0x10A0, 0x10C0, 0x10E0)):
        struct.pack_into("<I", section, 0x100 + index * 4, value)
        struct.pack_into("<I", section, 0x120 + index * 4, value)

    # Árvore de recursos: tipos 16 (versão) e 24 (manifest).
    version = _version_blob()
    manifest = b'<?xml version="1.0"?><assembly manifestVersion="1.0"/>'
    _directory(section, 0x200, [(16, 0x30, True), (24, 0x60, True)])
    _directory(section, 0x230, [(1, 0x90, True)])
    _directory(section, 0x260, [(1, 0xB0, True)])
    _directory(section, 0x290, [(1033, 0x100, False)])
    _directory(section, 0x2B0, [(1033, 0x110, False)])
    struct.pack_into("<IIII", section, 0x300, 0x1400, len(version), 0, 0)
    struct.pack_into("<IIII", section, 0x310, 0x1600, len(manifest), 0, 0)
    section[0x400:0x400 + len(version)] = version
    section[0x600:0x600 + len(manifest)] = manifest

    header = bytearray(0x400)
    header[0:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, 0x80)
    pe = 0x80
    header[pe:pe + 4] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", header, pe + 4, 0x14C, 1, 1600000000, 0, 0, 224, 0x102)
    optional = pe + 24
    struct.pack_into("<H", header, optional, 0x10B)
    struct.pack_into("<I", header, optional + 92, 16)
    struct.pack_into("<II", header, optional + 96 + 8, 0x1000, 0x40)   # import table
    struct.pack_into("<II", header, optional + 96 + 16, 0x1200, 0x400)  # resource table
    table = optional + 224
    header[table:table + 8] = b".rdata\0\0"
    struct.pack_into("<IIII", header, table + 8, 0x1000, 0x1000, 0x1000, 0x400)
    return bytes(header + section)


PE = build_synthetic_pe()


class FlossTests(unittest.TestCase):
    def test_g0804_imports_strings_and_links_offsets(self):
        report = {
            "strings": {
                "ascii": [
                    {"value": "GET /index HTTP/1.1", "offset": "0x401000", "encoding": "ascii"},
                    {"value": "Software\\Microsoft", "offset": ["0x402000", "0x402010"]},
                ]
            }
        }
        imported = import_floss_json(report)
        self.assertEqual(imported["tool"], "floss")
        self.assertEqual(imported["total"], 2)
        first = imported["strings"][0]
        self.assertEqual(first["offsets"], [{"raw": 0x401000, "hex": "0x401000"}])
        self.assertEqual(first["encoding"], "ascii")
        self.assertEqual(imported["strings"][1]["offsets"][1]["hex"], "0x402010")
        self.assertTrue(imported["limitation"])

    def test_g0804_accepts_json_text_and_keeps_missing_offsets_empty(self):
        import json

        imported = import_floss_json(json.dumps([{"string": "plain text"}]))
        self.assertEqual(imported["strings"][0]["value"], "plain text")
        self.assertEqual(imported["strings"][0]["offsets"], [])

    def test_g0804_associates_offsets_with_declared_sections(self):
        imported = import_floss_json(
            {"strings": [{"value": "x", "offset": 0x401100}, {"value": "y", "offset": 0x500000}]}
        )
        linked = associate_offsets_with_sections(
            imported,
            [{"name": ".text", "start": "0x401000", "end": "0x402000"}],
        )
        self.assertEqual(linked["strings"][0]["sections"], [".text"])
        self.assertEqual(linked["strings"][1]["sections"], [])
        self.assertEqual(linked["sections_checked"], 1)

    def test_g0805_classifies_by_declared_or_detected_encoding_without_decoding(self):
        result = classify_strings(
            [
                "plain ascii",
                "4142434445464748",
                "YWJjZGVmZ2g=",
                {"value": "wide", "encoding": "utf-16le"},
                "\u00e9 texte",
            ]
        )
        self.assertEqual(result["groups"]["ascii"], ["plain ascii"])
        self.assertEqual(result["groups"]["hex"], ["4142434445464748"])
        self.assertEqual(result["groups"]["base64"], ["YWJjZGVmZ2g="])
        self.assertEqual(result["groups"]["utf-16le"], ["wide"])
        self.assertEqual(result["groups"]["non_ascii_text"], ["\u00e9 texte"])
        self.assertFalse(result["decode_attempted"])
        self.assertTrue(all(not item["decode_attempted"] for item in result["items"]))

    def test_g0805_rejects_raw_bytes(self):
        with self.assertRaisesRegex(ValidationError, "raw bytes"):
            classify_strings(b"MZ\x90\x00")


class PackerTests(unittest.TestCase):
    def test_g0806_detects_known_markers_by_signature(self):
        payload = b"MZ\x90\x00" + b"UPX0" + b"\x00" * 8 + b"UPX1" + b"UPX!"
        result = detect_packer_markers(payload)
        names = {marker["name"] for marker in result["markers"]}
        self.assertEqual(names, {"UPX"})
        upx = next(marker for marker in result["markers"] if marker["marker"] == "UPX0")
        self.assertEqual(upx["offsets"], [4])
        self.assertEqual(result["checked_signatures"], 13)

    def test_g0807_separates_marker_from_intent(self):
        result = detect_packer_markers(b"ASPack\x00\x00")
        self.assertEqual(result["markers"][0]["name"], "ASPack")
        self.assertIsNone(result["markers"][0]["intent"])
        self.assertEqual(result["markers"][0]["intent_inference"], "not_inferred")
        self.assertFalse(result["markers"][0]["is_confirmation"])
        self.assertEqual(result["intent"], "not_inferred")
        self.assertTrue(result["limitation"])


class ExternalMetadataTests(unittest.TestCase):
    def test_g0808_requires_an_operator_supplied_reference(self):
        with self.assertRaisesRegex(ValidationError, "reference"):
            import_malwarebazaar_metadata({"sha256": "a" * 64})

    def test_g0808_normalizes_metadata_without_downloading(self):
        result = import_malwarebazaar_metadata(
            {
                "reference": "https://example.invalid/report/42",
                "sha256": "A" * 64,
                "md5": "not-a-hash",
                "signature": "Emotet",
                "tags": ["loader", "loader", "macro"],
                "first_seen": "2026-01-02",
            }
        )
        entry = result["entries"][0]
        self.assertEqual(entry["source"], "MalwareBazaar")
        self.assertEqual(entry["hashes"]["sha256"], "a" * 64)
        self.assertNotIn("md5", entry["hashes"])
        self.assertEqual(entry["family"], "Emotet")
        self.assertEqual(entry["tags"], ["loader", "macro"])
        self.assertFalse(entry["downloaded"])
        self.assertFalse(entry["network_access"])
        self.assertFalse(result["is_confirmation"])
        self.assertTrue(any("md5" in warning for warning in result["warnings"]))

    def test_g0809_imports_public_metadata_without_fetching_files(self):
        result = import_public_sample_metadata(
            [
                {
                    "reference": "operator-note-7",
                    "source": "Public Sample Sources",
                    "sha1": "b" * 40,
                    "classification": "suspicious",
                }
            ]
        )
        self.assertEqual(result["entries"][0]["source"], "Public Sample Sources")
        self.assertEqual(result["entries"][0]["hashes"]["sha1"], "b" * 40)
        self.assertTrue(result["entries"][0]["network_access"] is False)
        self.assertTrue(result["entries"][0]["downloaded"] is False)
        self.assertIn("nenhum arquivo", result["limitation"])


class FuzzyDisplayTests(unittest.TestCase):
    def test_g0811_shows_distances_limits_and_parameters(self):
        left = {
            "tlsh": "T1E143029E878CCCD02DDB0B2488B3F246EBFC7966754E8B9B26BDC9594F064F75424602",
            "ssdeep": "3:abcabcabcabc:abc",
        }
        right = {
            "tlsh": "T1E243029E878CCCD02DDB0B2488B3F246EBFC7966754E8B9B26BDC9594F064F75424602",
            "ssdeep": "3:abcabcabcabc:abc",
        }
        report = fuzzy_distance_report(left, right)
        self.assertEqual(report["tlsh"]["value"], 1)
        self.assertEqual(report["ssdeep"]["value"], 100)
        self.assertTrue(report["close"]["tlsh"])
        self.assertTrue(report["close"]["ssdeep"])
        self.assertEqual(report["limits"]["tlsh_max_distance"], 50)
        self.assertEqual(report["limits"]["ssdeep_min_score"], 1)
        self.assertEqual(report["limits"]["tlsh_min_input_bytes"], 50)
        self.assertEqual(report["parameters"]["engine"], "garbage_intel.modules.fuzzy_hash")
        self.assertFalse(report["parameters"]["sample_executed"])

    def test_g0811_reports_bad_digests_without_raising(self):
        report = fuzzy_distance_report("T1XYZ", "T1XYZ")
        self.assertFalse(report["tlsh"]["available"])
        self.assertIn("error", report["tlsh"])
        self.assertEqual(report["ssdeep"]["reason"], "missing-digest")


class MagicTests(unittest.TestCase):
    def test_g0812_detects_families_by_magic_bytes(self):
        self.assertEqual(detect_magic_family(b"%PDF-1.7\n")["families"], ["pdf"])
        self.assertEqual(detect_magic_family(b"\x7fELF\x02\x01")["families"], ["elf"])
        self.assertFalse(detect_magic_family(b"plain text")["detected"])

    def test_g0812_flags_extension_disguise(self):
        result = audit_declared_extensions(
            [
                {"name": "invoice.pdf", "data": b"%PDF-1.7\n"},
                {"name": "photo.exe", "data": b"\x89PNG\r\n\x1a\n\x00\x00"},
                {"name": "notes.txt", "data": b"no magic here"},
            ]
        )
        self.assertEqual(result["mismatch_count"], 1)
        self.assertIs(result["items"][0]["mismatch"], False)
        self.assertIs(result["items"][1]["mismatch"], True)
        self.assertIsNone(result["items"][2]["mismatch"])
        self.assertEqual(result["items"][1]["families"], ["png"])


class PeResourceTests(unittest.TestCase):
    def test_g0813_reads_version_information(self):
        result = parse_pe_resources(PE)
        self.assertEqual(result["warnings"], [])
        self.assertEqual(result["format"], "pe")
        self.assertEqual(result["sections"], [".rdata"])
        version = result["version_info"]
        self.assertEqual(version["file_version"], "1.2.3.4")
        self.assertEqual(version["product_version"], "1.2.3.4")
        self.assertEqual(version["strings"]["FileDescription"], "Synthetic Test File")
        self.assertEqual(version["translations"], ["040904b0"])
        self.assertEqual(len(version["sha256"]), 64)

    def test_g0813_registers_manifest_without_loading_xml(self):
        manifests = parse_pe_resources(PE)["manifests"]
        self.assertEqual(len(manifests), 1)
        self.assertEqual(manifests[0]["language"], 1033)
        self.assertEqual(len(manifests[0]["sha256"]), 64)
        self.assertFalse(manifests[0]["xml_loaded"])
        self.assertGreater(manifests[0]["size"], 0)

    def test_g0814_extracts_declared_timestamp_without_creation_inference(self):
        metadata = extract_build_metadata(PE)
        self.assertEqual(metadata["source"], "pe-coff-header")
        self.assertEqual(metadata["timestamp"]["raw"], 1600000000)
        self.assertEqual(metadata["timestamp"]["utc"], "2020-09-13T12:26:40Z")
        self.assertFalse(metadata["creation_date_inferred"])
        supplied = extract_build_metadata({"timestamp": 0, "build_tool": "synthetic"})
        self.assertEqual(supplied["source"], "supplied-metadata")
        self.assertEqual(supplied["build_tool"], "synthetic")

    def test_g0815_explains_structural_timestamp_anomalies(self):
        result = analyze_timestamp_anomalies(
            [{"raw": 0}, {"raw": 1600000000}, {"raw": 4102444801}], as_of=1500000000
        )
        kinds = [item["anomalies"] for item in result["items"]]
        self.assertEqual(kinds[0][0]["kind"], "zero_timestamp")
        self.assertEqual(kinds[1][0]["kind"], "future_relative_to_reference")
        self.assertEqual(kinds[2][0]["kind"], "beyond_2100")
        self.assertTrue(all(kind["explanation"] for group in kinds for kind in group))
        self.assertFalse(result["is_confirmation"])
        self.assertTrue(result["checked_against_reference"])

    def test_g0815_without_reference_does_not_claim_future(self):
        result = analyze_timestamp_anomalies([1600000000])
        self.assertFalse(result["items"][0]["anomalies"])
        self.assertFalse(result["checked_against_reference"])


class ImportApiTests(unittest.TestCase):
    def test_g0816_reads_import_table_without_loading_library(self):
        parsed = parse_pe_imports(PE)
        self.assertEqual(len(parsed["imports"]), 1)
        self.assertEqual(parsed["imports"][0]["dll"], "KERNEL32.DLL")
        names = [item["name"] for item in parsed["imports"][0]["functions"]]
        self.assertEqual(names, ["CreateFileW", "RegOpenKeyExW", "VirtualAllocEx", "socket"])
        self.assertEqual(parsed["warnings"], [])

    def test_g0816_groups_apis_by_documented_category(self):
        classified = classify_sensitive_imports(parse_pe_imports(PE))
        self.assertEqual(classified["groups"]["filesystem"], ["CreateFileW"])
        self.assertEqual(classified["groups"]["registry"], ["RegOpenKeyExW"])
        self.assertEqual(classified["groups"]["process_injection"], ["VirtualAllocEx"])
        self.assertEqual(classified["groups"]["network"], ["socket"])
        self.assertTrue(all(match["is_indicator_only"] for match in classified["matches"]))

    def test_g0817_groups_by_subsystem_and_declared_functionality(self):
        grouped = group_apis_by_subsystem(parse_pe_imports(PE))
        system = grouped["subsystems"]["base_system"]
        self.assertEqual(system["dlls"], ["KERNEL32.DLL"])
        self.assertEqual(
            system["apis"],
            ["CreateFileW", "RegOpenKeyExW", "VirtualAllocEx", "socket"],
        )
        self.assertEqual(
            system["declared_functionalities"],
            ["filesystem", "network", "process_injection", "registry"],
        )
        self.assertFalse(system["is_confirmation"])

    def test_g0817_unknown_dlls_are_not_labeled(self):
        grouped = group_apis_by_subsystem(
            [{"dll": "CUSTOM.DLL", "functions": [{"name": "CreateFileW"}]}]
        )
        self.assertEqual(grouped["subsystems"], {})
        self.assertEqual(grouped["ungrouped"][0]["reason"], "dll_sem_subsistema_documentado")
        self.assertEqual(grouped["ungrouped"][0]["declared_functionality"], "filesystem")


class SafetyTests(unittest.TestCase):
    def test_rejects_non_bytes_and_non_pe(self):
        with self.assertRaises(ValidationError):
            detect_packer_markers("not bytes")
        with self.assertRaises(ValidationError):
            parse_pe_resources(b"not a PE")
        with self.assertRaises(ValidationError):
            parse_pe_imports(b"MZ")
        with self.assertRaises(ValidationError):
            extract_build_metadata(123)

    def test_rejects_oversized_input_without_scanning(self):
        with self.assertRaisesRegex(ValidationError, "triage limit"):
            detect_magic_family(b"x" * (64 * 1024 * 1024 + 1))

    def test_g0804_rejects_invalid_json(self):
        with self.assertRaisesRegex(ValidationError, "invalid floss JSON"):
            import_floss_json("{not json")


if __name__ == "__main__":
    unittest.main()
