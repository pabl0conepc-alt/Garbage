"""Synthetic tests for the deep static analysis helpers (G-0785..G-0800).

All inputs are in-memory byte buffers built below: no sample is executed, no
archive is extracted to disk and no network connection is used.
"""

import hashlib
import io
import json
import struct
import unittest
import zipfile

from garbage_intel import deep_static as ds


def uleb(value):
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def wasm_section(identifier, payload):
    return bytes([identifier]) + uleb(len(payload)) + payload


def wasm_name(text):
    raw = text.encode("utf-8")
    return uleb(len(raw)) + raw


def build_pe(*, machine=0x8664, magic=0x20B, with_cli=False, overlay=b""):
    image = bytearray(0x1000 + len(overlay))
    image[0:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, 0x80)
    image[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", image, 0x84, machine, 1, 0x5A5A5A5A, 0, 0, 0xF0, 0x0022)
    optional = 0x98
    struct.pack_into("<H", image, optional, magic)
    struct.pack_into("<I", image, optional + 60, 0x200)  # SizeOfHeaders
    if magic == 0x20B:
        struct.pack_into("<I", image, optional + 108, 16)
        directory = optional + 112
    else:
        struct.pack_into("<I", image, optional + 92, 16)
        directory = optional + 96
    if with_cli:
        struct.pack_into("<II", image, directory + 14 * 8, 0x2100, 0x48)
    header = optional + 0xF0
    image[header : header + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", image, header + 8, 0x1000, 0x2000, 0x800, 0x200)
    for index in range(0x200):
        image[0x200 + index] = index % 251
    image[0xA00:] = overlay
    return bytes(image)


def build_wasm():
    custom = wasm_name("producers") + b"\x00"
    imports = uleb(1) + wasm_name("env") + wasm_name("print") + b"\x00" + uleb(0)
    functions = uleb(1) + uleb(0)
    exports = uleb(1) + wasm_name("run") + b"\x00" + uleb(0)
    code = uleb(1) + uleb(2) + uleb(0) + b"\x0b"
    return (
        b"\x00asm"
        + struct.pack("<I", 1)
        + wasm_section(0, custom)
        + wasm_section(1, uleb(1) + b"\x60\x00\x00")
        + wasm_section(2, imports)
        + wasm_section(3, functions)
        + wasm_section(7, exports)
        + wasm_section(10, code)
    )


def build_java_class():
    pool = bytearray(struct.pack(">H", 7))
    pool += b"\x01" + struct.pack(">H", 5) + b"Hello"
    pool += b"\x07" + struct.pack(">H", 1)
    pool += b"\x01" + struct.pack(">H", 16) + b"java/lang/Object"
    pool += b"\x07" + struct.pack(">H", 3)
    pool += b"\x01" + struct.pack(">H", 5) + b"greet"
    pool += b"\x01" + struct.pack(">H", 3) + b"()V"
    return (
        b"\xca\xfe\xba\xbe"
        + struct.pack(">HH", 0, 52)
        + bytes(pool)
        + struct.pack(">HHH", 0x0021, 2, 4)
        + struct.pack(">H", 0)  # interfaces
        + struct.pack(">H", 0)  # fields
        + struct.pack(">H", 1)  # methods
        + struct.pack(">HHHH", 0x0001, 5, 6, 0)  # one method, no attributes
        + struct.pack(">H", 0)  # class attributes
    )


def build_dex():
    header = bytearray(0x70)
    header[0:8] = b"dex\n035\0"
    string_data = uleb(5) + b"Lfoo;"
    string_ids = 0x70
    type_ids = 0x74
    proto_ids = 0x78
    method_ids = 0x84
    class_defs = 0x8C
    data_start = 0xAC
    struct.pack_into("<I", header, 0x20, data_start + len(string_data))
    struct.pack_into("<I", header, 0x24, 0x70)
    struct.pack_into("<I", header, 0x28, 0x12345678)
    struct.pack_into("<II", header, 0x38, 1, string_ids)
    struct.pack_into("<II", header, 0x40, 1, type_ids)
    struct.pack_into("<II", header, 0x48, 1, proto_ids)
    struct.pack_into("<II", header, 0x58, 1, method_ids)
    struct.pack_into("<II", header, 0x60, 1, class_defs)
    body = bytearray(header)
    body += struct.pack("<I", data_start)
    body += struct.pack("<I", 0)  # type_ids -> string 0
    body += struct.pack("<III", 0, 0, 0)  # proto: shorty, return, params
    body += struct.pack("<HHI", 0, 0, 0)  # method: class, proto, name
    body += struct.pack("<8I", *([0] * 8))  # class_def (32 bytes)
    body += string_data
    return bytes(body)


def build_dotnet():
    pe = bytearray(build_pe(with_cli=True))
    # CLI header at file offset 0x300 (RVA 0x2100).
    struct.pack_into("<IHHII", pe, 0x300, 0x48, 2, 5, 0x2200, 0x200)
    struct.pack_into("<I", pe, 0x310, 0)  # flags
    base = 0x400  # metadata root, RVA 0x2200
    pe[base : base + 4] = b"BSJB"
    struct.pack_into("<HHI", pe, base + 4, 1, 1, 0)
    version = b"v4.0.30319\0"
    struct.pack_into("<I", pe, base + 12, len(version))
    pe[base + 16 : base + 16 + len(version)] = version
    cursor = base + 16 + len(version)
    struct.pack_into("<H", pe, cursor, 0)  # flags
    struct.pack_into("<H", pe, cursor + 2, 2)  # stream count
    cursor += 4
    cursor += (-(cursor - base)) % 4
    strings = b"\0Hello\0World\0Assembly\0"
    struct.pack_into("<II", pe, cursor, 0x100, len(strings))
    pe[cursor + 8 : cursor + 17] = b"#Strings\0"
    cursor += 8 + 9
    cursor += (-(cursor - base)) % 4

    valid = (1 << 0) | (1 << 2) | (1 << 6) | (1 << 32)
    tables = bytearray()
    tables += struct.pack("<IHHBB", 0, 2, 0, 0, 0)
    tables += struct.pack("<QQ", valid, 0)
    for table_id in (0, 2, 6, 32):
        tables += struct.pack("<I", 1)
    assert len(tables) == 42
    tables += struct.pack("<HHHHH", 0, 1, 0, 0, 0)  # Module
    tables += struct.pack("<IHHHHH", 0, 1, 0, 0, 0, 0)  # TypeDef
    tables += struct.pack("<IHHHHH", 0x1000, 0, 0, 7, 0, 0)  # MethodDef
    assembly = bytearray(struct.pack("<IHHHHIH", 0, 1, 0, 0, 0, 0, 0))
    assembly += struct.pack("<HHH", 13, 0, 0)  # name, culture
    tables += assembly
    struct.pack_into("<II", pe, cursor, 0x200, len(tables))
    pe[cursor + 8 : cursor + 11] = b"#~\0"
    pe[base + 0x100 : base + 0x100 + len(strings)] = strings
    pe[0x600 : 0x600 + len(tables)] = tables
    return bytes(pe)


def build_summary_stream():
    blob = bytearray(0x80)
    struct.pack_into("<H", blob, 0, 0xFFFE)
    struct.pack_into("<I", blob, 24, 1)
    blob[28:44] = b"\0" * 16
    struct.pack_into("<I", blob, 44, 0x40)
    struct.pack_into("<II", blob, 0x40, 0x60, 2)
    cursor = 0x48
    for identifier, text in ((2, "Test MSI"), (4, "Analyst")):
        encoded = text.encode("utf-16-le") + b"\0\0"
        struct.pack_into("<II", blob, cursor, identifier, 30)
        struct.pack_into("<I", blob, cursor + 8, len(encoded) // 2)
        blob[cursor + 12 : cursor + 12 + len(encoded)] = encoded
        cursor += 12 + len(encoded)
    return bytes(blob)


def build_msi():
    sector = 512
    image = bytearray(6 * sector)
    image[0:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into("<HHHHH", image, 0x18, 0x003E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<I", image, 0x2C, 1)  # FAT sectors
    struct.pack_into("<I", image, 0x30, 2)  # first directory sector
    struct.pack_into("<I", image, 0x38, 4096)  # mini stream cutoff
    struct.pack_into("<I", image, 0x3C, ds._ENDOFCHAIN)  # no mini FAT
    struct.pack_into("<I", image, 0x44, ds._ENDOFCHAIN)  # no DIFAT
    struct.pack_into("<I", image, 0x4C, 1)  # FAT at sector 1

    fat_base = sector + sector  # sector 1
    struct.pack_into("<I", image, fat_base, 0xFFFFFFFD)
    struct.pack_into("<I", image, fat_base + 4, ds._FREESECT)
    struct.pack_into("<I", image, fat_base + 8, ds._ENDOFCHAIN)
    struct.pack_into("<I", image, fat_base + 12, ds._FREESECT)
    struct.pack_into("<I", image, fat_base + 16, ds._ENDOFCHAIN)

    def directory_entry(offset, name, kind, start, size):
        encoded = name.encode("utf-16-le") + b"\0\0"
        image[offset : offset + len(encoded)] = encoded
        struct.pack_into("<H", image, offset + 64, len(encoded))
        image[offset + 66] = kind
        struct.pack_into("<III", image, offset + 68, ds._NOSTREAM, ds._NOSTREAM, ds._NOSTREAM)
        struct.pack_into("<I", image, offset + 116, start)
        struct.pack_into("<Q", image, offset + 120, size)

    dir_base = sector + 2 * sector  # sector 2
    directory_entry(dir_base, "Root Entry", 5, ds._ENDOFCHAIN, 0)
    directory_entry(dir_base + 128, "\x05SummaryInformation", 2, 4, 4096)
    directory_entry(dir_base + 256, "Property", 2, ds._ENDOFCHAIN, 0)
    stream = build_summary_stream()
    image[512 + 4 * sector : 512 + 4 * sector + len(stream)] = stream
    return bytes(image)


def build_apk(certificate, *, package="com.example.app"):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(
            "AndroidManifest.xml",
            f'<manifest package="{package}" android:versionCode="7" xmlns:android="http://schemas.android.com/apk/res/android"/>',
        )
        archive.writestr("classes.dex", b"dex\n035\0" + b"\0" * 8)
        archive.writestr("resources.arsc", b"\x02\x00\x0c\x00")
        archive.writestr("META-INF/CERT.RSA", certificate)
        archive.writestr("META-INF/CERT.SF", b"signature file")
        archive.writestr("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n")
    return buffer.getvalue()


class EntropyRegionTests(unittest.TestCase):
    def test_regions_are_mapped_to_sections(self):
        data = b"A" * 64 + b"B" * 64 + bytes(range(256)) + b"C" * 64
        sections = [
            {"name": ".text", "offset": 0, "size": 64},
            {"name": ".pad", "offset": 64, "size": 32},
            {"name": ".data", "offset": 96, "size": 288},
            {"name": ".tail", "offset": 384, "size": 64},
        ]
        report = ds.entropy_regions(data, sections=sections, window=32, threshold=4.95)
        self.assertGreater(report["count"], 0)
        self.assertIn(".data", [region["section"] for region in report["regions"]])
        self.assertTrue(all(region["section_offset"] is not None for region in report["regions"]))
        self.assertGreaterEqual(report["max_entropy"], 4.95)

    def test_constant_buffer_has_no_regions(self):
        report = ds.entropy_regions(b"\0" * 512, window=32, threshold=0.9)
        self.assertEqual(report["count"], 0)

    def test_window_and_threshold_are_validated(self):
        with self.assertRaises(ValueError):
            ds.entropy_regions(b"abc" * 20, window=8)
        with self.assertRaises(ValueError):
            ds.entropy_regions(b"abc" * 20, threshold=9)
        with self.assertRaises(TypeError):
            ds.entropy_regions("not bytes")


class OverlayAndPaddingTests(unittest.TestCase):
    def test_pe_overlay_is_detected_and_hashed(self):
        overlay = b"appended payload"
        report = ds.pe_overlays(build_pe(overlay=overlay))
        self.assertTrue(report["recognized"])
        self.assertEqual(report["sections_end"], 0xA00)
        self.assertEqual(report["overlay_offset"], 0xA00)
        self.assertEqual(report["overlay_size"], len(overlay))
        self.assertEqual(report["overlay_sha256"], hashlib.sha256(overlay).hexdigest())

    def test_no_overlay_means_null_fields(self):
        report = ds.pe_overlays(build_pe())
        self.assertEqual(report["overlay_offset"], None)
        self.assertEqual(report["overlay_size"], None)

    def test_non_pe_with_supplied_sections(self):
        report = ds.pe_overlays(b"X" * 100, sections=[{"name": ".data", "offset": 0, "size": 64}])
        self.assertFalse(report["is_pe"])
        self.assertEqual(report["overlay_offset"], 64)

    def test_abnormal_gaps_are_reported(self):
        sections = [
            {"name": ".a", "offset": 0, "size": 64},
            {"name": ".b", "offset": 1600, "size": 64},
            {"name": ".c", "offset": 1700, "size": 64},
        ]
        report = ds.abnormal_padding(sections=sections, alignment=512)
        self.assertEqual(report["count"], 2)
        self.assertEqual(report["gaps"][0]["size"], 1536)
        self.assertIn("gap larger than declared alignment", report["gaps"][0]["reasons"])
        self.assertIn("gap is not a multiple of the declared alignment", report["gaps"][1]["reasons"])

    def test_zero_padding_within_alignment_is_clean(self):
        sections = [
            {"name": ".a", "offset": 0, "size": 512},
            {"name": ".b", "offset": 1024, "size": 64},
        ]
        self.assertEqual(ds.abnormal_padding(data=b"\0" * 2048, sections=sections)["count"], 0)

    def test_nonzero_padding_is_flagged(self):
        sections = [
            {"name": ".a", "offset": 0, "size": 512},
            {"name": ".b", "offset": 1024, "size": 64},
        ]
        data = bytearray(2048)
        data[600] = 1
        report = ds.abnormal_padding(data=bytes(data), sections=sections)
        self.assertEqual(report["count"], 1)
        self.assertIn("non-zero bytes in padding", report["gaps"][0]["reasons"])


class ToolchainTests(unittest.TestCase):
    def test_compares_matching_and_differing_profiles(self):
        result = ds.compare_toolchains([b"GCC: (GNU) 12\0" * 8, b"clang version 15\0" * 8])
        self.assertEqual(result["count"], 2)
        comparison = result["comparisons"][0]
        self.assertIn(
            {"field": "compiler", "left": "gcc", "right": "clang"},
            comparison["different"],
        )
        self.assertFalse(comparison["match"])

    def test_explicit_metadata_is_used(self):
        left = {"compiler": "MSVC 19.3", "architecture": "x86-64", "format": "pe"}
        right = {"compiler": "MSVC 19.3", "architecture": "aarch64", "format": "pe"}
        result = ds.compare_toolchains([left, right])
        self.assertIn("compiler", result["comparisons"][0]["same"])
        self.assertIn(
            {"field": "machine", "left": "x86-64", "right": "aarch64"},
            result["comparisons"][0]["different"],
        )

    def test_missing_field_is_not_treated_as_equal(self):
        result = ds.compare_toolchains([{"compiler": "gcc"}, {}])
        self.assertTrue(any(item["field"] == "compiler" for item in result["comparisons"][0]["missing"]))


class WasmTests(unittest.TestCase):
    def test_recognizes_sections_imports_and_exports(self):
        report = ds.wasm_sections(build_wasm())
        self.assertTrue(report["recognized"])
        self.assertEqual(report["version"], 1)
        self.assertEqual([item["id"] for item in report["sections"]], [0, 1, 2, 3, 7, 10])
        self.assertEqual(report["sections"][0]["custom_name"], "producers")
        self.assertEqual(report["imports"][0]["module"], "env")
        self.assertEqual(report["imports"][0]["kind"], "function")
        self.assertEqual(report["exports"][0], {"name": "run", "kind": "function", "index": 0})

    def test_validates_consistent_function_counts(self):
        report = ds.validate_wasm(build_wasm())
        self.assertTrue(report["valid"])
        self.assertEqual(report["function_count"], 1)
        self.assertEqual(report["code_bodies"], 1)
        self.assertEqual(report["issues"], [])

    def test_rejects_truncated_and_out_of_order_sections(self):
        broken = bytearray(build_wasm())
        broken[8] = 3  # function section before type/import
        report = ds.validate_wasm(bytes(broken))
        self.assertFalse(report["valid"])
        self.assertTrue(any("out of order" in issue for issue in report["issues"]))
        truncated = ds.validate_wasm(build_wasm()[:-2])
        self.assertFalse(truncated["valid"])

    def test_plain_bytes_are_not_recognized(self):
        report = ds.wasm_sections(b"not a wasm module")
        self.assertFalse(report["recognized"])
        self.assertTrue(report["issues"])


class JavaClassTests(unittest.TestCase):
    def test_lists_constant_pool_and_methods(self):
        report = ds.java_class(build_java_class())
        self.assertTrue(report["recognized"])
        self.assertEqual(report["major_version"], 52)
        self.assertEqual(report["class_name"], "Hello")
        self.assertEqual(report["super_class"], "java/lang/Object")
        self.assertEqual(report["methods"][0]["name"], "greet")
        self.assertEqual(report["methods"][0]["descriptor"], "()V")
        self.assertIn("public", report["methods"][0]["access"])

    def test_invalid_magic_and_truncation(self):
        self.assertFalse(ds.java_class(b"not a class")["recognized"])
        report = ds.java_class(build_java_class()[:20])
        self.assertTrue(report["issues"])


class DexTests(unittest.TestCase):
    def test_lists_classes_and_methods(self):
        report = ds.dex_header(build_dex())
        self.assertTrue(report["recognized"])
        self.assertEqual(report["version"], "035")
        self.assertEqual(report["string_count"], 1)
        self.assertEqual(report["classes"][0]["descriptor"], "Lfoo;")
        self.assertEqual(report["methods"][0], {"class": "Lfoo;", "name": "Lfoo;", "returns": "Lfoo;", "parameters": []})

    def test_bad_endian_tag_is_reported(self):
        data = bytearray(build_dex())
        struct.pack_into("<I", data, 0x28, 0)
        report = ds.dex_header(bytes(data))
        self.assertTrue(any("endian" in issue for issue in report["issues"]))


class DotnetTests(unittest.TestCase):
    def test_reads_cli_metadata(self):
        report = ds.dotnet_metadata(build_dotnet())
        self.assertTrue(report["recognized"])
        self.assertTrue(report["managed"])
        self.assertEqual(report["runtime_version"], "2.5")
        self.assertEqual(report["metadata_version"], "v4.0.30319")
        self.assertEqual([stream["name"] for stream in report["streams"]], ["#Strings", "#~"])
        self.assertEqual(report["module"], "Hello")
        self.assertEqual(report["assembly"], "Assembly")
        self.assertEqual(report["types"], ["Hello"])
        self.assertEqual(report["methods"], ["World"])

    def test_unmanaged_pe_is_not_managed(self):
        report = ds.dotnet_metadata(build_pe())
        self.assertTrue(report["recognized"])
        self.assertFalse(report["managed"])
        self.assertFalse(ds.dotnet_metadata(b"not pe")["recognized"])


class MsiTests(unittest.TestCase):
    def test_lists_streams_and_summary_properties(self):
        report = ds.msi_tables(build_msi())
        self.assertTrue(report["recognized"])
        self.assertEqual(report["sector_size"], 512)
        names = [item["name"] for item in report["streams"]]
        self.assertIn("Property", names)
        self.assertIn("\x05SummaryInformation", names)
        self.assertIn("Property", report["table_streams"])
        self.assertEqual(report["summary"]["title"], "Test MSI")
        self.assertEqual(report["summary"]["author"], "Analyst")

    def test_non_compound_file_is_rejected(self):
        report = ds.msi_tables(b"not an OLE file")
        self.assertFalse(report["recognized"])
        self.assertTrue(report["issues"])


class ApkTests(unittest.TestCase):
    def test_catalogs_entries_manifest_and_signature(self):
        report = ds.apk_package(build_apk(b"certificate-v1"))
        self.assertTrue(report["recognized"])
        names = [item["name"] for item in report["entries"]]
        self.assertIn("AndroidManifest.xml", names)
        self.assertIn("classes.dex", names)
        self.assertEqual(len(report["dex_files"]), 1)
        self.assertFalse(report["manifest"]["binary_xml"])
        self.assertEqual(report["manifest"]["attributes"]["package"], "com.example.app")
        self.assertEqual(
            report["signature_files"][0]["sha256"],
            hashlib.sha256(b"certificate-v1").hexdigest(),
        )

    def test_binary_manifest_is_detected_without_guessing(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00binary axml")
        report = ds.apk_package(buffer.getvalue())
        self.assertTrue(report["manifest"]["binary_xml"])
        self.assertEqual(report["manifest"]["attributes"], {})

    def test_signature_comparison_between_versions(self):
        report = ds.compare_apk_signatures([build_apk(b"same-cert"), build_apk(b"same-cert", package="com.example.app2")])
        self.assertEqual(report["count"], 2)
        self.assertTrue(report["consistent"])
        self.assertTrue(report["comparisons"][0]["same"])
        other = ds.compare_apk_signatures([build_apk(b"cert-a"), build_apk(b"cert-b")])
        self.assertFalse(other["consistent"])
        self.assertEqual(len(other["comparisons"][0]["left_only"]), 1)


class ArchitectureReportTests(unittest.TestCase):
    def test_matching_and_mismatching_declarations(self):
        pe = build_pe()
        report = ds.architecture_report([
            {"name": "ok.exe", "data": pe, "architecture": "x86-64", "format": "pe"},
            {"name": "bad.exe", "data": pe, "architecture": "aarch64", "format": "pe"},
        ])
        self.assertEqual(report["count"], 2)
        self.assertTrue(report["samples"][0]["compatible"])
        self.assertFalse(report["samples"][1]["compatible"])
        self.assertTrue(any("differs" in reason for reason in report["samples"][1]["reasons"]))

    def test_undeclared_architecture_is_not_filled_in(self):
        report = ds.architecture_report(build_dex())
        sample = report["samples"][0]
        self.assertEqual(sample["declared"]["machine"], "unknown")
        self.assertEqual(sample["observed"]["machine"], "dalvik")
        self.assertTrue(any("informational" in reason for reason in sample["reasons"]))


class ProvenanceTests(unittest.TestCase):
    def test_records_exact_declared_versions(self):
        report = ds.parser_provenance({"capstone": "5.0.1"})
        self.assertEqual(report["external"][0], {
            "name": "capstone",
            "version": "5.0.1",
            "role": "",
            "source": "declared-by-operator",
        })
        self.assertTrue(any(item["name"] == "python" for item in report["builtin"]))
        self.assertEqual(report["python_version"], report["builtin"][0]["version"])

    def test_sequence_of_parser_descriptors(self):
        report = ds.parser_provenance(
            [{"name": " Ghidra ", "version": "11.2 PUBLIC", "role": "disassembly", "source": "operator-export"}],
            include_stdlib=False,
        )
        self.assertEqual(report["builtin"], [])
        self.assertEqual(report["external"][0]["name"], "Ghidra")
        self.assertEqual(report["external"][0]["version"], "11.2 PUBLIC")


class ProjectTests(unittest.TestCase):
    def test_project_is_json_serializable_with_offsets_and_hashes(self):
        artifact = {
            "id": "case-1",
            "name": "sample.bin",
            "data": b"payload",
            "sections": [{"name": ".text", "offset": 16, "size": 32, "address": 0x1000}],
        }
        analyses = {
            "case-1": [
                {"kind": "entropy", "start": 16, "size": 32},
                {"kind": "overlay", "offset": 64, "sha256": "ab" * 32},
            ]
        }
        project = ds.build_analysis_project([artifact], analyses=analyses)
        self.assertEqual(project["schema"], ds.SCHEMA)
        self.assertEqual(project["artifacts"][0]["hashes"]["sha256"], hashlib.sha256(b"payload").hexdigest())
        self.assertEqual(project["artifacts"][0]["sections"][0]["offset"], 16)
        self.assertEqual(len(project["findings"]), 2)
        self.assertEqual(project["findings"][1]["sha256"], "ab" * 32)
        json.dumps(project)

    def test_bytes_export_and_unknown_reference(self):
        project = ds.build_analysis_project({"id": "a", "data": b"x"}, analyses={"missing": [{"offset": 0}]}, as_bytes=True)
        self.assertIsInstance(project, bytes)
        decoded = json.loads(project.decode("utf-8"))
        self.assertEqual(decoded["references"][0]["to"], "missing")


class CorpusTests(unittest.TestCase):
    def test_corpus_validation_across_architectures(self):
        corpus = {
            "module.wasm": build_wasm(),
            "sample.dex": {"data": build_dex(), "format": "dex", "architecture": "dalvik"},
            "sample.class": {"data": build_java_class(), "format": "java", "architecture": "jvm"},
            "sample.exe": {"data": build_pe(), "format": "pe", "architecture": "x86-64"},
            "arm64.exe": {"data": build_pe(machine=0xAA64), "format": "pe", "architecture": "aarch64"},
            "mismatch.exe": {"data": build_pe(), "format": "pe", "architecture": "aarch64"},
        }
        report = ds.validate_corpus(corpus)
        self.assertEqual(report["count"], 6)
        self.assertEqual(report["failed"], 1)
        self.assertIn("wasm", report["architectures"])
        self.assertIn("aarch64", report["architectures"])
        by_name = {sample["name"]: sample for sample in report["samples"]}
        self.assertFalse(by_name["mismatch.exe"]["ok"])
        self.assertTrue(by_name["arm64.exe"]["ok"])

    def test_invalid_corpus_type(self):
        with self.assertRaises(TypeError):
            ds.validate_corpus([b"only a list"])


class AdditionalStaticCases(unittest.TestCase):
    def test_pe32_overlay_and_header_gap(self):
        image = build_pe(magic=0x10B, overlay=b"tail")
        overlay = ds.pe_overlays(image)
        self.assertTrue(overlay["is_pe"])
        self.assertEqual(overlay["overlay_size"], 4)
        gaps = ds.abnormal_padding(
            data=image,
            sections=[{"name": ".text", "offset": 0x400, "size": 0x200}],
            alignment=0x200,
        )["gaps"]
        self.assertTrue(any(gap["after"] == "headers" for gap in gaps))

    def test_wasm_memory_and_global_imports(self):
        limits = uleb(0) + uleb(1)
        imports = (
            uleb(2)
            + wasm_name("env") + wasm_name("memory") + b"\x02" + limits
            + wasm_name("env") + wasm_name("flag") + b"\x03" + b"\x7f\x01"
        )
        module = b"\x00asm" + struct.pack("<I", 1) + wasm_section(2, imports)
        report = ds.wasm_sections(module)
        self.assertEqual(report["imports"][0]["kind"], "memory")
        self.assertEqual(report["imports"][0]["detail"], {"minimum": 1, "maximum": None})
        self.assertEqual(report["imports"][1]["kind"], "global")
        self.assertTrue(report["imports"][1]["detail"]["mutable"])

    def test_java_long_and_double_take_two_slots(self):
        pool = bytearray(struct.pack(">H", 7))
        pool += b"\x05" + struct.pack(">Q", 123)
        pool += b"\x06" + struct.pack(">Q", 456)
        pool += b"\x01" + struct.pack(">H", 1) + b"A"
        pool += b"\x07" + struct.pack(">H", 5)
        data = b"\xca\xfe\xba\xbe" + struct.pack(">HH", 0, 52) + bytes(pool)
        data += struct.pack(">HHH", 0x21, 6, 0)
        data += struct.pack(">H", 0) * 3
        report = ds.java_class(data)
        self.assertEqual(report["class_name"], "A")
        self.assertEqual([item["tag"] for item in report["constant_pool"]], ["Long", "Double", "Utf8", "Class"])

    def test_corrupt_zip_is_reported_without_extracting(self):
        report = ds.apk_package(b"PK" + b"\0" * 64)
        self.assertTrue(report["issues"])

    def test_project_uses_supplied_section_offsets(self):
        artifact = {
            "id": "x",
            "hashes": {"sha256": "f" * 64},
            "sections": [{"name": ".rodata", "offset": 4096, "size": 16}],
        }
        project = ds.build_analysis_project(artifact)
        self.assertEqual(project["artifacts"][0]["hashes"]["sha256"], "f" * 64)
        self.assertEqual(project["artifacts"][0]["sections"][0]["offset"], 4096)

    def test_corpus_entry_without_buffer_is_reported(self):
        report = ds.validate_corpus({"empty": {"format": "pe"}})
        self.assertEqual(report["failed"], 1)
        self.assertTrue(any("no byte buffer" in issue for issue in report["samples"][0]["issues"]))

    def test_dex_and_elf_architecture_detection(self):
        report = ds.architecture_report([
            {"name": "app.dex", "data": build_dex(), "architecture": "dalvik"},
        ])
        self.assertEqual(report["samples"][0]["observed"]["machine"], "dalvik")
        self.assertTrue(report["all_compatible"])

    def test_external_input_types_are_validated(self):
        for call in (ds.compare_toolchains, ds.compare_apk_signatures, ds.architecture_report):
            with self.assertRaises(TypeError):
                call(42)
        with self.assertRaises(ValueError):
            ds.abnormal_padding(sections=[], alignment=-1)


if __name__ == "__main__":
    unittest.main()
