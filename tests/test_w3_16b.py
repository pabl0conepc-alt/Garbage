"""Synthetic tests for ``garbage_intel.reverse_static`` (G-0768..G-0784).

Every fixture below is generated in memory with ``struct``/``plistlib``; no
sample is executed, no dSYM is read from disk and no network is touched.
"""

import json
import plistlib
import struct
import unittest

from garbage_intel import reverse_static


SECTION_VA = 0x1000
SECTION_RAW = 0x400


def put(section: bytearray, rva: int, payload: bytes) -> None:
    start = rva - SECTION_VA
    section[start : start + len(payload)] = payload


def make_pe(dirs=None, section_data=b"", subsystem=3, characteristics=0x0002, bits=32):
    """Build a small, internally consistent PE image."""
    dirs = dirs or {}
    optional_size = (96 if bits == 32 else 112) + 16 * 8
    optional = bytearray(optional_size)
    struct.pack_into("<H", optional, 0, 0x10B if bits == 32 else 0x20B)
    struct.pack_into("<I", optional, 16, SECTION_VA)
    struct.pack_into("<H", optional, 68, subsystem)
    struct.pack_into("<I", optional, 92 if bits == 32 else 108, 16)
    for index, (rva, size) in dirs.items():
        struct.pack_into("<II", optional, (96 if bits == 32 else 112) + index * 8, rva, size)
    coff = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, optional_size, characteristics)
    head = b"MZ" + b"\x00" * 58 + struct.pack("<I", 0x40) + b"PE\x00\x00" + coff + optional
    section = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        0x2000,
        SECTION_VA,
        max(len(section_data), 1),
        SECTION_RAW,
        0,
        0,
        0,
        0,
        0x60000020,
    )
    body = head + section
    return body + b"\x00" * (SECTION_RAW - len(body)) + bytes(section_data).ljust(0x1000, b"\x00")


def make_imports_pe(spec):
    """``spec`` is a list of ``(dll, [names], [ordinals])`` tuples."""
    section = bytearray(0x1000)
    for index, (dll, names, ordinals) in enumerate(spec):
        dll_rva = 0x1200 + index * 0x100
        thunk_rva = 0x1600 + index * 0x100
        put(section, dll_rva, dll.encode() + b"\x00")
        struct.pack_into("<IIIII", section, index * 20, thunk_rva, 0, 0, dll_rva, thunk_rva)
        slot = 0
        for name in names:
            hint_rva = 0x1400 + (index * 16 + slot) * 0x40
            put(section, hint_rva, struct.pack("<H", slot) + name.encode() + b"\x00")
            struct.pack_into("<I", section, thunk_rva - SECTION_VA + slot * 4, hint_rva)
            slot += 1
        for ordinal in ordinals:
            struct.pack_into(
                "<I", section, thunk_rva - SECTION_VA + slot * 4, 0x80000000 | ordinal
            )
            slot += 1
    return make_pe({1: (SECTION_VA, len(spec) * 20 + 20)}, section)


def make_resources_pe():
    section = bytearray(0x1000)

    def directory(offset, entries, named=0):
        struct.pack_into("<IIHHHH", section, offset, 0, 0, 0, 0, named, len(entries))
        for index, (identifier, is_dir, target) in enumerate(entries):
            raw = 0x80000000 | target if is_dir else target
            struct.pack_into("<II", section, offset + 16 + index * 8, identifier, raw)

    manifest = (
        b'<?xml version="1.0"?><assembly manifestVersion="1.0" name="demo">'
        b'<requestedExecutionLevel level="asInvoker"/></assembly>'
    )
    directory(0, [(24, True, 0x40)])
    directory(0x40, [(1, True, 0x80)])
    directory(0x80, [(0x409, False, 0xC0)])
    struct.pack_into("<IIII", section, 0xC0, 0x1500, len(manifest), 0, 0)
    put(section, 0x1500, manifest)
    return make_pe({2: (SECTION_VA, 0x100)}, section), manifest


def der(tag: int, value: bytes) -> bytes:
    if len(value) < 128:
        return bytes((tag, len(value))) + value
    width = (len(value).bit_length() + 7) // 8
    return bytes((tag, 0x80 | width)) + len(value).to_bytes(width, "big") + value


def signed_blob():
    """A minimal PKCS#7-looking blob with a signingTime and a countersignature."""
    oid_signed = bytes.fromhex("2a864886f70d010702")
    oid_signing_time = bytes.fromhex("2a864886f70d010905")
    oid_counter = bytes.fromhex("2a864886f70d010906")
    attributes = der(
        0x31,
        der(0x30, der(0x06, oid_signing_time) + der(0x17, b"240101000000Z"))
        + der(0x30, der(0x06, oid_counter) + der(0x17, b"240102000000Z")),
    )
    return der(0x30, der(0x06, oid_signed) + der(0x31, attributes))


def make_signed_pe():
    payload = signed_blob()
    certificate = struct.pack("<IHH", 0, 0x0200, 2) + payload
    certificate += b"\x00" * ((-len(certificate)) % 8)
    certificate = struct.pack("<I", len(certificate)) + certificate[4:]
    table_offset = SECTION_RAW + 0x1000
    return make_pe({4: (table_offset, len(certificate))}) + certificate


def macho(commands, bits=64, cpu=0x01000007, file_type=2, endian="<"):
    magic = (0xFEEDFACF if bits == 64 else 0xFEEDFACE) if endian == "<" else (
        int.from_bytes(struct.pack("<I", 0xFEEDFACF if bits == 64 else 0xFEEDFACE), "big")
    )
    payload = b"".join(commands)
    header = struct.pack(
        endian + "IIIIIIII", magic, cpu, 3, file_type, len(commands), len(payload), 0, 0
    )
    return header + payload


def load_command(command, payload=b"", size=None):
    size = size or 8 + len(payload)
    return struct.pack("<II", command, size) + payload + b"\x00" * (size - 8 - len(payload))


def segment_command():
    header = struct.pack(
        "<II16sQQQQiiII",
        0x19,
        72 + 80,
        b"__TEXT\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        0x100000000,
        0x1000,
        0,
        0x1000,
        7,
        5,
        1,
        0,
    )
    section = struct.pack(
        "<16s16sQQIIIIIIII",
        b"_text\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        b"__TEXT\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        0x100000000,
        0x100,
        0,
        2,
        0,
        0,
        0x80000400,
        0,
        0,
        0,
    )
    return header + section


UUID = bytes(range(16))


def make_macho(with_signature=False):
    commands = [
        segment_command(),
        load_command(
            0xC,
            struct.pack("<IIII", 24, 0, 0x10000, 0x10000) + b"/usr/lib/libSystem.B.dylib\x00",
        ),
        load_command(
            0x18,
            struct.pack("<IIII", 24, 0, 0, 0)
            + b"@rpath/libfoo.framework/libfoo\x00",
        ),
        load_command(0x1C, struct.pack("<I", 12) + b"@executable_path/../Frameworks\x00"),
        load_command(0x1B, UUID),
    ]
    if not with_signature:
        return macho(commands)
    signature = make_signature()
    commands.append(load_command(0x1D, struct.pack("<II", 0, 0)))
    image = bytearray(macho(commands))
    signature_command = 32 + sum(len(command) for command in commands[:-1])
    signature_offset = 32 + sum(len(command) for command in commands)
    struct.pack_into("<II", image, signature_command + 8, signature_offset, len(signature))
    return bytes(image) + signature


def make_signature():
    identity = b"com.example.app\x00"
    code_directory = struct.pack(
        ">IIIIIIII",
        0xFADE0C02,
        48 + len(identity) + 32,
        0x20400,
        0,
        48 + len(identity),
        48,
        4,
        4,
    )
    code_directory += struct.pack(">I", 0x1000)
    code_directory += struct.pack(">BBBB", 20, 1, 0, 0)
    code_directory += struct.pack(">II", 0, 0) + identity + b"\x20" * 32
    entitlements = struct.pack(
        ">II",
        0xFADE0C03,
        8 + len(plistlib.dumps({"com.apple.security.cs.allow-jit": True})),
    ) + plistlib.dumps({"com.apple.security.cs.allow-jit": True})
    blobs = [code_directory, entitlements]
    count = len(blobs)
    index_size = 12 + count * 8
    offsets = []
    cursor = index_size
    for blob in blobs:
        offsets.append(cursor)
        cursor += len(blob)
    header = struct.pack(">III", 0xFADE0CC0, cursor, count)
    header += b"".join(
        struct.pack(">II", slot, offset) for slot, offset in zip((0, 2), offsets)
    )
    return header + b"".join(blobs)


def make_fat_macho():
    first = macho([segment_command(), load_command(0x1B, UUID)])
    second = macho(
        [segment_command(), load_command(0x1B, bytes(range(16, 32)))],
        cpu=0x0100000C,
    )
    header = b"\xca\xfe\xba\xbe" + struct.pack(">I", 2)
    first_offset = 8 + 2 * 20
    second_offset = first_offset + len(first)
    header += struct.pack(">IIIII", 0x01000007, 3, first_offset, len(first), 12)
    header += struct.pack(">IIIII", 0x0100000C, 0, second_offset, len(second), 12)
    return header + first + second


def uleb(value: int) -> bytes:
    result = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        result.append(byte | 0x80 if value else byte)
        if not value:
            return bytes(result)


def dwarf_sections():
    abbrev = (
        uleb(1)
        + uleb(0x2E)
        + b"\x00"
        + uleb(0x03)
        + uleb(0x0E)
        + uleb(0x11)
        + uleb(0x01)
        + uleb(0x12)
        + uleb(0x06)
        + uleb(0)
        + uleb(0)
        + b"\x00"
    )
    strings = b"my_func\x00"
    die = uleb(1) + struct.pack("<I", 0) + struct.pack("<Q", 0x1000) + struct.pack("<I", 0x20)
    info_body = struct.pack("<H", 4) + struct.pack("<I", 0) + b"\x08" + die + b"\x00"
    info = struct.pack("<I", len(info_body)) + info_body
    standards = bytes((0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1))
    header = bytes((1, 1, 1, 0xFB, 14, 13)) + standards
    header += b"/src\x00\x00" + b"main.c\x00" + uleb(1) + uleb(0) + uleb(0) + b"\x00"
    program = (
        b"\x00"
        + uleb(9)
        + b"\x02"
        + struct.pack("<Q", 0x1000)
        + bytes((13 + 10, 13 + 24))
        + b"\x00"
        + uleb(1)
        + b"\x01"
    )
    line_body = struct.pack("<H", 4) + struct.pack("<I", len(header)) + header + program
    line = struct.pack("<I", len(line_body)) + line_body
    return {
        ".debug_abbrev": abbrev,
        ".debug_str": strings,
        ".debug_info": info,
        ".debug_line": line,
    }


class AuthenticodeTests(unittest.TestCase):
    def test_valid_certificate_structure_and_both_timestamps(self):
        result = reverse_static.analyze_authenticode(make_signed_pe())
        self.assertTrue(result["structure_valid"])
        self.assertEqual(result["errors"], [])
        self.assertEqual(len(result["entries"]), 1)
        entry = result["entries"][0]
        self.assertEqual(entry["certificate_type"], 2)
        self.assertTrue(entry["der_signed_data"])
        self.assertEqual(entry["oid_summary"]["signingTime"], 1)
        self.assertEqual(entry["oid_summary"]["countersignature"], 1)
        self.assertEqual(
            [stamp["normalized"] for stamp in result["timestamps"]],
            ["2024-01-02T00:00:00Z", "2024-01-01T00:00:00Z"],
        )

    def test_bad_certificate_length_is_reported_without_raising(self):
        image = bytearray(make_signed_pe())
        table = SECTION_RAW + 0x1000
        struct.pack_into("<I", image, table, 4)
        result = reverse_static.analyze_authenticode(bytes(image))
        self.assertFalse(result["structure_valid"])
        self.assertTrue(any("invalid WIN_CERTIFICATE length" in note for note in result["errors"]))


class ImportTests(unittest.TestCase):
    def test_imports_split_by_name_and_ordinal(self):
        parsed = reverse_static.pe_imports(make_imports_pe([("KERNEL32.dll", ["ExitProcess"], [42])]))
        self.assertEqual(parsed["by_name"], ["KERNEL32.dll!ExitProcess"])
        self.assertEqual(parsed["by_ordinal"], ["KERNEL32.dll#42"])
        self.assertEqual(parsed["dlls"], ["KERNEL32.dll"])
        self.assertEqual(parsed["counts"]["by_name"], 1)

    def test_compare_reports_added_and_removed_per_mode(self):
        first = make_imports_pe([("KERNEL32.dll", ["ExitProcess"], [42])])
        second = make_imports_pe(
            [("KERNEL32.dll", ["GetLastError"], [7]), ("USER32.dll", ["MessageBoxA"], [])]
        )
        compared = reverse_static.compare_pe_imports(first, second)
        self.assertEqual(compared["added_by_name"], ["KERNEL32.dll!GetLastError", "USER32.dll!MessageBoxA"])
        self.assertEqual(compared["removed_by_name"], ["KERNEL32.dll!ExitProcess"])
        self.assertEqual(compared["added_by_ordinal"], ["KERNEL32.dll#7"])
        self.assertEqual(compared["removed_by_ordinal"], ["KERNEL32.dll#42"])
        self.assertEqual(compared["summary"]["dlls_added"], 1)
        json.dumps(compared)

    def test_compare_accepts_normalized_mappings(self):
        left = {"by_name": ["a!one"], "by_ordinal": ["a#1"]}
        right = {"by_name": ["a!two"], "by_ordinal": []}
        compared = reverse_static.compare_pe_imports(left, right)
        self.assertEqual(compared["summary"]["added_by_name"], 1)
        self.assertEqual(compared["summary"]["removed_by_ordinal"], 1)

    def test_delay_imports_libraries_and_rva_based_flag(self):
        section = bytearray(0x1000)
        struct.pack_into(
            "<IIIIIIII", section, 0, 1, 0x1200, 0, 0x1300, 0x1300, 0, 0, 0
        )
        put(section, 0x1200, b"USER32.dll\x00")
        struct.pack_into("<H", section, 0x400, 5)
        put(section, 0x1402, b"MessageBoxA\x00")
        struct.pack_into("<II", section, 0x300, 0x1400, 0)
        parsed = reverse_static.pe_delay_imports(
            make_pe({13: (SECTION_VA, 32)}, section)
        )
        self.assertEqual(parsed["libraries"], ["USER32.dll"])
        descriptor = parsed["descriptors"][0]
        self.assertTrue(descriptor["rva_based"])
        self.assertEqual(descriptor["entries"][0]["name"], "MessageBoxA")


class RelocationResourceTests(unittest.TestCase):
    def test_relocations_flag_unknown_type(self):
        section = bytearray(0x1000)
        block = struct.pack("<II", SECTION_VA, 12) + struct.pack(
            "<HH", 0x0300, 0x9003
        )
        put(section, SECTION_VA, block)
        parsed = reverse_static.pe_relocations(make_pe({5: (SECTION_VA, len(block))}, section))
        self.assertEqual(parsed["entry_count"], 2)
        self.assertEqual(parsed["blocks"][0]["page_rva"], SECTION_VA)
        self.assertEqual(parsed["invalid"], [
            {"offset": SECTION_RAW + 10, "reason": "unknown relocation type", "value": 9}
        ])

    def test_resources_grouped_by_type_language_and_size(self):
        image, manifest = make_resources_pe()
        parsed = reverse_static.pe_resources(image)
        self.assertEqual(parsed["by_type"], {"24": 1})
        self.assertEqual(parsed["by_language"], {"1033": 1})
        self.assertEqual(parsed["by_type_size"], {"24": len(manifest)})
        resource = parsed["resources"][0]
        self.assertEqual(resource["type"], 24)
        self.assertEqual(resource["language"], 0x409)
        self.assertEqual(resource["file_offset"], SECTION_RAW + 0x500)

    def test_manifest_extracted_from_resource(self):
        image, _manifest = make_resources_pe()
        parsed = reverse_static.pe_manifests(image)
        self.assertEqual(len(parsed["manifests"]), 1)
        manifest = parsed["manifests"][0]
        self.assertEqual(manifest["source"], "resource")
        self.assertEqual(manifest["identity"]["name"], "demo")
        self.assertEqual(manifest["requested_execution_level"]["level"], "asInvoker")

    def test_manifest_raw_scan_fallback(self):
        section = b'<?xml version="1.0"?><assembly name="raw"><description>x</description></assembly>'
        parsed = reverse_static.pe_manifests(make_pe(section_data=section))
        self.assertEqual(parsed["manifests"][0]["source"], "raw_scan")
        self.assertEqual(parsed["manifests"][0]["identity"]["name"], "raw")

    def test_subsystem_versus_imports(self):
        section = bytearray(0x1000)
        put(section, 0x1200, b"USER32.dll\x00")
        struct.pack_into("<IIIII", section, 0, SECTION_VA + 0x300, 0, 0, 0x1200, SECTION_VA + 0x300)
        struct.pack_into("<I", section, 0x300, 0)
        image = make_pe({1: (SECTION_VA, 20)}, section, subsystem=3)
        report = reverse_static.pe_subsystem_consistency(image)
        self.assertEqual(report["subsystem_name"], "windows_console")
        self.assertFalse(report["consistent"])
        self.assertEqual(report["gui_imports"], ["user32.dll"])
        self.assertEqual(report["findings"][0]["kind"], "console_with_gui_imports")


class MachOTests(unittest.TestCase):
    def test_expanded_segments_and_sections(self):
        parsed = reverse_static.macho_segments(make_macho())
        self.assertEqual(parsed["header"]["bits"], 64)
        self.assertEqual(parsed["commands"][0]["name"], "LC_SEGMENT_64")
        segment = parsed["segments"][0]
        self.assertEqual(segment["name"], "__TEXT")
        self.assertEqual(segment["vm_address"], 0x100000000)
        self.assertEqual(segment["max_protection"], 7)
        self.assertEqual(segment["init_protection"], 5)
        self.assertEqual(segment["section_count"], 1)
        self.assertEqual(segment["sections"][0]["sectname"], "_text")
        self.assertEqual(segment["sections"][0]["size"], 0x100)

    def test_fat_slices_compared_by_architecture(self):
        compared = reverse_static.macho_fat_compare(make_fat_macho())
        self.assertEqual(compared["slice_count"], 2)
        self.assertEqual(compared["slices"][0]["cpu"], "0x01000007")
        self.assertEqual(compared["slices"][1]["cpu"], "0x0100000c")
        self.assertEqual([item["field"] for item in compared["differences"]], ["uuids"])

    def test_code_signature_and_entitlements(self):
        image = make_macho(with_signature=True)
        signature = reverse_static.macho_code_signature(image)
        self.assertTrue(signature["structure_valid"])
        self.assertEqual(signature["superblob"]["magic_name"], "embedded_signature")
        self.assertEqual(signature["blobs"][0]["slot_name"], "CodeDirectory")
        self.assertEqual(signature["blobs"][0]["code_directory"]["identity"], "com.example.app")
        entitlements = reverse_static.macho_entitlements(image)
        self.assertTrue(entitlements["entitlements_present"])
        self.assertEqual(
            entitlements["entitlements"][0]["key"], "com.apple.security.cs.allow-jit"
        )

    def test_libraries_classified(self):
        parsed = reverse_static.macho_libraries(make_macho())
        self.assertEqual(parsed["frameworks"], ["@rpath/libfoo.framework/libfoo"])
        self.assertEqual(parsed["dylibs"], ["/usr/lib/libSystem.B.dylib"])
        weak = next(item for item in parsed["libraries"] if item["is_weak"])
        self.assertEqual(weak["kind"], "framework")

    def test_rpaths_and_load_path_prefixes(self):
        parsed = reverse_static.macho_rpaths(make_macho())
        self.assertEqual(parsed["rpaths"][0]["path"], "@executable_path/../Frameworks")
        prefixes = {item["path"]: item["prefix"] for item in parsed["load_paths"]}
        self.assertEqual(prefixes["@rpath/libfoo.framework/libfoo"], "@rpath")
        self.assertEqual(prefixes["/usr/lib/libSystem.B.dylib"], "absolute")

    def test_debug_uuid_match_and_mismatch(self):
        image = make_macho()
        matched = reverse_static.compare_debug_uuid(image, {"uuid": UUID.hex()})
        self.assertTrue(matched["matched"])
        self.assertEqual(matched["binary_uuids"], ["00010203-0405-0607-0809-0a0b0c0d0e0f"])
        mismatched = reverse_static.compare_debug_uuid(image, bytes(range(16, 32)))
        self.assertFalse(mismatched["matched"])


class DwarfTests(unittest.TestCase):
    def test_line_program_rows_and_symbol_association(self):
        sections = dwarf_sections()
        result = reverse_static.import_dwarf_symbols(sections)
        self.assertEqual(result["line_row_count"], 3)
        self.assertEqual(result["symbol_count"], 1)
        symbol = result["symbols"][0]
        self.assertEqual(symbol["name"], "my_func")
        self.assertEqual(symbol["low_pc"], 0x1000)
        self.assertEqual(symbol["high_pc"], 0x1020)
        self.assertEqual(symbol["source_file"], "main.c")
        self.assertEqual(symbol["source_directory"], "/src")
        self.assertEqual(symbol["source_line"], 6)

    def test_symbol_limit_truncates(self):
        result = reverse_static.import_dwarf_symbols(dwarf_sections(), max_symbols=0)
        self.assertEqual(result["symbols"], [])
        self.assertTrue(result["truncated"])

    def test_missing_dwarf_sections_are_reported(self):
        result = reverse_static.import_dwarf_symbols(b"not an executable")
        self.assertEqual(result["symbols"], [])
        self.assertTrue(any("debug_info" in note for note in result["errors"]))


class IndexAndEntropyTests(unittest.TestCase):
    def test_strings_indexed_by_section_and_offset(self):
        section = b"ALPHA\x00BETA\x00"
        indexed = reverse_static.index_strings(make_pe(section_data=section))
        section_items = [item for item in indexed["items"] if item["section"] == ".text"]
        self.assertEqual(indexed["by_section"][".text"], 2)
        self.assertEqual(
            [(item["offset"], item["preview"]) for item in section_items],
            [(SECTION_RAW, "ALPHA"), (SECTION_RAW + 6, "BETA")],
        )
        self.assertEqual(section_items[0]["encoding"], "ascii")
        json.dumps(indexed)

    def test_explicit_section_spans_and_string_limit(self):
        indexed = reverse_static.index_strings(
            b"abcdefgh", sections=[{"name": ".rodata", "file_offset": 0, "raw_size": 8}],
            min_length=8, max_strings=0,
        )
        self.assertEqual(indexed["sections"][0]["name"], ".rodata")
        self.assertEqual(indexed["indexed"], 0)
        self.assertTrue(indexed["truncated"])

    def test_entropy_with_configurable_window_and_step(self):
        result = reverse_static.entropy_windows(b"\x00" * 8 + bytes(range(8)), window_size=8, step=8)
        self.assertEqual(result["window_count"], 2)
        self.assertEqual([item["entropy"] for item in result["windows"]], [0.0, 3.0])
        self.assertEqual(result["max_entropy_offset"], 8)
        self.assertEqual(result["peaks"][0]["offset"], 8)

    def test_entropy_rejects_invalid_options(self):
        with self.assertRaises(ValueError):
            reverse_static.entropy_windows(b"abc", window_size=0)
        with self.assertRaises(ValueError):
            reverse_static.entropy_windows(b"abc", window_size=4, step=0)
        with self.assertRaises(ValueError):
            reverse_static.index_strings(b"abc", min_length=0)


class RobustnessTests(unittest.TestCase):
    def test_all_public_readers_accept_empty_and_garbage_bytes(self):
        readers = (
            reverse_static.analyze_authenticode,
            reverse_static.pe_imports,
            reverse_static.pe_delay_imports,
            reverse_static.pe_relocations,
            reverse_static.pe_resources,
            reverse_static.pe_manifests,
            reverse_static.pe_subsystem_consistency,
            reverse_static.macho_segments,
            reverse_static.macho_fat_compare,
            reverse_static.macho_entitlements,
            reverse_static.macho_code_signature,
            reverse_static.macho_libraries,
            reverse_static.macho_rpaths,
            reverse_static.index_strings,
            reverse_static.entropy_windows,
        )
        for payload in (b"", b"garbage input with no structure at all"):
            for reader in readers:
                with self.subTest(reader=reader.__name__, payload=payload[:8]):
                    report = reader(payload)
                    self.assertIsInstance(report, dict)
                    json.dumps(report)

    def test_compare_reports_malformed_inputs(self):
        report = reverse_static.compare_pe_imports(b"", b"")
        self.assertTrue(report["errors"])
        json.dumps(report)


if __name__ == "__main__":
    unittest.main()
