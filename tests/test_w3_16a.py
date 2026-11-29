"""Synthetic tests for the offline static reverse helpers (G-0754..G-0767).

Every fixture below is a short in-memory byte string or JSON document built
by this module: no sample is executed, no network is used and no real person
or private data is involved.
"""

import json
import struct
import unittest

from garbage_intel import reverse_static


def u16(value):
    return struct.pack("<H", value)


def u32(value):
    return struct.pack("<I", value)


def u64(value):
    return struct.pack("<Q", value)


def align4(value):
    return value + b"\x00" * ((-len(value)) % 4)


def der_oid(dotted):
    numbers = [int(part) for part in dotted.split(".")]
    body = bytes([numbers[0] * 40 + numbers[1]])
    for number in numbers[2:]:
        pieces = [number & 0x7F]
        number >>= 7
        while number:
            pieces.append((number & 0x7F) | 0x80)
            number >>= 7
        body += bytes(reversed(pieces))
    return bytes([0x06, len(body)]) + body


def der_sequence(*parts):
    body = b"".join(parts)
    return bytes([0x30, len(body)]) + body


def build_elf():
    """Build a small, internally consistent little-endian ELF64 buffer."""
    dynstr = bytearray(b"\x00")

    def add_string(text):
        offset = len(dynstr)
        dynstr.extend(text.encode("ascii") + b"\x00")
        return offset

    libc = add_string("libc.so.6")
    printf = add_string("printf")
    main = add_string("main")
    soname = add_string("libdemo.so")
    runpath = add_string("$ORIGIN/lib")

    dynsym = b"\x00" * 24
    dynsym += u32(printf) + bytes([0x12, 0]) + u16(0) + u64(0) + u64(0)
    dynsym += u32(main) + bytes([0x12, 0]) + u16(1) + u64(0x1000) + u64(0x20)
    relocation = u64(0x2000) + u64((2 << 32) | 1) + u64(0)

    def dynamic(tag, value):
        return u64(tag) + u64(value)

    dynamic_table = b"".join(
        (
            dynamic(1, libc),                 # DT_NEEDED
            dynamic(5, 0x3000),               # DT_STRTAB
            dynamic(10, len(dynstr)),         # DT_STRSZ
            dynamic(14, soname),              # DT_SONAME
            dynamic(29, runpath),             # DT_RUNPATH
            dynamic(0x6FFFFFFB, 0x40009),     # DT_FLAGS_1: NOW|ORIGIN|PIE
            b"\x00" * 16,                     # DT_NULL
        )
    )

    def note(name, kind, desc):
        named = align4(name + b"\x00")
        return u32(len(name) + 1) + u32(len(desc)) + u32(kind) + named + align4(desc)

    build_id = note(b"GNU", 3, bytes(range(20)))
    prop = note(b"GNU", 0xC0000002, u32(0x3))

    names = [b"", b".text", b".dynstr", b".dynsym", b".rela.dyn", b".dynamic",
             b".note.gnu.build-id", b".note.gnu.property", b".shstrtab"]
    shstrtab = bytearray(b"\x00")
    name_offsets = [0]
    for name in names[1:]:
        name_offsets.append(len(shstrtab))
        shstrtab.extend(name + b"\x00")

    blobs = bytearray()

    def append(data, alignment=8):
        while len(blobs) % alignment:
            blobs.append(0)
        offset = len(blobs)
        blobs.extend(data)
        return offset

    dynstr_off = append(dynstr)
    dynsym_off = append(dynsym)
    rela_off = append(relocation)
    dynamic_off = append(dynamic_table)
    build_id_off = append(build_id, 4)
    prop_off = append(prop, 4)
    shstrtab_off = append(shstrtab, 1)
    while len(blobs) % 8:
        blobs.append(0)

    phnum = 7
    file_base = 64 + phnum * 56
    shoff = file_base + len(blobs)

    def file_offset(blob_offset):
        return file_base + blob_offset

    def phdr(kind, flags, offset, vaddr, filesz, memsz, alignment):
        return (u32(kind) + u32(flags) + u64(offset) + u64(vaddr) + u64(vaddr)
                + u64(filesz) + u64(memsz) + u64(alignment))

    segments = b"".join(
        (
            phdr(1, 5, 0, 0, file_base, file_base, 0x1000),
            phdr(1, 6, 0, 0x1000, 0, 0x1000, 0x1000),
            phdr(2, 6, file_offset(dynamic_off), 0x2000 + dynamic_off,
                 len(dynamic_table), len(dynamic_table), 8),
            phdr(4, 4, file_offset(build_id_off), 0x4000, prop_off + len(prop) - build_id_off,
                 prop_off + len(prop) - build_id_off, 4),
            phdr(0x6474E551, 6, 0, 0, 0, 0, 0x10),
            phdr(0x6474E552, 6, 0x1000, 0x2000, 0, 0x100, 1),
            phdr(0x6474E553, 4, file_offset(prop_off), 0x5000 + prop_off % 8,
                 len(prop), len(prop), 8),
        )
    )

    def shdr(name, kind, flags, addr, offset, size, link=0, info=0, entry_size=0):
        return (u32(name) + u32(kind) + u64(flags) + u64(addr) + u64(offset)
                + u64(size) + u32(link) + u32(info) + u64(1) + u64(entry_size))

    section_headers = b"".join(
        (
            shdr(0, 0, 0, 0, 0, 0),
            shdr(name_offsets[1], 1, 6, 0x1000, 0, 0x100),
            shdr(name_offsets[2], 3, 2, 0x3000, file_offset(dynstr_off), len(dynstr)),
            shdr(name_offsets[3], 11, 2, 0x4000, file_offset(dynsym_off), len(dynsym), link=2, entry_size=24),
            shdr(name_offsets[4], 4, 2, 0x5000, file_offset(rela_off), len(relocation), link=3, entry_size=24),
            shdr(name_offsets[5], 6, 3, 0x2000 + dynamic_off, file_offset(dynamic_off),
                 len(dynamic_table), link=2, entry_size=16),
            shdr(name_offsets[6], 7, 2, 0x6000, file_offset(build_id_off), len(build_id)),
            shdr(name_offsets[7], 0x6FFFFFF8, 2, 0x7000, file_offset(prop_off), len(prop)),
            shdr(name_offsets[8], 3, 0, 0, file_offset(shstrtab_off), len(shstrtab)),
        )
    )

    header = (b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
              + u16(2) + u16(62) + u32(1) + u64(0) + u64(64) + u64(shoff)
              + u32(0) + u16(64) + u16(56) + u16(phnum) + u16(64)
              + u16(len(names)) + u16(8))
    return bytes(header + segments + blobs + section_headers)


def build_pe(with_signature=True):
    """Build a small PE32 buffer with import, export and security directories."""
    data = bytearray(0x2000)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    pe = 0x80
    data[pe : pe + 4] = b"PE\x00\x00"
    struct.pack_into("<H", data, pe + 4, 0x014C)
    struct.pack_into("<H", data, pe + 6, 3)
    struct.pack_into("<H", data, pe + 20, 224)
    optional = pe + 24
    struct.pack_into("<H", data, optional, 0x010B)
    struct.pack_into("<I", data, optional + 92, 16)
    directory_base = optional + 96

    def set_directory(index, rva, size):
        struct.pack_into("<II", data, directory_base + index * 8, rva, size)

    set_directory(0, 0x3000, 40)
    set_directory(1, 0x2000, 40)
    set_directory(13, 0, 0)

    section_table = optional + 224
    for index, (name, va, raw, raw_size) in enumerate(
        ((b".text", 0x1000, 0x400, 0x400),
         (b".idata", 0x2000, 0x800, 0x400),
         (b".edata", 0x3000, 0xC00, 0x400))
    ):
        base = section_table + index * 40
        data[base : base + 8] = name.ljust(8, b"\x00")
        struct.pack_into("<IIII", data, base + 8, 0x1000, va, raw_size, raw)

    def dword(offset, value):
        struct.pack_into("<I", data, offset, value)

    # Import descriptors and thunks.
    dword(0x800, 0x2100)
    dword(0x80C, 0x2200)
    dword(0x810, 0x2110)
    dword(0x814, 0x2120)
    dword(0x820, 0x2240)
    dword(0x824, 0x2130)
    dword(0x900, 0x2300)
    dword(0x904, 0x80000005)
    dword(0x920, 0x2310)
    data[0xA00 : 0xA00 + 13] = b"KERNEL32.dll\x00"
    data[0xA40 : 0xA40 + 11] = b"user32.dll\x00"
    struct.pack_into("<H", data, 0xB00, 0)
    data[0xB02 : 0xB02 + 12] = b"ExitProcess\x00"
    struct.pack_into("<H", data, 0xB10, 0)
    data[0xB12 : 0xB12 + 12] = b"MessageBoxA\x00"

    # Export directory.
    dword(0xC0C, 0x3100)
    dword(0xC10, 1)
    dword(0xC14, 2)
    dword(0xC18, 2)
    dword(0xC1C, 0x3200)
    dword(0xC20, 0x3210)
    dword(0xC24, 0x3220)
    data[0xD00 : 0xD00 + 9] = b"demo.dll\x00"
    dword(0xE00, 0x1000)
    dword(0xE04, 0x1100)
    dword(0xE10, 0x3300)
    dword(0xE14, 0x3310)
    struct.pack_into("<HH", data, 0xE20, 0, 1)
    data[0xF00 : 0xF00 + 7] = b"func_a\x00"
    data[0xF10 : 0xF10 + 7] = b"func_b\x00"

    if with_signature:
        pkcs7 = der_sequence(der_oid("1.2.840.113549.1.7.2"),
                             der_sequence(der_oid("2.16.840.1.101.3.4.2.1")))
        certificate = u32(8 + len(pkcs7)) + u16(0x0200) + u16(0x0002) + pkcs7
        data[0x1400 : 0x1400 + len(certificate)] = certificate
        set_directory(4, 0x1400, len(certificate))
    return bytes(data)


class ExternalReportTests(unittest.TestCase):
    def test_xrefs_from_json_and_function_records(self):
        report = {
            "xrefs": [
                {"source": {"name": "main", "address": 4096}, "target": {"address": 8192}, "kind": "call"},
                {"from": "0x1000", "to": "helper", "site": "0x1010"},
            ],
            "functions": [
                {"name": "main", "address": 4096, "size": 32},
                {"name": "helper", "address": 8192, "size": 16},
            ],
        }
        result = reverse_static.import_xrefs(report, report["functions"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["xrefs"][0]["source"], "main")
        self.assertEqual(result["xrefs"][0]["target_address"], 8192)
        self.assertEqual(result["xrefs"][1]["source"], "main")
        self.assertEqual(result["xrefs"][1]["target"], "helper")
        self.assertEqual(len(reverse_static.xrefs_for_function(result, 4096)), 2)
        incoming = reverse_static.xrefs_for_function(result, 8192, as_target=True)
        self.assertEqual(len(incoming), 1)
        self.assertEqual(incoming[0]["source"], "main")

    def test_annotations_keep_text_and_address_only(self):
        report = {"labels": [
            {"address": "0x1000", "text": "local buffer", "kind": "label", "author": "ignored"},
            {"address": 4096, "comment": "check length", "scope": "function"},
            {"comment": "no address", "address": None},
        ]}
        result = reverse_static.import_annotations(json.dumps(report))
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["annotations"][0]["kind"], "label")
        self.assertEqual(result["annotations"][0]["address"], 4096)
        self.assertEqual(result["annotations"][1]["address_hex"], "0x1000")
        self.assertTrue(all("author" not in item for item in result["annotations"]))

    def test_function_map_comparison_and_layout_changes(self):
        old = {"functions": [
            {"name": "main", "address": 4096, "size": 32, "section": ".text"},
            {"name": "gone", "address": 4224, "size": 16, "section": ".text"},
        ]}
        new = {"functions": [
            {"name": "main", "address": 8192, "size": 48, "section": ".text"},
            {"name": "fresh", "address": 9000, "size": 8, "section": ".text"},
        ]}
        sections = [{"name": ".text", "address": 4096, "size": 8192, "offset": 1024}]
        result = reverse_static.compare_function_maps(old, new,
                                                       sections_old=sections,
                                                       sections_new=sections)
        self.assertEqual(result["summary"]["removed"], 1)
        self.assertEqual(result["summary"]["added"], 1)
        statuses = {item["name"]: item["status"] for item in result["functions"]}
        self.assertEqual(statuses["main"], "size_and_offset_changed")
        main = next(item for item in result["functions"] if item["name"] == "main")
        self.assertEqual(main["matched_by"], "name")
        changes = reverse_static.function_layout_changes(result)
        self.assertEqual(changes["count"], 1)
        self.assertEqual(changes["changes"][0]["size_delta"], 16)
        self.assertEqual(changes["changes"][0]["file_offset_delta"], 4096)

    def test_binary_diff_regions_and_summary(self):
        report = {"regions": [
            {"old_offset": 16, "new_offset": 16, "size": 32, "kind": "modified"},
            {"old_offset": 32, "new_offset": 48, "size": 16, "kind": "modified"},
            {"old_offset": 128, "size": 4, "kind": "removed"},
        ]}
        imported = reverse_static.import_binary_diff(json.dumps(report))
        self.assertEqual(imported["count"], 3)
        summary = reverse_static.summarize_binary_diff(imported)
        self.assertEqual(summary["total_bytes"], 52)
        self.assertEqual(summary["by_kind"], {"modified": 2, "removed": 1})
        self.assertEqual(summary["overlaps"][0]["side"], "old")


class SymbolTests(unittest.TestCase):
    def test_elf_symbol_index(self):
        result = reverse_static.index_symbols(build_elf())
        self.assertEqual(result["format"], "elf")
        exported = [item["name"] for item in result["exported"]]
        imported = [item["name"] for item in result["imported"]]
        self.assertIn("main", exported)
        self.assertIn("printf", imported)
        self.assertEqual(result["libraries"], ["libc.so.6"])

    def test_pe_symbol_index(self):
        result = reverse_static.index_symbols(build_pe())
        self.assertEqual(result["format"], "pe")
        exported = {item["name"]: item["ordinal"] for item in result["exported"]}
        self.assertEqual(exported, {"func_a": 1, "func_b": 2})
        libraries = {item["library"] for item in result["imported"]}
        self.assertEqual(libraries, {"KERNEL32.dll", "user32.dll"})
        by_ordinal = [item for item in result["imported"] if item["by_ordinal"]]
        self.assertEqual(len(by_ordinal), 1)
        self.assertEqual(by_ordinal[0]["ordinal"], 5)

    def test_import_table_comparison(self):
        old = {"libraries": ["KERNEL32.dll"], "imported": [
            {"library": "KERNEL32.dll", "name": "ExitProcess"},
            {"library": "KERNEL32.dll", "name": "GetLastError"},
        ]}
        new = {"libraries": ["user32.dll"], "imported": [
            {"library": "user32.dll", "name": "MessageBoxA"},
        ]}
        result = reverse_static.compare_import_tables(old, new)
        self.assertEqual(result["libraries_added"], ["user32.dll"])
        self.assertEqual(result["libraries_removed"], ["KERNEL32.dll"])
        self.assertEqual(result["symbols_removed"]["KERNEL32.dll"],
                         ["ExitProcess", "GetLastError"])
        self.assertEqual(result["symbols_added"]["user32.dll"], ["MessageBoxA"])


class ElfStructureTests(unittest.TestCase):
    def test_relocations_resolve_symbol_names(self):
        result = reverse_static.elf_relocations(build_elf())
        self.assertEqual(result["count"], 1)
        entry = result["relocations"][0]
        self.assertEqual(entry["section"], ".rela.dyn")
        self.assertEqual(entry["symbol"], "main")
        self.assertEqual(entry["symbol_index"], 2)
        self.assertEqual(entry["style"], "RELA")

    def test_security_sections_decode_stack_relro_and_property(self):
        result = reverse_static.elf_security_sections(build_elf())
        self.assertTrue(result["stack"]["present"])
        self.assertFalse(result["stack"]["executable"])
        self.assertTrue(result["stack"]["writable"])
        self.assertTrue(result["relro"]["present"])
        self.assertTrue(result["relro"]["binding_now_requested"])
        self.assertTrue(result["property"]["present"])
        self.assertIn("IBT", result["property"]["features"])
        self.assertIn("SHSTK", result["property"]["features"])

    def test_dynamic_entries_and_dependencies(self):
        result = reverse_static.elf_dynamic(build_elf())
        self.assertEqual(result["dependencies"], ["libc.so.6"])
        self.assertEqual(result["soname"], "libdemo.so")
        self.assertEqual(result["runpath"], "$ORIGIN/lib")
        self.assertTrue(result["bind_now"])
        self.assertIn("ORIGIN", result["flags_1"])
        self.assertIn("PIE", result["flags_1"])
        self.assertTrue(any(item["tag_name"] == "NEEDED" for item in result["entries"]))

    def test_segment_anomalies_detect_overlap(self):
        data = bytearray(build_elf())
        # Inflate the first PT_LOAD virtual range so it overlaps the second.
        struct.pack_into("<Q", data, 64 + 32, 0x200000)
        struct.pack_into("<Q", data, 64 + 40, 0x200000)
        result = reverse_static.elf_segment_anomalies(bytes(data))
        kinds = {item["kind"] for item in result["anomalies"]}
        self.assertIn("overlapping_virtual_load_segments", kinds)

    def test_notes_include_build_id(self):
        result = reverse_static.elf_notes(build_elf())
        self.assertEqual(result["build_ids"], [bytes(range(20)).hex()])
        names = {item["name"] for item in result["notes_found"]}
        self.assertIn("GNU", names)


class PeStructureTests(unittest.TestCase):
    def test_all_data_directories_are_reported(self):
        result = reverse_static.pe_data_directories(build_pe())
        self.assertEqual(result["count"], 16)
        by_name = {item["name"]: item for item in result["directories"]}
        self.assertEqual(by_name["IMPORT"]["file_offset"], 0x800)
        self.assertEqual(by_name["SECURITY"]["file_offset"], 0x1400)
        self.assertTrue(by_name["SECURITY"]["within_file"])
        self.assertFalse(by_name["DELAY_IMPORT"]["declared"])

    def test_authenticode_separates_embedded_and_catalog(self):
        embedded = reverse_static.pe_authenticode(build_pe())
        self.assertEqual(embedded["signature_location"], "embedded")
        self.assertEqual(embedded["count"], 1)
        self.assertTrue(embedded["embedded"][0]["pkcs7"]["signed_data"])
        self.assertIn("sha256", embedded["embedded"][0]["pkcs7"]["oids"])
        self.assertFalse(embedded["embedded"][0]["pkcs7"]["verified"])
        self.assertIsNone(embedded["catalog"])

        catalog = reverse_static.pe_authenticode(
            build_pe(), {"reference": "external.catalog", "digest_sha256": "ab" * 32}
        )
        self.assertEqual(catalog["signature_location"], "embedded_and_catalog_reference")
        self.assertFalse(catalog["catalog"]["embedded_in_pe"])
        self.assertEqual(catalog["catalog"]["reference"], "external.catalog")
        self.assertEqual(len(catalog["certificates"]), 1)

    def test_unsigned_pe_reports_no_embedded_signature(self):
        result = reverse_static.pe_authenticode(build_pe(with_signature=False))
        self.assertEqual(result["signature_location"], "no_embedded_signature")
        self.assertEqual(result["count"], 0)


class MalformedInputTests(unittest.TestCase):
    def test_non_binary_buffers_return_empty_results(self):
        junk = b"this is not an ELF or PE file"
        for function in (reverse_static.elf_relocations, reverse_static.elf_dynamic,
                         reverse_static.elf_segment_anomalies, reverse_static.elf_notes,
                         reverse_static.pe_data_directories, reverse_static.pe_authenticode):
            result = function(junk)
            self.assertEqual(result["count"], 0)
        security = reverse_static.elf_security_sections(junk)
        self.assertIsNone(security["stack"])
        index = reverse_static.index_symbols(junk)
        self.assertEqual(index["format"], "unknown")

    def test_invalid_reports_are_skipped(self):
        self.assertEqual(reverse_static.import_xrefs("{not json")[ "count"], 0)
        self.assertEqual(reverse_static.import_annotations("")[ "count"], 0)
        self.assertEqual(reverse_static.import_binary_diff({})["count"], 0)
        self.assertEqual(reverse_static.compare_function_maps([], [])["count"], 0)
        with self.assertRaises(ValueError):
            reverse_static.compare_function_maps([], [], match_by="anything")
        with self.assertRaises(TypeError):
            reverse_static.elf_notes("not bytes")


if __name__ == "__main__":
    unittest.main()
