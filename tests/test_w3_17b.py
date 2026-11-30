"""Synthetic static-triage fixtures: no sample, person or network is involved."""

import ast
import base64
import io
import json
import struct
import unittest
import uuid
import zipfile
import zlib
from pathlib import Path

import garbage_intel.static_triage as triage
from garbage_intel.errors import ValidationError
from tests.builders import compound_file
from garbage_intel.static_triage import (
    certificate_provenance,
    declared_attachments,
    elf_dynamic_dependencies,
    embedded_certificate_chains,
    expansion_budget,
    exported_symbols,
    header_size_consistency,
    high_entropy_resources,
    import_olevba_report,
    office_external_references,
    ole_object_inventory,
    package_tree,
    pdf_javascript_catalog,
    signature_inventory,
    signature_timestamp_review,
    svg_script_catalog,
)


def elf64():
    """Minimal ELF64 with a dynamic table, dynamic strings and dynamic symbols."""

    names = [".shstrtab", ".dynstr", ".dynsym", ".dynamic"]
    shstr = bytearray(b"\x00")
    name_at = {}
    for name in names:
        name_at[name] = len(shstr)
        shstr += name.encode("ascii") + b"\x00"
    strings = bytearray(b"\x00")
    string_at = {}
    for value in (
        "libcurl.so.4", "libcrypto.so.3", "libc.so.6", "socket",
        "EVP_aes_256_cbc", "connect", "AES_encrypt", "printf",
    ):
        string_at[value] = len(strings)
        strings += value.encode("ascii") + b"\x00"
    symbols = bytearray(24)  # STN_UNDEF
    for name, shndx, binding, kind, value in (
        ("socket", 0, 1, 2, 0),
        ("EVP_aes_256_cbc", 0, 1, 2, 0),
        ("connect", 1, 1, 2, 0x1200),
        ("AES_encrypt", 1, 2, 2, 0x1300),
        ("printf", 0, 1, 2, 0),
    ):
        symbols += struct.pack(
            "<IBBHQQ", string_at[name], (binding << 4) | kind, 0, shndx, value, 0
        )
    dynamic = bytearray()
    for library in ("libcurl.so.4", "libcrypto.so.3", "libc.so.6"):
        dynamic += struct.pack("<QQ", 1, string_at[library])
    dynamic += struct.pack("<QQ", 14, string_at["libcurl.so.4"])
    dynamic += struct.pack("<QQ", 0, 0)

    blob = bytearray()
    offsets = {}
    for key, payload in (
        ("shstrtab", bytes(shstr)),
        ("dynstr", bytes(strings)),
        ("dynsym", bytes(symbols)),
        ("dynamic", bytes(dynamic)),
    ):
        while len(blob) % 8:
            blob.append(0)
        offsets[key] = 64 + len(blob)
        blob += payload
    while len(blob) % 8:
        blob.append(0)
    shoff = 64 + len(blob)

    sections = [
        (0, 0, 0, 0, 0, 0),
        (name_at[".shstrtab"], 3, 0, offsets["shstrtab"], len(shstr), 0),
        (name_at[".dynstr"], 3, 0, offsets["dynstr"], len(strings), 0),
        (name_at[".dynsym"], 11, 0, offsets["dynsym"], len(symbols), 24),
        (name_at[".dynamic"], 6, 0, offsets["dynamic"], len(dynamic), 16),
    ]
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    header = struct.pack(
        "<16sHHIQQQIHHHHHH", ident, 3, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, len(sections), 1
    )
    table = b"".join(
        struct.pack("<IIQQQQIIQQ", name, kind, 0, 0, offset, size, 0, 0, 8, entry)
        for name, kind, _flags, offset, size, entry in sections
    )
    return bytes(header + blob + table)


def pe32():
    """Minimal PE32 with an export table, a resource and a certificate table."""

    data = bytearray(0x1400)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x14C, 2, 0, 0, 0, 224, 0x2102)
    optional = bytearray(224)
    struct.pack_into("<H", optional, 0, 0x10B)
    struct.pack_into("<I", optional, 92, 16)
    struct.pack_into("<II", optional, 96 + 0, 0x2000, 0x100)     # export
    struct.pack_into("<II", optional, 96 + 16, 0x3000, 0x200)    # resource
    struct.pack_into("<II", optional, 96 + 32, 0x1200, 64)       # certificate
    data[0x98:0x98 + 224] = optional
    struct.pack_into(
        "<8sIIIIIIHHI", data, 0x178, b".text\x00\x00\x00", 0x800, 0x2000, 0x800, 0x400, 0, 0, 0, 0, 0x60000020
    )
    struct.pack_into(
        "<8sIIIIIIHHI", data, 0x178 + 40, b".rsrc\x00\x00\x00", 0x800, 0x3000, 0x800, 0xC00, 0, 0, 0, 0, 0x40000040
    )
    # Export directory (40 bytes) and its three arrays.
    struct.pack_into("<IIHHIIIIIII", data, 0x400, 0, 0, 0, 0, 0, 1, 2, 2, 0x2110, 0x2100, 0x2120)
    struct.pack_into("<II", data, 0x500, 0x2140, 0x2150)
    struct.pack_into("<II", data, 0x510, 0x2160, 0x2170)
    struct.pack_into("<HH", data, 0x520, 0, 1)
    data[0x540:0x550] = b"CreateFileW\x00"
    data[0x550:0x560] = b"GetProcAddr\x00"
    # Resource tree: type 10 (RCDATA) / id 1 / one 1024-byte data blob.
    struct.pack_into("<IIHHHH", data, 0xC00, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", data, 0xC10, 10, 0x80000020)
    struct.pack_into("<IIHHHH", data, 0xC20, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", data, 0xC30, 1, 0x40)
    struct.pack_into("<IIII", data, 0xC40, 0x3100, 1024, 0, 0)
    data[0xD00:0x1100] = bytes((index * 37) & 0xFF for index in range(1024))
    # WIN_CERTIFICATE-like declaration; no crypto material is validated.
    struct.pack_into("<IHH", data, 0x1200, 64, 0x0200, 2)
    return bytes(data)


def tar_bytes(path="a/b.txt", size=8):
    header = bytearray(512)
    header[0 : len(path)] = path.encode("ascii")
    header[100:108] = b"0000644\x00"
    header[108:116] = b"0000000\x00"
    header[116:124] = b"0000000\x00"
    header[124:136] = f"{size:011o}\x00".encode("ascii")
    header[136:148] = b"00000000000\x00"
    header[148:156] = b" " * 8
    header[156:157] = b"0"
    header[257:263] = b"ustar\x00"
    return bytes(header + b"x" * size + b"\x00" * ((-size) % 512) + b"\x00" * 1024)


def zip_bytes():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("root.txt", b"hello")
        archive.writestr("a/b.txt", b"secret")
        archive.writestr("a/c.docm", b"macro")
    return buffer.getvalue()


def der_tlv(tag, payload):
    if len(payload) < 0x80:
        return bytes([tag, len(payload)]) + payload
    length = len(payload).to_bytes((len(payload).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length)]) + length + payload


def der_oid(value):
    parts = [int(item) for item in value.split(".")]
    encoded = bytearray([parts[0] * 40 + parts[1]])
    for part in parts[2:]:
        groups = []
        while part:
            groups.insert(0, part & 0x7F)
            part >>= 7
        for group in groups[:-1]:
            encoded.append(group | 0x80)
        encoded.append(groups[-1] if groups else 0)
    return bytes(encoded)


def der_certificate(common_name, issuer=None):
    issuer = issuer or common_name
    algorithm = der_tlv(0x30, der_tlv(0x06, der_oid("1.2.840.113549.1.1.11")) + der_tlv(0x05, b""))
    name = lambda text: der_tlv(
        0x30,
        der_tlv(0x31, der_tlv(0x30, der_tlv(0x06, der_oid("2.5.4.3")) + der_tlv(0x13, text.encode()))),
    )
    spki = der_tlv(
        0x30,
        der_tlv(0x30, der_tlv(0x06, der_oid("1.2.840.113549.1.1.1")) + der_tlv(0x05, b""))
        + der_tlv(0x03, b"\x00" + der_tlv(0x30, der_tlv(0x02, b"\x01\x00\x01"))),
    )
    validity = der_tlv(0x30, der_tlv(0x17, b"240101000000Z") + der_tlv(0x17, b"340101000000Z"))
    tbs = der_tlv(
        0x30,
        der_tlv(0xA0, der_tlv(0x02, b"\x02"))
        + der_tlv(0x02, b"\x01")
        + algorithm
        + name(issuer)
        + validity
        + name(common_name)
        + spki,
    )
    return der_tlv(0x30, tbs + algorithm + der_tlv(0x03, b"\x00" + b"\x30\x03\x02\x01\x01"))


def elf64_with_signature():
    """Minimal ELF64 whose section table declares a ``.sig`` section."""

    shstr = b"\x00.shstrtab\x00.sig\x00"
    signature = b"\x01" * 8
    offset = 64 + len(shstr) + len(signature)
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    header = struct.pack(
        "<16sHHIQQQIHHHHHH", ident, 3, 62, 1, 0, 0, offset, 0, 64, 0, 0, 64, 3, 1
    )
    sections = [
        (0, 0, 0, 0),
        (1, 3, len(shstr), 64),                       # .shstrtab
        (11, 3, len(signature), 64 + len(shstr)),     # .sig
    ]
    table = b"".join(
        struct.pack("<IIQQQQIIQQ", name, kind, 0, 0, data_offset, size, 0, 0, 8, 0)
        for name, kind, size, data_offset in sections
    )
    return header + shstr + signature + table


def pe32_with_forward():
    """PE export whose first entry is a forwarder string inside the export directory."""

    raw = bytearray(pe32())
    forward = b"other.dll.Export\x00"
    raw[0x440 : 0x440 + len(forward)] = forward   # RVA 0x2040, inside the export directory
    struct.pack_into("<I", raw, 0x510, 0x2040)    # first function table entry
    return bytes(raw)


def pe32_with_bad_certificate():
    """PE whose WIN_CERTIFICATE length contradicts its declared table."""

    raw = bytearray(pe32())
    struct.pack_into("<I", raw, 0x1200, 4)
    return bytes(raw)


class ElfTriageTests(unittest.TestCase):
    def test_dependencies_and_routines_are_catalogued(self):
        result = elf_dynamic_dependencies(elf64())
        self.assertEqual(result["idea"], "G-0818")
        self.assertEqual(result["format"], "elf")
        roles = {item["name"]: item["role"] for item in result["libraries"]}
        self.assertEqual(roles["libcurl.so.4"], "HTTP client")
        self.assertEqual(roles["libcrypto.so.3"], "general cryptography")
        self.assertEqual(result["counts"]["network_libraries"], 1)
        categories = {item["name"]: item["category"] for item in result["routines"]}
        self.assertEqual(categories["socket"], "network")
        self.assertEqual(categories["EVP_aes_256_cbc"], "crypto")
        self.assertEqual(result["execution"], "none")

    def test_exports_are_read_without_calling_any_symbol(self):
        elf = exported_symbols(elf64())
        names = {item["name"] for item in elf["symbols"]}
        self.assertIn("connect", names)
        self.assertIn("AES_encrypt", names)
        self.assertNotIn("socket", names)  # undefined, therefore not exported
        self.assertEqual(elf["execution"], "none")

    def test_pe_exports_come_from_the_export_directory(self):
        pe = exported_symbols(pe32())
        names = {item["name"] for item in pe["symbols"]}
        self.assertEqual(names, {"CreateFileW", "GetProcAddr"})
        self.assertEqual(pe["symbols"][0]["address_rva"], "0x2160")

    def test_unknown_format_returns_a_note(self):
        self.assertEqual(elf_dynamic_dependencies(b"not an elf")["format"], "not-elf")
        self.assertEqual(exported_symbols(b"not a binary")["count"], 0)

    def test_routine_definitions_are_kept_separate(self):
        result = elf_dynamic_dependencies(elf64())
        definitions = {item["name"]: item["definition"] for item in result["routines"]}
        self.assertEqual(definitions["socket"], "imported")
        self.assertEqual(definitions["connect"], "defined")

    def test_pe_forwarded_exports_are_named(self):
        result = exported_symbols(pe32_with_forward())
        forwarded = next(item for item in result["symbols"] if item["name"] == "CreateFileW")
        self.assertEqual(forwarded["forwarded_to"], "other.dll.Export")
        self.assertEqual(result["execution"], "none")


class ResourceAndSignatureTests(unittest.TestCase):
    def test_high_entropy_resource_is_flagged(self):
        result = high_entropy_resources(pe32())
        self.assertEqual(result["format"], "pe")
        self.assertEqual(len(result["resources"]), 1)
        resource = result["resources"][0]
        self.assertIn("rcdata", resource["path"])
        self.assertGreaterEqual(resource["entropy"], 7.2)
        self.assertEqual(result["flagged"], 1)

    def test_elf_sections_get_bounded_entropy(self):
        result = high_entropy_resources(elf64())
        self.assertEqual(result["format"], "elf")
        self.assertTrue(result["sections"])
        self.assertIn("sampled_bytes", result["sections"][0])

    def test_signature_inventory_distinguishes_declared_from_absent(self):
        declared = signature_inventory(pe32() + b"-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----")
        self.assertEqual(declared["status"], "present-unverified")
        self.assertFalse(declared["verified"])
        kinds = {item["kind"] for item in declared["checks"]}
        self.assertIn("authenticode", kinds)
        self.assertIn("pem-certificate", kinds)
        absent = signature_inventory(b"plain text without a signature")
        self.assertEqual(absent["status"], "not-applicable")

    def test_certificate_provenance_keeps_presence_and_trust_apart(self):
        digest = "a" * 64
        result = certificate_provenance(
            [
                {"sha256": digest, "source": "embedded-in-sample"},
                {"sha256": digest, "source": "local-trust-store", "label": "operator anchor"},
            ]
        )
        entry = result["certificates"][0]
        self.assertTrue(entry["present_in_file"])
        self.assertTrue(entry["locally_trusted"])
        self.assertEqual(entry["classification"], "embedded-and-locally-trusted")
        with self.assertRaises(ValidationError):
            certificate_provenance([{"sha256": "bad", "source": "embedded-in-sample"}])

    def test_timestamp_policy_must_be_explicit(self):
        with self.assertRaises(ValidationError):
            signature_timestamp_review({"declared_timestamp": "2024-01-01T00:00:00Z"}, trust_policy="")
        result = signature_timestamp_review(
            {"declared_timestamp": "2024-01-01T00:00:00Z", "token_present": True},
            trust_policy="external-tsa",
        )
        self.assertEqual(result["status"], "unverified")
        self.assertTrue(result["normalised_timestamp"].startswith("2024-01-01"))
        results = {item["name"]: item["result"] for item in result["checks"]}
        self.assertEqual(results["cryptographic-verification"], "not-performed")
        self.assertEqual(results["trust-policy-selected"], "observed")

    def test_embedded_certificate_chain_is_grouped_by_name(self):
        root = der_certificate("Root")
        leaf = der_certificate("Leaf", "Root")
        result = embedded_certificate_chains(root + leaf)
        self.assertEqual(result["counts"]["certificates"], 2)
        self.assertEqual(len(result["chains"]), 1)
        chain = result["chains"][0]
        self.assertEqual(chain["depth"], 2)
        self.assertTrue(chain["ends_at_self_issued_anchor"])

    def test_elf_signature_section_is_inventoried(self):
        result = signature_inventory(elf64_with_signature())
        check = next(item for item in result["checks"] if item["kind"] == "elf-signature-section")
        self.assertEqual(check["status"], "declared")
        self.assertIn(".sig", check["detail"])
        self.assertEqual(result["status"], "present-unverified")
        self.assertFalse(result["verified"])

    def test_malformed_certificate_table_is_reported(self):
        result = signature_inventory(pe32_with_bad_certificate())
        check = next(item for item in result["checks"] if item["kind"] == "authenticode")
        self.assertEqual(check["status"], "malformed")
        self.assertEqual(result["status"], "malformed")
        self.assertFalse(result["verified"])

    def test_all_timestamp_policies_remain_explicit(self):
        for policy in ("embedded-only", "local-trust-anchor", "external-tsa"):
            with self.subTest(policy=policy):
                result = signature_timestamp_review(
                    {"declared_timestamp": "2024-01-01T00:00:00Z"}, trust_policy=policy
                )
                self.assertEqual(result["trust_policy"], policy)
                self.assertTrue(result["policy_note"])
                checks = {item["name"]: item["result"] for item in result["checks"]}
                self.assertEqual(checks["cryptographic-verification"], "not-performed")
                self.assertEqual(checks["trust-decision"], "not-performed")

    def test_pem_certificate_is_decoded_without_verification(self):
        cert = der_certificate("Root")
        pem = b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(cert) + b"-----END CERTIFICATE-----\n"
        result = embedded_certificate_chains(pem)
        self.assertEqual(result["counts"]["certificates"], 1)
        self.assertEqual(result["certificates"][0]["source"], "pem")
        self.assertTrue(result["chains"][0]["ends_at_self_issued_anchor"])


class ContainerTests(unittest.TestCase):
    def test_attachments_are_listed_without_extraction(self):
        result = declared_attachments(zip_bytes())
        paths = {item["path"] for item in result["attachments"]}
        self.assertEqual(paths, {"root.txt", "a/b.txt", "a/c.docm"})
        self.assertEqual(result["extraction"], "none")
        pdf = declared_attachments(
            b"%PDF-1.7\n1 0 obj << /Type /EmbeddedFile /F (payload.bin) /Params << /Size 12 >> >> endobj\n%%EOF"
        )
        self.assertEqual(pdf["attachments"][0]["path"], "payload.bin")

    def test_tree_respects_depth_limit(self):
        full = package_tree(zip_bytes())
        self.assertEqual(full["stats"]["files"], 3)
        self.assertEqual(full["stats"]["directories"], 1)
        result = package_tree(zip_bytes(), max_depth=1)
        self.assertEqual(result["stats"]["omitted"], 2)
        root_names = {item["name"] for item in result["tree"]["children"]}
        self.assertEqual(root_names, {"root.txt"})

    def test_expansion_budget_flags_large_and_nested_members(self):
        result = expansion_budget(zip_bytes(), max_total_bytes=1)
        self.assertEqual(result["verdict"], "over-budget")
        self.assertTrue(result["first_over_budget_path"])
        nested = expansion_budget(tar_bytes("deep.zip", 8))
        self.assertTrue(any("nested archive" in reason for reason in nested["flagged"][0]["reasons"]))

    def test_header_size_inconsistency_is_reported(self):
        raw = bytearray(zip_bytes())
        # Corrupt the uncompressed size in the first local header only.
        struct.pack_into("<I", raw, 22, 999999)
        result = header_size_consistency(bytes(raw))
        self.assertTrue(result["inconsistencies"])
        self.assertTrue(any("local header sizes" in item["field"] for item in result["inconsistencies"]))

    def test_elf_section_extent_is_checked(self):
        result = header_size_consistency(elf64())
        self.assertTrue(result["checks"])
        self.assertFalse(result["inconsistencies"])

    def test_tar_and_ole_attachments_are_listed_without_extraction(self):
        tar = declared_attachments(tar_bytes("x/y.txt", 4))
        self.assertEqual(tar["attachments"][0]["path"], "x/y.txt")
        self.assertEqual(tar["attachments"][0]["declared_size_bytes"], 4)
        self.assertEqual(tar["extraction"], "none")
        ole = declared_attachments(compound_file({"Dir/a.bin": b"abc"}))
        self.assertEqual(ole["attachments"][0]["container"], "ole")
        self.assertEqual(ole["attachments"][0]["declared_size_bytes"], 3)

    def test_tar_tree_and_node_limit_are_reported(self):
        tar = package_tree(tar_bytes("x/y.txt", 4))
        self.assertEqual(tar["stats"]["directories"], 1)
        self.assertEqual(tar["stats"]["files"], 1)
        limited = package_tree(zip_bytes(), max_nodes=2)
        self.assertGreater(limited["stats"]["omitted"], 0)
        self.assertTrue(limited["omitted"])

    def test_depth_limit_is_flagged_in_expansion_budget(self):
        result = expansion_budget(tar_bytes("a/b/c/d.zip", 8), max_depth=2)
        reasons = [reason for item in result["flagged"] for reason in item["reasons"]]
        self.assertIn("path depth exceeds the limit", reasons)
        self.assertIn("nested archive declared by name", reasons)
        self.assertEqual(result["extraction"], "none")

    def test_tar_and_pe_header_checks_are_recorded(self):
        tar = header_size_consistency(tar_bytes())
        counted = next(item for item in tar["checks"] if item["field"] == "members checked")
        self.assertEqual(counted["declared"], counted["observed"])
        self.assertFalse(tar["inconsistencies"])
        pe = header_size_consistency(pe32())
        self.assertTrue(pe["checks"])
        self.assertEqual(pe["counts"]["checks"], len(pe["checks"]))


class DocumentTriageTests(unittest.TestCase):
    def test_olevba_json_is_associated_with_streams(self):
        report = {
            "files": [
                {
                    "macros": [{"type": "VBA", "name": "Module1", "code": "Sub AutoOpen()"}],
                    "analysis": [
                        {"type": "autoexec", "keyword": "AutoOpen", "description": "runs on open", "line": 1},
                        {"type": "suspicious", "keyword": "Shell", "description": "process launch", "line": 4},
                    ],
                    "stream": "VBA/Module1",
                }
            ]
        }
        result = import_olevba_report(report)
        self.assertEqual(result["format"], "structured")
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["streams"], ["VBA/Module1"])
        text_result = import_olevba_report("VBA/Module1 | AutoOpen | runs on open")
        self.assertEqual(text_result["format"], "text")
        self.assertTrue(text_result["associations"])

    def test_non_ole_input_is_reported(self):
        result = ole_object_inventory(b"not a compound file")
        self.assertEqual(result["format"], "not-ole")
        self.assertEqual(result["objects"], [])

    def test_ooxml_external_relationships_and_dde_fields(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr(
                "word/_rels/document.xml.rels",
                '<Relationships><Relationship Id="rId1" Type="http://schemas/oleObject" '
                'Target="http://example.invalid/payload" TargetMode="External"/></Relationships>',
            )
            archive.writestr(
                "word/document.xml",
                '<w:document><w:body><w:p><w:r><w:instrText> DDEAUTO c:\\x.exe </w:instrText>'
                "</w:r></w:p></w:body></w:document>",
            )
        result = office_external_references(buffer.getvalue())
        kinds = {item["kind"] for item in result["findings"]}
        self.assertIn("external-relationship", kinds)
        self.assertIn("field-instruction", kinds)
        external = next(item for item in result["findings"] if item["kind"] == "external-relationship")
        self.assertEqual(external["value"], "http://example.invalid/payload")

    def test_pdf_javascript_is_decoded_as_text_only(self):
        code = b"app.alert(1);"
        compressed = zlib.compress(code)
        pdf = (
            b"%PDF-1.7\n"
            b"1 0 obj << /OpenAction 12 0 R >> endobj\n"
            b"12 0 obj << /S /JavaScript /JS 13 0 R >> endobj\n"
            b"13 0 obj << /Length 13 /Filter /FlateDecode >> stream\n" + compressed + b"\nendstream endobj\n"
            b"%%EOF\n"
        )
        result = pdf_javascript_catalog(pdf)
        self.assertEqual(result["counts"]["script_objects"], 1)
        self.assertEqual(result["counts"]["action_objects"], 1)
        self.assertIn("app.alert", result["scripts"][0]["snippet"])
        self.assertEqual(result["execution"], "none")

    def test_svg_scripts_and_handlers_keep_their_elements(self):
        svg = (
            b'<svg xmlns="http://www.w3.org/2000/svg">\n'
            b'  <script type="text/javascript">var x = 1;</script>\n'
            b'  <circle onclick="alert(1)" r="3"/>\n'
            b'  <use href="data:image/svg+xml;base64,AA"/>\n'
            b"</svg>\n"
        )
        result = svg_script_catalog(svg)
        self.assertEqual(result["counts"]["scripts"], 1)
        self.assertEqual(result["counts"]["event_handlers"], 1)
        self.assertEqual(result["event_handlers"][0]["element"], "circle")
        self.assertEqual(result["scripts"][0]["line"], 2)
        self.assertTrue(result["active_elements"])

    def test_json_string_report_is_parsed_as_structured(self):
        report = {
            "files": [
                {
                    "stream": "VBA/Module1",
                    "analysis": [
                        {"keyword": "AutoOpen", "description": "runs on open", "line": 1}
                    ],
                }
            ]
        }
        result = import_olevba_report(json.dumps(report))
        self.assertEqual(result["format"], "json")
        self.assertEqual(result["streams"], ["VBA/Module1"])
        self.assertEqual(result["total"], 1)

    def test_ole_objects_are_inventoried_without_instantiation(self):
        clsid = "0002081000000000c000000000000046"
        compobj = struct.pack("<HHI", 1, 2, 0) + uuid.UUID(clsid).bytes_le + b"\x00" * 40
        native = struct.pack("<I", 1234) + b"payload"
        ole = compound_file(
            {
                "Obj/\x01Ole10Native": native,
                "Obj/\x01CompObj": compobj,
                "Link/\x01Link": b"link",
                "ObjectPool/1/\x01Ole": b"object",
            }
        )
        result = ole_object_inventory(ole)
        self.assertEqual(result["format"], "ole")
        self.assertEqual(result["counts"]["linked"], 1)
        self.assertEqual(result["counts"]["embedded"], 3)
        paths = {item["path"] for item in result["objects"]}
        self.assertIn("Obj/\x01Ole10Native", paths)
        self.assertIn("Link/\x01Link", paths)
        self.assertIn("ObjectPool/1/\x01Ole", paths)
        self.assertNotIn("ObjectPool", paths)  # storages are not objects
        native_item = next(item for item in result["objects"] if item["stream_name"] == "\x01Ole10Native")
        self.assertEqual(native_item["declared_native_size_bytes"], 1234)
        comp = next(item for item in result["objects"] if item["stream_name"] == "\x01CompObj")
        self.assertEqual(comp["clsid"].replace("-", "").lower(), clsid)
        self.assertEqual(comp["clsid_label"], "Excel workbook")
        self.assertEqual(result["execution"], "none")
        self.assertEqual(result["extraction"], "none")

    def test_field_update_and_ole_dde_text_are_reported(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr(
                "word/document.xml",
                '<w:document><w:settings><w:updateFields w:val="true"/></w:settings></w:document>',
            )
        kinds = {item["kind"] for item in office_external_references(buffer.getvalue())["findings"]}
        self.assertIn("field-update-setting", kinds)
        ole = compound_file({"WordDocument": b"DDEAUTO c:\\x.exe"})
        findings = office_external_references(ole)["findings"]
        self.assertTrue(any(item["kind"] == "ole-field-text" for item in findings))

    def test_pdf_standard_filters_and_actions_are_catalogued(self):
        code = b"app.alert(1);"
        hex_stream = code.hex().encode() + b">"
        pdf = (
            b"%PDF-1.7\n"
            b"1 0 obj << /AA << /O 2 0 R >> >> endobj\n"
            b"2 0 obj << /S /JavaScript /JS 3 0 R >> endobj\n"
            b"3 0 obj << /Length 0 /Filter /ASCIIHexDecode >> stream\n"
            + hex_stream
            + b"\nendstream endobj\n%%EOF\n"
        )
        result = pdf_javascript_catalog(pdf)
        self.assertEqual(result["counts"]["script_objects"], 1)
        self.assertEqual(result["counts"]["action_objects"], 1)
        self.assertIn("app.alert", result["scripts"][0]["snippet"])
        self.assertEqual(result["scripts"][0]["filters"], ["ASCIIHexDecode"])
        a85 = base64.a85encode(code) + b"~>"
        pdf85 = (
            b"%PDF-1.7\n"
            b"1 0 obj << /OpenAction 2 0 R >> endobj\n"
            b"2 0 obj << /S /JavaScript /JS 3 0 R >> endobj\n"
            b"3 0 obj << /Length 0 /Filter /ASCII85Decode >> stream\n"
            + a85
            + b"\nendstream endobj\n%%EOF\n"
        )
        decoded = pdf_javascript_catalog(pdf85)["scripts"][0]
        self.assertEqual(decoded["filters"], ["ASCII85Decode"])
        self.assertEqual(decoded["snippet"], "app.alert(1);")

    def test_svg_active_elements_and_javascript_urls_are_catalogued(self):
        svg = (
            b'<svg xmlns="http://www.w3.org/2000/svg">'
            b"<foreignObject/><animate attributeName=\"x\"/>"
            b'<a xlink:href="javascript:alert(1)">x</a></svg>'
        )
        result = svg_script_catalog(svg)
        elements = {item["element"] for item in result["active_elements"]}
        self.assertTrue({"foreignObject", "animate", "a"} <= elements)
        link = next(item for item in result["active_elements"] if item["element"] == "a")
        self.assertIn("javascript", link["attributes"]["xlink:href"])
        self.assertEqual(result["execution"], "none")

    def test_inputs_are_bounded(self):
        with self.assertRaises(ValidationError):
            declared_attachments("not bytes")
        with self.assertRaises(ValidationError):
            package_tree(zip_bytes(), max_depth=-1)
        with self.assertRaises(ValidationError):
            import_olevba_report(object())


class CatalogueCoverageTests(unittest.TestCase):
    """Close the documentation/export/offline gaps across the whole block."""

    CASES = (
        ("G-0818", elf_dynamic_dependencies, lambda: elf_dynamic_dependencies(b"")),
        ("G-0819", exported_symbols, lambda: exported_symbols(b"")),
        ("G-0820", high_entropy_resources, lambda: high_entropy_resources(b"")),
        ("G-0821", signature_inventory, lambda: signature_inventory(b"")),
        ("G-0822", certificate_provenance, lambda: certificate_provenance([])),
        ("G-0823", signature_timestamp_review,
         lambda: signature_timestamp_review({}, trust_policy="embedded-only")),
        ("G-0824", embedded_certificate_chains, lambda: embedded_certificate_chains(b"")),
        ("G-0825", declared_attachments, lambda: declared_attachments(b"")),
        ("G-0826", package_tree, lambda: package_tree(b"")),
        ("G-0827", expansion_budget, lambda: expansion_budget(b"")),
        ("G-0828", header_size_consistency, lambda: header_size_consistency(b"")),
        ("G-0830", import_olevba_report, lambda: import_olevba_report([])),
        ("G-0831", ole_object_inventory, lambda: ole_object_inventory(b"")),
        ("G-0832", office_external_references, lambda: office_external_references(b"")),
        ("G-0833", pdf_javascript_catalog, lambda: pdf_javascript_catalog(b"")),
        ("G-0834", svg_script_catalog, lambda: svg_script_catalog(b"")),
    )

    def test_every_id_is_implemented_documented_and_offline(self):
        doc = (Path(__file__).resolve().parents[1] / "docs" / "W3_17B.md").read_text(encoding="utf-8")
        for idea, function, call in self.CASES:
            with self.subTest(idea=idea):
                self.assertIn(idea, doc)
                self.assertIn(function.__name__, triage.__all__)
                result = call()
                self.assertEqual(result["idea"], idea)
                self.assertEqual(result["execution"], "none")
                self.assertEqual(result["extraction"], "none")
                self.assertIsInstance(result["source"], str)
                self.assertTrue(result["source"])
                self.assertTrue(result["limitations"])
        self.assertIn("G-0829", doc)  # intentional non-duplication is documented

    def test_no_catalogue_function_executes_or_reaches_out(self):
        forbidden = {
            "open", "exec", "eval", "compile", "system", "popen", "Popen", "run",
            "urlopen", "request", "connect", "remove", "unlink", "makedirs",
        }
        source = Path(triage.__file__).read_text(encoding="utf-8")
        tree = ast.parse(source)
        wanted = {function.__name__ for _idea, function, _call in self.CASES}
        seen = set()
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in wanted:
                seen.add(node.name)
                for call in ast.walk(node):
                    if not isinstance(call, ast.Call):
                        continue
                    name = call.func.id if isinstance(call.func, ast.Name) else getattr(call.func, "attr", "")
                    self.assertNotIn(name, forbidden, f"{node.name} calls {name}")
        self.assertEqual(seen, wanted)


if __name__ == "__main__":
    unittest.main()
