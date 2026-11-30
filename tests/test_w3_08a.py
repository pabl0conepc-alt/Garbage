"""Tests for document container inspection (G-0354..G-0375)."""

import io
import re
import unittest
import zipfile

from garbage_intel.document_containers import (
    classify_bytes,
    odf_manifest,
    odf_package_checks,
    ooxml_ole_objects,
    ooxml_remote_references,
    ooxml_relationships,
    ooxml_revisions,
    ooxml_signatures,
    pdf_acroform,
    pdf_actions,
    pdf_embedded_files,
    pdf_fonts,
    pdf_hybrid_structures,
    pdf_metadata_compare,
    pdf_object_tree,
    pdf_object_tree_text,
    pdf_obfuscation,
    pdf_optional_layers,
    pdf_orphan_objects,
    pdf_signatures,
    pdf_xfa,
)
from garbage_intel.errors import ValidationError


def build_pdf(bodies, *, extra_trailer="", extras=()):
    """Build a minimal PDF with a classic xref for the numbered objects."""
    out = bytearray(b"%PDF-1.4\n")
    offsets = {}
    for number, body in bodies.items():
        offsets[number] = len(out)
        out += f"{number} 0 obj\n".encode("ascii")
        out += body
        out += b"\nendobj\n"
    for number, body in extras:
        out += f"{number} 0 obj\n".encode("ascii")
        out += body
        out += b"\nendobj\n"
    xref_offset = len(out)
    size = max(bodies) + 1
    out += f"xref\n0 {size}\n".encode("ascii")
    out += b"0000000000 65535 f \n"
    for number in range(1, size):
        if number in offsets:
            out += f"{offsets[number]:010d} 00000 n \n".encode("ascii")
        else:
            out += b"0000000000 00000 f \n"
    out += f"trailer\n<< /Size {size} /Root 1 0 R{extra_trailer} >>\n".encode("ascii")
    out += f"startxref\n{xref_offset}\n%%EOF\n".encode("ascii")
    return bytes(out)


def simple_pdf():
    return build_pdf(
        {
            1: b"<< /Type /Catalog /Pages 2 0 R >>",
            2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            3: b"<< /Type /Page /Parent 2 0 R >>",
        }
    )


def der(tag, payload):
    length = len(payload)
    if length < 128:
        header = bytes([tag, length])
    else:
        raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
        header = bytes([tag, 0x80 | len(raw)]) + raw
    return header + payload


def fake_certificate():
    name = der(0x30, der(0x31, der(0x06, bytes.fromhex("550403")) + der(0x0C, b"Test CA")))
    validity = der(0x30, der(0x17, b"240101000000Z") + der(0x17, b"340101000000Z"))
    tbs = der(
        0x30,
        der(0xA0, der(0x02, b"\x02"))
        + der(0x02, b"\x2a")
        + der(0x30, b"")
        + name
        + validity
        + name
        + der(0x30, b"")
        + der(0x30, b"x" * 400),
    )
    return der(0x30, tbs + der(0x30, b"") + der(0x03, b"\x00"))


def fake_pkcs7():
    signing_time_oid = bytes.fromhex("2a864886f70d010905")
    data_oid = bytes.fromhex("2a864886f70d010702")
    attribute = der(0x31, der(0x06, signing_time_oid) + der(0x17, b"240101120000Z"))
    return der(0x30, der(0x06, data_oid) + der(0x31, fake_certificate() + attribute))


def signed_pdf(*, bad_range=False):
    blob = fake_pkcs7()
    contents_hex = blob.hex().upper().encode("ascii")
    placeholder = b"[0000000000 0000000000 0000000000 0000000000]"
    bodies = {
        1: b"<< /Type /Catalog /Pages 2 0 R >>",
        2: b"<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached "
        b"/M (D:20240101120000Z) /Contents <" + contents_hex + b"> /ByteRange "
        + placeholder + b" >>",
    }
    data = bytearray(build_pdf(bodies))
    position = data.find(contents_hex)
    assert position != -1
    gap_start = position - 1  # '<' before the hex string
    gap_end = position + len(contents_hex) + 1  # just after '>'
    if bad_range:
        ranges = (0, 5, 10, 20)
    else:
        ranges = (0, gap_start, gap_end, len(data) - gap_end)
    replacement = "[{} {:010d} {:010d} {:010d}]".format(
        "0000000000" if bad_range else f"{ranges[0]:010d}",
        ranges[1],
        ranges[2],
        ranges[3],
    ).encode("ascii")
    placeholder_pos = data.find(placeholder)
    assert placeholder_pos != -1
    data[placeholder_pos : placeholder_pos + len(placeholder)] = replacement
    return bytes(data)


def make_zip(entries):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        for name, payload in entries.items():
            if isinstance(payload, tuple):
                payload, compression = payload
            else:
                compression = zipfile.ZIP_DEFLATED
            archive.writestr(name, payload, compress_type=compression)
    return out.getvalue()


def ooxml_package(extra=None):
    entries = {
        "[Content_Types].xml": b"<Types/>",
        "_rels/.rels": b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>',
        "word/document.xml": b"<w:document xmlns:w='x'><w:body/></w:document>",
    }
    if extra:
        entries.update(extra)
    return make_zip(entries)


def odf_package(*, mimetype_compression=zipfile.ZIP_STORED):
    entries = {
        "mimetype": (
            b"application/vnd.oasis.opendocument.text",
            mimetype_compression,
        ),
        "META-INF/manifest.xml": (
            b'<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">'
            b'<manifest:file-entry manifest:full-path="/" '
            b'manifest:media-type="application/vnd.oasis.opendocument.text"/>'
            b'<manifest:file-entry manifest:full-path="content.xml" '
            b'manifest:media-type="text/xml"/>'
            b'<manifest:file-entry manifest:full-path="styles.xml" '
            b'manifest:media-type="text/xml"/>'
            b'<manifest:file-entry manifest:full-path="meta.xml" '
            b'manifest:media-type="text/xml"/>'
            b"</manifest:manifest>"
        ),
        "content.xml": b"<office:document-content/>",
        "styles.xml": b"<office:document-styles/>",
        "meta.xml": b"<office:document-meta/>",
    }
    return make_zip(entries)


def cfb_with_stream(name):
    header = bytearray(512)
    header[0:8] = bytes.fromhex("d0cf11e0a1b11ae1")
    header[30:32] = (9).to_bytes(2, "little")  # sector shift (1 << 9 = 512)
    header[48:52] = (0).to_bytes(4, "little")  # first directory sector
    header[76:80] = (1).to_bytes(4, "little")  # first FAT sector
    fat = bytearray(512)
    fat[0:4] = (0xFFFFFFFD).to_bytes(4, "little")
    fat[4:8] = (0xFFFFFFFE).to_bytes(4, "little")
    directory = bytearray(512)
    encoded = name.encode("utf-16-le") + b"\x00\x00"
    directory[0 : len(encoded)] = encoded
    directory[64:66] = len(encoded).to_bytes(2, "little")
    directory[66] = 2  # stream object
    return bytes(header) + bytes(directory) + bytes(fat)


class PdfGraphTests(unittest.TestCase):
    def test_orphan_objects_outside_final_xref(self):
        result = pdf_orphan_objects(
            simple_pdf() + b""
        )  # no orphans yet
        self.assertEqual(result["orphan_objects"], [])
        data = build_pdf(
            {
                1: b"<< /Type /Catalog /Pages 2 0 R >>",
                2: b"<< /Type /Pages /Kids [] /Count 0 >>",
            },
            extras=[(9, b"<< /Type /Whatever >>")],
        )
        result = pdf_orphan_objects(data)
        self.assertTrue(result["final_xref_found"])
        self.assertIn(9, result["orphan_objects"])
        self.assertEqual(result["orphan_count"], 1)
        self.assertIn(9, result["unreachable_from_catalog"])
        original = bytes(data)
        pdf_orphan_objects(data)
        self.assertEqual(data, original)

    def test_orphan_objects_without_xref_reports_limitation(self):
        result = pdf_orphan_objects(b"no pdf at all")
        self.assertFalse(result["final_xref_found"])
        self.assertEqual(result["orphan_objects"], [])

    def test_physical_objects_are_not_called_orphans_without_xref(self):
        raw = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n"
        result = pdf_orphan_objects(raw)
        self.assertFalse(result["final_xref_found"])
        self.assertEqual(result["physical_object_count"], 1)
        self.assertEqual(result["orphan_objects"], [])
        self.assertEqual(result["orphan_count"], 0)
        self.assertTrue(any("not asserted" in item for item in result["issues"]))

    def test_object_tree_depth_and_text(self):
        data = simple_pdf()
        tree = pdf_object_tree(data, max_depth=1)
        self.assertEqual(tree["root"]["object"], 1)
        self.assertLessEqual(tree["nodes_rendered"], 200)
        text = pdf_object_tree_text(data, max_depth=1)
        self.assertIn("obj 1", text)
        self.assertIn("limit reached", text)
        deep = pdf_object_tree(data, max_depth=12)
        pages = next(
            child for child in deep["root"]["children"] if child.get("object") == 2
        )
        kids = next(child for child in pages["children"] if child.get("key") == "Kids")
        self.assertIn(3, [child.get("object") for child in kids["children"]])

    def test_invalid_input_raises(self):
        for function in (pdf_orphan_objects, pdf_object_tree, pdf_actions):
            with self.assertRaises(ValidationError):
                function("not bytes")


class PdfActionFormTests(unittest.TestCase):
    def test_actions_catalogued_without_trigger(self):
        data = build_pdf(
            {
                1: b"<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>",
                2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                3: b"<< /Type /Page /Parent 2 0 R /AA << /O 5 0 R >> >>",
                4: b"<< /S /JavaScript /JS (app.alert\\(1\\)) >>",
                5: b"<< /S /URI /URI (https://example.test/x) >>",
            }
        )
        result = pdf_actions(data)
        types = [item["action_type"] for item in result["actions"]]
        self.assertIn("JavaScript", types)
        self.assertIn("URI", types)
        self.assertFalse(result["triggered"])
        javascript = next(item for item in result["actions"] if item["action_type"] == "JavaScript")
        self.assertIn("javascript_sha256", javascript["details"])
        self.assertNotIn("app.alert", str(javascript["details"]))

    def test_acroform_fields_by_name_and_type(self):
        data = build_pdf(
            {
                1: b"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R 5 0 R] >> >>",
                2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                3: b"<< /Type /Page /Parent 2 0 R >>",
                4: b"<< /T (username) /FT /Tx /Ff 1 /V (secret) >>",
                5: b"<< /T (choice) /FT /Ch /Kids [6 0 R] >>",
                6: b"<< /T (option) /FT /Btn >>",
            }
        )
        result = pdf_acroform(data)
        self.assertTrue(result["present"])
        self.assertEqual(result["field_count"], 3)
        by_name = {field["name"]: field for field in result["fields"]}
        self.assertEqual(by_name["username"]["type"], "Tx")
        self.assertEqual(by_name["choice.option"]["type"], "Btn")
        self.assertTrue(by_name["username"]["has_value"])
        self.assertNotIn("secret", str(result["fields"]))

    def test_xfa_detection_and_limitations(self):
        packet = (
            b"<xdp:xdp xmlns:xdp='urn:xdp'><template/><datasets/></xdp:xdp>"
        )
        data = build_pdf(
            {
                1: b"<< /Type /Catalog /AcroForm << /XFA [" + b"4 0 R" + b"] >> >>",
                2: b"<< /Type /Pages /Kids [] >>",
                3: b"<< /Type /Page >>",
                4: b"<< /Length " + str(len(packet)).encode() + b" >>\nstream\n" + packet + b"\nendstream",
            }
        )
        result = pdf_xfa(data)
        self.assertTrue(result["present"])
        self.assertFalse(result["rendered"])
        self.assertIn("xdp", result["packets"])
        self.assertEqual(result["stream_count"], 1)


class PdfSignatureTests(unittest.TestCase):
    def test_signature_byte_range_certificates_and_time(self):
        data = signed_pdf()
        result = pdf_signatures(data)
        self.assertEqual(result["signature_count"], 1)
        signature = result["signatures"][0]
        self.assertTrue(signature["byte_range_valid"], signature["byte_range_issues"])
        self.assertEqual(len(signature["byte_range"]), 4)
        self.assertIsNotNone(signature["signed_bytes_sha256"])
        self.assertGreaterEqual(signature["certificate_count"], 1)
        self.assertEqual(len(signature["certificate_chain"]), 1)
        self.assertEqual(signature["certificates"][0]["serial"], "2a")
        self.assertTrue(signature["time_comparison"]["consistent_within_60s"])
        self.assertFalse(result["cryptographically_verified"])

    def test_invalid_byte_range_is_reported(self):
        result = pdf_signatures(signed_pdf(bad_range=True))
        self.assertFalse(result["signatures"][0]["byte_range_valid"])
        self.assertTrue(result["signatures"][0]["byte_range_issues"])

    def test_byte_range_gap_must_contain_contents_not_any_dictionary(self):
        data = bytearray(signed_pdf())
        marker = re.search(rb"\[\d{10} \d{10} \d{10} \d{10}\]", bytes(data))
        self.assertIsNotNone(marker)
        catalog_start = data.find(b"<< /Type /Catalog")
        catalog_end = data.find(b">>", catalog_start) + 2
        self.assertGreater(catalog_end, catalog_start)
        ranges = (0, catalog_start, catalog_end, len(data) - catalog_end)
        replacement = "[{:010d} {:010d} {:010d} {:010d}]".format(*ranges).encode("ascii")
        data[marker.start() : marker.end()] = replacement
        signature = pdf_signatures(bytes(data))["signatures"][0]
        self.assertFalse(signature["byte_range_valid"])
        self.assertTrue(any("/Contents" in item for item in signature["byte_range_issues"]))


class PdfAttachmentTests(unittest.TestCase):
    def test_embedded_file_hash_without_extraction(self):
        payload = b"attachment bytes"
        data = build_pdf(
            {
                1: b"<< /Type /Catalog /Names << /EmbeddedFiles 4 0 R >> >>",
                2: b"<< /Type /Pages /Kids [] >>",
                3: b"<< /Type /Page >>",
                4: b"<< /Names [(note.txt) 5 0 R] >>",
                5: b"<< /Type /Filespec /F (note.txt) /EF << /F 6 0 R >> >>",
                6: b"<< /Type /EmbeddedFile /Length " + str(len(payload)).encode()
                + b" >>\nstream\n" + payload + b"endstream",
            }
        )
        result = pdf_embedded_files(data)
        self.assertEqual(result["embedded_file_count"], 1)
        item = result["embedded_files"][0]
        self.assertEqual(item["size"], len(payload))
        self.assertEqual(item["sha256"], pdf_embedded_files(data)["embedded_files"][0]["sha256"])
        self.assertFalse(item["extracted_to_disk"])

    def test_hybrid_structures(self):
        data = build_pdf(
            {
                1: b"<< /Type /Catalog /Pages 2 0 R /Collection << /Type /Collection >> >>",
                2: b"<< /Type /Pages /Kids [3 0 R] >>",
                3: b"<< /Type /Page /AF [4 0 R] >>",
                4: b"<< /Type /Filespec /EF << /F 5 0 R >> >>",
                5: b"<< /Length 1 >>\nstream\nx\nendstream",
            },
            extra_trailer=" /XRefStm 99",
        )
        result = pdf_hybrid_structures(data)
        self.assertTrue(result["hybrid"])
        self.assertIn("hybrid_xref", result["present_structures"])
        self.assertIn("collection", result["present_structures"])
        self.assertIn(-1, result["markers"]["hybrid_xref"])

    def test_optional_layers(self):
        data = build_pdf(
            {
                1: b"<< /Type /Catalog /Pages 2 0 R /OCProperties << /OCGs [4 0 R 5 0 R] "
                b"/D << /BaseState /ON /Order [4 0 R 5 0 R] /OFF [5 0 R] >> >> >>",
                2: b"<< /Type /Pages /Kids [3 0 R] >>",
                3: b"<< /Type /Page >>",
                4: b"<< /Type /OCG /Name (HighBeam) >>",
                5: b"<< /Type /OCG /Name (Watermark) >>",
            }
        )
        result = pdf_optional_layers(data)
        self.assertTrue(result["present"])
        self.assertEqual([item["name"] for item in result["layers"]], ["HighBeam", "Watermark"])
        self.assertEqual(result["default_state"], "ON")
        self.assertEqual(result["default_off_objects"], [5])

    def test_fonts_subset_and_embedded(self):
        data = build_pdf(
            {
                1: b"<< /Type /Catalog /Pages 2 0 R >>",
                2: b"<< /Type /Pages /Kids [] >>",
                3: b"<< /Type /Font /Subtype /TrueType /BaseFont /ABCDEF+Arial "
                b"/FontDescriptor 5 0 R >>",
                4: b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
                5: b"<< /Type /FontDescriptor /FontFile2 6 0 R /Flags 32 >>",
                6: b"<< /Length 1 >>\nstream\nz\nendstream",
            }
        )
        result = pdf_fonts(data)
        by_object = {item["object"]: item for item in result["fonts"]}
        self.assertEqual(by_object[3]["status"], "subset")
        self.assertEqual(by_object[4]["status"], "not_embedded")
        self.assertEqual(result["summary"]["subset"], 1)

    def test_obfuscation_patterns(self):
        data = build_pdf(
            {
                1: b"<< /Type /Catalog /Pages 2 0 R >>",
                2: b"<< /Type /Pages /Kids [] >>",
                3: b"<< /Length 1 /Filter [/FlateDecode /ASCIIHexDecode] >>\nstream\nx\nendstream",
                4: b"<< /Length 1 /Filter /Crypt >>\nstream\ny\nendstream",
                5: b"<< /Type /ObjStm /N 1 /First 0 /Length 1 >>\nstream\nz\nendstream",
            }
        )
        result = pdf_obfuscation(data)
        patterns = {item["pattern"] for item in result["patterns"]}
        self.assertIn("chained_filters", patterns)
        self.assertIn("crypt_filter", patterns)
        self.assertIn("compressed_object_stream", patterns)


class PdfMetadataTest(unittest.TestCase):
    def test_xmp_info_comparison(self):
        xmp = (
            b'<x:xmpmeta xmlns:x="adobe:ns:meta/" xmlns:dc="http://purl.org/dc/elements/1.1/">'
            b"<dc:title>Different title</dc:title></x:xmpmeta>"
        )
        data = build_pdf(
            {
                1: b"<< /Type /Catalog /Pages 2 0 R /Metadata 4 0 R >>",
                2: b"<< /Type /Pages /Kids [] >>",
                3: b"<< /Type /Page >>",
                4: b"<< /Type /Metadata /Subtype /XML /Length " + str(len(xmp)).encode()
                + b" >>\nstream\n" + xmp + b"\nendstream",
                5: b"<< /Title (Original title) /Author (Nobody) >>",
            },
            extra_trailer=" /Info 5 0 R",
        )
        result = pdf_metadata_compare(data)
        self.assertTrue(result["info_present"])
        self.assertTrue(result["xmp_present"])
        title = next(field for field in result["fields"] if field["field"] == "Title")
        self.assertEqual(title["normalized_match"], False)
        self.assertIn("Title", result["mismatches"])
        self.assertNotIn("Nobody", str(result["fields"]))


class ClassificationTest(unittest.TestCase):
    def test_pdf_mime_and_extension_mismatch(self):
        result = classify_bytes(
            simple_pdf(), declared_mime="text/plain", filename="notes.txt"
        )
        self.assertEqual(result["kind"], "pdf")
        self.assertEqual(result["detected_mime"], "application/pdf")
        self.assertFalse(result["consistent"])
        self.assertEqual(len(result["issues"]), 2)

    def test_ooxml_zip_refinement(self):
        result = classify_bytes(ooxml_package(), filename="report.docx")
        self.assertEqual(result["kind"], "ooxml")
        self.assertTrue(result["consistent"])

    def test_odf_zip_refinement(self):
        result = classify_bytes(odf_package(), filename="report.odt")
        self.assertEqual(result["kind"], "odf")

    def test_ooxml_declaration_and_extension_mismatches_are_reported(self):
        result = classify_bytes(
            ooxml_package(), declared_mime="text/plain", filename="notes.txt"
        )
        self.assertEqual(result["kind"], "ooxml")
        self.assertFalse(result["consistent"])
        self.assertIn("declared MIME differs from signature", result["issues"])
        self.assertIn("extension differs from signature", result["issues"])

    def test_odf_media_type_mismatch_is_reported(self):
        result = classify_bytes(odf_package(), filename="report.ods")
        self.assertFalse(result["consistent"])
        self.assertIn("extension differs from signature", result["issues"])

    def test_specific_ooxml_declaration_stays_consistent(self):
        result = classify_bytes(
            ooxml_package(),
            declared_mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            filename="report.docx",
        )
        self.assertTrue(result["consistent"], result["issues"])

    def test_invalid_input(self):
        with self.assertRaises(ValidationError):
            classify_bytes("text")


class OOXMLTests(unittest.TestCase):
    def test_relationships_external_targets(self):
        rels = (
            b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/'
            b'officeDocument/2006/relationships/hyperlink" '
            b'Target="https://remote.test/model" TargetMode="External"/>'
            b'<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/'
            b'officeDocument/2006/relationships/image" Target="media/image1.png"/>'
            b"</Relationships>"
        )
        result = ooxml_relationships(ooxml_package({"word/_rels/document.xml.rels": rels}))
        self.assertEqual(result["relationship_count"], 2)
        self.assertEqual(result["external_targets"], ["https://remote.test/model"])
        self.assertFalse(result["accessed_targets"])

    def test_comments_and_revisions_without_authors(self):
        comments = (
            b"<w:comments xmlns:w='x'>"
            b'<w:comment w:date="2024-01-02T10:00:00Z" w:author="Someone">Hi</w:comment>'
            b"</w:comments>"
        )
        document = (
            b"<w:document xmlns:w='x'><w:body><w:ins/><w:del/><w:moveFrom/>"
            b"</w:body></w:document>"
        )
        result = ooxml_revisions(
            ooxml_package({"word/comments.xml": comments, "word/document.xml": document})
        )
        self.assertEqual(result["comment_count"], 1)
        self.assertEqual(result["revision_count"], 3)
        self.assertEqual(result["revisions_by_kind"]["ins"], 1)
        self.assertFalse(result["authors_reconstructed"])
        self.assertNotIn("Someone", str(result))

    def test_remote_references(self):
        rels = (
            b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            b'<Relationship Id="rId1" Type="attachedTemplate" '
            b'Target="https://templates.test/model.dotx" TargetMode="External"/>'
            b"</Relationships>"
        )
        settings = b"<w:settings xmlns:w='x'><w:attachedTemplate r:id='rId1'/></w:settings>"
        result = ooxml_remote_references(
            ooxml_package(
                {"word/_rels/settings.xml.rels": rels, "word/settings.xml": settings}
            )
        )
        self.assertGreaterEqual(result["reference_count"], 1)
        self.assertFalse(result["accessed"])
        values = " ".join(item["value"] for item in result["references"])
        self.assertIn("templates.test", values)

    def test_ole_objects(self):
        payload = cfb_with_stream("Ole10Native")
        rels = (
            b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/'
            b'officeDocument/2006/relationships/oleObject" '
            b'Target="embeddings/oleObject1.bin"/>'
            b"</Relationships>"
        )
        result = ooxml_ole_objects(
            ooxml_package(
                {
                    "word/_rels/document.xml.rels": rels,
                    "word/embeddings/oleObject1.bin": payload,
                }
            )
        )
        self.assertEqual(result["object_count"], 1)
        item = result["objects"][0]
        self.assertTrue(item["ole_signature"])
        self.assertIn("Ole10Native", item["stream_names"])
        self.assertEqual(item["declared_type"], "oleObject")

    def test_signature_structure(self):
        import base64

        certificate = base64.b64encode(fake_certificate()).decode("ascii")
        origin = (
            b'<Signature xmlns="http://www.w3.org/2000/09/xmldsig#" Id="sig1">'
            b'<SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>'
            b'<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>'
            b'<Reference URI="word/document.xml"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>'
            b"<DigestValue>abc123</DigestValue></Reference></SignedInfo>"
            b"<KeyInfo><X509Data><X509Certificate>" + certificate.encode()
            + b"</X509Certificate></X509Data></KeyInfo></Signature>"
        )
        result = ooxml_signatures(
            ooxml_package({"_xmlsignatures/sig1.xml": origin})
        )
        self.assertEqual(result["signature_count"], 1)
        signature = result["signatures"][0]
        self.assertTrue(signature["references"][0]["exists_in_package"])
        self.assertEqual(signature["certificate_count"], 1)
        self.assertFalse(result["cryptographically_verified"])

    def test_non_zip_raises_validation_error(self):
        for function in (
            ooxml_relationships,
            ooxml_revisions,
            ooxml_remote_references,
            ooxml_ole_objects,
            ooxml_signatures,
            odf_manifest,
            odf_package_checks,
        ):
            with self.assertRaises(ValidationError):
                function(b"not a zip")


class ODFTests(unittest.TestCase):
    def test_manifest_paths_versus_zip(self):
        entries = {
            "mimetype": (
                b"application/vnd.oasis.opendocument.text",
                zipfile.ZIP_STORED,
            ),
            "META-INF/manifest.xml": (
                b'<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">'
                b'<manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.text"/>'
                b'<manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/>'
                b'<manifest:file-entry manifest:full-path="missing.xml" manifest:media-type="text/xml"/>'
                b'<manifest:file-entry manifest:full-path="content.xml" manifest:media-type="image/png"/>'
                b"</manifest:manifest>"
            ),
            "content.xml": b"<content/>",
            "extra.txt": b"not declared",
        }
        result = odf_manifest(make_zip(entries))
        self.assertTrue(result["present"])
        self.assertEqual(result["missing_from_zip"], ["missing.xml"])
        self.assertEqual(result["undeclared_entries"], ["extra.txt"])
        self.assertEqual(result["duplicate_declarations"], ["content.xml"])
        self.assertTrue(result["media_type_mismatches"])

    def test_package_checks_valid_and_invalid(self):
        valid = odf_package_checks(odf_package())
        self.assertTrue(valid["valid"], valid["issues"])
        self.assertTrue(valid["mimetype_stored"])
        self.assertEqual(
            valid["root_media_type"], "application/vnd.oasis.opendocument.text"
        )
        broken = odf_package_checks(make_zip({"mimetype": b"application/pdf", "content.xml": b"x"}))
        self.assertFalse(broken["valid"])
        self.assertIn("manifest", " ".join(broken["issues"]).lower())

    def test_compressed_mimetype_invalidates_package(self):
        result = odf_package_checks(
            odf_package(mimetype_compression=zipfile.ZIP_DEFLATED)
        )
        self.assertFalse(result["mimetype_stored"])
        self.assertFalse(result["valid"])
        self.assertIn("uncompressed", " ".join(result["issues"]).lower())


if __name__ == "__main__":
    unittest.main()
