"""Tests for area 08 container-format inspectors (G-0376..G-0400).

All fixtures are built in memory or in temporary directories; nothing in the
repository is modified and no external tool or network access is used.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import sqlite3
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

import garbage_intel.container_formats as formats
from garbage_intel.container_formats import detect_format, support_matrix
from garbage_intel.container_formats.calendar_cards import analyse_ical, analyse_vcard
from garbage_intel.container_formats.columnar import analyse_arrow_ipc, analyse_parquet
from garbage_intel.container_formats.geo_cad import analyse_cad, analyse_geopackage, analyse_shapefiles
from garbage_intel.container_formats.mailboxes import (
    analyse_emlx,
    analyse_maildir,
    analyse_mbox,
    compare_messages,
    mime_attachment_encodings,
    mime_header_anomalies,
    nsf_report,
    ost_report,
    pst_report,
)
from garbage_intel.container_formats.odf_epub import (
    analyse_epub,
    analyse_odf_scripts,
    classify_identifier,
    epub_external_resources,
    epub_navigation,
    epub_opf_metadata,
    epub_spine_manifest,
)
from garbage_intel.container_formats.tabular import (
    analyse_csv,
    spreadsheet_external_connections,
    spreadsheet_external_formulas,
)
from garbage_intel.errors import ValidationError


def make_zip(files: dict[str, bytes | str]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content.encode("utf-8") if isinstance(content, str) else content)
    return out.getvalue()


ODF_CONTENT = """<?xml version="1.0"?>
<office:document-content
 xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
 xmlns:script="urn:oasis:names:tc:opendocument:xmlns:script:1.0"
 xmlns:xlink="http://www.w3.org/1999/xlink">
 <office:scripts>
  <script:module script:name="bootstrap" script:language="JavaScript" xlink:href="Scripts/bootstrap.js"/>
  <script:event-listener script:event-name="dom:load" xlink:href="Scripts/bootstrap.js"/>
 </office:scripts>
</office:document-content>"""

ODF_MANIFEST = """<?xml version="1.0"?>
<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">
 <manifest:file-entry manifest:full-path="Scripts/bootstrap.js" manifest:media-type="application/javascript"/>
 <manifest:file-entry manifest:full-path="content.xml" manifest:media-type="application/xml"/>
</manifest:manifest>"""

EPUB_CONTAINER = """<?xml version="1.0"?>
<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container">
 <rootfiles><rootfile full-path="EPUB/package.opf" media-type="application/oebps-package+xml"/></rootfiles>
</container>"""

EPUB_OPF = """<?xml version="1.0"?>
<package xmlns="http://www.idpf.org/2007/opf" xmlns:opf="http://www.idpf.org/2007/opf" xmlns:dc="http://purl.org/dc/elements/1.1/" version="3.0" unique-identifier="pub-id">
 <metadata>
  <dc:identifier id="pub-id" opf:scheme="ISBN">9788535902778</dc:identifier>
  <dc:identifier id="issn" opf:scheme="ISSN">0022-314X</dc:identifier>
  <dc:title>Relatorio tecnico</dc:title>
  <dc:language>pt-BR</dc:language>
  <dc:date>2026-01-01</dc:date>
 </metadata>
 <manifest>
  <item id="nav" href="nav.xhtml" media-type="application/xhtml+xml" properties="nav"/>
  <item id="c1" href="Text/chap01.xhtml" media-type="application/xhtml+xml"/>
  <item id="css" href="Styles/orphan.css" media-type="text/css"/>
  <item id="cover" href="Images/cover.jpg" media-type="image/jpeg" properties="cover-image"/>
 </manifest>
 <spine><itemref idref="c1"/></spine>
</package>"""

EPUB_NAV = """<?xml version="1.0"?>
<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops">
 <body><nav epub:type="toc"><ol>
  <li><a href="Text/chap01.xhtml">Capitulo 1</a></li>
  <li><a href="Text/missing.xhtml">Ausente</a></li>
 </ol></nav></body></html>"""

EPUB_CHAPTER = """<?xml version="1.0"?>
<html xmlns="http://www.w3.org/1999/xhtml"><body>
 <link rel="stylesheet" href="../Styles/orphan.css"/>
 <img src="https://cdn.example.org/img.png"/>
</body></html>"""

EPUB_CSS = """@font-face { font-family: Tech; src: url(https://fonts.example.org/tech.woff2); }
body { color: #123; }"""


def make_epub() -> bytes:
    return make_zip({
        "mimetype": "application/epub+zip",
        "META-INF/container.xml": EPUB_CONTAINER,
        "EPUB/package.opf": EPUB_OPF,
        "EPUB/nav.xhtml": EPUB_NAV,
        "EPUB/Text/chap01.xhtml": EPUB_CHAPTER,
        "EPUB/Styles/orphan.css": EPUB_CSS,
        "EPUB/Images/cover.jpg": b"\xff\xd8\xff\xd9",
    })


def make_epub2() -> bytes:
    opf = """<?xml version="1.0"?>
<package xmlns="http://www.idpf.org/2007/opf" version="2.0" unique-identifier="pub-id">
 <metadata xmlns:dc="http://purl.org/dc/elements/1.1/">
  <dc:identifier id="pub-id">urn:uuid:550e8400-e29b-41d4-a716-446655440000</dc:identifier>
  <dc:title>Relatorio antigo</dc:title><dc:language>pt-BR</dc:language>
 </metadata>
 <manifest>
  <item id="ncx" href="toc.ncx" media-type="application/x-dtbncx+xml"/>
  <item id="c1" href="Text/chap01.xhtml" media-type="application/xhtml+xml"/>
 </manifest>
 <spine toc="ncx"><itemref idref="c1"/></spine>
</package>"""
    ncx = """<?xml version="1.0"?>
<ncx xmlns="http://www.daisy.org/z3986/2005/ncx/" version="2.0">
 <navMap>
  <navPoint id="n1"><content src="Text/chap01.xhtml"/></navPoint>
  <navPoint id="n2"><content src="Text/missing.xhtml"/></navPoint>
 </navMap>
</ncx>"""
    return make_zip({
        "mimetype": "application/epub+zip",
        "META-INF/container.xml": EPUB_CONTAINER,
        "EPUB/package.opf": opf,
        "EPUB/toc.ncx": ncx,
        "EPUB/Text/chap01.xhtml": "<html><body>capitulo</body></html>",
    })


class OdfEpubTests(unittest.TestCase):
    def test_g0376_odf_scripts_are_declared_only(self):
        raw = make_zip({
            "mimetype": "application/vnd.oasis.opendocument.text",
            "content.xml": ODF_CONTENT,
            "META-INF/manifest.xml": ODF_MANIFEST,
            "Scripts/bootstrap.js": "console.log('ok');",
        })
        report = analyse_odf_scripts(raw)
        self.assertEqual(report["idea"], "G-0376")
        self.assertEqual(report["counts"]["declared_modules"], 1)
        self.assertEqual(report["declared_modules"][0]["language"], "JavaScript")
        self.assertEqual(report["declared_modules"][0]["href"], "Scripts/bootstrap.js")
        self.assertEqual(report["event_listeners"][0]["event"], "dom:load")
        self.assertEqual(len(report["script_entries"]), 1)
        self.assertEqual(report["script_entries"][0]["sha256"], hashlib.sha256(b"console.log('ok');").hexdigest())
        self.assertTrue(any("no script is executed" in text for text in report["limits"]))

    def test_g0377_epub_navigation(self):
        report = epub_navigation(make_epub())
        self.assertEqual(report["idea"], "G-0377")
        self.assertEqual(report["navigation"], "epub3-nav")
        self.assertIn("toc", report["nav_types"])
        self.assertEqual(report["missing_targets"], ["EPUB/Text/missing.xhtml"])
        self.assertEqual(report["counts"]["references"], 2)

    def test_g0378_spine_manifest(self):
        report = epub_spine_manifest(make_epub())
        self.assertEqual(report["counts"]["manifest"], 4)
        self.assertEqual(report["counts"]["spine"], 1)
        self.assertIn("nav", report["unreferenced_by_spine"])
        self.assertNotIn("css", report["orphan_candidates"])
        self.assertIn("cover", report["orphan_candidates"])

    def test_g0379_remote_resources(self):
        report = epub_external_resources(make_epub())
        self.assertEqual(report["idea"], "G-0379")
        values = " ".join(item["value"] for item in report["resources"])
        self.assertIn("https://cdn.example.org/img.png", values)
        self.assertIn("https://fonts.example.org/tech.woff2", values)
        self.assertTrue(report["remote_fonts"])

    def test_g0380_opf_metadata(self):
        report = epub_opf_metadata(make_epub())
        self.assertEqual(report["idea"], "G-0380")
        by_kind = {item["kind"]: item for item in report["identifiers"]}
        self.assertTrue(by_kind["isbn"]["checksum_valid"])
        self.assertTrue(by_kind["issn"]["checksum_valid"])
        self.assertEqual(report["unique_identifier"], "pub-id")
        self.assertEqual(report["issues"], [])

    def test_epub_combined_report(self):
        report = analyse_epub(make_epub())
        self.assertEqual(report["format"], "epub")
        self.assertIn("epub_navigation", report)
        self.assertIn("epub_opf_metadata", report)

    def test_g0377_epub2_ncx_navigation(self):
        report = epub_navigation(make_epub2())
        self.assertEqual(report["idea"], "G-0377")
        self.assertEqual(report["navigation"], "epub2-ncx")
        self.assertEqual(report["ncx_path"], "EPUB/toc.ncx")
        self.assertEqual(report["counts"]["references"], 2)
        self.assertEqual(report["missing_targets"], ["EPUB/Text/missing.xhtml"])

    def test_g0380_uuid_and_doi_identifiers(self):
        for value in (
            "550e8400-e29b-41d4-a716-446655440000",
            "urn:uuid:550e8400-e29b-41d4-a716-446655440000",
            "URN:UUID:550E8400-E29B-41D4-A716-446655440000",
            "UUID:550e8400-e29b-41d4-a716-446655440000",
        ):
            with self.subTest(value=value):
                self.assertEqual(classify_identifier(value), ("uuid", True))
        self.assertEqual(classify_identifier("550e8400-e29b-41d4-a716-44665544000g"), ("other", None))
        for value in ("10.1000/xyz123", "doi:10.1000/xyz123", "DOI:10.1000/xyz123"):
            with self.subTest(value=value):
                self.assertEqual(classify_identifier(value), ("doi", True))
        report = epub_opf_metadata(make_epub2())
        self.assertEqual(report["identifiers"][0]["kind"], "uuid")
        self.assertTrue(report["identifiers"][0]["checksum_valid"])
        self.assertEqual(report["issues"], [])


class MailTests(unittest.TestCase):
    def test_g0381_mbox_offsets(self):
        raw = (
            b"From sender@example.org Tue Jan  1 12:00:00 2026\n"
            b"Message-ID: <one@example.org>\nMIME-Version: 1.0\n\nbody one\n"
            b"From sender@example.org Tue Jan  1 12:01:00 2026\n"
            b"Message-ID: <two@example.org>\n\nbody two\n"
        )
        report = analyse_mbox(raw)
        self.assertEqual(report["counts"]["separators"], 2)
        self.assertEqual([item["offset"] for item in report["messages"]], [0, raw.find(b"From sender", 1)])
        self.assertEqual(report["messages"][1]["sha256"], hashlib.sha256(raw[report["messages"][1]["offset"]:]).hexdigest())
        self.assertEqual(report["messages"][0]["message_id"], "<one@example.org>")

    @unittest.skipIf(
        os.name == "nt",
        "NTFS treats the maildir ':' separator as an alternate data stream",
    )
    def test_g0382_maildir_flags_and_read_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("cur", "new", "tmp"):
                (root / name).mkdir()
            (root / "cur" / "111.host:2,FS").write_bytes(b"Message-ID: <a@example.org>\n\na\n")
            (root / "cur" / "222.host:2,FZ").write_bytes(b"Message-ID: <b@example.org>\n\nb\n")
            (root / "new" / "333.host").write_bytes(b"Message-ID: <c@example.org>\n\nc\n")
            (root / "tmp" / "444.host").write_bytes(b"partial")
            before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
            report = analyse_maildir(root)
            self.assertEqual(report["structure"], {"cur": True, "new": True, "tmp": True})
            self.assertEqual(report["counts"], {"cur": 2, "new": 1, "tmp": 1})
            flags = {item["identifier"]: item["flags"] for item in report["messages"]}
            self.assertEqual(flags["111.host"], ["F", "S"])
            self.assertTrue(any("unknown flag(s) Z" in issue for issue in report["issues"]))
            self.assertEqual(before, {p: p.read_bytes() for p in root.rglob("*") if p.is_file()})

    def test_g0383_emlx_structure(self):
        raw = (
            b"From: x@example.org\r\nSubject: Relatorio\r\n"
            b"X-Apple-Mail-Raw-Message: Message-ID: <emlx@example.org>\r\n"
            b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"B\"\r\n\r\n"
            b"--B\r\nContent-Type: text/plain\r\n\r\ntexto\r\n"
            b"--B\r\nContent-Type: application/octet-stream\r\n"
            b"Content-Disposition: attachment; filename=\"a.bin\"\r\n"
            b"Content-Transfer-Encoding: base64\r\n\r\nQUJD\r\n--B--\r\n"
        )
        report = analyse_emlx(raw)
        self.assertEqual(report["idea"], "G-0383")
        self.assertTrue(report["apple_raw_headers"])
        self.assertEqual(report["headers"]["count"], 5)
        self.assertEqual(report["attachment_count"], 1)
        self.assertEqual(report["attachments"][0]["sha256"], hashlib.sha256(b"ABC").hexdigest())

    def test_g0384_transfer_encodings(self):
        raw = (
            b"From: x@example.org\nMIME-Version: 1.0\n"
            b"Content-Type: multipart/mixed; boundary=\"B\"\n\n"
            b"--B\nContent-Type: application/octet-stream\n"
            b"Content-Disposition: attachment; filename=\"a.bin\"\n"
            b"Content-Transfer-Encoding: base64\nContent-Length: 99\n\nQUJD\n--B--\n"
        )
        report = mime_attachment_encodings(raw)
        leaf = [item for item in report["parts"] if item["transfer_encoding"] == "base64"][0]
        self.assertEqual(leaf["decoded_bytes"], 3)
        self.assertEqual(leaf["declared_bytes"], 99)
        self.assertTrue(any("declared 99 bytes" in problem for problem in leaf["problems"]))

    def test_g0384_quoted_printable_escape_check(self):
        good = (
            b"Content-Type: text/plain\nContent-Transfer-Encoding: quoted-printable\n\n"
            b"linha=20com=20escape\n"
        )
        bad = (
            b"Content-Type: text/plain\nContent-Transfer-Encoding: quoted-printable\n\n"
            b"escape=ZZ invalido\n"
        )
        self.assertEqual(mime_attachment_encodings(good)["issues"], [])
        self.assertTrue(
            any("malformed quoted-printable escape" in problem for problem in mime_attachment_encodings(bad)["issues"])
        )

    def test_g0385_header_anomalies(self):
        raw = (
            b"From: a@example.org\nSubject: um\nSubject: dois\nBogus sem dois pontos\n"
            b"X- Test : valor\nReceived: from mx.example.org\n\ncorpo\n"
        )
        report = mime_header_anomalies(raw)
        self.assertEqual(report["idea"], "G-0385")
        subjects = [item for item in report["duplicates"] if item["name"] == "subject"][0]
        self.assertEqual(subjects["count"], 2)
        self.assertFalse(subjects["allowed_multiple"])
        kinds = {item["kind"] for item in report["malformed"]}
        self.assertIn("missing-colon", kinds)
        self.assertIn("whitespace-or-empty-name", kinds)

    def test_g0386_duplicate_groups(self):
        one = b"Message-ID: <dup@example.org>\n\nRelatorio   \n tecnico\n"
        two = b"Message-ID: <dup@example.org>\n\nrelatorio tecnico\n"
        three = b"Message-ID: <other@example.org>\n\noutro assunto\n"
        report = compare_messages([one, two, three])
        self.assertEqual(report["idea"], "G-0386")
        kinds = {item["kind"] for item in report["groups"]}
        self.assertEqual(kinds, {"message-id", "body"})
        self.assertTrue(all(item["count"] == 2 for item in report["groups"]))

    def test_g0387_g0388_pst_ost_contract(self):
        raw = b"!BDN" + b"\x00" * 100
        meta = {"name": "offline-pst", "version": "1.2", "license": "MIT", "offline": True, "read_only": True}
        pst = pst_report(raw, parser_metadata=meta)
        self.assertEqual(pst["idea"], "G-0387")
        self.assertTrue(pst["requires_external_parser"])
        self.assertEqual(pst["issues"], [])
        ost = ost_report(raw)
        self.assertEqual(ost["idea"], "G-0388")
        self.assertTrue(any("licence" in issue for issue in ost["issues"]))
        self.assertFalse(ost["source_modified"])

    def test_g0389_nsf_detection(self):
        raw = b"\x1a\x00\x00\x00" + b"\x00" * 20 + b"\x20\x00\x00\x00"
        report = nsf_report(raw)
        self.assertEqual(report["idea"], "G-0389")
        self.assertTrue(report["recognised"])
        self.assertTrue(report["needs_specialised_parser"])
        self.assertFalse(nsf_report(b"not nsf")["recognised"])


class CalendarCardTests(unittest.TestCase):
    def test_g0390_ical_temporal_validation(self):
        raw = (
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
            b"BEGIN:VTIMEZONE\r\nTZID:America/Sao_Paulo\r\nBEGIN:STANDARD\r\n"
            b"DTSTART:19700101T000000\r\nTZOFFSETFROM:-0300\r\nTZOFFSETTO:-0300\r\n"
            b"END:STANDARD\r\nEND:VTIMEZONE\r\n"
            b"BEGIN:VEVENT\r\nUID:e1@example.org\r\nDTSTART:20260101T120000Z\r\n"
            b"DTEND:20260101T100000Z\r\nRRULE:FREQ=DAILY;COUNT=0;UNTIL=20260201T000000Z\r\n"
            b"SUMMARY:Reuniao tecnica\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        )
        report = analyse_ical(raw)
        self.assertEqual(report["idea"], "G-0390")
        codes = {item["code"] for item in report["issues"]}
        self.assertIn("inverted-interval", codes)
        self.assertIn("invalid-rule-number", codes)
        self.assertEqual(report["timezones"][0]["tzid"], "America/Sao_Paulo")
        self.assertEqual(report["component_types"]["VEVENT"], 1)

    def test_g0390_duration_and_timezone_validation(self):
        raw = (
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
            b"BEGIN:VEVENT\r\nUID:ok\r\nDTSTART:20260101T120000Z\r\nDURATION:PT1H\r\nEND:VEVENT\r\n"
            b"BEGIN:VTODO\r\nUID:bad\r\nDUE:20260102T120000Z\r\nDURATION:P0D\r\n"
            b"DTSTART;TZID=Weird TZ:20260101T120000\r\nEND:VTODO\r\n"
            b"END:VCALENDAR\r\n"
        )
        codes = {item["code"] for item in analyse_ical(raw)["issues"]}
        self.assertIn("nonpositive-duration", codes)
        self.assertIn("invalid-tzid", codes)
        self.assertNotIn("invalid-duration", codes)

    def test_g0391_vcard_structure_without_personal_values(self):
        raw = (
            b"BEGIN:VCARD\nVERSION:3.0\nFN:Equipe de Infraestrutura\n"
            b"ORG:Universidade;TI\nTEL:+55 11 1234-5678\nEMAIL:ti@example.org\nEND:VCARD\n"
            b"BEGIN:VCARD\nVERSION:4.0\nN:Silva;Joao;;;\nEND:VCARD\n"
        )
        report = analyse_vcard(raw)
        self.assertEqual(report["idea"], "G-0391")
        self.assertEqual(report["counts"]["cards"], 2)
        self.assertTrue(any("FN is required" in issue for issue in report["cards"][1]["issues"]))
        serialised = json.dumps(report, ensure_ascii=False)
        for secret in ("Joao", "Silva", "1234-5678", "ti@example.org", "Equipe"):
            self.assertNotIn(secret, serialised)


class TabularTests(unittest.TestCase):
    def test_g0392_csv_dialect_and_original_quoting(self):
        raw = b'id;nome;valor\n1;"com;ponto e aspas";10\n2;sim;20\n3;sem valor\n'
        report = analyse_csv(raw)
        self.assertEqual(report["idea"], "G-0392")
        self.assertEqual(report["dialect"]["delimiter"], ";")
        self.assertEqual(report["row_count"], 4)
        self.assertEqual(report["column_count"], 3)
        self.assertEqual(report["ragged_rows"], [3])
        self.assertIn('"com;ponto e aspas"', "".join(report["raw_preview"]))

    def _xlsx(self) -> bytes:
        return make_zip({
            "xl/workbook.xml": '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"/>',
            "xl/worksheets/sheet1.xml": (
                '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                '<sheetData><row r="1"><c r="A1"><f>[1]Sheet2!A1+1</f><v>2</v></c></row></sheetData></worksheet>'
            ),
            "xl/externalLinks/externalLink1.xml": '<externalLink xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"/>',
            "xl/externalLinks/_rels/externalLink1.xml.rels": (
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="externalLinkPath" Target="file:///srv/dados.xlsx" TargetMode="External"/>'
                '</Relationships>'
            ),
            "xl/_rels/workbook.xml.rels": (
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId2" Type="oleObject" Target="https://data.example.org/feed" TargetMode="External"/>'
                '</Relationships>'
            ),
            "xl/connections.xml": (
                '<connections xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                '<connection name="C1" type="5" refreshOnLoad="1" '
                'connectionString="Provider=SQL;Password=secret;Data Source=db.example.org"/>'
                '</connections>'
            ),
        })

    def test_g0393_external_formulas(self):
        report = spreadsheet_external_formulas(self._xlsx())
        self.assertEqual(report["idea"], "G-0393")
        self.assertTrue(any("[1]Sheet2!A1+1" in item["formula"] for item in report["formulas"]))
        self.assertTrue(any("file:///srv/dados.xlsx" in item["target"] for item in report["external_link_targets"]))
        self.assertTrue(any("no formula was evaluated" in text or "no value is recalculated" in text for text in report["limits"]))

    def test_g0394_connections_are_redacted(self):
        report = spreadsheet_external_connections(self._xlsx())
        self.assertEqual(report["idea"], "G-0394")
        serialised = json.dumps(report, ensure_ascii=False)
        self.assertNotIn("secret", serialised)
        self.assertIn("<redacted>", serialised)
        kinds = {item["kind"] for item in report["connections"]}
        self.assertTrue({"externalLinkPath", "oleObject", "5"} <= kinds)


def _varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def _zz(value: int) -> bytes:
    return _varint((value << 1) ^ (value >> 63))


def _field_header(identifier: int, previous: int, kind: int) -> bytes:
    delta = identifier - previous
    if 0 < delta < 16:
        return bytes([(delta << 4) | kind])
    return bytes([kind]) + _zz(identifier)


class ColumnarTests(unittest.TestCase):
    def test_g0395_parquet_footer(self):
        # FileMetaData {version=1, schema=[id], num_rows=7, row_groups=[...]}
        footer = bytearray()
        footer += _field_header(1, 0, 5) + _zz(1)
        footer += _field_header(2, 1, 9) + bytes([(1 << 4) | 12])  # list<struct>
        footer += bytes([(4 << 4) | 8]) + _varint(2) + b"id" + b"\x00"  # SchemaElement.name
        footer += _field_header(3, 2, 6) + _zz(7)
        footer += _field_header(4, 3, 9) + bytes([(1 << 4) | 12])  # row_groups
        footer += _field_header(3, 0, 6) + _zz(7)  # RowGroup.num_rows
        footer += _field_header(1, 3, 9) + bytes([(1 << 4) | 12])  # columns
        footer += _field_header(3, 0, 12)  # ColumnChunk.meta_data
        footer += bytes([(3 << 4) | 9]) + bytes([(1 << 4) | 8]) + _varint(2) + b"id"  # path_in_schema
        footer += _field_header(12, 3, 12)  # Statistics
        footer += _field_header(3, 0, 6) + _zz(2)  # null_count
        footer += _field_header(2, 3, 8) + _varint(2) + b"AB"  # min
        footer += b"\x00"  # end Statistics
        footer += b"\x00"  # end ColumnMetaData
        footer += b"\x00"  # end ColumnChunk
        footer += b"\x00"  # end RowGroup
        footer += b"\x00"  # end FileMetaData
        raw = b"PAR1" + b"body" + bytes(footer) + struct.pack("<I", len(footer)) + b"PAR1"
        report = analyse_parquet(raw)
        self.assertEqual(report["idea"], "G-0395")
        self.assertEqual(report["num_rows"], 7)
        self.assertEqual(report["schema"][0]["name"], "id")
        self.assertEqual(report["schema"][0]["physical_type"], "unknown")
        self.assertEqual(report["row_groups"][0]["num_rows"], 7)
        stats = report["row_groups"][0]["columns"][0]["statistics"]
        self.assertEqual(stats["null_count"], 2)
        self.assertEqual(stats["min_hex"], "4142")
        self.assertEqual(report["issues"], [])

    def test_g0396_arrow_ipc_footer(self):
        buf = bytearray(b"\x00\x00\x00\x00")  # reserved root offset

        def put(data: bytes) -> int:
            position = len(buf)
            buf.extend(data)
            return position

        def patch_u32(position: int, value: int) -> None:
            buf[position : position + 4] = struct.pack("<I", value)

        def vtable(size: int, offsets: tuple[int, ...]) -> int:
            return put(struct.pack("<HH", 4 + 2 * len(offsets), size) + struct.pack("<" + "H" * len(offsets), *offsets))

        # Schema table with only the `fields` vector (slot 1).
        schema_vt = vtable(8, (0, 4, 0, 0, 0))
        schema_table = put(struct.pack("<i", 0) + b"\x00\x00\x00\x00")
        buf[schema_table : schema_table + 4] = struct.pack("<i", schema_table - schema_vt)
        fields_vector_field = schema_table + 4
        # Vector of one Field offset.
        vector_start = put(struct.pack("<I", 1) + b"\x00\x00\x00\x00")
        patch_u32(fields_vector_field, vector_start - fields_vector_field)
        # Field: name, nullable=true, typeType=2 (Int), type=Int table.
        field_vt = vtable(14, (4, 8, 9, 10, 0, 0, 0))
        field_table = put(struct.pack("<i", 0) + b"\x00\x00\x00\x00" + b"\x01\x02" + b"\x00\x00\x00\x00")
        buf[field_table : field_table + 4] = struct.pack("<i", field_table - field_vt)
        patch_u32(vector_start + 4, field_table - (vector_start + 4))
        string_start = put(struct.pack("<I", 2) + b"id\x00")
        patch_u32(field_table + 4, string_start - (field_table + 4))
        int_vt = vtable(9, (4, 8))
        int_table = put(struct.pack("<i", 0) + struct.pack("<i", 32) + b"\x01")
        buf[int_table : int_table + 4] = struct.pack("<i", int_table - int_vt)
        patch_u32(field_table + 10, int_table - (field_table + 10))
        patch_u32(0, schema_table)
        footer = bytes(buf)
        raw = b"ARROW1\x00\x00" + footer + struct.pack("<i", len(footer)) + b"ARROW1"
        report = analyse_arrow_ipc(raw)
        self.assertEqual(report["idea"], "G-0396")
        self.assertEqual(report["counts"]["top_level_fields"], 1)
        self.assertEqual(report["fields"][0]["name"], "id")
        self.assertEqual(report["fields"][0]["type"], "Int")
        self.assertEqual(report["fields"][0]["bit_width"], 32)
        self.assertTrue(report["fields"][0]["nullable"])
        self.assertEqual(report["issues"], [])


class GeoCadTests(unittest.TestCase):
    def test_g0397_geopackage(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "area.gpkg"
            connection = sqlite3.connect(path)
            connection.execute("PRAGMA application_id=1196444487")
            connection.execute("CREATE TABLE gpkg_spatial_ref_sys (srs_id INTEGER, definition TEXT)")
            connection.executemany("INSERT INTO gpkg_spatial_ref_sys VALUES (?, '')", [(-1,), (0,), (4326,)])
            connection.execute("CREATE TABLE gpkg_contents (table_name TEXT, data_type TEXT, srs_id INTEGER)")
            connection.execute("INSERT INTO gpkg_contents VALUES ('sites', 'features', 4326)")
            connection.execute(
                "CREATE TABLE gpkg_geometry_columns "
                "(table_name TEXT, column_name TEXT, geometry_type_name TEXT, srs_id INTEGER, z INTEGER, m INTEGER)"
            )
            connection.execute("INSERT INTO gpkg_geometry_columns VALUES ('sites', 'geom', 'POINT', 4326, 0, 0)")
            connection.execute("CREATE TABLE sites (id INTEGER, geom BLOB)")
            connection.execute("INSERT INTO sites VALUES (1, ?)", (b"GP\x00\x00" + b"\x01" * 8,))
            connection.commit()
            connection.close()
            before = hashlib.sha256(path.read_bytes()).hexdigest()
            report = analyse_geopackage(path)
            self.assertEqual(report["idea"], "G-0397")
            self.assertEqual(report["application_id"], 1196444487)
            self.assertEqual(report["issues"], [])
            self.assertEqual(report["geometry_tables"][0]["sample_geometry_header"], "4750")
            self.assertEqual(before, hashlib.sha256(path.read_bytes()).hexdigest())

    def _shapefile_set(self, directory: Path, shx_offset: int = 50) -> None:
        shp = bytearray(100)
        struct.pack_into(">i", shp, 0, 9994)
        struct.pack_into(">i", shp, 24, 56)
        struct.pack_into("<i", shp, 28, 1000)
        struct.pack_into("<i", shp, 32, 1)
        shp.extend(struct.pack(">ii", 1, 2) + struct.pack("<i", 1))
        shx = bytearray(100)
        struct.pack_into(">i", shx, 0, 9994)
        struct.pack_into(">i", shx, 24, 54)
        struct.pack_into("<i", shx, 28, 1000)
        struct.pack_into("<i", shx, 32, 1)
        shx.extend(struct.pack(">ii", shx_offset, 2))
        dbf = bytearray(32)
        dbf[0] = 3
        struct.pack_into("<I", dbf, 4, 1)
        struct.pack_into("<H", dbf, 8, 65)
        struct.pack_into("<H", dbf, 10, 2)
        descriptor = bytearray(32)
        descriptor[:2] = b"id"
        descriptor[11] = ord("C")
        descriptor[16] = 1
        dbf.extend(descriptor + b"\x0d" + b" 1")
        prj = (
            b'PROJCS["SIRGAS_2000",GEOGCS["SIRGAS 2000",DATUM["D_SIRGAS",'
            b'SPHEROID["GRS_1980",6378137,298.257222]],PRIMEM["Greenwich",0],'
            b'UNIT["Degree",0.0174532925199433]],AUTHORITY["EPSG","31983"]]'
        )
        base = directory / "area"
        base.with_suffix(".shp").write_bytes(shp)
        base.with_suffix(".shx").write_bytes(shx)
        base.with_suffix(".dbf").write_bytes(dbf)
        base.with_suffix(".prj").write_bytes(prj)

    def test_g0398_shapefile_consistency(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._shapefile_set(root)
            report = analyse_shapefiles(root / "area.shp")
            self.assertEqual(report["idea"], "G-0398")
            self.assertEqual(report["issues"], [])
            self.assertEqual(report["prj"]["epsg_codes"], ["31983"])
            self.assertEqual(report["dbf"]["record_count"], 1)
            self._shapefile_set(root, shx_offset=999)
            broken = analyse_shapefiles(root / "area.shp")
            self.assertTrue(any("offset does not match" in issue for issue in broken["issues"]))

    def test_g0399_cad_formats(self):
        dwg = analyse_cad(b"AC1015" + b"\x00" * 100)
        self.assertEqual(dwg["cad_format"], "dwg")
        self.assertEqual(dwg["release"], "AutoCAD 2000")
        dxf = (
            b"0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\nAC1027\n0\nENDSEC\n"
            b"0\nSECTION\n2\nTABLES\n0\nTABLE\n2\nLAYER\n0\nLAYER\n2\nEstrutura\n"
            b"0\nENDTAB\n0\nENDSEC\n0\nSECTION\n2\nENTITIES\n0\nLINE\n8\nEstrutura\n"
            b"0\nENDSEC\n0\nEOF\n"
        )
        report = analyse_cad(dxf)
        self.assertEqual(report["cad_format"], "dxf")
        self.assertIn("Estrutura", report["layers"])
        self.assertEqual(report["entity_counts"], {"LINE": 1})
        step = analyse_cad(b"ISO-10303-21;\nHEADER;\nFILE_SCHEMA(('CONFIG_CONTROL_DESIGN'));\nENDSEC;\n")
        self.assertEqual(step["schema"], "CONFIG_CONTROL_DESIGN")
        self.assertEqual(analyse_cad(b"random bytes")["cad_format"], "unknown")

    def test_g0399_iges_signature(self):
        report = analyse_cad(b"S*X,,T,...\nGLOBAL\n1,1\n")
        self.assertEqual(report["idea"], "G-0399")
        self.assertEqual(report["cad_format"], "iges")
        self.assertTrue(report["start_line"].startswith("S*"))
        self.assertTrue(any("IGES" in text for text in report["notes"]))


class SupportMatrixTests(unittest.TestCase):
    def test_g0400_matrix_covers_every_idea(self):
        rows = support_matrix()
        self.assertEqual(len(rows), 19)
        covered = {idea for row in rows for idea in row["ideas"]}
        expected = {f"G-{number:04d}" for number in range(376, 401)}
        self.assertTrue(expected <= covered)
        filtered = support_matrix(ideas=["G-0395"])
        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0]["entrypoint"], "analyse_parquet")
        self.assertIsInstance(filtered[0]["limits"], list)

    def test_g0400_detection_is_conservative(self):
        self.assertEqual(detect_format(make_epub())["format"], "epub")
        self.assertEqual(detect_format(b"PAR1xPAR1")["format"], "parquet")
        pst = detect_format(b"!BDN" + b"\x00" * 32)
        self.assertTrue(pst["external"])
        self.assertEqual(detect_format(b"BEGIN:VCALENDAR\nVERSION:2.0\n")["format"], "ical")
        self.assertEqual(detect_format(b"nothing here")["format"], "unknown")


class GapRegressionTests(unittest.TestCase):
    """Regressions for the W10 gap-closing pass over G-0376..G-0400."""

    def test_path_entrypoints_reject_invalid_input(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "ausente"
            for inspector in (analyse_maildir, analyse_geopackage, analyse_shapefiles):
                with self.subTest(inspector=inspector.__name__, case="type"):
                    with self.assertRaises(ValidationError):
                        inspector(object())
                with self.subTest(inspector=inspector.__name__, case="missing"):
                    with self.assertRaises(ValidationError):
                        inspector(missing)

    def test_zip_members_with_doctype_are_reported_not_parsed(self):
        odf = make_zip({
            "mimetype": "application/vnd.oasis.opendocument.text",
            "content.xml": '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY y "z">]><office:document-content/>',
        })
        report = analyse_odf_scripts(odf)
        self.assertTrue(any("doctype or entity" in text for text in report["notes"]))
        self.assertEqual(report["counts"]["declared_modules"], 0)

        epub = make_zip({
            "mimetype": "application/epub+zip",
            "META-INF/container.xml": EPUB_CONTAINER,
            "EPUB/package.opf": '<?xml version="1.0"?><!DOCTYPE package [<!ENTITY x "y">]><package version="3.0"/>',
        })
        self.assertTrue(any("doctype or entity" in text for text in epub_opf_metadata(epub)["notes"]))

    def test_package_stays_free_of_network_and_execution_primitives(self):
        forbidden = re.compile(r"\burllib\.request\b|\bsocket\b|\brequests\b|\bsubprocess\b|\beval\s*\(|\bexec\s*\(")
        package = Path(formats.__file__).parent
        for source in sorted(package.glob("*.py")):
            with self.subTest(module=source.name):
                self.assertIsNone(forbidden.search(source.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
