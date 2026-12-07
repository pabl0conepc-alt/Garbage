"""Testes do lote C06 (grupo C): documentos — conteúdo e contexto.

Fixtures sintéticas em memória (PDFs, OOXML, ODF, zip/tar, EML, ICS e
vCard montados aqui mesmo); nenhuma requisição sai para a rede.
"""

import io
import tarfile
import unittest
import zipfile
import zlib
from email.message import EmailMessage

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_documents_cand_c1 as doc


# ---------------------------------------------------------------------------
# Fixtures: PDF
# ---------------------------------------------------------------------------


def make_pdf(objects, trailer_extra=b"", extra=b""):
    """Monta um PDF sintético a partir de corpos de objetos (1..N)."""
    parts = [b"%PDF-1.4\n"]
    for number, body in enumerate(objects, start=1):
        parts.append(b"%d 0 obj\n" % number)
        parts.append(body)
        parts.append(b"\nendobj\n")
    parts.append(b"trailer\n<< /Size %d /Root 1 0 R %s >>\n" % (len(objects) + 1, trailer_extra))
    parts.append(b"startxref\n0\n%%EOF\n")
    parts.append(extra)
    return b"".join(parts)


def flate_stream(content: bytes) -> bytes:
    """Objeto de stream Flate com o conteúdo dado."""
    compressed = zlib.compress(content)
    return (
        b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(compressed)
        + compressed
        + b"\nendstream"
    )


def plain_stream(content: bytes) -> bytes:
    """Objeto de stream sem compressão."""
    return (
        b"<< /Length %d >>\nstream\n" % len(content) + content + b"\nendstream"
    )


def pdf_texto_simples():
    """PDF de 1 página com o texto 'Olá mundo' num stream Flate."""
    page = (
        b"<< /Type /Page /Parent 4 0 R /MediaBox [0 0 612 792] "
        b"/Contents 2 0 R /Resources << /Font << /F1 3 0 R >> >> >>"
    )
    content = flate_stream(b"BT /F1 12 Tf 72 720 Td (Ol\xc3\xa1 mundo) Tj ET")
    font = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"
    pages = b"<< /Type /Pages /Kids [1 0 R] /Count 1 >>"
    return make_pdf([page, content, font, pages])


def pdf_completo():
    """PDF com Info, XMP, JS, anotação, link, campo, camada e assinatura."""
    page = (
        b"<< /Type /Page /Parent 4 0 R /MediaBox [0 0 612 792] "
        b"/Contents 2 0 R /Annots [6 0 R 7 0 R] "
        b"/Resources << /Font << /F1 3 0 R /F2 9 0 R >> >> >>"
    )
    content = flate_stream(b"BT /F1 12 Tf 72 720 Td (Relat\xc3\xb3rio) Tj ET")
    font = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"
    pages = b"<< /Type /Pages /Kids [1 0 R] /Count 1 >>"
    info = (
        b"<< /Title (Relat\xc3\xb3rio) /Creator (LibreOffice 7.6) "
        b"/Producer (Acrobat Distiller) >>"
    )
    annot = (
        b"<< /Type /Annot /Subtype /Text /Contents (revisar este trecho) "
        b"/T (Ana) /Rect [10 10 50 50] >>"
    )
    link = (
        b"<< /Type /Annot /Subtype /Link /Rect [60 60 120 80] "
        b"/A << /S /URI /URI (https://exemplo.com) >> >>"
    )
    field = b"<< /FT /Tx /T (nome) /V (Jo\xc3\xa3o) /Subtype /Widget >>"
    font2 = b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold >>"
    js_action = (
        b"<< /S /JavaScript /JS (app.alert('oi')) >>"
    )
    ocg = b"<< /Type /OCG /Name (Camada 1) >>"
    sig = (
        b"<< /Type /Sig /Filter /Adobe.PPKLite "
        b"/SubFilter /adbe.pkcs7.detached /Name (Fulano) "
        b"/M (D:20240101120000Z) /Reason (Aprovo) /Location (Rio) "
        b"/ByteRange [0 100 200 300] /Contents <ABCD> >>"
    )
    catalog = (
        b"<< /Type /Catalog /Pages 4 0 R /OpenAction 10 0 R "
        b"/AcroForm << /Fields [8 0 R] >> "
        b"/OCProperties << /OCGs [11 0 R] >> >>"
    )
    xmp = (
        b"<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">"
        b"<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">"
        b"<xmp:CreatorTool>Word</xmp:CreatorTool>"
        b"<pdf:Producer>Acrobat</pdf:Producer>"
        b"</rdf:RDF></x:xmpmeta>"
    )
    return make_pdf(
        [page, content, font, pages, info, annot, link, field, font2,
         js_action, ocg, sig, catalog],
        trailer_extra=b"/Info 5 0 R",
        extra=xmp,
    )


# ---------------------------------------------------------------------------
# Fixtures: OOXML / ODF / arquivos
# ---------------------------------------------------------------------------

W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
X_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
R_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
EXT_NS = "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"
VT_NS = "http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"


def make_docx():
    """DOCX sintético com revisão, comentário, modelo e propriedade."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "word/document.xml",
            f'<w:document xmlns:w="{W_NS}"><w:body><w:p>'
            f'<w:ins w:id="0" w:author="Ana" w:date="2024-01-02T10:00:00Z">'
            f"<w:r><w:t>novo</w:t></w:r></w:ins>"
            f'<w:del w:id="1" w:author="Beto" w:date="2024-01-03T10:00:00Z">'
            f"<w:r><w:t>velho</w:t></w:r></w:del>"
            f'<w:moveFrom w:id="2" w:author="Ana" w:date="2024-01-04T10:00:00Z"/>'
            f"</w:p></w:body></w:document>",
        )
        zf.writestr(
            "word/comments.xml",
            f'<w:comments xmlns:w="{W_NS}">'
            f'<w:comment w:id="0" w:author="Ana" w:date="2024-01-02T10:00:00Z">'
            f"<w:p><w:r><w:t>Revisar isto</w:t></w:r></w:p></w:comment>"
            f"</w:comments>",
        )
        zf.writestr(
            "docProps/app.xml",
            f'<Properties xmlns="{EXT_NS}">'
            f"<Template>Normal.dotm</Template><Company>Acme</Company>"
            f"</Properties>",
        )
        zf.writestr(
            "docProps/custom.xml",
            f'<Properties xmlns="{REL_NS}" xmlns:vt="{VT_NS}">'
            f'<property fmtid="x" pid="2" name="Projeto">'
            f"<vt:lpwstr>Atlas</vt:lpwstr></property></Properties>",
        )
        zf.writestr(
            "word/settings.xml",
            f'<w:settings xmlns:w="{W_NS}" xmlns:r="{R_NS}">'
            f'<w:attachedTemplate r:id="rId1"/></w:settings>',
        )
        zf.writestr(
            "word/_rels/document.xml.rels",
            f'<Relationships xmlns="{REL_NS}">'
            f'<Relationship Id="rId1" Type="{R_NS}/hyperlink" '
            f'Target="https://exemplo.com" TargetMode="External"/>'
            f"</Relationships>",
        )
    return buf.getvalue()


def make_xlsx():
    """XLSX sintético com planilha oculta, fórmula e comentário."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "xl/workbook.xml",
            f'<workbook xmlns="{X_NS}" xmlns:r="{R_NS}"><sheets>'
            f'<sheet name="Dados" sheetId="1" r:id="rId1"/>'
            f'<sheet name="Segredo" sheetId="2" state="hidden" r:id="rId2"/>'
            f'<sheet name="MuitoSecreto" sheetId="3" state="veryHidden" r:id="rId3"/>'
            f"</sheets></workbook>",
        )
        zf.writestr(
            "xl/worksheets/sheet1.xml",
            f'<worksheet xmlns="{X_NS}"><sheetData><row r="1">'
            f'<c r="A1"><f>SUM(B1:B2)</f><v>3</v></c>'
            f'<c r="B1"><v>1</v></c></row></sheetData></worksheet>',
        )
        zf.writestr(
            "xl/comments1.xml",
            f'<comments xmlns="{X_NS}"><authors><author>Ana</author></authors>'
            f'<commentList><comment ref="A1" authorId="0">'
            f"<text><t>conferir</t></text></comment></commentList></comments>",
        )
    return buf.getvalue()


def make_odt():
    """ODT sintético com duas alterações controladas."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "content.xml",
            '<office:document-content '
            'xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
            'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/">'
            "<office:body><office:text><text:tracked-changes>"
            '<text:changed-region text:id="c1"><text:insertion>'
            "<office:change-info><dc:creator>Ana</dc:creator>"
            "<dc:date>2024-01-02T10:00:00Z</dc:date></office:change-info>"
            "</text:insertion></text:changed-region>"
            '<text:changed-region text:id="c2"><text:deletion>'
            "<office:change-info><dc:creator>Beto</dc:creator>"
            "<dc:date>2024-01-03T10:00:00Z</dc:date></office:change-info>"
            "</text:deletion></text:changed-region>"
            "</text:tracked-changes></office:text></office:body>"
            "</office:document-content>",
        )
    return buf.getvalue()


def make_zip(nested=None, comment=b""):
    """ZIP sintético com dois arquivos (e um zip aninhado opcional)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.comment = comment
        zf.writestr("a.txt", "conteúdo A")
        info = zipfile.ZipInfo("b.txt")
        info.comment = b"nota do b"
        zf.writestr(info, "conteúdo B")
        if nested is not None:
            zf.writestr("interno.zip", nested)
    return buf.getvalue()


def make_tar():
    """TAR sintético com dois arquivos."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, content in (("x.txt", b"X"), ("dir/y.txt", b"YY")):
            info = tarfile.TarInfo(name)
            info.size = len(content)
            tf.addfile(info, io.BytesIO(content))
    return buf.getvalue()


def make_eml():
    """EML sintético com corpo em texto e um anexo."""
    msg = EmailMessage()
    msg["Subject"] = "Olá"
    msg["From"] = "a@exemplo.com"
    msg["Date"] = "Mon, 01 Jan 2024 10:00:00 -0300"
    msg.set_content("Corpo da mensagem.")
    msg.add_attachment(b"dados", maintype="text", subtype="plain", filename="nota.txt")
    return msg.as_bytes()


ICS_TEXT = (
    "BEGIN:VCALENDAR\nVERSION:2.0\n"
    "BEGIN:VEVENT\nUID:evt-1@exemplo.com\n"
    "DTSTART:20240115T100000Z\nDTEND:20240115T110000Z\n"
    "SUMMARY:Reunião de projeto\nLOCATION:São Gonçalo\n"
    "DESCRIPTION:Alinhar prazos\nEND:VEVENT\nEND:VCALENDAR\n"
)

VCARD_TEXT = (
    "BEGIN:VCARD\nVERSION:3.0\nFN:Maria Silva\nN:Silva;Maria;;;\n"
    "EMAIL:maria@exemplo.com\nEMAIL:maria.silva@trabalho.com\n"
    "TEL:+55 21 99999-8888\nORG:Grupo Alfa\nEND:VCARD\n"
)


# ---------------------------------------------------------------------------
# Texto simples e Markdown
# ---------------------------------------------------------------------------


class TextExtractTest(unittest.TestCase):
    def test_plain_text(self):
        result = doc.doc_text_extract_plain(b"Ol\xc3\xa1 mundo.\nSegunda linha.")
        self.assertEqual(result["format"], "text")
        self.assertIn("Olá mundo.", result["text"])
        self.assertEqual(result["lines"], 2)
        self.assertEqual(result["words"], 4)

    def test_markdown_stripped(self):
        source = "# Título\n\nTexto com **negrito** e [link](https://x.com).\n\n- item um"
        result = doc.doc_text_extract_plain(source)
        self.assertEqual(result["format"], "markdown")
        self.assertIn("Título", result["text"])
        self.assertIn("Texto com negrito e link.", result["text"])
        self.assertNotIn("**", result["text"])
        self.assertNotIn("https://x.com", result["text"])
        self.assertIn("item um", result["text"])

    def test_empty_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_text_extract_plain(b"")
        with self.assertRaises(ValidationError):
            doc.doc_text_extract_plain(123)


# ---------------------------------------------------------------------------
# PDF — texto, JavaScript, páginas, fontes, software, revisões
# ---------------------------------------------------------------------------


class PdfTextTest(unittest.TestCase):
    def test_flate_text(self):
        result = doc.doc_pdf_text_extract_simple(pdf_texto_simples())
        self.assertIn("Olá mundo", result["text"])
        self.assertEqual(result["streams"], 1)
        self.assertEqual(result["text_streams"], 1)

    def test_not_pdf_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_pdf_text_extract_simple("não é pdf".encode())
        with self.assertRaises(ValidationError):
            doc.doc_pdf_text_extract_simple(b"")


class PdfJavascriptTest(unittest.TestCase):
    def test_javascript_found(self):
        result = doc.doc_pdf_javascript_extract(pdf_completo())
        self.assertTrue(result["has_javascript"])
        self.assertTrue(any("app.alert" in s["code"] for s in result["scripts"]))
        self.assertTrue(any("open_action" in a for a in result["actions"]))

    def test_no_javascript(self):
        result = doc.doc_pdf_javascript_extract(pdf_texto_simples())
        self.assertFalse(result["has_javascript"])
        self.assertEqual(result["scripts"], [])

    def test_not_pdf_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_pdf_javascript_extract(b"lixo")


class PdfPageCountTest(unittest.TestCase):
    def test_count_from_pages_object(self):
        self.assertEqual(doc.doc_pdf_page_count(pdf_texto_simples()), 1)
        pages = b"<< /Type /Pages /Kids [1 0 R 2 0 R 3 0 R] /Count 3 >>"
        pdf = make_pdf([b"<< /Type /Page >>", b"<< /Type /Page >>", b"<< /Type /Page >>", pages])
        self.assertEqual(doc.doc_pdf_page_count(pdf), 3)

    def test_no_pages_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_pdf_page_count(b"%PDF-1.4\nsem paginas\n%%EOF\n")


class PdfFontListTest(unittest.TestCase):
    def test_fonts(self):
        fonts = doc.doc_pdf_font_list(pdf_completo())
        self.assertIn("Helvetica", fonts)
        self.assertIn("Courier-Bold", fonts)
        self.assertEqual(len(fonts), len(set(fonts)))

    def test_no_fonts(self):
        self.assertEqual(doc.doc_pdf_font_list(pdf_texto_simples()), ["Helvetica"])

    def test_not_pdf_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_pdf_font_list(b"nada")


class PdfSoftwareChainTest(unittest.TestCase):
    def test_chain(self):
        result = doc.doc_pdf_creation_software_chain(pdf_completo())
        self.assertEqual(result["creator"], "LibreOffice 7.6")
        self.assertEqual(result["producer"], "Acrobat Distiller")
        self.assertEqual(result["xmp_creator_tool"], "Word")
        self.assertIn("LibreOffice 7.6", result["chain"])
        self.assertIn("Acrobat Distiller", result["chain"])

    def test_no_software(self):
        result = doc.doc_pdf_creation_software_chain(pdf_texto_simples())
        self.assertIsNone(result["creator"])
        self.assertEqual(result["chain"], [])


class PdfRevisionTest(unittest.TestCase):
    def test_incremental_updates(self):
        pdf = pdf_texto_simples() + b"1 0 obj\n<< >>\nendobj\ntrailer\n<< >>\nstartxref\n0\n%%EOF\n"
        result = doc.doc_pdf_revision_history_signals(pdf)
        self.assertEqual(result["eof_count"], 2)
        self.assertEqual(result["incremental_updates"], 1)
        self.assertTrue(result["has_incremental_updates"])

    def test_no_revision(self):
        result = doc.doc_pdf_revision_history_signals(pdf_texto_simples())
        self.assertEqual(result["eof_count"], 1)
        self.assertFalse(result["has_incremental_updates"])


# ---------------------------------------------------------------------------
# PDF — anotações, links, formulários, texto oculto, camadas
# ---------------------------------------------------------------------------


class PdfAnnotationTest(unittest.TestCase):
    def test_annotations(self):
        annotations = doc.doc_pdf_annotation_extract(pdf_completo())
        subtypes = {a["subtype"] for a in annotations}
        self.assertIn("Text", subtypes)
        self.assertIn("Link", subtypes)
        text_note = next(a for a in annotations if a["subtype"] == "Text")
        self.assertEqual(text_note["contents"], "revisar este trecho")
        self.assertEqual(text_note["author"], "Ana")
        self.assertTrue(text_note["referenced_by_page"])

    def test_no_annotations(self):
        self.assertEqual(doc.doc_pdf_annotation_extract(pdf_texto_simples()), [])


class PdfLinkAnnotationTest(unittest.TestCase):
    def test_links(self):
        links = doc.doc_pdf_link_annotation_extract(pdf_completo())
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0]["uri"], "https://exemplo.com")
        self.assertEqual(links[0]["rect"], [60.0, 60.0, 120.0, 80.0])

    def test_no_links(self):
        self.assertEqual(doc.doc_pdf_link_annotation_extract(pdf_texto_simples()), [])


class PdfFormFieldTest(unittest.TestCase):
    def test_fields(self):
        fields = doc.doc_pdf_form_field_extract(pdf_completo())
        self.assertEqual(len(fields), 1)
        self.assertEqual(fields[0]["name"], "nome")
        self.assertEqual(fields[0]["field_type"], "text")
        self.assertEqual(fields[0]["value"], "João")

    def test_no_fields(self):
        self.assertEqual(doc.doc_pdf_form_field_extract(pdf_texto_simples()), [])


class PdfHiddenTextTest(unittest.TestCase):
    def test_rendering_mode_3(self):
        content = plain_stream(b"BT 3 Tr (secreto) Tj ET")
        pdf = make_pdf([b"<< /Type /Page /Contents 2 0 R >>", content,
                        b"<< /Type /Pages /Kids [1 0 R] /Count 1 >>"])
        result = doc.doc_pdf_hidden_text_detect(pdf)
        self.assertTrue(result["hidden"])
        self.assertEqual(result["signals"][0]["type"], "rendering_mode_3")

    def test_white_text(self):
        content = plain_stream(b"1 1 1 rg BT (oculto) Tj ET")
        pdf = make_pdf([b"<< /Type /Page /Contents 2 0 R >>", content,
                        b"<< /Type /Pages /Kids [1 0 R] /Count 1 >>"])
        result = doc.doc_pdf_hidden_text_detect(pdf)
        self.assertTrue(result["hidden"])
        self.assertTrue(any(s["type"] == "white_text" for s in result["signals"]))

    def test_no_hidden_text(self):
        result = doc.doc_pdf_hidden_text_detect(pdf_texto_simples())
        self.assertFalse(result["hidden"])
        self.assertEqual(result["signals"], [])


class PdfLayerTest(unittest.TestCase):
    def test_layers(self):
        self.assertEqual(doc.doc_pdf_layer_list(pdf_completo()), ["Camada 1"])

    def test_no_layers(self):
        self.assertEqual(doc.doc_pdf_layer_list(pdf_texto_simples()), [])


# ---------------------------------------------------------------------------
# OOXML
# ---------------------------------------------------------------------------


class OfficeRevisionAuthorsTest(unittest.TestCase):
    def test_authors(self):
        authors = doc.doc_office_revision_authors(make_docx())
        by_name = {a["author"]: a for a in authors}
        self.assertEqual(by_name["Ana"]["insertions"], 1)
        self.assertEqual(by_name["Ana"]["moves"], 1)
        self.assertEqual(by_name["Beto"]["deletions"], 1)
        self.assertEqual(by_name["Ana"]["first_date"], "2024-01-02T10:00:00Z")

    def test_not_zip_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_office_revision_authors(b"n\xc3\xa3o \xc3\xa9 zip")

    def test_empty_zip(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w"):
            pass
        self.assertEqual(doc.doc_office_revision_authors(buf.getvalue()), [])


class OfficeCommentTest(unittest.TestCase):
    def test_word_comments(self):
        comments = doc.doc_office_comment_extract(make_docx())
        self.assertEqual(len(comments), 1)
        self.assertEqual(comments[0]["author"], "Ana")
        self.assertEqual(comments[0]["text"], "Revisar isto")
        self.assertEqual(comments[0]["part"], "word/comments.xml")

    def test_xlsx_comments(self):
        comments = doc.doc_office_comment_extract(make_xlsx())
        self.assertEqual(len(comments), 1)
        self.assertEqual(comments[0]["author"], "Ana")
        self.assertEqual(comments[0]["text"], "conferir")

    def test_no_comments(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("word/document.xml", "<w:document/>")
        self.assertEqual(doc.doc_office_comment_extract(buf.getvalue()), [])


class OfficeTrackedChangeCountTest(unittest.TestCase):
    def test_counts(self):
        counts = doc.doc_office_tracked_change_count(make_docx())
        self.assertEqual(counts, {"insertions": 1, "deletions": 1, "moves": 1, "total": 3})

    def test_no_changes(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("word/document.xml", "<w:document/>")
        self.assertEqual(
            doc.doc_office_tracked_change_count(buf.getvalue()),
            {"insertions": 0, "deletions": 0, "moves": 0, "total": 0},
        )


class OfficeTemplateTest(unittest.TestCase):
    def test_template_from_app_xml(self):
        result = doc.doc_office_template_name_extract(make_docx())
        self.assertEqual(result["template"], "Normal.dotm")
        self.assertEqual(result["source"], "docProps/app.xml")

    def test_template_from_settings(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr(
                "word/settings.xml",
                f'<w:settings xmlns:w="{W_NS}" xmlns:r="{R_NS}">'
                f'<w:attachedTemplate r:id="rId9"/></w:settings>',
            )
        result = doc.doc_office_template_name_extract(buf.getvalue())
        self.assertEqual(result["template"], "rId9")
        self.assertIn("attachedTemplate", result["source"])

    def test_no_template(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("word/document.xml", "<w:document/>")
        self.assertEqual(
            doc.doc_office_template_name_extract(buf.getvalue()),
            {"template": None, "source": None},
        )


class OfficeCustomPropertiesTest(unittest.TestCase):
    def test_custom_properties(self):
        self.assertEqual(
            doc.doc_office_custom_properties(make_docx()), {"Projeto": "Atlas"}
        )

    def test_no_custom_properties(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("word/document.xml", "<w:document/>")
        self.assertEqual(doc.doc_office_custom_properties(buf.getvalue()), {})

    def test_not_zip_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_office_custom_properties(b"lixo")


class OfficeHiddenSheetTest(unittest.TestCase):
    def test_hidden_sheets(self):
        hidden = doc.doc_office_hidden_sheet_detect(make_xlsx())
        self.assertEqual(
            [(h["name"], h["state"]) for h in hidden],
            [("Segredo", "hidden"), ("MuitoSecreto", "veryHidden")],
        )

    def test_missing_workbook_raises(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("word/document.xml", "<w:document/>")
        with self.assertRaises(ValidationError):
            doc.doc_office_hidden_sheet_detect(buf.getvalue())


class OfficeFormulaTest(unittest.TestCase):
    def test_formulas(self):
        formulas = doc.doc_office_formula_extract(make_xlsx())
        self.assertEqual(len(formulas), 1)
        self.assertEqual(formulas[0]["sheet"], "Dados")
        self.assertEqual(formulas[0]["cell"], "A1")
        self.assertEqual(formulas[0]["formula"], "SUM(B1:B2)")

    def test_no_sheets_raises(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("word/document.xml", "<w:document/>")
        with self.assertRaises(ValidationError):
            doc.doc_office_formula_extract(buf.getvalue())


class OfficeExternalLinkTest(unittest.TestCase):
    def test_external_links(self):
        links = doc.doc_office_external_link_extract(make_docx())
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0]["target"], "https://exemplo.com")
        self.assertEqual(links[0]["id"], "rId1")

    def test_no_external_links(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("word/document.xml", "<w:document/>")
        self.assertEqual(doc.doc_office_external_link_extract(buf.getvalue()), [])

    def test_not_zip_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_office_external_link_extract(b"lixo")


# ---------------------------------------------------------------------------
# ODF
# ---------------------------------------------------------------------------


class OdfTrackedChangeTest(unittest.TestCase):
    def test_tracked_changes(self):
        changes = doc.doc_odf_tracked_change_extract(make_odt())
        self.assertEqual(len(changes), 2)
        self.assertEqual(changes[0]["type"], "insertion")
        self.assertEqual(changes[0]["author"], "Ana")
        self.assertEqual(changes[0]["id"], "c1")
        self.assertEqual(changes[1]["type"], "deletion")
        self.assertEqual(changes[1]["author"], "Beto")

    def test_missing_content_raises(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("meta.xml", "<office:document-meta/>")
        with self.assertRaises(ValidationError):
            doc.doc_odf_tracked_change_extract(buf.getvalue())

    def test_no_tracked_changes(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr(
                "content.xml",
                '<office:document-content '
                'xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0">'
                "<office:body/></office:document-content>",
            )
        self.assertEqual(doc.doc_odf_tracked_change_extract(buf.getvalue()), [])


# ---------------------------------------------------------------------------
# Arquivos compactados
# ---------------------------------------------------------------------------


class ArchiveFileListTest(unittest.TestCase):
    def test_zip_list(self):
        result = doc.doc_archive_file_list(make_zip())
        self.assertEqual(result["format"], "zip")
        self.assertEqual([f["name"] for f in result["files"]], ["a.txt", "b.txt"])
        self.assertEqual(result["files"][0]["size"], 11)  # "conteúdo A" em UTF-8
        self.assertIsNotNone(result["files"][0]["compressed_size"])

    def test_tar_list(self):
        result = doc.doc_archive_file_list(make_tar())
        self.assertEqual(result["format"], "tar")
        self.assertEqual([f["name"] for f in result["files"]], ["x.txt", "dir/y.txt"])
        self.assertEqual(result["files"][1]["size"], 2)

    def test_not_archive_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_archive_file_list(b"nem zip nem tar")


class ArchiveNestedDepthTest(unittest.TestCase):
    def test_nested_zip(self):
        inner = make_zip()
        outer = make_zip(nested=inner)
        result = doc.doc_archive_nested_depth(outer)
        self.assertEqual(result["depth"], 1)
        self.assertEqual(result["nested"][0]["name"], "interno.zip")
        self.assertEqual(result["nested"][0]["format"], "zip")

    def test_double_nested(self):
        inner = make_zip()
        middle = make_zip(nested=inner)
        outer = make_zip(nested=middle)
        result = doc.doc_archive_nested_depth(outer)
        self.assertEqual(result["depth"], 2)

    def test_flat_archive(self):
        result = doc.doc_archive_nested_depth(make_zip())
        self.assertEqual(result["depth"], 0)
        self.assertEqual(result["nested"], [])

    def test_not_archive_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_archive_nested_depth(b"lixo")


class ArchiveCommentTest(unittest.TestCase):
    def test_zip_comments(self):
        result = doc.doc_archive_comment_extract(make_zip(comment=b"arquivo zip"))
        self.assertEqual(result["archive_comment"], "arquivo zip")
        self.assertEqual(result["entry_comments"][0]["name"], "b.txt")
        self.assertEqual(result["entry_comments"][0]["comment"], "nota do b")

    def test_tar_no_comments(self):
        result = doc.doc_archive_comment_extract(make_tar())
        self.assertIsNone(result["archive_comment"])
        self.assertEqual(result["entry_comments"], [])

    def test_no_archive_comment(self):
        result = doc.doc_archive_comment_extract(make_zip())
        self.assertIsNone(result["archive_comment"])
        # A fixture sempre traz comentário na entrada b.txt.
        self.assertEqual(result["entry_comments"][0]["comment"], "nota do b")


# ---------------------------------------------------------------------------
# EML, ICS e vCard
# ---------------------------------------------------------------------------


class EmlAttachmentTest(unittest.TestCase):
    def test_attachments(self):
        attachments = doc.doc_eml_attachment_list(make_eml())
        self.assertEqual(len(attachments), 1)
        self.assertEqual(attachments[0]["filename"], "nota.txt")
        self.assertEqual(attachments[0]["content_type"], "text/plain")
        self.assertEqual(attachments[0]["size"], 5)

    def test_no_attachments(self):
        msg = EmailMessage()
        msg.set_content("só texto")
        self.assertEqual(doc.doc_eml_attachment_list(msg.as_bytes()), [])

    def test_empty_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_eml_attachment_list(b"")


class EmlBodyTest(unittest.TestCase):
    def test_body(self):
        result = doc.doc_eml_body_text_extract(make_eml())
        self.assertEqual(result["text"], "Corpo da mensagem.")
        self.assertEqual(result["parts"], 1)
        self.assertEqual(result["subject"], "Olá")
        self.assertEqual(result["from"], "a@exemplo.com")

    def test_no_text_body(self):
        msg = EmailMessage()
        msg["Subject"] = "vazio"
        msg.add_attachment(b"bin", maintype="application", subtype="octet-stream",
                           filename="x.bin")
        result = doc.doc_eml_body_text_extract(msg.as_bytes())
        self.assertEqual(result["text"], "")
        self.assertEqual(result["parts"], 0)


class IcsEventTest(unittest.TestCase):
    def test_events(self):
        events = doc.doc_calendar_ics_event_extract(ICS_TEXT)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["uid"], "evt-1@exemplo.com")
        self.assertEqual(events[0]["summary"], "Reunião de projeto")
        self.assertEqual(events[0]["start"], "20240115T100000Z")
        self.assertEqual(events[0]["end"], "20240115T110000Z")
        self.assertEqual(events[0]["location"], "São Gonçalo")

    def test_bytes_input(self):
        self.assertEqual(len(doc.doc_calendar_ics_event_extract(ICS_TEXT.encode())), 1)

    def test_no_events_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_calendar_ics_event_extract("BEGIN:VCALENDAR\nEND:VCALENDAR\n")


class VcardTest(unittest.TestCase):
    def test_fields(self):
        fields = doc.doc_vcard_field_extract(VCARD_TEXT)
        self.assertEqual(fields["FN"], "Maria Silva")
        self.assertEqual(fields["ORG"], "Grupo Alfa")
        self.assertEqual(fields["TEL"], "+55 21 99999-8888")
        self.assertEqual(
            fields["EMAIL"], ["maria@exemplo.com", "maria.silva@trabalho.com"]
        )

    def test_not_vcard_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_vcard_field_extract("FN:Sem begin\n")


# ---------------------------------------------------------------------------
# Análise de texto — idioma, legibilidade, estilo
# ---------------------------------------------------------------------------


class LanguageSegmentsTest(unittest.TestCase):
    def test_segments(self):
        text = "O gato está na casa. The cat is on the roof. O cachorro late muito."
        segments = doc.doc_text_language_segments(text)
        self.assertEqual([s["language"] for s in segments], ["pt", "en", "pt"])
        self.assertEqual(segments[0]["start"], 0)
        self.assertEqual(segments[-1]["end"], len(text))
        self.assertIn("gato", segments[0]["text"])
        self.assertIn("cat", segments[1]["text"])

    def test_single_language(self):
        segments = doc.doc_text_language_segments("O gato dorme. O cão corre.")
        self.assertEqual(len(segments), 1)
        self.assertEqual(segments[0]["language"], "pt")

    def test_empty_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_text_language_segments("")
        with self.assertRaises(ValidationError):
            doc.doc_text_language_segments(42)


class ReadabilityTest(unittest.TestCase):
    def test_profile(self):
        result = doc.doc_text_readability_profile("O gato dorme. O cão corre.")
        self.assertEqual(result["words"], 6)
        self.assertEqual(result["sentences"], 2)
        # Estimativa por grupos de vogais ("dorme" e "corre" contam 1 sílaba
        # cada, pelo "e" final mudo): 1+2+1+1+1+1 = 7.
        self.assertEqual(result["syllables"], 7)
        self.assertEqual(result["avg_sentence_length"], 3.0)
        self.assertAlmostEqual(result["flesch_reading_ease"], 105.09, places=1)

    def test_empty_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_text_readability_profile("   ")


class WritingStyleTest(unittest.TestCase):
    def test_profile(self):
        result = doc.doc_text_writing_style_profile(
            "O gato dorme! O gato corre? O gato, o cão e o sol."
        )
        self.assertEqual(result["words"], 13)
        self.assertEqual(result["unique_words"], 7)
        self.assertAlmostEqual(result["type_token_ratio"], 7 / 13, places=3)
        self.assertEqual(result["question_marks"], 1)
        self.assertEqual(result["exclamation_marks"], 1)
        self.assertEqual(result["commas"], 1)
        self.assertGreater(result["avg_word_length"], 1)

    def test_empty_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_text_writing_style_profile("")


# ---------------------------------------------------------------------------
# Análise de texto — entidades, datas, contactos, identificadores
# ---------------------------------------------------------------------------


class NamedEntityTest(unittest.TestCase):
    def test_entities(self):
        result = doc.doc_text_named_entity_extract(
            "Maria Silva mora em São Gonçalo e trabalha no Grupo Alfa."
        )
        self.assertIn("Maria Silva", result["persons"])
        self.assertIn("Grupo Alfa", result["organizations"])
        self.assertIn("São Gonçalo", result["locations"])

    def test_no_entities(self):
        result = doc.doc_text_named_entity_extract("o gato dorme na casa.")
        self.assertEqual(result, {"persons": [], "organizations": [], "locations": []})

    def test_empty_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_text_named_entity_extract("")


class DateExtractTest(unittest.TestCase):
    def test_formats(self):
        text = (
            "A reunião será em 15/03/2024 e o prazo é 2024-04-01. "
            "O contrato é de 12 de março de 2024."
        )
        dates = doc.doc_text_date_extract(text)
        by_iso = {d["iso"]: d for d in dates}
        self.assertEqual(len(dates), 3)
        self.assertEqual(by_iso["2024-03-15"]["format"], "DD/MM/YYYY")
        self.assertEqual(by_iso["2024-04-01"]["format"], "YYYY-MM-DD")
        self.assertEqual(by_iso["2024-03-12"]["format"], "D de mês de AAAA")

    def test_english_dates(self):
        dates = doc.doc_text_date_extract("The meeting is on March 5, 2024.")
        self.assertEqual(dates[0]["iso"], "2024-03-05")

    def test_invalid_date_ignored(self):
        self.assertEqual(doc.doc_text_date_extract("em 99/99/2024 nada."), [])

    def test_empty_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_text_date_extract("")


class EmailUrlExtractTest(unittest.TestCase):
    def test_extract(self):
        result = doc.doc_text_email_url_extract(
            "Fale com maria@exemplo.com ou visite https://exemplo.com/pagina. "
            "Também maria@exemplo.com de novo."
        )
        self.assertEqual(result["emails"], ["maria@exemplo.com"])
        self.assertEqual(result["urls"], ["https://exemplo.com/pagina"])

    def test_none_found(self):
        self.assertEqual(
            doc.doc_text_email_url_extract("sem contactos aqui."),
            {"emails": [], "urls": []},
        )


class PhoneExtractTest(unittest.TestCase):
    def test_phones(self):
        phones = doc.doc_text_phone_extract(
            "Ligue para (21) 99999-8888 ou +55 (21) 98888-7777."
        )
        self.assertEqual(len(phones), 2)
        self.assertEqual(phones[0]["digits"], "21999998888")
        self.assertIsNone(phones[0]["country_code"])
        self.assertEqual(phones[1]["digits"], "5521988887777")
        self.assertEqual(phones[1]["country_code"], "+55")

    def test_no_phones(self):
        self.assertEqual(doc.doc_text_phone_extract("sem telefone."), [])

    def test_empty_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_text_phone_extract("")


class CnpjCpfTest(unittest.TestCase):
    def test_valid(self):
        result = doc.doc_text_cnpj_cpf_extract(
            "CPF 111.444.777-35 e CNPJ 11.222.333/0001-81."
        )
        self.assertEqual(result["cpfs"], ["111.444.777-35"])
        self.assertEqual(result["cnpjs"], ["11.222.333/0001-81"])
        self.assertEqual(result["invalid"], [])

    def test_invalid_digit(self):
        result = doc.doc_text_cnpj_cpf_extract("CPF 111.444.777-36 é inválido.")
        self.assertEqual(result["cpfs"], [])
        self.assertEqual(result["invalid"], ["111.444.777-36"])

    def test_unformatted_digits(self):
        result = doc.doc_text_cnpj_cpf_extract("cpf 11144477735 sem máscara")
        self.assertEqual(result["cpfs"], ["11144477735"])

    def test_empty_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_text_cnpj_cpf_extract("")


class KeywordDensityTest(unittest.TestCase):
    def test_density(self):
        result = doc.doc_text_keyword_density(
            "segurança segurança redes segurança", ["segurança", "redes", "ausente"]
        )
        by_keyword = {r["keyword"]: r for r in result}
        self.assertEqual(by_keyword["segurança"]["count"], 3)
        self.assertEqual(by_keyword["segurança"]["density"], 750.0)
        self.assertEqual(by_keyword["redes"]["count"], 1)
        self.assertEqual(by_keyword["ausente"]["count"], 0)
        self.assertEqual(by_keyword["ausente"]["density"], 0.0)

    def test_bad_keywords_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_text_keyword_density("texto", [])
        with self.assertRaises(ValidationError):
            doc.doc_text_keyword_density("texto", ["ok", ""])


class DuplicatePassageTest(unittest.TestCase):
    def test_duplicates(self):
        result = doc.doc_text_duplicate_passage_detect(
            "O gato dorme. O cão corre. O sol brilha.",
            "O cão corre. A lua brilha.",
        )
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["duplicates"][0]["passage"], "O cão corre.")
        self.assertEqual(result["sentences_a"], 3)

    def test_no_duplicates(self):
        result = doc.doc_text_duplicate_passage_detect("O gato dorme.", "A lua brilha.")
        self.assertEqual(result["count"], 0)
        self.assertEqual(result["duplicates"], [])

    def test_empty_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_text_duplicate_passage_detect("", "texto")


class PlagiarismHintTest(unittest.TestCase):
    def test_identical(self):
        text = "O gato dorme na casa durante a tarde toda."
        result = doc.doc_text_plagiarism_hint_local(text, text)
        self.assertEqual(result["similarity"], 1.0)
        self.assertEqual(result["jaccard"], 1.0)

    def test_different(self):
        result = doc.doc_text_plagiarism_hint_local(
            "O gato dorme na casa durante a tarde.",
            "A bolsa subiu com força no pregão de ontem.",
        )
        self.assertLess(result["similarity"], 0.5)
        self.assertEqual(result["jaccard"], 0.0)

    def test_empty_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_text_plagiarism_hint_local("texto", "")


# ---------------------------------------------------------------------------
# Metadados — higienização, comparação, impressão digital, diff
# ---------------------------------------------------------------------------


class MetadataSanitizationTest(unittest.TestCase):
    def test_leaks(self):
        result = doc.doc_metadata_sanitization_check(
            {
                "creator": "Ana",
                "producer": "Acrobat",
                "title": "Relatório",
                "path": "C:\\Users\\ana\\doc.pdf",
                "contact": "ana@exemplo.com",
            }
        )
        self.assertFalse(result["clean"])
        self.assertEqual(result["fields_checked"], 5)
        kinds = {leak["kind"] for leak in result["leaks"]}
        self.assertEqual(kinds, {"author", "software", "path", "email"})

    def test_clean(self):
        result = doc.doc_metadata_sanitization_check({"title": "Relatório", "pages": 3})
        self.assertTrue(result["clean"])
        self.assertEqual(result["leaks"], [])

    def test_not_dict_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_metadata_sanitization_check(["creator"])


class MetadataCrossFileTest(unittest.TestCase):
    def test_common(self):
        result = doc.doc_metadata_cross_file_compare(
            [
                {"creator": "Ana", "producer": "Acrobat"},
                {"creator": "Ana", "producer": "Word"},
                {"creator": "Beto", "producer": "Acrobat"},
            ]
        )
        self.assertEqual(result["files"], 3)
        self.assertEqual(result["common"], {"creator": ["Ana"], "producer": ["Acrobat"]})
        self.assertEqual(result["authors"], ["Ana", "Beto"])
        self.assertEqual(result["shared_fields"], ["creator", "producer"])

    def test_no_common(self):
        result = doc.doc_metadata_cross_file_compare(
            [{"creator": "Ana"}, {"creator": "Beto"}]
        )
        self.assertEqual(result["common"], {})
        self.assertEqual(result["shared_fields"], [])

    def test_bad_input_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_metadata_cross_file_compare([])
        with self.assertRaises(ValidationError):
            doc.doc_metadata_cross_file_compare([{"a": 1}, "não é dict"])


class FingerprintTest(unittest.TestCase):
    def test_same_normalized(self):
        a = doc.doc_document_fingerprint_text("O Gato Dorme!")
        b = doc.doc_document_fingerprint_text("o gato dorme")
        self.assertEqual(a["sha256"], b["sha256"])
        self.assertEqual(a["words"], 3)
        self.assertEqual(len(a["sha256"]), 64)

    def test_different(self):
        a = doc.doc_document_fingerprint_text("O gato dorme.")
        b = doc.doc_document_fingerprint_text("O cão corre.")
        self.assertNotEqual(a["sha256"], b["sha256"])

    def test_empty_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_document_fingerprint_text("  ")


class VersionDiffTest(unittest.TestCase):
    def test_diff(self):
        result = doc.doc_version_diff_text(
            "linha1\nlinha2\nlinha3", "linha1\nlinha2 alterada\nlinha4"
        )
        self.assertEqual(result["added"], 2)
        self.assertEqual(result["removed"], 2)
        self.assertEqual(result["changed_lines"], 4)
        self.assertTrue(any("+linha2 alterada" in line for line in result["diff"]))

    def test_identical(self):
        result = doc.doc_version_diff_text("mesmo texto", "mesmo texto")
        self.assertEqual(result["diff"], [])
        self.assertEqual(result["changed_lines"], 0)

    def test_not_string_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_version_diff_text("ok", 42)


# ---------------------------------------------------------------------------
# PDF — marca d'água e assinatura digital
# ---------------------------------------------------------------------------


class WatermarkTest(unittest.TestCase):
    def _pdf_with_content(self, content):
        return make_pdf(
            [b"<< /Type /Page /Contents 2 0 R >>", plain_stream(content),
             b"<< /Type /Pages /Kids [1 0 R] /Count 1 >>"]
        )

    def test_watermark_word(self):
        result = doc.doc_watermark_text_detect(
            self._pdf_with_content(b"BT (CONFIDENCIAL) Tj ET")
        )
        self.assertTrue(result["watermark"])
        self.assertEqual(result["candidates"][0]["reason"], "watermark_word:confidencial")

    def test_large_font(self):
        result = doc.doc_watermark_text_detect(
            self._pdf_with_content(b"BT /F1 48 Tf (RASCUNHO) Tj ET")
        )
        self.assertTrue(result["watermark"])

    def test_no_watermark(self):
        result = doc.doc_watermark_text_detect(pdf_texto_simples())
        self.assertFalse(result["watermark"])
        self.assertEqual(result["candidates"], [])


class DigitalSignatureTest(unittest.TestCase):
    def test_signature(self):
        result = doc.doc_digital_signature_info(pdf_completo())
        self.assertTrue(result["signed"])
        self.assertEqual(len(result["signatures"]), 1)
        sig = result["signatures"][0]
        self.assertEqual(sig["name"], "Fulano")
        self.assertEqual(sig["reason"], "Aprovo")
        self.assertEqual(sig["location"], "Rio")
        self.assertEqual(sig["filter"], "Adobe.PPKLite")
        self.assertEqual(sig["subfilter"], "adbe.pkcs7.detached")
        self.assertEqual(sig["byte_range"], [0, 100, 200, 300])
        self.assertEqual(sig["date"], "2024-01-01T12:00:00Z")

    def test_unsigned(self):
        result = doc.doc_digital_signature_info(pdf_texto_simples())
        self.assertFalse(result["signed"])
        self.assertEqual(result["signatures"], [])

    def test_not_pdf_raises(self):
        with self.assertRaises(ValidationError):
            doc.doc_digital_signature_info(b"lixo")


if __name__ == "__main__":
    unittest.main()
