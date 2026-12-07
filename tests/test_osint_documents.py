"""Testes do grupo G11 — documentos e metadados (offline, sem rede)."""

import io
import unittest
import zipfile

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_documents as docs


def _pdf_com_info_e_anexo() -> bytes:
    """PDF mínimo com Info, link, Filespec e fluxo embutido."""
    return b"""%PDF-1.4
1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj
2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj
3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Annots [6 0 R] >> endobj
4 0 obj << /Length 52 >> stream
BT /F1 24 Tf 100 700 Td (Veja https://example.org/docs) Tj ET
endstream
endobj
5 0 obj << /Title (Relatorio de Teste) /Author (Ana Silva) /Creator (Writer) /Producer (Prod) /CreationDate (D:20240115103000-03'00') /ModDate (D:20240201120000-03'00') /Subject (Teste) /Keywords (osint, teste) >> endobj
6 0 obj << /Type /Annot /Subtype /Link /A << /S /URI /URI (https://example.com/pagina) >> >> endobj
7 0 obj << /Type /Filespec /F (anexo.txt) /EF << /F 8 0 R >> >> endobj
8 0 obj << /Type /EmbeddedFile /Length 5 /Params << /Size 5 >> >> stream
hello
endstream
endobj
trailer << /Root 1 0 R /Info 5 0 R >>
%%EOF
"""


def _pdf_com_xmp() -> bytes:
    """PDF mínimo com pacote XMP e sem dicionário Info."""
    return b"""%PDF-1.4
1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj
2 0 obj << /Type /Metadata /Subtype /XML /Length 520 >> stream
<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/">
 <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
  <rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:xmp="http://ns.adobe.com/xap/1.0/" xmlns:pdf="http://ns.adobe.com/pdf/1.3/">
   <dc:title><rdf:Alt><rdf:li xml:lang="x-default">Titulo XMP</rdf:li></rdf:Alt></dc:title>
   <dc:creator><rdf:Seq><rdf:li>Carlos XMP</rdf:li></rdf:Seq></dc:creator>
   <xmp:CreatorTool>Ferramenta X</xmp:CreatorTool>
   <xmp:CreateDate>2023-05-01T09:00:00Z</xmp:CreateDate>
   <pdf:Producer>Produtor X</pdf:Producer>
  </rdf:Description>
 </rdf:RDF>
</x:xmpmeta>
<?xpacket end="w"?>
endstream
endobj
trailer << /Root 1 0 R >>
%%EOF
"""


def _zip_bytes(partes: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for nome, conteudo in partes.items():
            archive.writestr(nome, conteudo)
    return buffer.getvalue()


_CORE_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/">
  <dc:creator>Maria Souza</dc:creator>
  <cp:lastModifiedBy>Joao Lima</cp:lastModifiedBy>
  <dc:title>Planilha de Teste</dc:title>
  <dc:subject>Financeiro</dc:subject>
  <cp:keywords>teste, planilha</cp:keywords>
  <dc:description>Descricao de teste</dc:description>
  <dcterms:created>2024-03-01T10:00:00Z</dcterms:created>
  <dcterms:modified>2024-03-05T11:30:00Z</dcterms:modified>
</cp:coreProperties>
"""

_APP_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">
  <Company>Empresa Ficticia SA</Company>
  <Manager>Gerente Teste</Manager>
  <Application>Microsoft Excel</Application>
  <Revision>3</Revision>
  <Pages>2</Pages>
  <Words>120</Words>
  <Characters>800</Characters>
</Properties>
"""

_META_XML = """<?xml version="1.0" encoding="UTF-8"?>
<office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:meta="urn:oasis:names:tc:opendocument:xmlns:meta:1.0" xmlns:dc="http://purl.org/dc/elements/1.1/">
  <office:meta>
    <meta:initial-creator>Paulo ODF</meta:initial-creator>
    <dc:creator>Paulo ODF</dc:creator>
    <dc:title>Documento ODF</dc:title>
    <dc:subject>Assunto ODF</dc:subject>
    <dc:description>Descricao ODF</dc:description>
    <meta:keyword>odf</meta:keyword>
    <meta:keyword>teste</meta:keyword>
    <meta:generator>LibreOffice 7.0</meta:generator>
    <meta:creation-date>2024-01-20T08:00:00Z</meta:creation-date>
    <dc:date>2024-01-22T09:00:00Z</dc:date>
    <meta:editing-cycles>4</meta:editing-cycles>
    <meta:document-statistic meta:page-count="3" meta:word-count="50" />
  </office:meta>
</office:document-meta>
"""


class PdfInfoParseTest(unittest.TestCase):
    def test_info_dict_completo(self):
        info = docs.pdf_info_parse(_pdf_com_info_e_anexo())
        self.assertEqual(info["title"], "Relatorio de Teste")
        self.assertEqual(info["author"], "Ana Silva")
        self.assertEqual(info["creator"], "Writer")
        self.assertEqual(info["producer"], "Prod")
        self.assertEqual(info["subject"], "Teste")
        self.assertEqual(info["keywords"], "osint, teste")
        self.assertEqual(info["creation_date"], "2024-01-15T10:30:00-03:00")
        self.assertEqual(info["modification_date"], "2024-02-01T12:00:00-03:00")
        self.assertEqual(info["xmp"], {})

    def test_xmp_preenche_campos_ausentes(self):
        info = docs.pdf_info_parse(_pdf_com_xmp())
        self.assertEqual(info["title"], "Titulo XMP")
        self.assertEqual(info["author"], "Carlos XMP")
        self.assertEqual(info["creator"], "Ferramenta X")
        self.assertEqual(info["producer"], "Produtor X")
        self.assertEqual(info["creation_date"], "2023-05-01T09:00:00Z")
        self.assertIn("title", info["xmp"])

    def test_pdf_sem_info(self):
        info = docs.pdf_info_parse(b"%PDF-1.4\ntrailer << /Root 1 0 R >>\n%%EOF\n")
        self.assertIsNone(info["title"])
        self.assertIsNone(info["author"])
        self.assertEqual(info["xmp"], {})

    def test_nao_pdf_rejeitado(self):
        with self.assertRaises(ValidationError):
            docs.pdf_info_parse(b"isto nao e um pdf")
        with self.assertRaises(ValidationError):
            docs.pdf_info_parse(b"")
        with self.assertRaises(ValidationError):
            docs.pdf_info_parse("texto")

    def test_string_hexadecimal(self):
        pdf = b"%PDF-1.4\n5 0 obj << /Title <546974756C6F> >> endobj\ntrailer << /Info 5 0 R >>\n%%EOF\n"
        self.assertEqual(docs.pdf_info_parse(pdf)["title"], "Titulo")


class PdfEmbeddedFilesTest(unittest.TestCase):
    def test_lista_anexo_com_tamanho(self):
        arquivos = docs.pdf_embedded_files(_pdf_com_info_e_anexo())
        self.assertEqual(arquivos, [{"name": "anexo.txt", "size": 5}])

    def test_pdf_sem_anexos(self):
        self.assertEqual(docs.pdf_embedded_files(b"%PDF-1.4\n%%EOF\n"), [])

    def test_nao_pdf_rejeitado(self):
        with self.assertRaises(ValidationError):
            docs.pdf_embedded_files(b"PK\x03\x04zip")


class OoxmlTest(unittest.TestCase):
    def test_core_properties(self):
        data = _zip_bytes({"docProps/core.xml": _CORE_XML})
        props = docs.ooxml_core_properties(data)
        self.assertEqual(props["creator"], "Maria Souza")
        self.assertEqual(props["last_modified_by"], "Joao Lima")
        self.assertEqual(props["title"], "Planilha de Teste")
        self.assertEqual(props["subject"], "Financeiro")
        self.assertEqual(props["keywords"], "teste, planilha")
        self.assertEqual(props["created"], "2024-03-01T10:00:00Z")
        self.assertEqual(props["modified"], "2024-03-05T11:30:00Z")
        self.assertIsNone(props["category"])

    def test_app_properties(self):
        data = _zip_bytes({"docProps/app.xml": _APP_XML})
        props = docs.ooxml_app_properties(data)
        self.assertEqual(props["company"], "Empresa Ficticia SA")
        self.assertEqual(props["manager"], "Gerente Teste")
        self.assertEqual(props["application"], "Microsoft Excel")
        self.assertEqual(props["revision"], "3")
        self.assertEqual(props["pages"], 2)
        self.assertEqual(props["words"], 120)
        self.assertEqual(props["characters"], 800)

    def test_zip_invalido_e_parte_ausente(self):
        with self.assertRaises(ValidationError):
            docs.ooxml_core_properties(b"nao e zip")
        with self.assertRaises(ValidationError):
            docs.ooxml_core_properties(_zip_bytes({"docProps/app.xml": _APP_XML}))
        with self.assertRaises(ValidationError):
            docs.ooxml_app_properties(_zip_bytes({"docProps/core.xml": _CORE_XML}))
        with self.assertRaises(ValidationError):
            docs.ooxml_core_properties(_zip_bytes({"docProps/core.xml": "<xml quebrado"}))


class OdfTest(unittest.TestCase):
    def test_meta_parse(self):
        data = _zip_bytes({"meta.xml": _META_XML})
        meta = docs.odf_meta_parse(data)
        self.assertEqual(meta["creator"], "Paulo ODF")
        self.assertEqual(meta["initial_creator"], "Paulo ODF")
        self.assertEqual(meta["title"], "Documento ODF")
        self.assertEqual(meta["keywords"], ["odf", "teste"])
        self.assertEqual(meta["generator"], "LibreOffice 7.0")
        self.assertEqual(meta["creation_date"], "2024-01-20T08:00:00Z")
        self.assertEqual(meta["modification_date"], "2024-01-22T09:00:00Z")
        self.assertEqual(meta["editing_cycles"], 4)
        self.assertEqual(meta["document_statistic"]["meta:page-count"], "3")

    def test_meta_ausente(self):
        with self.assertRaises(ValidationError):
            docs.odf_meta_parse(_zip_bytes({"content.xml": "<a/>"}))
        with self.assertRaises(ValidationError):
            docs.odf_meta_parse(b"nao e zip")


class AuthorTimelineTest(unittest.TestCase):
    def test_agrupa_conta_e_ordena(self):
        timeline = docs.document_author_timeline(
            [
                {"creator": "Ana Silva", "created": "2024-01-10T00:00:00Z", "modified": "2024-02-01T00:00:00Z"},
                {"creator": "Bruno Reis", "created": "2024-01-05T00:00:00Z"},
                {"creator": "Ana Silva", "last_modified_by": "Ana Silva", "created": "2024-03-01T00:00:00Z"},
                {"creator": "Ana Silva", "last_modified_by": "Carla Dias", "created": "2024-01-20T00:00:00Z"},
            ]
        )
        self.assertEqual([item["author"] for item in timeline], ["Bruno Reis", "Ana Silva", "Carla Dias"])
        ana = timeline[1]
        self.assertEqual(ana["count"], 3)
        self.assertEqual(ana["first"], "2024-01-10T00:00:00Z")
        self.assertEqual(ana["last"], "2024-03-01T00:00:00Z")
        self.assertEqual(timeline[2]["count"], 1)

    def test_vazio_e_invalido(self):
        self.assertEqual(docs.document_author_timeline([]), [])
        with self.assertRaises(ValidationError):
            docs.document_author_timeline("nao e lista")
        with self.assertRaises(ValidationError):
            docs.document_author_timeline([{"creator": "Ana"}, "texto"])


class UrlExtractTest(unittest.TestCase):
    def test_pdf_extracao_e_dedupe(self):
        urls = docs.document_url_extract(_pdf_com_info_e_anexo())
        self.assertEqual(urls, ["https://example.org/docs", "https://example.com/pagina"])

    def test_ooxml_extracao_de_rels(self):
        rels = '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Target="https://example.net/externo" Type="x"/><Relationship Target="https://example.net/externo" Type="y"/></Relationships>'
        data = _zip_bytes({"word/_rels/document.xml.rels": rels, "docProps/core.xml": _CORE_XML})
        self.assertEqual(docs.document_url_extract(data), ["https://example.net/externo"])

    def test_sem_url(self):
        self.assertEqual(docs.document_url_extract(b"%PDF-1.4\nsem links\n%%EOF\n"), [])

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            docs.document_url_extract("texto")


class MetadataCompareTest(unittest.TestCase):
    def test_added_removed_changed(self):
        diff = docs.metadata_compare(
            {"title": "Antigo", "author": "Ana", "pages": 2},
            {"title": "Novo", "author": "Ana", "creator": "Writer"},
        )
        self.assertEqual(diff["added"], {"creator": "Writer"})
        self.assertEqual(diff["removed"], {"pages": 2})
        self.assertEqual(diff["changed"], {"title": {"old": "Antigo", "new": "Novo"}})

    def test_iguais_vazio(self):
        self.assertEqual(
            docs.metadata_compare({"a": 1}, {"a": 1}),
            {"added": {}, "removed": {}, "changed": {}},
        )

    def test_invalido(self):
        with self.assertRaises(ValidationError):
            docs.metadata_compare([], {})
        with self.assertRaises(ValidationError):
            docs.metadata_compare({}, None)


class LanguageGuessTest(unittest.TestCase):
    def test_portugues(self):
        texto = "O documento de teste para o relatório que foi escrito com os dados da empresa e também para os leitores do Brasil"
        resultado = docs.document_language_guess(texto)
        self.assertEqual(resultado["language"], "pt")
        self.assertGreater(resultado["confidence"], 0.5)

    def test_ingles(self):
        texto = "The document and the report are for the people who have the time to read this with their friends and family"
        resultado = docs.document_language_guess(texto)
        self.assertEqual(resultado["language"], "en")
        self.assertGreater(resultado["confidence"], 0.5)

    def test_espanhol(self):
        texto = "El documento de la empresa para los trabajadores que están en la oficina con sus compañeros y también para todos"
        resultado = docs.document_language_guess(texto)
        self.assertEqual(resultado["language"], "es")

    def test_desconhecido_e_vazio(self):
        self.assertEqual(
            docs.document_language_guess("xqzw kjlm zvbn"),
            {"language": "unknown", "confidence": 0.0},
        )
        self.assertEqual(
            docs.document_language_guess(""),
            {"language": "unknown", "confidence": 0.0},
        )

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            docs.document_language_guess(42)


if __name__ == "__main__":
    unittest.main()
