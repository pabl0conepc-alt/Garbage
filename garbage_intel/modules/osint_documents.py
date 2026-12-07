"""Documentos e metadados para OSINT (G11) — tudo offline, sobre bytes fornecidos.

Extrai metadados de PDFs, OOXML (docx/xlsx/pptx) e ODF (odt/ods/odp) usando
só a biblioteca padrão (``re`` para PDF, ``zipfile`` + ``xml.etree`` para
Office/OpenDocument), além de comparar metadados, montar linhas do tempo de
autores, extrair URLs embutidas e estimar o idioma de um texto por stopwords.

Nenhuma função faz requisição de rede: os bytes do documento são entregues
pelo operador. Nada aqui baixa, envia ou resolve nada.

Limitação LGPD: metadados de documento podem conter dados pessoais (nome do
autor, e-mails, caminhos locais, datas) — só analise documentos de fontes
públicas ou com autorização do titular/responsável, e trate os campos
extraídos como dado pessoal sujeito à LGPD. Nada de doxxing, nada de dado
restrito e nada que burle autenticação para obter o documento.
"""

from __future__ import annotations

import io
import re
import zipfile
from typing import Any
from xml.etree import ElementTree as ET

from ..errors import ValidationError

__all__ = [
    "pdf_info_parse",
    "pdf_embedded_files",
    "ooxml_core_properties",
    "ooxml_app_properties",
    "odf_meta_parse",
    "document_author_timeline",
    "document_url_extract",
    "metadata_compare",
    "document_language_guess",
]

_MAX_DOCUMENT_BYTES = 64 * 1024 * 1024

# ---------------------------------------------------------------------------
# Helpers genéricos
# ---------------------------------------------------------------------------

_PDF_DATE_RE = re.compile(
    r"D:(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?([+-])?(\d{2})?'?(\d{2})?'?"
)
_URL_RE = re.compile(r"https?://[^\s<>\"'()\[\]{}|\\^`]+", re.IGNORECASE)
# Stopwords curadas (listas curtas, suficientes para distinguir os idiomas
# suportados; não é um classificador estatístico).
_STOPWORDS: dict[str, frozenset[str]] = {
    "pt": frozenset(
        "de a o que e do da em um para com não uma os no se na por mais as dos como ao ele das tem à seu sua ou ser quando muito há nos já está eu também só pelo pela até isso ele ela entre era depois sem mesmo aos ter seus que lhe eles estão você por isso".split()
    ),
    "en": frozenset(
        "the of and a to in is you that it he was for on are as with his they i at be this have from or one had by word but not what all were we when your can said there use an each which she do how their if will up other about out many then them these so some her would make like him into time has look two more write go see number no way could people my than first water been call who oil its now find long down day did get come made may part".split()
    ),
    "es": frozenset(
        "de la que el en y a los del se las por un para con no una su al lo como más pero sus le ya o este sí porque esta entre cuando muy sin sobre también me hasta hay donde quien desde todo nos durante todos uno les ni contra eso ante ellos e esto mí antes algunos qué yo otro otras otra él tanto esa estos mucho quienes nada muchos cual sea poco ella estar estas algunas algo nosotros mi mis tu te ti tu tus ellas nosotras vosotros vosotras os míos mías tuyos tuyas suyos suyas nuestro nuestros vuestros".split()
    ),
    "fr": frozenset(
        "de la le et les des en un du une à est il que nous vous ils sont pas ce dans qui sur au plus pas pour ce il se ne aux avec comme tout était ont leur mais ses il y a être faire ou cette lui aussi leur ou de même avant après sans sous entre vers chez".split()
    ),
    "de": frozenset(
        "der die und in den von zu das mit sich des auf für ist im dem nicht ein eine als auch es an werden aus er hat dass sie nach wird bei einer um am sind noch wie einem über einen so zum haben nur oder aber vor zum einer bis mehr durch man sein war ich du".split()
    ),
}


def _require_bytes(data: Any, nome: str = "data") -> bytes:
    """Valida que ``data`` é ``bytes`` não vazio e dentro do limite."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValidationError(f"{nome} precisa ser bytes")
    raw = bytes(data)
    if not raw:
        raise ValidationError(f"{nome} está vazio")
    if len(raw) > _MAX_DOCUMENT_BYTES:
        raise ValidationError(f"{nome} excede o limite de 64 MiB")
    return raw


def _require_pdf(data: bytes) -> bytes:
    """Valida o cabeçalho ``%PDF-`` de um documento PDF."""
    if not data.startswith(b"%PDF-"):
        raise ValidationError("não é um PDF (cabeçalho %PDF- ausente)")
    return data


def _pdf_date(value: str) -> str:
    """Normaliza uma data PDF ``D:AAAAMMDDHHmmSS`` para ISO 8601.

    Devolve a string original quando o formato não casa.
    """
    match = _PDF_DATE_RE.match(value.strip())
    if not match:
        return value
    ano, mes, dia, hora, minuto, segundo, sinal, off_h, off_m = match.groups()
    base = f"{ano}-{mes}-{dia}T{hora}:{minuto}:{segundo or '00'}"
    if sinal and off_h:
        return f"{base}{sinal}{off_h}:{off_m or '00'}"
    return base + "Z"


def _pdf_literal(match_text: bytes) -> str:
    """Decodifica uma string literal PDF ``(...)`` com escapes e octais."""
    out = bytearray()
    i = 0
    while i < len(match_text):
        byte = match_text[i]
        if byte == 0x5C and i + 1 < len(match_text):  # backslash
            nxt = match_text[i + 1]
            mapping = {ord("n"): 10, ord("r"): 13, ord("t"): 9, ord("b"): 8, ord("f"): 12}
            if nxt in mapping:
                out.append(mapping[nxt])
                i += 2
            elif nxt in (0x28, 0x29, 0x5C):  # ( ) \
                out.append(nxt)
                i += 2
            elif 0x30 <= nxt <= 0x37:  # octal \ddd (até 3 dígitos)
                digits = match_text[i + 1 : i + 4]
                count = 0
                while count < len(digits) and 0x30 <= digits[count] <= 0x37:
                    count += 1
                out.append(int(digits[:count], 8) & 0xFF)
                i += 1 + count
            elif nxt in (0x0A, 0x0D):  # quebra de linha escapada: some
                i += 2
                if nxt == 0x0D and i < len(match_text) and match_text[i] == 0x0A:
                    i += 1
            else:
                out.append(nxt)
                i += 2
        else:
            out.append(byte)
            i += 1
    return bytes(out).decode("utf-8", "replace")


def _pdf_string(raw: bytes) -> str:
    """Decodifica uma string PDF (literal ou hexadecimal) para texto."""
    raw = raw.strip()
    if raw.startswith(b"("):
        depth = 0
        end = len(raw) - 1
        for i, byte in enumerate(raw):
            if byte == 0x28:
                depth += 1
            elif byte == 0x29:
                depth -= 1
                if depth == 0:
                    end = i
                    break
        return _pdf_literal(raw[1:end])
    if raw.startswith(b"<"):
        hexpart = re.sub(rb"[^0-9A-Fa-f]", b"", raw[1:])
        if len(hexpart) % 2:
            hexpart += b"0"
        decoded = bytes.fromhex(hexpart.decode("ascii"))
        if decoded.startswith(b"\xfe\xff"):
            return decoded[2:].decode("utf-16-be", "replace")
        if decoded.startswith(b"\xff\xfe"):
            return decoded[2:].decode("utf-16-le", "replace")
        return decoded.decode("utf-8", "replace")
    return raw.decode("utf-8", "replace")


def _pdf_value(blob: bytes, key: bytes) -> str | None:
    """Extrai o valor textual de ``/Chave`` dentro de um dicionário PDF."""
    pattern = re.compile(rb"/" + re.escape(key) + rb"\s*(\((?:[^()\\]|\\.|\(.*?\))*\)|<[^>]*>)", re.S)
    match = pattern.search(blob)
    if not match:
        return None
    return _pdf_string(match.group(1))


def _find_object(data: bytes, number: int) -> bytes | None:
    """Devolve o corpo do objeto indireto ``number 0 obj ... endobj``."""
    pattern = re.compile(rb"\b%d\s+\d+\s+obj\b(.*?)\bendobj\b" % number, re.S)
    match = pattern.search(data)
    return match.group(1) if match else None


def _zip_part(data: bytes, part: str) -> bytes:
    """Lê uma parte de um ZIP (OOXML/ODF) ou levanta ValidationError."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            if part not in archive.namelist():
                raise ValidationError(f"arquivo ZIP sem a parte {part}")
            return archive.read(part)
    except zipfile.BadZipFile as exc:
        raise ValidationError("não é um arquivo ZIP válido (OOXML/ODF)") from exc


def _xml_text(root: ET.Element, tag: str, namespaces: dict[str, str] | None = None) -> str | None:
    """Texto do primeiro elemento ``tag`` (com namespace) ou None."""
    element = root.find(tag, namespaces) if namespaces else root.find(tag)
    if element is None or element.text is None:
        return None
    text = element.text.strip()
    return text or None


def _xml_int(root: ET.Element, tag: str, namespaces: dict[str, str] | None = None) -> int | None:
    """Conteúdo inteiro do primeiro elemento ``tag`` ou None."""
    text = _xml_text(root, tag, namespaces)
    if text is None:
        return None
    try:
        return int(text)
    except ValueError:
        return None


def _parse_xml(data: bytes, parte: str) -> ET.Element:
    """Faz parse de uma parte XML ou levanta ValidationError."""
    try:
        return ET.fromstring(data)
    except ET.ParseError as exc:
        raise ValidationError(f"XML inválido na parte {parte}: {exc}") from exc


# ---------------------------------------------------------------------------
# 1. PDF — dicionário Info + XMP
# ---------------------------------------------------------------------------

_XMP_TAGS = {
    "title": ("dc:title",),
    "author": ("dc:creator",),
    "creator": ("xmp:CreatorTool",),
    "producer": ("pdf:Producer",),
    "subject": ("dc:description",),
    "creation_date": ("xmp:CreateDate",),
    "modification_date": ("xmp:ModifyDate",),
}


def _xmp_extract(data: bytes) -> dict[str, str]:
    """Extrai campos conhecidos do pacote XMP embutido no PDF."""
    found: dict[str, str] = {}
    match = re.search(rb"<x:xmpmeta.*?</x:xmpmeta>", data, re.S)
    if not match:
        return found
    packet = match.group(0).decode("utf-8", "replace")
    for field, tags in _XMP_TAGS.items():
        for tag in tags:
            item = re.search(
                rf"<{re.escape(tag)}[^>]*>(.*?)</{re.escape(tag)}>", packet, re.S
            )
            if not item:
                continue
            inner = item.group(1)
            li = re.search(r"<rdf:li[^>]*>(.*?)</rdf:li>", inner, re.S)
            value = (li.group(1) if li else inner).strip()
            value = re.sub(r"<[^>]+>", "", value).strip()
            if value:
                found[field] = value
                break
    return found


def pdf_info_parse(data: bytes) -> dict[str, Any]:
    """Extrai o dicionário Info e o XMP de um PDF.

    Devolve ``title``, ``author``, ``subject``, ``keywords``, ``creator``,
    ``producer``, ``creation_date``, ``modification_date`` e ``xmp`` (o
    dicionário XMP cru). Campos ausentes vêm como ``None`` (``xmp`` vazio
    vira ``{}``). Levanta ``ValidationError`` se não for um PDF.
    """
    raw = _require_bytes(data)
    _require_pdf(raw)
    result: dict[str, Any] = {
        "title": None,
        "author": None,
        "subject": None,
        "keywords": None,
        "creator": None,
        "producer": None,
        "creation_date": None,
        "modification_date": None,
        "xmp": {},
    }
    # Localiza o objeto Info referenciado no trailer (ou o dicionário direto).
    info_blob: bytes | None = None
    ref = re.search(rb"/Info\s+(\d+)\s+\d+\s+R", raw)
    if ref:
        info_blob = _find_object(raw, int(ref.group(1)))
    if info_blob is None:
        direct = re.search(rb"/Info\s*<<(.*?)>>", raw, re.S)
        info_blob = direct.group(1) if direct else raw
    for field, key in (
        ("title", b"Title"),
        ("author", b"Author"),
        ("subject", b"Subject"),
        ("keywords", b"Keywords"),
        ("creator", b"Creator"),
        ("producer", b"Producer"),
    ):
        value = _pdf_value(info_blob, key)
        if value is not None:
            result[field] = value
    for field, key in (("creation_date", b"CreationDate"), ("modification_date", b"ModDate")):
        value = _pdf_value(info_blob, key)
        if value is not None:
            result[field] = _pdf_date(value)
    xmp = _xmp_extract(raw)
    result["xmp"] = xmp
    for field in ("title", "author", "creator", "producer", "subject", "creation_date", "modification_date"):
        if result[field] is None and field in xmp:
            result[field] = xmp[field]
    return result


# ---------------------------------------------------------------------------
# 2. PDF — arquivos embutidos
# ---------------------------------------------------------------------------

def pdf_embedded_files(data: bytes) -> list[dict[str, Any]]:
    """Lista os arquivos embutidos (EmbeddedFiles) de um PDF.

    Devolve uma lista de ``{"name": ..., "size": ...}`` (``size`` é ``None``
    quando o PDF não informa o tamanho). Levanta ``ValidationError`` se não
    for um PDF.
    """
    raw = _require_bytes(data)
    _require_pdf(raw)
    found: list[dict[str, Any]] = []
    seen: set[str] = set()
    # Cada /Filespec traz o nome (/F) e a referência do fluxo (/EF /F N 0 R).
    for spec in re.finditer(rb"/Type\s*/Filespec\b(.*?)(?=/Type\s*/Filespec\b|\bendobj\b)", raw, re.S):
        blob = spec.group(1)
        name = _pdf_value(blob, b"F") or _pdf_value(blob, b"UF")
        ref = re.search(rb"/EF\s*<<[^>]*?/F\s+(\d+)\s+\d+\s+R", blob, re.S)
        if name is None or name in seen:
            continue
        seen.add(name)
        size: int | None = None
        if ref:
            body = _find_object(raw, int(ref.group(1)))
            if body is not None:
                params = re.search(rb"/Params\s*<<[^>]*?/Size\s+(\d+)", body, re.S)
                length = re.search(rb"/Length\s+(\d+)", body)
                if params:
                    size = int(params.group(1))
                elif length:
                    size = int(length.group(1))
                else:
                    stream = re.search(rb"stream\r?\n(.*?)endstream", body, re.S)
                    if stream:
                        size = len(stream.group(1).rstrip(b"\r\n"))
        found.append({"name": name, "size": size})
    if found:
        return found
    # Fallback: árvore de nomes /EmbeddedFiles sem objetos /Filespec.
    names = re.search(rb"/EmbeddedFiles\s*<<[^>]*?/Names\s*\[(.*?)\]", raw, re.S)
    if names:
        pairs = re.findall(rb"(\((?:[^()\\]|\\.)*\)|<[^>]*>)\s+(\d+)\s+\d+\s+R", names.group(1), re.S)
        for raw_name, ref_number in pairs:
            name = _pdf_string(raw_name)
            if name in seen:
                continue
            seen.add(name)
            body = _find_object(raw, int(ref_number))
            size = None
            if body is not None:
                length = re.search(rb"/Length\s+(\d+)", body)
                size = int(length.group(1)) if length else None
            found.append({"name": name, "size": size})
    return found


# ---------------------------------------------------------------------------
# 3-4. OOXML — docProps/core.xml e docProps/app.xml
# ---------------------------------------------------------------------------

def ooxml_core_properties(data: bytes) -> dict[str, Any]:
    """Extrai ``docProps/core.xml`` de um OOXML (docx/xlsx/pptx).

    Devolve ``creator``, ``last_modified_by``, ``title``, ``subject``,
    ``keywords``, ``description``, ``category``, ``created`` e ``modified``
    (``None`` quando ausente). Levanta ``ValidationError`` se não for um ZIP
    válido ou se faltar ``docProps/core.xml``.
    """
    raw = _require_bytes(data)
    xml = _zip_part(raw, "docProps/core.xml")
    root = _parse_xml(xml, "docProps/core.xml")
    cp = "http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
    dc = "http://purl.org/dc/elements/1.1/"
    dcterms = "http://purl.org/dc/terms/"
    return {
        "creator": _xml_text(root, f"{{{dc}}}creator"),
        "last_modified_by": _xml_text(root, f"{{{cp}}}lastModifiedBy"),
        "title": _xml_text(root, f"{{{dc}}}title"),
        "subject": _xml_text(root, f"{{{dc}}}subject"),
        "keywords": _xml_text(root, f"{{{cp}}}keywords"),
        "description": _xml_text(root, f"{{{dc}}}description"),
        "category": _xml_text(root, f"{{{cp}}}category"),
        "created": _xml_text(root, f"{{{dcterms}}}created"),
        "modified": _xml_text(root, f"{{{dcterms}}}modified"),
    }


def ooxml_app_properties(data: bytes) -> dict[str, Any]:
    """Extrai ``docProps/app.xml`` de um OOXML (docx/xlsx/pptx).

    Devolve ``company``, ``manager``, ``application``, ``revision``,
    ``template``, ``pages``, ``words`` e ``characters`` (``None`` quando
    ausente). Levanta ``ValidationError`` se não for um ZIP válido ou se
    faltar ``docProps/app.xml``.
    """
    raw = _require_bytes(data)
    xml = _zip_part(raw, "docProps/app.xml")
    root = _parse_xml(xml, "docProps/app.xml")
    ns = "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"
    return {
        "company": _xml_text(root, f"{{{ns}}}Company"),
        "manager": _xml_text(root, f"{{{ns}}}Manager"),
        "application": _xml_text(root, f"{{{ns}}}Application"),
        "revision": _xml_text(root, f"{{{ns}}}Revision"),
        "template": _xml_text(root, f"{{{ns}}}Template"),
        "pages": _xml_int(root, f"{{{ns}}}Pages"),
        "words": _xml_int(root, f"{{{ns}}}Words"),
        "characters": _xml_int(root, f"{{{ns}}}Characters"),
    }


# ---------------------------------------------------------------------------
# 5. ODF — meta.xml
# ---------------------------------------------------------------------------

def odf_meta_parse(data: bytes) -> dict[str, Any]:
    """Extrai ``meta.xml`` de um ODF (odt/ods/odp).

    Devolve ``creator``, ``initial_creator``, ``title``, ``subject``,
    ``description``, ``keywords`` (lista), ``generator``, ``creation_date``,
    ``modification_date``, ``editing_cycles`` e ``document_statistic``
    (dicionário com os atributos de ``meta:document-statistic``).
    Levanta ``ValidationError`` se não for um ZIP válido ou se faltar
    ``meta.xml``.
    """
    raw = _require_bytes(data)
    xml = _zip_part(raw, "meta.xml")
    root = _parse_xml(xml, "meta.xml")
    ns = {
        "office": "urn:oasis:names:tc:opendocument:xmlns:office:1.0",
        "meta": "urn:oasis:names:tc:opendocument:xmlns:meta:1.0",
        "dc": "http://purl.org/dc/elements/1.1/",
    }
    meta = root.find("office:meta", ns)
    if meta is None:
        raise ValidationError("meta.xml sem o elemento office:meta")
    keywords = [
        element.text.strip()
        for element in meta.findall("meta:keyword", ns)
        if element.text and element.text.strip()
    ]
    statistic = meta.find("meta:document-statistic", ns)
    statistic_attrs: dict[str, str] = {}
    if statistic is not None:
        for key, value in statistic.attrib.items():
            # "{urn:...:meta:1.0}page-count" -> "meta:page-count"
            local = re.sub(r"^\{[^}]+\}", "", key)
            statistic_attrs[f"meta:{local}"] = value
    return {
        "creator": _xml_text(meta, "dc:creator", ns),
        "initial_creator": _xml_text(meta, "meta:initial-creator", ns),
        "title": _xml_text(meta, "dc:title", ns),
        "subject": _xml_text(meta, "dc:subject", ns),
        "description": _xml_text(meta, "dc:description", ns),
        "keywords": keywords,
        "generator": _xml_text(meta, "meta:generator", ns),
        "creation_date": _xml_text(meta, "meta:creation-date", ns),
        "modification_date": _xml_text(meta, "dc:date", ns),
        "editing_cycles": _xml_int(meta, "meta:editing-cycles", ns),
        "document_statistic": statistic_attrs,
    }


# ---------------------------------------------------------------------------
# 6. Linha do tempo de autores
# ---------------------------------------------------------------------------

def _author_date(meta: dict[str, Any]) -> str | None:
    """Data mais útil de um metadado: criação, senão modificação."""
    for key in ("created", "creation_date", "modified", "modification_date"):
        value = meta.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def document_author_timeline(metadatas: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Monta a linha do tempo de autores/revisores de vários documentos.

    Cada entrada de ``metadatas`` contribui com ``creator``/``author`` (e
    ``last_modified_by`` como revisor). Devolve uma lista ordenada por
    primeira aparição com ``{"author", "first", "last", "count"}``.
    Levanta ``ValidationError`` se ``metadatas`` não for uma lista de dicts.
    """
    if not isinstance(metadatas, list):
        raise ValidationError("metadatas precisa ser uma lista de dicionários")
    timeline: dict[str, dict[str, Any]] = {}
    for meta in metadatas:
        if not isinstance(meta, dict):
            raise ValidationError("cada metadado precisa ser um dicionário")
        date = _author_date(meta)
        authors = []
        for key in ("creator", "author", "initial_creator", "last_modified_by"):
            value = meta.get(key)
            if isinstance(value, str) and value.strip():
                authors.append(value.strip())
        for author in dict.fromkeys(authors):
            entry = timeline.setdefault(
                author, {"author": author, "first": date, "last": date, "count": 0}
            )
            entry["count"] += 1
            if date:
                if entry["first"] is None or date < entry["first"]:
                    entry["first"] = date
                if entry["last"] is None or date > entry["last"]:
                    entry["last"] = date
    return sorted(
        timeline.values(),
        key=lambda item: (item["first"] or "", item["author"]),
    )


# ---------------------------------------------------------------------------
# 7. URLs embutidas
# ---------------------------------------------------------------------------

def document_url_extract(data: bytes) -> list[str]:
    """Extrai URLs embutidas em PDF, OOXML ou ODF.

    Funciona sobre o texto cru do PDF e, quando o documento é um ZIP
    (OOXML/ODF), sobre o texto de todas as partes XML. Devolve as URLs
    únicas na ordem de aparição, sem o ponto final que encerra frases.
    Levanta ``ValidationError`` se ``data`` não for bytes.
    """
    raw = _require_bytes(data)
    texts: list[str] = []
    if zipfile.is_zipfile(io.BytesIO(raw)):
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            for name in archive.namelist():
                if name.endswith((".xml", ".rels")):
                    try:
                        texts.append(archive.read(name).decode("utf-8", "replace"))
                    except (KeyError, zipfile.BadZipFile):
                        continue
    if not texts:
        texts.append(raw.decode("latin-1", "replace"))
    urls: list[str] = []
    seen: set[str] = set()
    for text in texts:
        # URIs de namespace (xmlns="http://...") não são links do documento.
        text = re.sub(r'\s+xmlns(?::\w+)?="[^"]*"', "", text)
        for match in _URL_RE.finditer(text):
            url = match.group(0).rstrip(".,;:!?")
            if url and url not in seen:
                seen.add(url)
                urls.append(url)
    return urls


# ---------------------------------------------------------------------------
# 8. Diff de metadados
# ---------------------------------------------------------------------------

def metadata_compare(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """Compara os metadados de duas versões de um documento.

    Devolve ``{"added": {...}, "removed": {...}, "changed": {chave: {"old": ..., "new": ...}}}``.
    Levanta ``ValidationError`` se algum dos lados não for um dicionário.
    """
    if not isinstance(old, dict):
        raise ValidationError("old precisa ser um dicionário")
    if not isinstance(new, dict):
        raise ValidationError("new precisa ser um dicionário")
    added = {key: new[key] for key in new if key not in old}
    removed = {key: old[key] for key in old if key not in new}
    changed = {
        key: {"old": old[key], "new": new[key]}
        for key in old
        if key in new and old[key] != new[key]
    }
    return {"added": added, "removed": removed, "changed": changed}


# ---------------------------------------------------------------------------
# 9. Detecção de idioma por stopwords
# ---------------------------------------------------------------------------

_LANGUAGE_NAMES = {"pt": "pt", "en": "en", "es": "es", "fr": "fr", "de": "de"}


def document_language_guess(text: str) -> dict[str, Any]:
    """Estima o idioma de um texto por contagem de stopwords (offline).

    Idiomas suportados: pt, en, es, fr, de. Devolve ``{"language", "confidence"}``,
    com ``confidence`` entre 0 e 1; sem nenhuma stopword reconhecida, devolve
    ``{"language": "unknown", "confidence": 0.0}``. Levanta ``ValidationError``
    se ``text`` não for uma string.
    """
    if not isinstance(text, str):
        raise ValidationError("text precisa ser uma string")
    tokens = re.findall(r"[a-zà-öø-ÿ]+", text.lower())
    if not tokens:
        return {"language": "unknown", "confidence": 0.0}
    scores = {
        lang: sum(1 for token in tokens if token in words)
        for lang, words in _STOPWORDS.items()
    }
    best_lang = max(scores, key=lambda lang: scores[lang])
    best = scores[best_lang]
    if best == 0:
        return {"language": "unknown", "confidence": 0.0}
    total = sum(scores.values())
    confidence = round(best / total, 3) if total else 0.0
    return {"language": _LANGUAGE_NAMES[best_lang], "confidence": confidence}
