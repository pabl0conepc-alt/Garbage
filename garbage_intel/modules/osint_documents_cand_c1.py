"""Documentos: conteúdo e contexto — lote C06, grupo C (candidatas).

Extração de conteúdo e de contexto de documentos fornecidos pelo operador:
texto simples e Markdown, PDF (texto de streams Flate, JavaScript embutido,
contagem de páginas, fontes, cadeia de softwares, revisões, anotações,
links, formulários, texto oculto, camadas, marcas d'água e assinaturas),
OOXML (revisões, comentários, alterações controladas, modelo, propriedades
personalizadas, planilhas ocultas, fórmulas e links externos), ODF
(alterações controladas), arquivos compactados (zip/tar), EML, ICS e vCard,
além de análise de texto livre (idioma, legibilidade, estilo, entidades,
datas, e-mails, URLs, telefones, CPF/CNPJ, densidade de palavras-chave,
trechos duplicados e similaridade) e de metadados (higienização,
comparação entre arquivos, impressão digital e diff de versões).

Tudo aqui é offline, sobre bytes ou texto entregues pelo operador, e usa
só a biblioteca padrão. Nenhuma função faz requisição de rede.

Limitação LGPD: documentos e textos podem conter dados pessoais (nomes de
autores, e-mails, telefones, CPF/CNPJ, endereços, datas). As funções deste
módulo só tratam material de fontes públicas ou fornecido pelo operador com
base legal, e os valores extraídos (em especial CPF/CNPJ, e-mails e
telefones) só devem ser usados para investigação legítima — nunca para
doxxing, vigilância de pessoas identificáveis ou para burlar autenticação.
Nada aqui acessa dado restrito nem executa código embutido nos documentos
(JavaScript de PDF é apenas extraído e sinalizado, nunca executado).
"""

from __future__ import annotations

import difflib
import hashlib
import io
import re
import tarfile
import zipfile
import zlib
from datetime import date
from email import message_from_bytes, policy
from email.message import Message
from typing import Any
from xml.etree import ElementTree as ET

from ..errors import ValidationError

__all__ = [
    "doc_text_extract_plain",
    "doc_pdf_text_extract_simple",
    "doc_pdf_javascript_extract",
    "doc_pdf_page_count",
    "doc_pdf_font_list",
    "doc_pdf_creation_software_chain",
    "doc_pdf_revision_history_signals",
    "doc_pdf_annotation_extract",
    "doc_pdf_link_annotation_extract",
    "doc_pdf_form_field_extract",
    "doc_pdf_hidden_text_detect",
    "doc_pdf_layer_list",
    "doc_office_revision_authors",
    "doc_office_comment_extract",
    "doc_office_tracked_change_count",
    "doc_office_template_name_extract",
    "doc_office_custom_properties",
    "doc_office_hidden_sheet_detect",
    "doc_office_formula_extract",
    "doc_office_external_link_extract",
    "doc_odf_tracked_change_extract",
    "doc_archive_file_list",
    "doc_archive_nested_depth",
    "doc_archive_comment_extract",
    "doc_eml_attachment_list",
    "doc_eml_body_text_extract",
    "doc_calendar_ics_event_extract",
    "doc_vcard_field_extract",
    "doc_text_language_segments",
    "doc_text_readability_profile",
    "doc_text_writing_style_profile",
    "doc_text_named_entity_extract",
    "doc_text_date_extract",
    "doc_text_email_url_extract",
    "doc_text_phone_extract",
    "doc_text_cnpj_cpf_extract",
    "doc_text_keyword_density",
    "doc_text_duplicate_passage_detect",
    "doc_text_plagiarism_hint_local",
    "doc_metadata_sanitization_check",
    "doc_metadata_cross_file_compare",
    "doc_document_fingerprint_text",
    "doc_version_diff_text",
    "doc_watermark_text_detect",
    "doc_digital_signature_info",
]

_MAX_DOCUMENT_BYTES = 64 * 1024 * 1024
_MAX_TEXT_CHARS = 10 * 1024 * 1024

# ---------------------------------------------------------------------------
# Helpers genéricos
# ---------------------------------------------------------------------------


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


def _require_text(value: Any, nome: str = "text") -> str:
    """Valida uma entrada de texto (str ou bytes) e devolve-a como str."""
    if isinstance(value, (bytes, bytearray)):
        text = bytes(value).decode("utf-8", "replace")
    elif isinstance(value, str):
        text = value
    else:
        raise ValidationError(f"{nome} precisa ser str ou bytes")
    if len(text) > _MAX_TEXT_CHARS:
        raise ValidationError(f"{nome} excede o limite de 10 M caracteres")
    return text


def _require_pdf(data: bytes) -> bytes:
    """Valida o cabeçalho ``%PDF-`` de um documento PDF."""
    if not data.startswith(b"%PDF-"):
        raise ValidationError("não é um PDF (cabeçalho %PDF- ausente)")
    return data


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


def _pdf_objects(data: bytes) -> list[tuple[int, bytes]]:
    """Lista os objetos indiretos ``(número, corpo)`` de um PDF."""
    found: list[tuple[int, bytes]] = []
    for match in re.finditer(rb"\b(\d+)\s+\d+\s+obj\b(.*?)\bendobj\b", data, re.S):
        found.append((int(match.group(1)), match.group(2)))
    return found


def _find_object(data: bytes, number: int) -> bytes | None:
    """Devolve o corpo do objeto indireto ``number 0 obj ... endobj``."""
    pattern = re.compile(rb"\b%d\s+\d+\s+obj\b(.*?)\bendobj\b" % number, re.S)
    match = pattern.search(data)
    return match.group(1) if match else None


_PDF_DATE_RE = re.compile(
    r"D:(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?([+-])?(\d{2})?'?(\d{2})?'?"
)


def _pdf_date(value: str) -> str:
    """Normaliza uma data PDF ``D:AAAAMMDDHHmmSS`` para ISO 8601."""
    match = _PDF_DATE_RE.match(value.strip())
    if not match:
        return value
    ano, mes, dia, hora, minuto, segundo, sinal, off_h, off_m = match.groups()
    base = f"{ano}-{mes}-{dia}T{hora}:{minuto}:{segundo or '00'}"
    if sinal and off_h:
        return f"{base}{sinal}{off_h}:{off_m or '00'}"
    return base + "Z"


def _pdf_streams(data: bytes) -> list[bytes]:
    """Devolve os corpos crus de todos os streams de um PDF."""
    return [
        match.group(1)
        for match in re.finditer(rb"stream\r?\n(.*?)endstream", data, re.S)
    ]


def _pdf_decompressed_streams(data: bytes) -> list[bytes]:
    """Devolve os streams de um PDF já descomprimidos (Flate via zlib).

    Streams que não são Flate (ou que falham ao descomprimir) são
    devolvidos crus, para que a análise de texto continue a funcionar.
    """
    out: list[bytes] = []
    for stream in _pdf_streams(data):
        # Remove só o EOL que antecede "endstream" (um \n ou \r\n): um
        # rstrip genérico poderia comer bytes finais do fluxo Flate.
        body = stream
        if body.endswith(b"\r\n"):
            body = body[:-2]
        elif body.endswith(b"\n") or body.endswith(b"\r"):
            body = body[:-1]
        try:
            out.append(zlib.decompress(body))
        except zlib.error:
            out.append(body)
    return out


def _pdf_info_blob(data: bytes) -> bytes:
    """Localiza o dicionário Info do PDF (por referência ou direto)."""
    ref = re.search(rb"/Info\s+(\d+)\s+\d+\s+R", data)
    if ref:
        blob = _find_object(data, int(ref.group(1)))
        if blob is not None:
            return blob
    direct = re.search(rb"/Info\s*<<(.*?)>>", data, re.S)
    if direct:
        return direct.group(1)
    return data


def _pdf_text_from_content(content: bytes) -> str:
    """Extrai as strings de texto de um stream de conteúdo PDF.

    Cobre os operadores ``Tj``, ``TJ``, ``'`` e ``"`` com strings literais
    e hexadecimais. Não interpreta o layout: junta os fragmentos com
    espaço e preserva quebras de ``T*``/``Td`` como nova linha.
    """
    parts: list[str] = []
    # Quebras de linha explícitas dos operadores de posicionamento.
    content = re.sub(rb"\b(T\*|Td|TD)\b", b"\n", content)
    pattern = re.compile(
        rb"(\((?:[^()\\]|\\.|\(.*?\))*\)|<[^>]*>)\s*(?:Tj|TJ|'|\")",
        re.S,
    )
    for match in pattern.finditer(content):
        token = match.group(1)
        if token.startswith(b"["):
            continue
        text = _pdf_string(token)
        if text:
            parts.append(text)
    # Arrays TJ: [(...) -120 (...) ] TJ — as strings já casam pelo padrão
    # acima quando seguidas de TJ; as restantes dentro de colchetes são
    # apanhadas aqui sem duplicar as já recolhidas.
    for array in re.finditer(rb"\[(.*?)\]\s*TJ", content, re.S):
        for token in re.finditer(rb"(\((?:[^()\\]|\\.|\(.*?\))*\)|<[^>]*>)", array.group(1), re.S):
            text = _pdf_string(token.group(1))
            if text and text not in parts:
                parts.append(text)
    text = " ".join(parts)
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r" *\n *", "\n", text)
    return text.strip()


# ---------------------------------------------------------------------------
# ZIP / XML (OOXML e ODF)
# ---------------------------------------------------------------------------


def _zip_namelist(data: bytes) -> list[str]:
    """Lista as partes de um ZIP ou levanta ValidationError."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            return archive.namelist()
    except zipfile.BadZipFile as exc:
        raise ValidationError("não é um arquivo ZIP válido (OOXML/ODF)") from exc


def _zip_read(data: bytes, part: str) -> bytes:
    """Lê uma parte de um ZIP ou levanta ValidationError."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            return archive.read(part)
    except (zipfile.BadZipFile, KeyError) as exc:
        raise ValidationError(f"arquivo ZIP sem a parte {part} ou inválido") from exc


def _zip_optional(data: bytes, part: str) -> bytes | None:
    """Lê uma parte de um ZIP ou devolve None quando ela não existe."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            if part not in archive.namelist():
                return None
            return archive.read(part)
    except zipfile.BadZipFile as exc:
        raise ValidationError("não é um arquivo ZIP válido (OOXML/ODF)") from exc


def _parse_xml(data: bytes, parte: str) -> ET.Element:
    """Faz parse de uma parte XML ou levanta ValidationError."""
    try:
        return ET.fromstring(data)
    except ET.ParseError as exc:
        raise ValidationError(f"XML inválido na parte {parte}: {exc}") from exc


def _xml_parts(data: bytes, suffix: str = ".xml") -> dict[str, bytes]:
    """Devolve as partes XML de um ZIP (nome -> bytes)."""
    raw = _require_bytes(data)
    parts: dict[str, bytes] = {}
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            for name in archive.namelist():
                if name.endswith(suffix):
                    try:
                        parts[name] = archive.read(name)
                    except (KeyError, zipfile.BadZipFile):
                        continue
    except zipfile.BadZipFile as exc:
        raise ValidationError("não é um arquivo ZIP válido (OOXML/ODF)") from exc
    return parts


# ---------------------------------------------------------------------------
# Stopwords e texto
# ---------------------------------------------------------------------------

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

_WORD_RE = re.compile(r"[a-zà-öø-ÿ0-9]+", re.IGNORECASE)
_SENTENCE_RE = re.compile(r"[^.!?\n]+[.!?]?")
_URL_RE = re.compile(r"https?://[^\s<>\"'()\[\]{}|\\^`]+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", re.IGNORECASE)


def _tokens(text: str) -> list[str]:
    """Palavras minúsculas de um texto (letras e dígitos)."""
    return _WORD_RE.findall(text.lower())


def _language_scores(text: str) -> dict[str, int]:
    """Contagem de stopwords por idioma num trecho de texto."""
    tokens = _tokens(text)
    return {
        lang: sum(1 for token in tokens if token in words)
        for lang, words in _STOPWORDS.items()
    }


def _guess_language(text: str) -> str:
    """Idioma com mais stopwords no trecho, ou ``unknown``."""
    scores = _language_scores(text)
    best = max(scores, key=lambda lang: scores[lang])
    return best if scores[best] > 0 else "unknown"


# ---------------------------------------------------------------------------
# 1. Texto simples e Markdown
# ---------------------------------------------------------------------------

_MARKDOWN_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]*\)")
_MARKDOWN_IMAGE_RE = re.compile(r"!\[([^\]]*)\]\([^)]*\)")


def doc_text_extract_plain(data: bytes | str) -> dict[str, Any]:
    """Extrai texto de arquivos de texto simples e Markdown.

    Decodifica os bytes (UTF-8 com fallback latin-1), detecta Markdown
    pela presença de títulos, links, listas ou blocos de código e devolve
    o texto limpo da marcação em ``text`` (o original vai em
    ``raw_text``), com ``format`` (``text`` ou ``markdown``), ``lines``,
    ``words`` e ``characters``. Levanta ``ValidationError`` para entrada
    vazia ou de outro tipo.
    """
    if isinstance(data, (bytes, bytearray)):
        raw = bytes(data)
        if not raw:
            raise ValidationError("data está vazio")
        text = raw.decode("utf-8", "replace")
    elif isinstance(data, str):
        if not data:
            raise ValidationError("data está vazio")
        text = data
    else:
        raise ValidationError("data precisa ser bytes ou str")
    lines = text.splitlines()
    is_markdown = bool(
        re.search(r"^#{1,6}\s", text, re.M)
        or re.search(r"^[-*+]\s+\S", text, re.M)
        or re.search(r"\[.+?\]\(.+?\)", text)
        or re.search(r"^```", text, re.M)
        or re.search(r"^>\s", text, re.M)
    )
    clean = text
    if is_markdown:
        clean = _MARKDOWN_IMAGE_RE.sub(r"\1", clean)
        clean = _MARKDOWN_LINK_RE.sub(r"\1", clean)
        clean = re.sub(r"^#{1,6}\s+", "", clean, flags=re.M)
        clean = re.sub(r"^>\s?", "", clean, flags=re.M)
        clean = re.sub(r"^[-*+]\s+", "", clean, flags=re.M)
        clean = re.sub(r"^```[^\n]*$", "", clean, flags=re.M)
        clean = re.sub(r"(\*\*|__)(.*?)\1", r"\2", clean)
        clean = re.sub(r"(\*|_)(.*?)\1", r"\2", clean)
        clean = re.sub(r"`([^`]*)`", r"\1", clean)
        clean = re.sub(r"[ \t]+", " ", clean)
        clean = "\n".join(line.rstrip() for line in clean.splitlines())
        clean = re.sub(r"\n{3,}", "\n\n", clean).strip()
    words = len(_WORD_RE.findall(clean))
    return {
        "text": clean,
        "raw_text": text,
        "format": "markdown" if is_markdown else "text",
        "lines": len(lines),
        "words": words,
        "characters": len(clean),
    }


# ---------------------------------------------------------------------------
# 2. PDF — texto, JavaScript, páginas, fontes, software, revisões
# ---------------------------------------------------------------------------


def doc_pdf_text_extract_simple(data: bytes) -> dict[str, Any]:
    """Extrai texto de streams Flate de PDF com ``zlib`` da stdlib.

    Descomprime cada stream, recolhe as strings dos operadores ``Tj`` e
    ``TJ`` e devolve ``{"text", "streams", "text_streams"}``: ``text`` é o
    texto concatenado (um stream por linha), ``streams`` o total de
    streams no ficheiro e ``text_streams`` quantos deles tinham texto.
    Levanta ``ValidationError`` se não for um PDF.
    """
    raw = _require_bytes(data)
    _require_pdf(raw)
    streams = _pdf_decompressed_streams(raw)
    texts: list[str] = []
    for content in streams:
        extracted = _pdf_text_from_content(content)
        if extracted:
            texts.append(extracted)
    return {
        "text": "\n".join(texts),
        "streams": len(streams),
        "text_streams": len(texts),
    }


def doc_pdf_javascript_extract(data: bytes) -> dict[str, Any]:
    """Extrai e sinaliza JavaScript embutido num PDF.

    Procura ações ``/JavaScript``/``/JS``, ações de abertura (``/OpenAction``)
    e ações adicionais (``/AA``), e devolve ``{"has_javascript", "scripts",
    "actions"}``. Cada script traz ``source`` (``javascript``, ``js``,
    ``open_action`` ou ``additional_action``) e o ``code`` extraído. O
    código é apenas devolvido como texto — nunca executado. Levanta
    ``ValidationError`` se não for um PDF.
    """
    raw = _require_bytes(data)
    _require_pdf(raw)
    scripts: list[dict[str, str]] = []
    actions: list[str] = []
    seen: set[str] = set()
    for match in re.finditer(
        rb"/(JavaScript|JS)\s*(\((?:[^()\\]|\\.|\(.*?\))*\)|<[^>]*>)", raw, re.S
    ):
        code = _pdf_string(match.group(2))
        if code and code not in seen:
            seen.add(code)
            scripts.append({"source": match.group(1).decode("ascii").lower(), "code": code})
    for match in re.finditer(rb"/OpenAction\s*(\d+)\s+\d+\s+R", raw):
        actions.append(f"open_action:{match.group(1).decode('ascii')}")
    for match in re.finditer(rb"/AA\s*<<", raw):
        actions.append("additional_action")
    # Ações JavaScript referenciadas por objeto (ex.: /OpenAction 5 0 R
    # a apontar para um objeto com /S /JavaScript).
    for number, body in _pdf_objects(raw):
        if re.search(rb"/S\s*/JavaScript", body):
            code = _pdf_value(body, b"JS") or _pdf_value(body, b"JavaScript")
            if code and code not in seen:
                seen.add(code)
                scripts.append({"source": f"object:{number}", "code": code})
            actions.append(f"javascript_action:object:{number}")
    return {
        "has_javascript": bool(scripts),
        "scripts": scripts,
        "actions": actions,
    }


def doc_pdf_page_count(data: bytes) -> int:
    """Conta páginas de um PDF pelo objeto de páginas.

    Lê o ``/Count`` do objeto ``/Type /Pages``; quando não há, conta as
    ocorrências de ``/Type /Page`` (sem o ``s`` de ``/Pages``). Levanta
    ``ValidationError`` se não for um PDF ou se não houver nenhuma página.
    """
    raw = _require_bytes(data)
    _require_pdf(raw)
    for _, body in _pdf_objects(raw):
        if re.search(rb"/Type\s*/Pages\b", body):
            count = re.search(rb"/Count\s+(\d+)", body)
            if count:
                return int(count.group(1))
    count = len(re.findall(rb"/Type\s*/Page(?!s)\b", raw))
    if count == 0:
        raise ValidationError("PDF sem páginas identificáveis")
    return count


def doc_pdf_font_list(data: bytes) -> list[str]:
    """Lista fontes usadas no PDF.

    Recolhe os valores de ``/BaseFont`` (nome ou string literal) de todos
    os objetos, sem duplicados e na ordem de aparição. Levanta
    ``ValidationError`` se não for um PDF.
    """
    raw = _require_bytes(data)
    _require_pdf(raw)
    fonts: list[str] = []
    seen: set[str] = set()
    for match in re.finditer(
        rb"/BaseFont\s*(/([A-Za-z0-9+\-]+)|\((?:[^()\\]|\\.)*\))", raw
    ):
        if match.group(2):
            name = match.group(2).decode("ascii", "replace")
        else:
            name = _pdf_string(match.group(1))
        if name and name not in seen:
            seen.add(name)
            fonts.append(name)
    return fonts


def doc_pdf_creation_software_chain(data: bytes) -> dict[str, Any]:
    """Cadeia de softwares de criação e modificação do PDF.

    Cruza ``Creator``/``Producer`` do dicionário Info com ``xmp:CreatorTool``
    e ``pdf:Producer`` do pacote XMP e devolve ``{"creator", "producer",
    "xmp_creator_tool", "xmp_producer", "chain"}`` — ``chain`` é a lista
    ordenada e sem duplicados dos softwares identificados. Levanta
    ``ValidationError`` se não for um PDF.
    """
    raw = _require_bytes(data)
    _require_pdf(raw)
    info = _pdf_info_blob(raw)
    creator = _pdf_value(info, b"Creator")
    producer = _pdf_value(info, b"Producer")
    xmp_tool: str | None = None
    xmp_producer: str | None = None
    xmp_match = re.search(rb"<x:xmpmeta.*?</x:xmpmeta>", raw, re.S)
    if xmp_match:
        packet = xmp_match.group(0).decode("utf-8", "replace")
        tool = re.search(r"<xmp:CreatorTool[^>]*>(.*?)</xmp:CreatorTool>", packet, re.S)
        if tool:
            xmp_tool = re.sub(r"<[^>]+>", "", tool.group(1)).strip() or None
        prod = re.search(r"<pdf:Producer[^>]*>(.*?)</pdf:Producer>", packet, re.S)
        if prod:
            xmp_producer = re.sub(r"<[^>]+>", "", prod.group(1)).strip() or None
    chain: list[str] = []
    for value in (creator, xmp_tool, producer, xmp_producer):
        if value and value not in chain:
            chain.append(value)
    return {
        "creator": creator,
        "producer": producer,
        "xmp_creator_tool": xmp_tool,
        "xmp_producer": xmp_producer,
        "chain": chain,
    }


def doc_pdf_revision_history_signals(data: bytes) -> dict[str, Any]:
    """Sinais de revisões incrementais no PDF.

    Conta marcadores ``%%EOF``, entradas ``/Prev`` e ocorrências de
    ``startxref``: mais de um ``%%EOF`` (ou qualquer ``/Prev``) indica
    atualizações incrementais, que podem esconder versões anteriores do
    documento. Devolve ``{"eof_count", "prev_count", "startxref_count",
    "incremental_updates", "has_incremental_updates"}``. Levanta
    ``ValidationError`` se não for um PDF.
    """
    raw = _require_bytes(data)
    _require_pdf(raw)
    eof_count = len(re.findall(rb"%%EOF", raw))
    prev_count = len(re.findall(rb"/Prev\s+\d+", raw))
    startxref_count = len(re.findall(rb"startxref", raw))
    incremental = max(eof_count - 1, prev_count, 0)
    return {
        "eof_count": eof_count,
        "prev_count": prev_count,
        "startxref_count": startxref_count,
        "incremental_updates": incremental,
        "has_incremental_updates": incremental > 0,
    }


# ---------------------------------------------------------------------------
# 3. PDF — anotações, links, formulários, texto oculto, camadas
# ---------------------------------------------------------------------------

_ANNOTATION_SUBTYPES = {
    "Text",
    "Link",
    "FreeText",
    "Highlight",
    "Underline",
    "Squiggly",
    "StrikeOut",
    "Stamp",
    "Square",
    "Circle",
    "Line",
    "Polygon",
    "PolyLine",
    "Caret",
    "Ink",
    "FileAttachment",
    "Sound",
    "Movie",
    "Widget",
    "Popup",
    "PrinterMark",
    "TrapNet",
    "Watermark",
    "Redact",
}


def _pdf_rect(body: bytes) -> list[float] | None:
    """Lê o ``/Rect [x0 y0 x1 y1]`` de um dicionário PDF."""
    match = re.search(
        rb"/Rect\s*\[\s*([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s*\]", body
    )
    if not match:
        return None
    return [float(group) for group in match.groups()]


def _pdf_annotation_objects(data: bytes) -> list[dict[str, Any]]:
    """Objetos de anotação de um PDF com subtipo, conteúdo e retângulo."""
    annotations: list[dict[str, Any]] = []
    seen_numbers: set[int] = set()
    # Objetos referenciados nas listas /Annots das páginas.
    referenced: set[int] = set()
    for match in re.finditer(rb"/Annots\s*\[(.*?)\]", data, re.S):
        for ref in re.finditer(rb"(\d+)\s+\d+\s+R", match.group(1)):
            referenced.add(int(ref.group(1)))
    for number, body in _pdf_objects(data):
        subtype_match = re.search(rb"/Subtype\s*/([A-Za-z]+)", body)
        if not subtype_match:
            continue
        subtype = subtype_match.group(1).decode("ascii", "replace")
        if subtype not in _ANNOTATION_SUBTYPES:
            continue
        if number in seen_numbers:
            continue
        seen_numbers.add(number)
        contents = _pdf_value(body, b"Contents")
        author = _pdf_value(body, b"T")
        annotations.append(
            {
                "object": number,
                "subtype": subtype,
                "contents": contents,
                "author": author,
                "rect": _pdf_rect(body),
                "referenced_by_page": number in referenced,
            }
        )
    return annotations


def doc_pdf_annotation_extract(data: bytes) -> list[dict[str, Any]]:
    """Extrai anotações e comentários de um PDF.

    Devolve uma lista de ``{"object", "subtype", "contents", "author",
    "rect", "referenced_by_page"}`` para cada objeto com ``/Subtype`` de
    anotação (``/Text``, ``/FreeText``, ``/Highlight``...). Levanta
    ``ValidationError`` se não for um PDF.
    """
    raw = _require_bytes(data)
    _require_pdf(raw)
    return _pdf_annotation_objects(raw)


def doc_pdf_link_annotation_extract(data: bytes) -> list[dict[str, Any]]:
    """Extrai links de anotações de um PDF.

    Devolve uma lista de ``{"uri", "object", "rect"}`` para cada anotação
    ``/Link`` com ação ``/URI`` (ou ``/Dest`` nomeado, que vai como
    ``dest``). Levanta ``ValidationError`` se não for um PDF.
    """
    raw = _require_bytes(data)
    _require_pdf(raw)
    links: list[dict[str, Any]] = []
    for annotation in _pdf_annotation_objects(raw):
        if annotation["subtype"] != "Link":
            continue
        body = _find_object(raw, annotation["object"]) or b""
        uri = _pdf_value(body, b"URI")
        dest = _pdf_value(body, b"Dest")
        if uri is None and dest is None:
            uri_match = re.search(rb"/URI\s*\(([^)]*)\)", body)
            if uri_match:
                uri = _pdf_literal(uri_match.group(1))
        if uri is None and dest is None:
            continue
        links.append(
            {
                "uri": uri,
                "dest": dest,
                "object": annotation["object"],
                "rect": annotation["rect"],
            }
        )
    return links


def doc_pdf_form_field_extract(data: bytes) -> list[dict[str, Any]]:
    """Extrai campos de formulário preenchíveis de um PDF.

    Varre os objetos com ``/FT`` (``/Tx`` texto, ``/Btn`` botão/caixa,
    ``/Ch`` lista, ``/Sig`` assinatura) e devolve ``{"name", "field_type",
    "value", "object"}`` — ``name`` vem de ``/T`` e ``value`` de ``/V``.
    Levanta ``ValidationError`` se não for um PDF.
    """
    raw = _require_bytes(data)
    _require_pdf(raw)
    fields: list[dict[str, Any]] = []
    type_names = {"Tx": "text", "Btn": "button", "Ch": "choice", "Sig": "signature"}
    for number, body in _pdf_objects(raw):
        ft_match = re.search(rb"/FT\s*/([A-Za-z]+)", body)
        if not ft_match:
            continue
        field_type = ft_match.group(1).decode("ascii", "replace")
        name = _pdf_value(body, b"T")
        value = _pdf_value(body, b"V")
        fields.append(
            {
                "name": name,
                "field_type": type_names.get(field_type, field_type.lower()),
                "value": value,
                "object": number,
            }
        )
    return fields


def doc_pdf_hidden_text_detect(data: bytes) -> dict[str, Any]:
    """Detecta texto oculto por cor igual ao fundo ou fora da página.

    Sinais procurados nos streams de conteúdo descomprimidos: modo de
    renderização invisível (``3 Tr``), cor de preenchimento branca
    (``1 1 1 rg`` / ``1 g``) seguida de texto, e tamanho de fonte
    praticamente nulo (``0.1 Tf`` ou menor). Devolve ``{"hidden",
    "signals"}`` com a contagem de cada tipo de sinal. Levanta
    ``ValidationError`` se não for um PDF.
    """
    raw = _require_bytes(data)
    _require_pdf(raw)
    signals: list[dict[str, Any]] = []
    mode3 = 0
    white = 0
    tiny = 0
    for content in _pdf_decompressed_streams(raw):
        mode3 += len(re.findall(rb"\b3\s+Tr\b", content))
        for match in re.finditer(rb"(?:1\s+1\s+1\s+rg|1\s+g)\b", content):
            tail = content[match.end() : match.end() + 400]
            if b"Tj" in tail or b"TJ" in tail:
                white += 1
        for match in re.finditer(rb"(\d+(?:\.\d+)?)\s+\S+\s+Tf\b", content):
            try:
                if float(match.group(1)) <= 0.1:
                    tiny += 1
            except ValueError:
                continue
    if mode3:
        signals.append({"type": "rendering_mode_3", "count": mode3})
    if white:
        signals.append({"type": "white_text", "count": white})
    if tiny:
        signals.append({"type": "tiny_font", "count": tiny})
    return {"hidden": bool(signals), "signals": signals}


def doc_pdf_layer_list(data: bytes) -> list[str]:
    """Lista camadas OCG de um PDF.

    Lê os nomes (``/Name``) dos grupos de conteúdo opcional referenciados
    em ``/OCProperties /OCGs``; quando não há essa árvore, procura objetos
    ``/Type /OCG``. Devolve os nomes na ordem de aparição, sem duplicados.
    Levanta ``ValidationError`` se não for um PDF.
    """
    raw = _require_bytes(data)
    _require_pdf(raw)
    layers: list[str] = []
    seen: set[str] = set()

    def _add(name: str | None) -> None:
        if name and name not in seen:
            seen.add(name)
            layers.append(name)

    ocg_refs: list[int] = []
    for match in re.finditer(rb"/OCGs\s*\[(.*?)\]", raw, re.S):
        for ref in re.finditer(rb"(\d+)\s+\d+\s+R", match.group(1)):
            ocg_refs.append(int(ref.group(1)))
    for number in ocg_refs:
        body = _find_object(raw, number)
        if body is not None:
            _add(_pdf_value(body, b"Name"))
    if not layers:
        for _, body in _pdf_objects(raw):
            if re.search(rb"/Type\s*/OCG\b", body):
                _add(_pdf_value(body, b"Name"))
    return layers


# ---------------------------------------------------------------------------
# 4. OOXML — revisões, comentários, alterações, modelo, propriedades
# ---------------------------------------------------------------------------

_W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_X_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_P_NS = "http://schemas.openxmlformats.org/presentationml/2006/main"


def doc_office_revision_authors(data: bytes) -> list[dict[str, Any]]:
    """Lista autores de revisões em documentos OOXML.

    Procura ``w:ins``/``w:del`` (e ``w:moveFrom``/``w:moveTo``) em todas as
    partes XML e agrupa por ``w:author``. Devolve ``{"author",
    "insertions", "deletions", "moves", "first_date", "last_date"}`` por
    autor, ordenado por número de revisões. Levanta ``ValidationError``
    se não for um ZIP válido.
    """
    raw = _require_bytes(data)
    parts = _xml_parts(raw)
    authors: dict[str, dict[str, Any]] = {}
    for part_name, xml in parts.items():
        text = xml.decode("utf-8", "replace")
        for match in re.finditer(
            r"<w:(ins|del|moveFrom|moveTo)\b[^>]*>", text
        ):
            tag = match.group(0)
            author_match = re.search(r'w:author="([^"]*)"', tag)
            date_match = re.search(r'w:date="([^"]*)"', tag)
            if not author_match:
                continue
            author = author_match.group(1)
            entry = authors.setdefault(
                author,
                {
                    "author": author,
                    "insertions": 0,
                    "deletions": 0,
                    "moves": 0,
                    "first_date": None,
                    "last_date": None,
                },
            )
            kind = match.group(1)
            if kind == "ins":
                entry["insertions"] += 1
            elif kind == "del":
                entry["deletions"] += 1
            else:
                entry["moves"] += 1
            if date_match:
                stamp = date_match.group(1)
                if entry["first_date"] is None or stamp < entry["first_date"]:
                    entry["first_date"] = stamp
                if entry["last_date"] is None or stamp > entry["last_date"]:
                    entry["last_date"] = stamp
    return sorted(
        authors.values(),
        key=lambda item: -(item["insertions"] + item["deletions"] + item["moves"]),
    )


def doc_office_comment_extract(data: bytes) -> list[dict[str, Any]]:
    """Extrai comentários de documentos OOXML.

    Cobre ``word/comments.xml`` (comentários Word com autor, data e texto),
    ``xl/comments*.xml`` (Excel) e ``ppt/comments/*.xml`` (PowerPoint).
    Devolve ``{"author", "date", "text", "part"}`` por comentário. Levanta
    ``ValidationError`` se não for um ZIP válido.
    """
    raw = _require_bytes(data)
    parts = _xml_parts(raw)
    comments: list[dict[str, Any]] = []
    for part_name, xml in parts.items():
        if part_name == "word/comments.xml":
            root = _parse_xml(xml, part_name)
            for comment in root.findall(f"{{{_W_NS}}}comment"):
                text = "".join(
                    node.text or ""
                    for node in comment.iter(f"{{{_W_NS}}}t")
                )
                comments.append(
                    {
                        "author": comment.get(f"{{{_W_NS}}}author"),
                        "date": comment.get(f"{{{_W_NS}}}date"),
                        "text": text,
                        "part": part_name,
                    }
                )
        elif re.match(r"xl/comments\d*\.xml$", part_name):
            root = _parse_xml(xml, part_name)
            authors = [
                node.text or ""
                for node in root.findall(f".//{{{_X_NS}}}author")
            ]
            for node in root.findall(f".//{{{_X_NS}}}comment"):
                author_id = node.get("authorId")
                author = None
                if author_id is not None:
                    try:
                        author = authors[int(author_id)]
                    except (ValueError, IndexError):
                        author = None
                text = "".join(
                    child.text or "" for child in node.iter(f"{{{_X_NS}}}t")
                )
                comments.append(
                    {"author": author, "date": None, "text": text, "part": part_name}
                )
        elif part_name.startswith("ppt/comments/"):
            root = _parse_xml(xml, part_name)
            for node in root.iter():
                local = re.sub(r"^\{[^}]+\}", "", node.tag)
                if local == "cm":
                    author = node.get("author")
                    text = "".join(
                        child.text or "" for child in node.iter() if child is not node
                    )
                    comments.append(
                        {
                            "author": author,
                            "date": node.get("dt"),
                            "text": text.strip(),
                            "part": part_name,
                        }
                    )
    return comments


def doc_office_tracked_change_count(data: bytes) -> dict[str, int]:
    """Conta alterações controladas em documentos OOXML.

    Conta ``w:ins`` (inserções), ``w:del`` (exclusões) e
    ``w:moveFrom``/``w:moveTo`` (movimentações) em todas as partes XML.
    Devolve ``{"insertions", "deletions", "moves", "total"}``. Levanta
    ``ValidationError`` se não for um ZIP válido.
    """
    raw = _require_bytes(data)
    parts = _xml_parts(raw)
    insertions = deletions = moves = 0
    for xml in parts.values():
        text = xml.decode("utf-8", "replace")
        insertions += len(re.findall(r"<w:ins\b", text))
        deletions += len(re.findall(r"<w:del\b", text))
        moves += len(re.findall(r"<w:move(?:From|To)\b", text))
    return {
        "insertions": insertions,
        "deletions": deletions,
        "moves": moves,
        "total": insertions + deletions + moves,
    }


def doc_office_template_name_extract(data: bytes) -> dict[str, Any]:
    """Extrai nome do modelo usado no documento OOXML.

    Lê ``<Template>`` de ``docProps/app.xml`` e, na falta dele, o
    ``w:attachedTemplate`` de ``word/settings.xml`` (que traz só a
    referência do relacionamento). Devolve ``{"template", "source"}`` com
    ``template`` a ``None`` quando não há modelo. Levanta
    ``ValidationError`` se não for um ZIP válido.
    """
    raw = _require_bytes(data)
    app_xml = _zip_optional(raw, "docProps/app.xml")
    if app_xml is not None:
        root = _parse_xml(app_xml, "docProps/app.xml")
        ns = "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"
        template = root.find(f"{{{ns}}}Template")
        if template is not None and template.text and template.text.strip():
            return {"template": template.text.strip(), "source": "docProps/app.xml"}
    settings = _zip_optional(raw, "word/settings.xml")
    if settings is not None:
        root = _parse_xml(settings, "word/settings.xml")
        attached = root.find(f"{{{_W_NS}}}attachedTemplate")
        if attached is not None:
            rel_id = attached.get(
                "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"
            )
            return {
                "template": rel_id,
                "source": "word/settings.xml:attachedTemplate",
            }
    return {"template": None, "source": None}


def doc_office_custom_properties(data: bytes) -> dict[str, Any]:
    """Extrai propriedades personalizadas de documentos OOXML.

    Lê ``docProps/custom.xml`` e devolve ``{nome: valor}`` — o valor é o
    texto do primeiro filho ``vt:*`` de cada ``<property>``. Devolve
    ``{}`` quando não há propriedades personalizadas. Levanta
    ``ValidationError`` se não for um ZIP válido ou se o XML for inválido.
    """
    raw = _require_bytes(data)
    custom = _zip_optional(raw, "docProps/custom.xml")
    if custom is None:
        return {}
    root = _parse_xml(custom, "docProps/custom.xml")
    properties: dict[str, Any] = {}
    for prop in root:
        local = re.sub(r"^\{[^}]+\}", "", prop.tag)
        if local != "property":
            continue
        name = prop.get("name")
        if not name:
            continue
        value: Any = None
        for child in prop:
            value = (child.text or "").strip() or None
            if len(child):
                value = "".join(node.text or "" for node in child.iter())
            break
        properties[name] = value
    return properties


def doc_office_hidden_sheet_detect(data: bytes) -> list[dict[str, Any]]:
    """Detecta planilhas ocultas em arquivos de planilha Office.

    Lê ``xl/workbook.xml`` e devolve as planilhas com ``state="hidden"``
    ou ``state="veryHidden"``: ``{"name", "state", "sheet_id"}``. Levanta
    ``ValidationError`` se não for um ZIP válido ou se faltar
    ``xl/workbook.xml``.
    """
    raw = _require_bytes(data)
    workbook = _zip_read(raw, "xl/workbook.xml")
    root = _parse_xml(workbook, "xl/workbook.xml")
    hidden: list[dict[str, Any]] = []
    for sheet in root.findall(f".//{{{_X_NS}}}sheet"):
        state = sheet.get("state") or "visible"
        if state in ("hidden", "veryHidden"):
            hidden.append(
                {
                    "name": sheet.get("name"),
                    "state": state,
                    "sheet_id": sheet.get("sheetId"),
                }
            )
    return hidden


def doc_office_formula_extract(data: bytes) -> list[dict[str, Any]]:
    """Extrai fórmulas de planilhas Office.

    Lê ``xl/worksheets/sheet*.xml`` e devolve ``{"sheet", "cell",
    "formula"}`` por célula com elemento ``<f>``. O nome da planilha vem
    de ``xl/workbook.xml`` (na ordem das folhas). Levanta
    ``ValidationError`` se não for um ZIP válido ou se não houver
    planilhas.
    """
    raw = _require_bytes(data)
    workbook = _zip_optional(raw, "xl/workbook.xml")
    sheet_names: list[str] = []
    if workbook is not None:
        root = _parse_xml(workbook, "xl/workbook.xml")
        sheet_names = [
            sheet.get("name") or ""
            for sheet in root.findall(f".//{{{_X_NS}}}sheet")
        ]
    parts = _xml_parts(raw)
    sheet_files = sorted(
        name for name in parts if re.match(r"xl/worksheets/sheet\d+\.xml$", name)
    )
    if not sheet_files:
        raise ValidationError("arquivo Office sem planilhas (xl/worksheets)")
    formulas: list[dict[str, Any]] = []
    for index, part_name in enumerate(sheet_files):
        sheet = sheet_names[index] if index < len(sheet_names) else part_name
        root = _parse_xml(parts[part_name], part_name)
        for cell in root.findall(f".//{{{_X_NS}}}c"):
            formula = cell.find(f"{{{_X_NS}}}f")
            if formula is not None and formula.text and formula.text.strip():
                formulas.append(
                    {
                        "sheet": sheet,
                        "cell": cell.get("r"),
                        "formula": formula.text.strip(),
                    }
                )
    return formulas


def doc_office_external_link_extract(data: bytes) -> list[dict[str, Any]]:
    """Extrai links externos de documentos Office.

    Varre todos os ``*.rels`` do pacote e devolve os relacionamentos com
    ``TargetMode="External"``: ``{"part", "id", "type", "target"}``.
    Levanta ``ValidationError`` se não for um ZIP válido.
    """
    raw = _require_bytes(data)
    links: list[dict[str, Any]] = []
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            rel_parts = [name for name in archive.namelist() if name.endswith(".rels")]
            for part_name in rel_parts:
                xml = archive.read(part_name)
                root = _parse_xml(xml, part_name)
                for rel in root:
                    local = re.sub(r"^\{[^}]+\}", "", rel.tag)
                    if local != "Relationship":
                        continue
                    if rel.get("TargetMode") != "External":
                        continue
                    links.append(
                        {
                            "part": part_name,
                            "id": rel.get("Id"),
                            "type": rel.get("Type"),
                            "target": rel.get("Target"),
                        }
                    )
    except zipfile.BadZipFile as exc:
        raise ValidationError("não é um arquivo ZIP válido (OOXML/ODF)") from exc
    return links


# ---------------------------------------------------------------------------
# 5. ODF — alterações controladas
# ---------------------------------------------------------------------------


def doc_odf_tracked_change_extract(data: bytes) -> list[dict[str, Any]]:
    """Extrai alterações controladas de documentos ODF.

    Lê ``content.xml`` e as regiões de ``<text:tracked-changes>``:
    ``text:insertion`` e ``text:deletion`` com autor e data de
    ``office:change-info`` (``dc:creator``/``dc:date``). Devolve
    ``{"id", "type", "author", "date"}`` por região. Levanta
    ``ValidationError`` se não for um ZIP válido ou se faltar
    ``content.xml``.
    """
    raw = _require_bytes(data)
    content = _zip_read(raw, "content.xml")
    root = _parse_xml(content, "content.xml")
    ns = {
        "text": "urn:oasis:names:tc:opendocument:xmlns:text:1.0",
        "office": "urn:oasis:names:tc:opendocument:xmlns:office:1.0",
        "dc": "http://purl.org/dc/elements/1.1/",
    }
    changes: list[dict[str, Any]] = []
    for region in root.findall(".//text:changed-region", ns):
        region_id = region.get(f"{{{ns['text']}}}id")
        change_type = None
        author = None
        stamp = None
        for child in region:
            local = re.sub(r"^\{[^}]+\}", "", child.tag)
            if local in ("insertion", "deletion"):
                change_type = local
            if local in ("insertion", "deletion"):
                info = child.find("office:change-info", ns)
                if info is not None:
                    creator = info.find("dc:creator", ns)
                    when = info.find("dc:date", ns)
                    author = creator.text if creator is not None else None
                    stamp = when.text if when is not None else None
        if change_type is not None:
            changes.append(
                {"id": region_id, "type": change_type, "author": author, "date": stamp}
            )
    return changes


# ---------------------------------------------------------------------------
# 6. Arquivos compactados
# ---------------------------------------------------------------------------

_ARCHIVE_SUFFIXES = (".zip", ".tar", ".tgz", ".tar.gz", ".tar.bz2", ".tar.xz", ".gz", ".bz2", ".xz")


def _archive_format(data: bytes) -> str:
    """Detecta o formato de um arquivo compactado (``zip`` ou ``tar``)."""
    bio = io.BytesIO(data)
    if zipfile.is_zipfile(bio):
        return "zip"
    bio.seek(0)
    if tarfile.is_tarfile(bio):
        return "tar"
    raise ValidationError("não é um arquivo zip nem tar reconhecível")


def doc_archive_file_list(data: bytes) -> dict[str, Any]:
    """Lista arquivos de um zip ou tar com a stdlib.

    Devolve ``{"format", "files"}`` em que cada arquivo tem ``name``,
    ``size`` e ``is_dir`` (zip traz ainda ``compressed_size``). Levanta
    ``ValidationError`` se o arquivo não for zip nem tar.
    """
    raw = _require_bytes(data)
    fmt = _archive_format(raw)
    files: list[dict[str, Any]] = []
    if fmt == "zip":
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            for info in archive.infolist():
                files.append(
                    {
                        "name": info.filename,
                        "size": info.file_size,
                        "compressed_size": info.compress_size,
                        "is_dir": info.is_dir(),
                    }
                )
    else:
        with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
            for member in archive.getmembers():
                files.append(
                    {
                        "name": member.name,
                        "size": member.size,
                        "compressed_size": None,
                        "is_dir": member.isdir(),
                    }
                )
    return {"format": fmt, "files": files}


def _archive_nested(data: bytes, depth: int, max_depth: int, found: list[dict[str, Any]]) -> int:
    """Recursão do aninhamento: devolve a maior profundidade encontrada."""
    deepest = depth
    try:
        fmt = _archive_format(data)
    except ValidationError:
        return depth
    entries: list[tuple[str, bytes]] = []
    try:
        if fmt == "zip":
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                for info in archive.infolist():
                    if info.is_dir():
                        continue
                    entries.append((info.filename, archive.read(info.filename)))
        else:
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                for member in archive.getmembers():
                    if not member.isfile():
                        continue
                    handle = archive.extractfile(member)
                    if handle is not None:
                        entries.append((member.name, handle.read()))
    except (zipfile.BadZipFile, tarfile.TarError, EOFError, OSError):
        return depth
    for name, content in entries:
        lowered = name.lower()
        if lowered.endswith(_ARCHIVE_SUFFIXES) and depth < max_depth:
            found.append({"name": name, "depth": depth + 1, "format": _archive_format_safe(content)})
            deepest = max(deepest, _archive_nested(content, depth + 1, max_depth, found))
    return deepest


def _archive_format_safe(data: bytes) -> str | None:
    """Formato do arquivo compactado ou None quando irreconhecível."""
    try:
        return _archive_format(data)
    except ValidationError:
        return None


def doc_archive_nested_depth(data: bytes) -> dict[str, Any]:
    """Mede profundidade de aninhamento de arquivos compactados.

    Abre recursivamente arquivos zip/tar embutidos (até 5 níveis) e devolve
    ``{"depth", "nested"}`` — ``nested`` lista cada arquivo interno com
    ``name``, ``depth`` e ``format``. Levanta ``ValidationError`` se o
    arquivo não for zip nem tar.
    """
    raw = _require_bytes(data)
    _archive_format(raw)
    nested: list[dict[str, Any]] = []
    depth = _archive_nested(raw, 0, 5, nested)
    return {"depth": depth, "nested": nested}


def doc_archive_comment_extract(data: bytes) -> dict[str, Any]:
    """Extrai comentários de arquivos compactados.

    Lê o comentário do arquivo zip (``ZipFile.comment``) e o comentário de
    cada entrada (``ZipInfo.comment``). Arquivos tar não têm comentários:
    devolvem ``archive_comment`` a ``None`` e ``entry_comments`` vazio.
    Levanta ``ValidationError`` se o arquivo não for zip nem tar.
    """
    raw = _require_bytes(data)
    fmt = _archive_format(raw)
    if fmt == "tar":
        return {"archive_comment": None, "entry_comments": []}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        archive_comment = archive.comment.decode("utf-8", "replace") or None
        entry_comments = [
            {"name": info.filename, "comment": info.comment.decode("utf-8", "replace")}
            for info in archive.infolist()
            if info.comment
        ]
    return {"archive_comment": archive_comment, "entry_comments": entry_comments}


# ---------------------------------------------------------------------------
# 7. EML, ICS e vCard
# ---------------------------------------------------------------------------


def _parse_eml(data: bytes) -> Message:
    """Faz parse de uma mensagem EML ou levanta ValidationError."""
    raw = _require_bytes(data)
    try:
        # policy.default decodifica cabeçalhos com encoded-words (RFC 2047).
        message = message_from_bytes(raw, policy=policy.default)
    except Exception as exc:  # noqa: BLE001 — qualquer falha de parse
        raise ValidationError(f"mensagem EML inválida: {exc}") from exc
    return message


def doc_eml_attachment_list(data: bytes) -> list[dict[str, Any]]:
    """Lista anexos de uma mensagem EML fornecida.

    Devolve ``{"filename", "content_type", "size"}`` por parte com
    ``Content-Disposition: attachment`` (ou com nome de arquivo sem
    disposição explícita). Levanta ``ValidationError`` se a mensagem for
    inválida.
    """
    message = _parse_eml(data)
    attachments: list[dict[str, Any]] = []
    for part in message.walk():
        if part.is_multipart():
            continue
        disposition = str(part.get("Content-Disposition") or "")
        filename = part.get_filename()
        if "attachment" not in disposition.lower() and not filename:
            continue
        payload = part.get_payload(decode=True) or b""
        attachments.append(
            {
                "filename": filename,
                "content_type": part.get_content_type(),
                "size": len(payload),
            }
        )
    return attachments


def doc_eml_body_text_extract(data: bytes) -> dict[str, Any]:
    """Extrai corpo em texto de uma mensagem EML fornecida.

    Concatena as partes ``text/plain`` (ignorando anexos) na ordem de
    aparição e devolve ``{"text", "parts", "subject", "from", "date"}``.
    Levanta ``ValidationError`` se a mensagem for inválida.
    """
    message = _parse_eml(data)
    texts: list[str] = []
    for part in message.walk():
        if part.is_multipart():
            continue
        if part.get_content_type() != "text/plain":
            continue
        if "attachment" in str(part.get("Content-Disposition") or "").lower():
            continue
        payload = part.get_payload(decode=True)
        if payload is None:
            continue
        charset = part.get_content_charset() or "utf-8"
        try:
            texts.append(payload.decode(charset, "replace"))
        except (LookupError, UnicodeDecodeError):
            texts.append(payload.decode("utf-8", "replace"))
    return {
        "text": "\n".join(text.strip() for text in texts if text.strip()),
        "parts": len(texts),
        "subject": message.get("Subject"),
        "from": message.get("From"),
        "date": message.get("Date"),
    }


def _unfold_lines(text: str) -> list[str]:
    """Desdobra linhas continuadas (ICS/vCard: linha seguinte com espaço)."""
    lines: list[str] = []
    for raw_line in text.splitlines():
        if raw_line[:1] in (" ", "\t") and lines:
            lines[-1] += raw_line[1:]
        else:
            lines.append(raw_line)
    return lines


def doc_calendar_ics_event_extract(data: bytes | str) -> list[dict[str, Any]]:
    """Extrai eventos de um arquivo ICS fornecido.

    Faz parse dos blocos ``VEVENT`` (com desdobramento de linhas) e devolve
    ``{"uid", "summary", "start", "end", "location", "description"}`` por
    evento. Levanta ``ValidationError`` se não houver nenhum evento.
    """
    text = _require_text(data, "ICS")
    events: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in _unfold_lines(text):
        line = line.strip()
        if line == "BEGIN:VEVENT":
            current = {
                "uid": None,
                "summary": None,
                "start": None,
                "end": None,
                "location": None,
                "description": None,
            }
        elif line == "END:VEVENT":
            if current is not None:
                events.append(current)
            current = None
        elif current is not None and ":" in line:
            key, _, value = line.partition(":")
            key = key.split(";", 1)[0].strip().upper()
            value = value.strip()
            mapping = {
                "UID": "uid",
                "SUMMARY": "summary",
                "DTSTART": "start",
                "DTEND": "end",
                "LOCATION": "location",
                "DESCRIPTION": "description",
            }
            if key in mapping:
                current[mapping[key]] = value.replace("\\n", "\n").replace("\\,", ",")
    if not events:
        raise ValidationError("arquivo ICS sem eventos VEVENT")
    return events


def doc_vcard_field_extract(data: bytes | str) -> dict[str, Any]:
    """Extrai campos de um cartão vCard fornecido.

    Faz parse das linhas ``NOME[;parâmetros]:valor`` (com desdobramento) e
    devolve um dicionário — campos repetidos (``EMAIL``, ``TEL``...) viram
    listas. Levanta ``ValidationError`` se não for um vCard (sem
    ``BEGIN:VCARD``).
    """
    text = _require_text(data, "vCard")
    if "BEGIN:VCARD" not in text.upper():
        raise ValidationError("não é um vCard (falta BEGIN:VCARD)")
    fields: dict[str, Any] = {}
    for line in _unfold_lines(text):
        line = line.strip()
        if not line or ":" not in line:
            continue
        key_part, _, value = line.partition(":")
        key = key_part.split(";", 1)[0].strip().upper()
        if key in ("BEGIN", "END", "VERSION"):
            continue
        value = value.strip()
        if key in fields:
            existing = fields[key]
            if isinstance(existing, list):
                existing.append(value)
            else:
                fields[key] = [existing, value]
        else:
            fields[key] = value
    return fields


# ---------------------------------------------------------------------------
# 8. Análise de texto — idioma, legibilidade, estilo
# ---------------------------------------------------------------------------


def doc_text_language_segments(text: str) -> list[dict[str, Any]]:
    """Separa trechos de um texto por idioma detectado.

    Divide o texto em frases, classifica cada uma por stopwords
    (pt/en/es/fr/de) e agrupa frases consecutivas do mesmo idioma em
    segmentos ``{"language", "text", "start", "end"}`` (offsets de
    caracteres no texto original). Levanta ``ValidationError`` para texto
    vazio ou de outro tipo.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValidationError("text precisa ser uma string não vazia")
    segments: list[dict[str, Any]] = []
    for match in _SENTENCE_RE.finditer(text):
        sentence = match.group(0)
        if not sentence.strip():
            continue
        language = _guess_language(sentence)
        start, end = match.start(), match.end()
        if segments and segments[-1]["language"] == language:
            segments[-1]["text"] += sentence
            segments[-1]["end"] = end
        else:
            segments.append(
                {"language": language, "text": sentence, "start": start, "end": end}
            )
    return segments


def _syllable_count(word: str) -> int:
    """Estimativa de sílabas: grupos de vogais (pt/en/es/fr/de)."""
    groups = re.findall(r"[aeiouáéíóúâêôãõàèùü]+", word.lower())
    count = len(groups)
    if word.lower().endswith("e") and count > 1:
        count -= 1
    return max(count, 1)


def doc_text_readability_profile(text: str) -> dict[str, Any]:
    """Perfil de legibilidade do texto por métricas simples.

    Conta palavras, frases e sílabas (estimadas por grupos de vogais) e
    devolve ``{"words", "sentences", "syllables", "avg_sentence_length",
    "avg_syllables_per_word", "flesch_reading_ease",
    "flesch_kincaid_grade"}`` (fórmulas de Flesch). Levanta
    ``ValidationError`` para texto vazio ou de outro tipo.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValidationError("text precisa ser uma string não vazia")
    words = _WORD_RE.findall(text)
    sentences = [s for s in _SENTENCE_RE.findall(text) if s.strip()]
    if not words or not sentences:
        raise ValidationError("texto sem palavras ou frases identificáveis")
    syllables = sum(_syllable_count(word) for word in words)
    avg_sentence = len(words) / len(sentences)
    avg_syllables = syllables / len(words)
    flesch = 206.835 - 1.015 * avg_sentence - 84.6 * avg_syllables
    grade = 0.39 * avg_sentence + 11.8 * avg_syllables - 15.59
    return {
        "words": len(words),
        "sentences": len(sentences),
        "syllables": syllables,
        "avg_sentence_length": round(avg_sentence, 2),
        "avg_syllables_per_word": round(avg_syllables, 3),
        "flesch_reading_ease": round(flesch, 2),
        "flesch_kincaid_grade": round(grade, 2),
    }


def doc_text_writing_style_profile(text: str) -> dict[str, Any]:
    """Perfil de estilo de escrita do texto.

    Devolve contagens e proporções: palavras, palavras únicas,
    diversidade lexical (type-token ratio), tamanho médio de palavra e de
    frase, proporção de maiúsculas e de dígitos, e contagens de ``?``,
    ``!``, vírgulas, pontos e parênteses. Levanta ``ValidationError``
    para texto vazio ou de outro tipo.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValidationError("text precisa ser uma string não vazia")
    words = _WORD_RE.findall(text)
    if not words:
        raise ValidationError("texto sem palavras identificáveis")
    sentences = [s for s in _SENTENCE_RE.findall(text) if s.strip()]
    lowered = [word.lower() for word in words]
    unique = len(set(lowered))
    letters = [char for char in text if char.isalpha()]
    digits = sum(1 for char in text if char.isdigit())
    return {
        "words": len(words),
        "unique_words": unique,
        "type_token_ratio": round(unique / len(words), 3),
        "avg_word_length": round(sum(len(w) for w in words) / len(words), 2),
        "avg_sentence_length_words": round(
            len(words) / len(sentences), 2
        ) if sentences else 0.0,
        "sentences": len(sentences),
        "uppercase_ratio": round(
            sum(1 for char in letters if char.isupper()) / len(letters), 3
        ) if letters else 0.0,
        "digit_ratio": round(digits / len(text), 3) if text else 0.0,
        "question_marks": text.count("?"),
        "exclamation_marks": text.count("!"),
        "commas": text.count(","),
        "periods": text.count("."),
        "parentheses": text.count("(") + text.count(")"),
    }


# ---------------------------------------------------------------------------
# 9. Análise de texto — entidades, datas, contactos, identificadores
# ---------------------------------------------------------------------------

_ORG_SUFFIXES = (
    "ltda", "s.a.", "sa", "inc", "corp", "company", "grupo", "banco",
    "universidade", "instituto", "fundação", "associação", "empresa",
    "holdings", "group", "llc", "ltd",
)
_CAPITALIZED_SEQ_RE = re.compile(
    r"\b([A-ZÀ-Ö][a-zà-öø-ÿ]+(?:\s+(?:de|do|da|dos|das|e)\s+[A-ZÀ-Ö][a-zà-öø-ÿ]+|\s+[A-ZÀ-Ö][a-zà-öø-ÿ]+)+)"
)
_LOCATION_PREP_RE = re.compile(
    r"\b(?:em|no|na|nos|nas|de|do|da|para|em\s+direção\s+a)\s+([A-ZÀ-Ö][a-zà-öø-ÿ]+(?:\s+[A-ZÀ-Ö][a-zà-öø-ÿ]+)?)"
)

_PT_MONTHS = {
    "janeiro": 1, "fevereiro": 2, "março": 3, "marco": 3, "abril": 4,
    "maio": 5, "junho": 6, "julho": 7, "agosto": 8, "setembro": 9,
    "outubro": 10, "novembro": 11, "dezembro": 12,
}
_EN_MONTHS = {
    "january": 1, "february": 2, "march": 3, "april": 4, "may": 5,
    "june": 6, "july": 7, "august": 8, "september": 9, "october": 10,
    "november": 11, "december": 12,
}


def doc_text_named_entity_extract(text: str) -> dict[str, list[str]]:
    """Extrai entidades nomeadas de texto por padrões offline.

    Heurística por capitalização: sequências de 2+ palavras capitalizadas
    são candidatas a pessoas; as que contêm sufixo organizacional
    (Ltda, S.A., Grupo, Banco, Universidade...) vão para
    ``organizations``; palavras capitalizadas após preposição de lugar
    vão para ``locations``. É uma heurística — falsos positivos são
    possíveis. Devolve ``{"persons", "organizations", "locations"}``.
    Levanta ``ValidationError`` para texto vazio ou de outro tipo.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValidationError("text precisa ser uma string não vazia")
    persons: list[str] = []
    organizations: list[str] = []
    seen_persons: set[str] = set()
    seen_orgs: set[str] = set()
    for match in _CAPITALIZED_SEQ_RE.finditer(text):
        candidate = re.sub(r"\s+", " ", match.group(1)).strip()
        lowered = candidate.lower()
        if any(suffix in lowered.split() or lowered.endswith(suffix) for suffix in _ORG_SUFFIXES):
            if candidate not in seen_orgs:
                seen_orgs.add(candidate)
                organizations.append(candidate)
        elif candidate not in seen_persons:
            seen_persons.add(candidate)
            persons.append(candidate)
    locations: list[str] = []
    seen_locations: set[str] = set()
    for match in _LOCATION_PREP_RE.finditer(text):
        candidate = re.sub(r"\s+", " ", match.group(1)).strip()
        if candidate not in seen_locations and candidate not in seen_orgs:
            seen_locations.add(candidate)
            locations.append(candidate)
    return {
        "persons": persons,
        "organizations": organizations,
        "locations": locations,
    }


def _iso_date(year: int, month: int, day: int) -> str | None:
    """Data ISO ``AAAA-MM-DD`` quando válida, senão None."""
    try:
        return date(year, month, day).isoformat()
    except ValueError:
        return None


def doc_text_date_extract(text: str) -> list[dict[str, Any]]:
    """Extrai datas de texto livre em vários formatos.

    Formatos: ``DD/MM/AAAA`` (ou com ``-``), ``AAAA-MM-DD``, ``D de mês de
    AAAA`` (pt) e ``Month D, YYYY`` / ``D Month YYYY`` (en). Devolve
    ``{"text", "iso", "format"}`` por ocorrência, sem duplicados. Levanta
    ``ValidationError`` para texto vazio ou de outro tipo.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValidationError("text precisa ser uma string não vazia")
    found: list[dict[str, Any]] = []
    seen: set[str] = set()

    def _add(raw: str, iso: str | None, fmt: str) -> None:
        if raw not in seen and iso is not None:
            seen.add(raw)
            found.append({"text": raw, "iso": iso, "format": fmt})

    for match in re.finditer(r"\b(\d{1,2})[/-](\d{1,2})[/-](\d{4})\b", text):
        day, month, year = (int(group) for group in match.groups())
        _add(match.group(0), _iso_date(year, month, day), "DD/MM/YYYY")
    for match in re.finditer(r"\b(\d{4})-(\d{1,2})-(\d{1,2})\b", text):
        year, month, day = (int(group) for group in match.groups())
        _add(match.group(0), _iso_date(year, month, day), "YYYY-MM-DD")
    pt_months = "|".join(_PT_MONTHS)
    for match in re.finditer(
        rf"\b(\d{{1,2}})\s+de\s+({pt_months})\s+de\s+(\d{{4}})\b", text, re.IGNORECASE
    ):
        day, month_name, year = match.groups()
        _add(
            match.group(0),
            _iso_date(int(year), _PT_MONTHS[month_name.lower()], int(day)),
            "D de mês de AAAA",
        )
    en_months = "|".join(_EN_MONTHS)
    for match in re.finditer(
        rf"\b({en_months})\s+(\d{{1,2}}),?\s+(\d{{4}})\b", text, re.IGNORECASE
    ):
        month_name, day, year = match.groups()
        _add(
            match.group(0),
            _iso_date(int(year), _EN_MONTHS[month_name.lower()], int(day)),
            "Month D, YYYY",
        )
    for match in re.finditer(
        rf"\b(\d{{1,2}})\s+({en_months})\s+(\d{{4}})\b", text, re.IGNORECASE
    ):
        day, month_name, year = match.groups()
        _add(
            match.group(0),
            _iso_date(int(year), _EN_MONTHS[month_name.lower()], int(day)),
            "D Month YYYY",
        )
    return found


def doc_text_email_url_extract(text: str) -> dict[str, list[str]]:
    """Extrai e-mails e URLs de texto livre.

    Devolve ``{"emails", "urls"}`` sem duplicados, na ordem de aparição
    (URLs sem o ponto final que encerra frases). Levanta
    ``ValidationError`` para texto vazio ou de outro tipo.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValidationError("text precisa ser uma string não vazia")
    emails: list[str] = []
    seen_emails: set[str] = set()
    for match in _EMAIL_RE.finditer(text):
        email = match.group(0)
        if email.lower() not in seen_emails:
            seen_emails.add(email.lower())
            emails.append(email)
    urls: list[str] = []
    seen_urls: set[str] = set()
    for match in _URL_RE.finditer(text):
        url = match.group(0).rstrip(".,;:!?")
        if url and url not in seen_urls:
            seen_urls.add(url)
            urls.append(url)
    return {"emails": emails, "urls": urls}


_PHONE_RE = re.compile(
    r"(?:\+\d{1,3}[\s(-]*)?(?:\(?\d{2,3}\)?[\s.-]*)?\d{4,5}[\s.-]*\d{4}\b"
)


def doc_text_phone_extract(text: str) -> list[dict[str, str]]:
    """Extrai números de telefone de texto livre.

    Cobre formatos brasileiros ``(21) 99999-9999`` e internacionais com
    ``+DDI``. Devolve ``{"raw", "digits", "country_code"}`` por ocorrência
    (``country_code`` só quando há ``+``). Levanta ``ValidationError``
    para texto vazio ou de outro tipo.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValidationError("text precisa ser uma string não vazia")
    phones: list[dict[str, str]] = []
    seen: set[str] = set()
    for match in _PHONE_RE.finditer(text):
        raw = match.group(0).strip()
        digits = re.sub(r"\D", "", raw)
        if len(digits) < 8 or len(digits) > 15:
            continue
        if digits in seen:
            continue
        seen.add(digits)
        country = None
        if raw.startswith("+"):
            country = "+" + re.match(r"\+(\d{1,3})", raw).group(1)
        phones.append({"raw": raw, "digits": digits, "country_code": country})
    return phones


def _cpf_valid(digits: str) -> bool:
    """Valida os dois dígitos verificadores de um CPF (11 dígitos)."""
    if len(digits) != 11 or len(set(digits)) == 1:
        return False
    for position in (9, 10):
        total = sum(int(digits[i]) * (position + 1 - i) for i in range(position))
        check = (total * 10) % 11
        if check == 10:
            check = 0
        if check != int(digits[position]):
            return False
    return True


def _cnpj_valid(digits: str) -> bool:
    """Valida os dois dígitos verificadores de um CNPJ (14 dígitos)."""
    if len(digits) != 14 or len(set(digits)) == 1:
        return False
    weights_first = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    weights_second = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    for weights, position in ((weights_first, 12), (weights_second, 13)):
        total = sum(int(digits[i]) * weights[i] for i in range(len(weights)))
        check = total % 11
        check = 0 if check < 2 else 11 - check
        if check != int(digits[position]):
            return False
    return True


def doc_text_cnpj_cpf_extract(text: str) -> dict[str, list[str]]:
    """Extrai CNPJs e CPFs de texto e valida o dígito.

    Reconhece os formatos com máscara (``000.000.000-00``,
    ``00.000.000/0000-00``) e só dígitos. Devolve ``{"cpfs", "cnpjs",
    "invalid"}`` — ``invalid`` traz os candidatos com dígito inválido.
    Levanta ``ValidationError`` para texto vazio ou de outro tipo.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValidationError("text precisa ser uma string não vazia")
    cpfs: list[str] = []
    cnpjs: list[str] = []
    invalid: list[str] = []
    seen: set[str] = set()
    for match in re.finditer(
        r"\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b|\b\d{3}\.\d{3}\.\d{3}-\d{2}\b|\b\d{14}\b|\b\d{11}\b",
        text,
    ):
        raw = match.group(0)
        digits = re.sub(r"\D", "", raw)
        if digits in seen:
            continue
        seen.add(digits)
        if len(digits) == 11:
            if _cpf_valid(digits):
                cpfs.append(raw)
            else:
                invalid.append(raw)
        elif len(digits) == 14:
            if _cnpj_valid(digits):
                cnpjs.append(raw)
            else:
                invalid.append(raw)
    return {"cpfs": cpfs, "cnpjs": cnpjs, "invalid": invalid}


def doc_text_keyword_density(text: str, keywords: list[str]) -> list[dict[str, Any]]:
    """Densidade de palavras-chave num texto.

    Conta ocorrências de cada palavra-chave (palavra inteira, sem
    distinguir maiúsculas/minúsculas) e devolve ``{"keyword", "count",
    "density"}`` — ``density`` é ocorrências por 1000 palavras. Levanta
    ``ValidationError`` para texto vazio ou lista de palavras-chave
    vazia/inválida.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValidationError("text precisa ser uma string não vazia")
    if not isinstance(keywords, (list, tuple)) or not keywords:
        raise ValidationError("keywords precisa ser uma lista não vazia")
    for keyword in keywords:
        if not isinstance(keyword, str) or not keyword.strip():
            raise ValidationError("cada keyword precisa ser uma string não vazia")
    words = _WORD_RE.findall(text.lower())
    total = len(words)
    results: list[dict[str, Any]] = []
    for keyword in keywords:
        clean = keyword.strip().lower()
        pattern = re.compile(r"\b" + re.escape(clean) + r"\b", re.IGNORECASE)
        count = len(pattern.findall(text))
        results.append(
            {
                "keyword": keyword.strip(),
                "count": count,
                "density": round(count / total * 1000, 3) if total else 0.0,
            }
        )
    return results


def _sentences(text: str) -> list[str]:
    """Frases de um texto, normalizadas para comparação."""
    return [
        re.sub(r"\s+", " ", sentence).strip().lower()
        for sentence in _SENTENCE_RE.findall(text)
        if sentence.strip()
    ]


def _word_shingles(text: str, size: int = 5) -> set[str]:
    """Conjunto de shingles de ``size`` palavras de um texto."""
    words = _tokens(text)
    if len(words) < size:
        return {" ".join(words)} if words else set()
    return {" ".join(words[i : i + size]) for i in range(len(words) - size + 1)}


def doc_text_duplicate_passage_detect(text_a: str, text_b: str) -> dict[str, Any]:
    """Detecta trechos repetidos entre dois documentos.

    Compara as frases dos dois textos (normalizadas) e devolve
    ``{"duplicates", "count", "sentences_a", "sentences_b"}`` — cada
    duplicado traz ``passage`` (a frase original do primeiro texto).
    Levanta ``ValidationError`` para texto vazio ou de outro tipo.
    """
    if not isinstance(text_a, str) or not text_a.strip():
        raise ValidationError("text_a precisa ser uma string não vazia")
    if not isinstance(text_b, str) or not text_b.strip():
        raise ValidationError("text_b precisa ser uma string não vazia")
    sentences_a = _sentences(text_a)
    sentences_b = set(_sentences(text_b))
    raw_a = [s for s in _SENTENCE_RE.findall(text_a) if s.strip()]
    duplicates: list[dict[str, str]] = []
    seen: set[str] = set()
    for normalized, original in zip(sentences_a, raw_a):
        if normalized in sentences_b and normalized not in seen:
            seen.add(normalized)
            duplicates.append({"passage": re.sub(r"\s+", " ", original).strip()})
    return {
        "duplicates": duplicates,
        "count": len(duplicates),
        "sentences_a": len(sentences_a),
        "sentences_b": len(sentences_b),
    }


def doc_text_plagiarism_hint_local(text_a: str, text_b: str) -> dict[str, Any]:
    """Indica similaridade de texto entre dois documentos locais.

    Combina a razão de ``difflib.SequenceMatcher`` sobre o texto
    normalizado com o índice de Jaccard dos shingles de 5 palavras.
    Devolve ``{"similarity", "jaccard", "common_shingles",
    "shingles_a", "shingles_b"}`` (valores entre 0 e 1). Levanta
    ``ValidationError`` para texto vazio ou de outro tipo.
    """
    if not isinstance(text_a, str) or not text_a.strip():
        raise ValidationError("text_a precisa ser uma string não vazia")
    if not isinstance(text_b, str) or not text_b.strip():
        raise ValidationError("text_b precisa ser uma string não vazia")
    norm_a = re.sub(r"\s+", " ", text_a.lower()).strip()
    norm_b = re.sub(r"\s+", " ", text_b.lower()).strip()
    similarity = difflib.SequenceMatcher(None, norm_a, norm_b).ratio()
    shingles_a = _word_shingles(text_a)
    shingles_b = _word_shingles(text_b)
    common = shingles_a & shingles_b
    union = shingles_a | shingles_b
    jaccard = len(common) / len(union) if union else 0.0
    return {
        "similarity": round(similarity, 3),
        "jaccard": round(jaccard, 3),
        "common_shingles": len(common),
        "shingles_a": len(shingles_a),
        "shingles_b": len(shingles_b),
    }


# ---------------------------------------------------------------------------
# 10. Metadados — higienização, comparação, impressão digital, diff
# ---------------------------------------------------------------------------

_IDENTIFIER_FIELDS = {
    "author", "creator", "last_modified_by", "initial_creator",
    "company", "manager", "username", "owner", "editor",
}
_SOFTWARE_FIELDS = {
    "creator", "producer", "application", "generator", "software",
    "xmp_creator_tool", "xmp_producer",
}
_PATH_RE = re.compile(r"(?:[A-Za-z]:\\|\\\\|/home/|/Users/|C:\\Users\\)")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_COORD_RE = re.compile(r"-?\d{1,3}\.\d{4,}\s*,\s*-?\d{1,3}\.\d{4,}")


def doc_metadata_sanitization_check(metadata: dict[str, Any]) -> dict[str, Any]:
    """Verifica campos identificadores que restaram nos metadados.

    Procura, num dicionário de metadados, vestígios de identificação:
    autores/criadores, e-mails, caminhos locais (``C:\\Users\\...``,
    ``/home/...``), endereços IP, coordenadas e software de criação.
    Devolve ``{"clean", "leaks", "fields_checked"}`` — cada vazamento traz
    ``field``, ``kind`` e ``value``. Levanta ``ValidationError`` se
    ``metadata`` não for um dicionário.
    """
    if not isinstance(metadata, dict):
        raise ValidationError("metadata precisa ser um dicionário")
    leaks: list[dict[str, str]] = []
    for field, value in metadata.items():
        if value is None:
            continue
        text = str(value)
        lowered_field = str(field).lower()
        if lowered_field in _IDENTIFIER_FIELDS and text.strip():
            leaks.append({"field": str(field), "kind": "author", "value": text})
            continue
        if _EMAIL_RE.search(text):
            leaks.append({"field": str(field), "kind": "email", "value": text})
            continue
        if _PATH_RE.search(text):
            leaks.append({"field": str(field), "kind": "path", "value": text})
            continue
        if _IP_RE.search(text):
            leaks.append({"field": str(field), "kind": "ip", "value": text})
            continue
        if _COORD_RE.search(text):
            leaks.append({"field": str(field), "kind": "coordinates", "value": text})
            continue
        if lowered_field in _SOFTWARE_FIELDS and text.strip():
            leaks.append({"field": str(field), "kind": "software", "value": text})
    return {
        "clean": not leaks,
        "leaks": leaks,
        "fields_checked": len(metadata),
    }


def doc_metadata_cross_file_compare(metadatas: list[dict[str, Any]]) -> dict[str, Any]:
    """Compara metadados entre vários arquivos do mesmo autor.

    Para cada campo, recolhe os valores distintos entre os arquivos e
    assinala os que se repetem em 2+ arquivos (mesmo autor, mesmo
    software, mesmo caminho...). Devolve ``{"files", "common", "authors",
    "shared_fields"}``. Levanta ``ValidationError`` se a lista for vazia
    ou contiver algo que não seja dicionário.
    """
    if not isinstance(metadatas, list) or not metadatas:
        raise ValidationError("metadatas precisa ser uma lista não vazia de dicionários")
    for meta in metadatas:
        if not isinstance(meta, dict):
            raise ValidationError("cada metadado precisa ser um dicionário")
    values_by_field: dict[str, dict[str, int]] = {}
    for meta in metadatas:
        for field, value in meta.items():
            if value is None or (isinstance(value, str) and not value.strip()):
                continue
            key = str(value)
            values_by_field.setdefault(str(field), {}).setdefault(key, 0)
            values_by_field[str(field)][key] += 1
    common: dict[str, list[str]] = {}
    for field, counts in values_by_field.items():
        shared = sorted(value for value, count in counts.items() if count >= 2)
        if shared:
            common[field] = shared
    authors: list[str] = []
    for meta in metadatas:
        for field in ("creator", "author", "initial_creator", "last_modified_by"):
            value = meta.get(field)
            if isinstance(value, str) and value.strip() and value.strip() not in authors:
                authors.append(value.strip())
    return {
        "files": len(metadatas),
        "common": common,
        "authors": authors,
        "shared_fields": sorted(common),
    }


def doc_document_fingerprint_text(text: str) -> dict[str, Any]:
    """Hash do texto normalizado do documento para comparação.

    Normaliza o texto (minúsculas, sem pontuação, espaços colapsados) e
    devolve ``{"sha256", "normalized_length", "words"}`` — dois documentos
    com o mesmo hash têm o mesmo conteúdo textual normalizado. Levanta
    ``ValidationError`` para texto vazio ou de outro tipo.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValidationError("text precisa ser uma string não vazia")
    normalized = re.sub(r"[^\w\s]", " ", text.lower())
    normalized = re.sub(r"\s+", " ", normalized).strip()
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    return {
        "sha256": digest,
        "normalized_length": len(normalized),
        "words": len(normalized.split()) if normalized else 0,
    }


def doc_version_diff_text(old: str, new: str) -> dict[str, Any]:
    """Diff entre duas versões de texto de um documento.

    Usa ``difflib.unified_diff`` (sem cabeçalho de ficheiro) e devolve
    ``{"diff", "added", "removed", "changed_lines"}`` — ``diff`` é a lista
    de linhas do diff unificado. Levanta ``ValidationError`` se algum dos
    lados não for string.
    """
    if not isinstance(old, str):
        raise ValidationError("old precisa ser uma string")
    if not isinstance(new, str):
        raise ValidationError("new precisa ser uma string")
    diff = list(
        difflib.unified_diff(
            old.splitlines(), new.splitlines(), lineterm="", n=3
        )
    )
    added = sum(1 for line in diff if line.startswith("+") and not line.startswith("+++"))
    removed = sum(1 for line in diff if line.startswith("-") and not line.startswith("---"))
    return {
        "diff": diff,
        "added": added,
        "removed": removed,
        "changed_lines": added + removed,
    }


# ---------------------------------------------------------------------------
# 11. PDF — marca d'água e assinatura digital
# ---------------------------------------------------------------------------

_WATERMARK_WORDS = (
    "confidencial", "confidential", "rascunho", "draft", "minuta",
    "watermark", "cópia", "copia", "não copiar", "amostra", "sample",
    "provisório", "preliminar",
)


def doc_watermark_text_detect(data: bytes) -> dict[str, Any]:
    """Detecta texto de marca d'água em PDF.

    Heurísticas sobre os streams de conteúdo descomprimidos: palavras
    típicas de marca d'água (CONFIDENCIAL, RASCUNHO, DRAFT...), texto com
    opacidade reduzida (``ca``/``CA`` abaixo de 1) e texto com fonte
    grande (``36 Tf`` ou mais). Devolve ``{"watermark", "candidates"}``
    com ``text`` e ``reason`` por candidato. Levanta ``ValidationError``
    se não for um PDF.
    """
    raw = _require_bytes(data)
    _require_pdf(raw)
    candidates: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _add(text: str, reason: str) -> None:
        key = (text, reason)
        if text and key not in seen:
            seen.add(key)
            candidates.append({"text": text, "reason": reason})

    for content in _pdf_decompressed_streams(raw):
        text = _pdf_text_from_content(content)
        lowered = text.lower()
        for word in _WATERMARK_WORDS:
            if word in lowered:
                _add(text, f"watermark_word:{word}")
        if re.search(rb"\b0\.\d+\s+ca\b", content) and text:
            _add(text, "low_opacity")
        for match in re.finditer(rb"(\d+(?:\.\d+)?)\s+\S+\s+Tf\b", content):
            try:
                if float(match.group(1)) >= 36.0 and text:
                    _add(text, "large_font")
            except ValueError:
                continue
    return {"watermark": bool(candidates), "candidates": candidates}


def doc_digital_signature_info(data: bytes) -> dict[str, Any]:
    """Informações de assinatura digital presente no PDF.

    Procura dicionários de assinatura (``/Type /Sig`` ou ``/ByteRange``)
    e devolve ``{"signed", "signatures"}`` — cada assinatura traz ``name``,
    ``reason``, ``location``, ``date`` (normalizada para ISO 8601),
    ``filter``, ``subfilter`` e ``byte_range``. Levanta
    ``ValidationError`` se não for um PDF.
    """
    raw = _require_bytes(data)
    _require_pdf(raw)
    signatures: list[dict[str, Any]] = []
    for _, body in _pdf_objects(raw):
        if not re.search(rb"/Type\s*/Sig\b", body) and not re.search(rb"/ByteRange\s*\[", body):
            continue
        byte_range: list[int] | None = None
        range_match = re.search(rb"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]", body)
        if range_match:
            byte_range = [int(group) for group in range_match.groups()]
        # /Filter e /SubFilter são nomes (ex.: /Adobe.PPKLite), não strings.
        filter_match = re.search(rb"/Filter\s*/([A-Za-z0-9.]+)", body)
        subfilter_match = re.search(rb"/SubFilter\s*/([A-Za-z0-9.]+)", body)
        sig_filter = filter_match.group(1).decode("ascii") if filter_match else None
        subfilter = subfilter_match.group(1).decode("ascii") if subfilter_match else None
        name = _pdf_value(body, b"Name")
        reason = _pdf_value(body, b"Reason")
        location = _pdf_value(body, b"Location")
        date_raw = _pdf_value(body, b"M")
        signatures.append(
            {
                "name": name,
                "reason": reason,
                "location": location,
                "date": _pdf_date(date_raw) if date_raw else None,
                "filter": sig_filter,
                "subfilter": subfilter,
                "byte_range": byte_range,
            }
        )
    return {"signed": bool(signatures), "signatures": signatures}
