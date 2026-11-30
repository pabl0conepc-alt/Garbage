"""Format/version/parser support matrix and conservative magic detection.

The matrix is the G-0400 deliverable: it states, for every format handled in
this package, which versions are understood, which parser reads it and which
limitations apply.  Detection never opens files or resolves remote content.
"""

from __future__ import annotations

import copy
import io
import re
import struct
import zipfile
from typing import Any

from ..errors import ValidationError
from ._common import as_bytes, clean, note, result

SUPPORT_MATRIX: tuple[dict[str, Any], ...] = (
    {
        "format": "odf", "label": "OpenDocument packages", "ideas": ("G-0376",),
        "versions": ("ODF 1.0", "ODF 1.1", "ODF 1.2", "ODF 1.3"),
        "parser": "stdlib zipfile + xml.etree", "entrypoint": "analyse_odf_scripts",
        "input": "bytes", "external": False,
        "supports": ("declared script modules", "event listeners", "manifest script entries", "content hashes"),
        "limits": ("declarations only", "no execution", "no extraction to disk", "no VBA/Basic source interpretation"),
    },
    {
        "format": "epub", "label": "EPUB publications", "ideas": ("G-0377", "G-0378", "G-0379", "G-0380"),
        "versions": ("EPUB 2 (NCX)", "EPUB 3 (nav)"),
        "parser": "stdlib zipfile + xml.etree", "entrypoint": "analyse_epub",
        "input": "bytes", "external": False,
        "supports": ("navigation references", "spine/manifest comparison", "remote resources", "OPF identifier checksums"),
        "limits": ("ZIP member names only", "no network resolution", "no DRM or encrypted content", "no rendering"),
    },
    {
        "format": "mbox", "label": "MBOX mail archives", "ideas": ("G-0381",),
        "versions": ("mboxo", "mboxrd", "mboxcl"),
        "parser": "stdlib email + regex offsets", "entrypoint": "analyse_mbox",
        "input": "bytes", "external": False,
        "supports": ("byte offsets", "per-message hash", "technical headers", "quote-variant hint"),
        "limits": ("original bytes are not unescaped or rewritten", "no attachment extraction", "no person correlation"),
    },
    {
        "format": "maildir", "label": "Maildir directories", "ideas": ("G-0382",),
        "versions": ("info v1", "info v2"),
        "parser": "stdlib pathlib + email", "entrypoint": "analyse_maildir",
        "input": "path", "external": False,
        "supports": ("cur/new/tmp structure", "flags", "file hashes", "structural anomalies"),
        "limits": ("read-only", "no flag or filename change", "symlinks are skipped", "no person lookup"),
    },
    {
        "format": "emlx", "label": "Apple EMLX messages", "ideas": ("G-0383",),
        "versions": ("Apple Mail EMLX", "generic RFC 822 fallback"),
        "parser": "stdlib email", "entrypoint": "analyse_emlx",
        "input": "bytes", "external": False,
        "supports": ("header/body split", "Apple raw chunks", "attachment hashes"),
        "limits": ("no attachment extraction", "no execution", "chunk concatenation is in memory only"),
    },
    {
        "format": "mime", "label": "MIME messages and parts", "ideas": ("G-0384", "G-0385", "G-0386"),
        "versions": ("RFC 5322", "MIME 1.0"),
        "parser": "stdlib email", "entrypoint": "mime_attachment_encodings / mime_header_anomalies / compare_messages",
        "input": "bytes or iterable of bytes", "external": False,
        "supports": ("transfer encodings", "declared sizes", "header anomalies", "Message-ID and body duplicates"),
        "limits": ("no decoding to disk", "normalised body hash is a hint", "no person profiling"),
    },
    {
        "format": "pst", "label": "Outlook PST", "ideas": ("G-0387",),
        "versions": ("ANSI", "Unicode"),
        "parser": "external, documented, read-only and pinned", "entrypoint": "pst_report",
        "input": "bytes", "external": True,
        "supports": ("signature detection", "hash", "parser contract", "caller-supplied metadata checks"),
        "limits": ("no proprietary decoding in this module", "no password recovery", "no account access"),
    },
    {
        "format": "ost", "label": "Outlook OST cache", "ideas": ("G-0388",),
        "versions": ("ANSI", "Unicode"),
        "parser": "external, documented, read-only and pinned", "entrypoint": "ost_report",
        "input": "bytes", "external": True,
        "supports": ("signature detection", "hash", "licence and read-only checks"),
        "limits": ("no write-back or synchronisation", "no proprietary decoding", "licence must permit reading"),
    },
    {
        "format": "nsf", "label": "Lotus/Domino NSF", "ideas": ("G-0389",),
        "versions": ("on-disk NSF", "encrypted variants detected only"),
        "parser": "external specialised parser (not bundled)", "entrypoint": "nsf_report",
        "input": "bytes", "external": True,
        "supports": ("signature detection", "hash", "parser requirement record"),
        "limits": ("no internal parsing", "no credential use", "no server access"),
    },
    {
        "format": "ical", "label": "iCalendar", "ideas": ("G-0390",),
        "versions": ("RFC 5545", "RFC 7986 supplied properties"),
        "parser": "stdlib datetime + line parser", "entrypoint": "analyse_ical",
        "input": "bytes", "external": False,
        "supports": ("component counts", "date/time forms", "durations", "RRULE basics", "VTIMEZONE declarations"),
        "limits": ("no system tz database lookup", "personal field values are not emitted"),
    },
    {
        "format": "vcard", "label": "vCard", "ideas": ("G-0391",),
        "versions": ("2.1", "3.0", "4.0"),
        "parser": "stdlib line parser", "entrypoint": "analyse_vcard",
        "input": "bytes", "external": False,
        "supports": ("card structure", "field counts", "cardinality and syntax checks"),
        "limits": ("no contact search or enrichment", "personal values are never emitted", "no cross-card correlation"),
    },
    {
        "format": "csv", "label": "Delimited text", "ideas": ("G-0392",),
        "versions": ("RFC 4180-style dialects", "common tab/semicolon dialects"),
        "parser": "stdlib csv.Sniffer + csv.reader", "entrypoint": "analyse_csv",
        "input": "bytes", "external": False,
        "supports": ("dialect detection", "ragged rows", "original quoting preview"),
        "limits": ("source is never rewritten", "ambiguous dialects may fall back to comma"),
    },
    {
        "format": "spreadsheet-xml", "label": "XML-based spreadsheets", "ideas": ("G-0393", "G-0394"),
        "versions": ("OOXML .xlsx", "OpenDocument .ods"),
        "parser": "stdlib zipfile + xml.etree", "entrypoint": "spreadsheet_external_formulas / spreadsheet_external_connections",
        "input": "bytes", "external": False,
        "supports": ("external formulas", "external link relationships", "declared data connections"),
        "limits": ("no recalculation", "no connection attempt", "credentials are redacted", "binary XLS detected only"),
    },
    {
        "format": "parquet", "label": "Apache Parquet", "ideas": ("G-0395",),
        "versions": ("footer v1/v2 metadata", "Thrift compact"),
        "parser": "stdlib struct + local Thrift-compact reader", "entrypoint": "analyse_parquet",
        "input": "bytes", "external": False,
        "supports": ("schema", "row groups", "column statistics", "encodings", "codecs"),
        "limits": ("footer only", "no page/dictionary decoding", "encrypted footers are reported, not decoded"),
    },
    {
        "format": "arrow-ipc", "label": "Arrow IPC file", "ideas": ("G-0396",),
        "versions": ("Arrow IPC file format", "FlatBuffers metadata"),
        "parser": "stdlib struct + local FlatBuffers reader", "entrypoint": "analyse_arrow_ipc",
        "input": "bytes", "external": False,
        "supports": ("field names and types", "nested children", "batch counts", "row counts when metadata is readable"),
        "limits": ("metadata only", "no bodies, dictionaries or compression", "unknown union tags are reported"),
    },
    {
        "format": "gpkg", "label": "GeoPackage", "ideas": ("G-0397",),
        "versions": ("GeoPackage 1.0-1.3", "SQLite 3"),
        "parser": "stdlib sqlite3 (read-only URI)", "entrypoint": "analyse_geopackage",
        "input": "path", "external": False,
        "supports": ("core tables", "SRS entries", "geometry tables", "tile matrices", "quick integrity check"),
        "limits": ("no writes", "quick_check is bounded", "no CRS transformation", "no spatial rendering"),
    },
    {
        "format": "shapefile", "label": "ESRI shapefile set", "ideas": ("G-0398",),
        "versions": ("SHP/SHX/DBF", "PRJ WKT"),
        "parser": "stdlib struct + regex", "entrypoint": "analyse_shapefiles",
        "input": "path", "external": False,
        "supports": ("header validation", "record offsets/lengths", "DBF fields", "PRJ CRS codes"),
        "limits": ("sampled records", "no projection or geometry rendering", "no writes"),
    },
    {
        "format": "cad", "label": "CAD exchange files", "ideas": ("G-0399",),
        "versions": ("DWG AC1012-AC1032", "DXF", "STEP AP203/AP214", "IGES"),
        "parser": "stdlib text/struct headers", "entrypoint": "analyse_cad",
        "input": "bytes", "external": False,
        "supports": ("DWG version", "DXF layers and entity counts", "STEP schema", "IGES signature"),
        "limits": ("no DWG/IGES geometry decoding", "no rendering", "no external converter"),
    },
    {
        "format": "support-matrix", "label": "Capability matrix", "ideas": ("G-0400",),
        "versions": ("catalogue wave 3 / area 08",),
        "parser": "stdlib static registry", "entrypoint": "support_matrix / detect_format",
        "input": "bytes", "external": False,
        "supports": ("format-version-parser mapping", "known limitations", "conservative magic detection"),
        "limits": ("detection is a hint, not proof", "external parsers are described but never bundled"),
    },
)


def support_matrix(*, ideas: tuple[str, ...] | list[str] | None = None, formats: tuple[str, ...] | list[str] | None = None) -> list[dict[str, Any]]:
    """Return a deep copy of the matrix, optionally filtered by idea/format."""
    wanted_ideas = set(ideas or ())
    wanted_formats = set(formats or ())
    rows = []
    for row in SUPPORT_MATRIX:
        if wanted_ideas and not wanted_ideas.intersection(row["ideas"]):
            continue
        if wanted_formats and row["format"] not in wanted_formats:
            continue
        item = copy.deepcopy(row)
        item["ideas"] = list(item["ideas"])
        item["versions"] = list(item["versions"])
        item["supports"] = list(item["supports"])
        item["limits"] = list(item["limits"])
        rows.append(item)
    return rows


def _zip_hint(raw: bytes) -> tuple[str, str]:
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            names = set(archive.namelist())
            mimetype = archive.read("mimetype")[:200].decode("latin-1", "replace") if "mimetype" in names else ""
    except (zipfile.BadZipFile, OSError, RuntimeError, KeyError, ValueError):
        return "zip", "unreadable ZIP directory"
    if "application/epub+zip" in mimetype:
        return "epub", "mimetype=application/epub+zip"
    if "application/vnd.oasis.opendocument" in mimetype:
        return "odf", "mimetype declares OpenDocument"
    if any(name.startswith("xl/") for name in names):
        return "spreadsheet-xml", "xl/ members present"
    if "META-INF/container.xml" in names:
        return "epub", "META-INF/container.xml present"
    return "zip", "generic ZIP container"


def detect_format(data: bytes, *, name: str = "") -> dict[str, Any]:
    """Guardedly identify a supported format from magic bytes and a name hint."""
    payload = result("detection", "G-0400")
    raw = as_bytes(data, label="data")
    payload["source_bytes"] = len(raw)
    payload["name_hint"] = clean(name, 200)
    detected, evidence = "unknown", "no recognised signature"
    if raw.startswith(b"PK\x03\x04"):
        detected, evidence = _zip_hint(raw)
    elif raw[:4] == b"PAR1" and raw[-4:] == b"PAR1":
        detected, evidence = "parquet", "PAR1 magic at both ends"
    elif raw[:6] == b"ARROW1":
        detected, evidence = "arrow-ipc", "ARROW1 magic"
    elif raw[:16] == b"SQLite format 3\x00":
        detected, evidence = "gpkg", "SQLite header (GeoPackage needs application_id check)"
    elif len(raw) >= 100 and struct.unpack_from(">i", raw, 0)[0] == 9994:
        detected, evidence = "shapefile", "SHP file code 9994"
    elif raw[:4] == b"\x21\x42\x44\x4e":
        detected, evidence = "pst" if name.casefold().endswith(".pst") else "ost", "PST/OST !BDN magic"
    elif raw[:4] == b"\x1a\x00\x00\x00":
        detected, evidence = "nsf", "NSF-like header"
    elif raw[:6].decode("ascii", "replace") in _dwg_versions():
        detected, evidence = "cad", "DWG AC version marker"
    else:
        head = raw[:16384].decode("latin-1", "replace")
        upper = head.upper()
        if "BEGIN:VCALENDAR" in upper:
            detected, evidence = "ical", "BEGIN:VCALENDAR"
        elif "BEGIN:VCARD" in upper:
            detected, evidence = "vcard", "BEGIN:VCARD"
        elif "ISO-10303-21;" in head:
            detected, evidence = "cad", "STEP exchange structure"
        elif "S*" in head[:200] and "GLOBAL" in head[:400]:
            detected, evidence = "cad", "IGES start line"
        elif re.search(r"(?m)^\s*0\s*\r?\n\s*SECTION\s*\r?\n", head):
            detected, evidence = "cad", "DXF section pairs"
        elif re.search(r"(?m)^From\s", head):
            detected, evidence = "mbox", "mbox From separator"
        elif "X-APPLE-MAIL-RAW" in upper or name.casefold().endswith(".emlx"):
            detected, evidence = "emlx", "Apple raw header or .emlx name"
        elif re.search(r"(?m)^(From|Message-ID|MIME-Version):", head, re.IGNORECASE):
            detected, evidence = "mime", "RFC 5322 headers"
        elif len(head.splitlines()) > 1 and re.match(r"^[^,;\t]{1,200}[,;\t]", head.splitlines()[0]):
            detected, evidence = "csv", "delimited first line"
    row = next((item for item in SUPPORT_MATRIX if item["format"] == detected), None)
    payload["format"] = detected
    payload["evidence"] = evidence
    payload["ideas"] = list(row["ideas"]) if row else []
    payload["external"] = bool(row and row["external"])
    note(payload, "Detection is a conservative hint; confirm with the matching inspector")
    return payload


def _dwg_versions() -> set[str]:
    from .geo_cad import _DWG_VERSIONS
    return set(_DWG_VERSIONS)
