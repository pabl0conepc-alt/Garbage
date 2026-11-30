"""Small shared helpers for the container-format inspectors.

The helpers deliberately do very little: they validate the caller's input,
decode text with a bounded size, open ZIP members in memory and reject XML
doctypes.  No helper touches the network, writes a file or evaluates input.
"""

from __future__ import annotations

import hashlib
import io
import os
import posixpath
import re
import zipfile
from pathlib import Path
from typing import Any
from urllib.parse import unquote
from xml.etree import ElementTree as ET

from ..errors import ValidationError

MAX_INPUT_BYTES = 64 * 1024 * 1024
MAX_XML_BYTES = 8 * 1024 * 1024
MAX_MEMBER_BYTES = 16 * 1024 * 1024
MAX_ITEMS = 5000
MAX_TEXT = 512

_DOCTYPE = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_REMOTE = re.compile(r"(?:https?:)?//[^\s\"'<>)]+", re.IGNORECASE)
_URL_ATTRS = ("href", "src", "action", "poster", "data", "cite", "longdesc", "background")
_URL_CSS = re.compile(r"url\(\s*(?:\"([^\"]{1,800})\"|'([^']{1,800})'|([^)]{1,800}))\s*\)", re.IGNORECASE)
_IMPORT = re.compile(r"@import\s+(?:url\(\s*)?[\"']?([^\"');\s]{1,800})", re.IGNORECASE)


def as_bytes(value: Any, *, label: str = "data", maximum: int = MAX_INPUT_BYTES) -> bytes:
    """Return immutable bytes, rejecting non byte-like or oversized input."""
    if isinstance(value, bytes):
        data = value
    elif isinstance(value, (bytearray, memoryview)):
        data = bytes(value)
    else:
        raise ValidationError(f"{label} must be bytes-like")
    if len(data) > maximum:
        raise ValidationError(f"{label} exceeds {maximum} bytes")
    return data


def as_path(value: Any, *, label: str = "path") -> Path:
    """Return a Path for a path-like value, or raise ValidationError."""
    if isinstance(value, (str, os.PathLike)):
        return Path(value)
    raise ValidationError(f"{label} must be a path-like value")


def as_text(value: Any, *, label: str = "text", maximum: int = MAX_INPUT_BYTES) -> tuple[str, list[str]]:
    """Decode text as UTF-8 (BOM tolerant) with a recorded Latin-1 fallback."""
    data = as_bytes(value, label=label, maximum=maximum)
    notes: list[str] = []
    try:
        return data.decode("utf-8-sig"), notes
    except UnicodeDecodeError:
        notes.append(f"{label} is not valid UTF-8; decoded as Latin-1 without changing the source")
        return data.decode("latin-1"), notes


def clean(text: Any, limit: int = MAX_TEXT) -> str:
    """Collapse whitespace and strip control characters for safe reporting."""
    if isinstance(text, (bytes, bytearray, memoryview)):
        raw = bytes(text)
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("latin-1")
    value = _CONTROL.sub("", str(text))
    return " ".join(value.split())[:limit]


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def result(format_name: str, idea: str, **fields: Any) -> dict[str, Any]:
    """Build a result with the shared keys used by every inspector."""
    payload: dict[str, Any] = {
        "format": format_name,
        "idea": idea,
        "notes": [],
        "limits": [],
    }
    payload.update(fields)
    return payload


def note(payload: dict[str, Any], message: str) -> None:
    notes = payload.setdefault("notes", [])
    if message not in notes:
        notes.append(message)


def limit(payload: dict[str, Any], message: str) -> None:
    limits = payload.setdefault("limits", [])
    if message not in limits:
        limits.append(message)


def local_name(tag: Any) -> str:
    """Return the namespace-free element/attribute name."""
    text = str(tag)
    if text.startswith("{"):
        return text.split("}", 1)[1]
    return text.split(":", 1)[-1]


def namespace(tag: Any) -> str:
    text = str(tag)
    return text[1:].split("}", 1)[0] if text.startswith("{") else ""


def safe_xml(data: bytes, *, label: str = "XML") -> ET.Element:
    """Parse a bounded XML document, refusing doctypes and external entities."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    raw = as_bytes(data, label=label, maximum=MAX_XML_BYTES)
    if _DOCTYPE.search(raw):
        raise ValidationError(f"{label} declares a doctype or entity; refused before parsing")
    try:
        return ET.fromstring(raw)
    except ET.ParseError as error:
        raise ValidationError(f"invalid {label}: {error}") from error


def open_zip(data: bytes) -> zipfile.ZipFile:
    """Open a bounded ZIP container fully in memory."""
    raw = as_bytes(data, label="container")
    try:
        archive = zipfile.ZipFile(io.BytesIO(raw))
    except (zipfile.BadZipFile, OSError, ValueError) as error:
        raise ValidationError(f"not a readable ZIP container: {error}") from error
    return archive


def zip_names(archive: zipfile.ZipFile) -> list[str]:
    return sorted(info.filename for info in archive.infolist() if not info.is_dir())


def read_member(archive: zipfile.ZipFile, name: str) -> bytes | None:
    """Read one bounded member; return None when absent or too large."""
    try:
        info = archive.getinfo(name)
    except KeyError:
        return None
    if info.is_dir() or info.file_size > MAX_MEMBER_BYTES:
        return None
    try:
        return archive.read(info)
    except (zipfile.BadZipFile, RuntimeError, OSError, EOFError, NotImplementedError):
        return None


def member_text(archive: zipfile.ZipFile, name: str) -> str | None:
    raw = read_member(archive, name)
    if raw is None:
        return None
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def resolve_href(base: str, href: str) -> str:
    """Resolve an internal reference relative to a ZIP member (no network)."""
    value = unquote(str(href).split("#", 1)[0].split("?", 1)[0].strip())
    if not value:
        return ""
    directory = posixpath.dirname(base)
    return posixpath.normpath(posixpath.join(directory, value)).lstrip("/")


def is_remote(value: str) -> bool:
    """True for absolute/protocol-remote references; never dereferenced."""
    text = str(value).strip()
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", text):
        return True
    return bool(_REMOTE.match(text))


def remote_urls(text: str) -> list[str]:
    found = [match.group(0).rstrip(";,.)") for match in _REMOTE.finditer(text)]
    return list(dict.fromkeys(found))[:MAX_ITEMS]


def iter_attrs(element: ET.Element, *names: str) -> list[str]:
    wanted = {name.casefold() for name in names}
    values = []
    for key, value in element.attrib.items():
        if local_name(key).casefold() in wanted:
            values.append(str(value))
    return values
