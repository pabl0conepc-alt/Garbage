"""Read-only inspection of mail archives, MIME structure and mail containers.

MBOX, Maildir and EMLX are split or described without changing the source
bytes.  PST, OST and NSF are *not* parsed here: their signatures are recognised
and a documented external-parser contract is returned instead.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from email import policy
from email.message import Message
from email.parser import BytesParser
from pathlib import Path
from typing import Any, Iterable

from ..errors import ValidationError
from ._common import MAX_ITEMS, as_bytes, as_path, clean, digest, limit, note, result

MAX_MESSAGES = 2000
MAX_MESSAGE_BYTES = 8 * 1024 * 1024
_MBOX_FROM = re.compile(rb"(?m)^From[ \t].{0,2000}(?:\r?\n|$)")
_MBOX_ESCAPED = re.compile(rb"(?m)^>+From ")
_HEADER_CONT = re.compile(rb"^[ \t]")
_MULTIPLE_HEADERS = frozenset({
    "received", "dkim-signature", "authentication-results", "arc-authentication-results",
    "arc-message-signature", "arc-seal", "x-forwarded-for", "received-spf",
    "content-language", "keywords", "resent-date", "resent-from", "resent-to",
})
_FLAGS_V2 = frozenset("FDRSTP")
_CONTROL_BYTES = re.compile(rb"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _parse(raw: bytes) -> Message:
    try:
        return BytesParser(policy=policy.default).parsebytes(raw)
    except (ValueError, UnicodeError, AssertionError) as error:
        raise ValidationError(f"cannot parse message structure: {error}") from error


def _technical(message: Message) -> dict[str, Any]:
    """Only technical headers and counts; names and addresses are not emitted."""
    attachments = 0
    parts = 0
    for part in message.walk():
        if part.is_multipart():
            continue
        parts += 1
        if part.get_filename() or (part.get_content_disposition() or "").lower() == "attachment":
            attachments += 1
    return {
        "message_id": clean(message.get("Message-ID", ""), 400),
        "date": clean(message.get("Date", ""), 100),
        "mime_version": clean(message.get("MIME-Version", ""), 50),
        "content_type": message.get_content_type()[:100],
        "header_count": len(message.items()),
        "leaf_parts": parts,
        "attachment_parts": attachments,
    }


# ---------------------------------------------------------------------------
# G-0381: MBOX


def analyse_mbox(data: bytes) -> dict[str, Any]:
    """Split an MBOX at ``From `` separators, preserving byte offsets."""
    payload = result("mbox", "G-0381")
    raw = as_bytes(data, label="mbox")
    payload["source_bytes"] = len(raw)
    payload["sha256"] = digest(raw)
    separators = [match.start() for match in _MBOX_FROM.finditer(raw)]
    if not separators:
        note(payload, "No mbox 'From ' separator was found")
        return payload
    variant = "mboxrd" if _MBOX_ESCAPED.search(raw) else "mboxo/mboxcl"
    payload["variant"] = variant
    messages: list[dict[str, Any]] = []
    for index, start in enumerate(separators[:MAX_MESSAGES]):
        end = separators[index + 1] if index + 1 < len(separators) else len(raw)
        block = raw[start:end]
        first_line = block.split(b"\n", 1)[0].rstrip(b"\r")
        body = block[len(first_line):].lstrip(b"\r\n")
        try:
            headers = _technical(_parse(body))
        except ValidationError as error:
            headers = {"error": str(error)}
        messages.append({
            "index": index,
            "offset": start,
            "length": end - start,
            "from_line": re.sub(rb"[\w.+-]+@[\w.-]+", b"<address>", first_line[:2000]).decode("latin-1", "replace")[:300],
            "sha256": digest(block),
            **headers,
        })
    payload["messages"] = messages
    payload["counts"] = {"separators": len(separators), "listed": len(messages)}
    if len(separators) > MAX_MESSAGES:
        limit(payload, f"Only the first {MAX_MESSAGES} messages are listed")
    limit(payload, "MBOX separators are located on original bytes; the source is never rewritten or unescaped")
    note(payload, f"Escaped '>From ' lines suggest the {variant} variant; quoting is reported, not reversed")
    return payload


# ---------------------------------------------------------------------------
# G-0382: Maildir


def analyse_maildir(path: str | Path) -> dict[str, Any]:
    """Validate a Maildir tree and report message flags without touching it."""
    payload = result("maildir", "G-0382")
    directory = as_path(path, label="maildir path")
    if not directory.is_dir():
        raise ValidationError("maildir path must be an existing directory")
    payload["path"] = str(directory)
    structure = {name: (directory / name).is_dir() for name in ("cur", "new", "tmp")}
    payload["structure"] = structure
    if not all(structure.values()):
        note(payload, "Maildir is missing one or more of cur/, new/ and tmp/")
    extras = sorted(entry.name for entry in directory.iterdir() if entry.is_dir() and entry.name not in ("cur", "new", "tmp"))
    payload["extra_directories"] = extras[:50]
    messages: list[dict[str, Any]] = []
    issues: list[str] = []
    counts = {"cur": 0, "new": 0, "tmp": 0}
    for folder in ("cur", "new", "tmp"):
        base = directory / folder
        if not base.is_dir():
            continue
        for entry in sorted(base.iterdir()):
            if entry.is_symlink():
                note(payload, f"skipped symbolic link in {folder}/")
                continue
            if not entry.is_file():
                continue
            counts[folder] += 1
            if folder == "tmp":
                continue
            name = entry.name
            identifier, separator, info = name.partition(":")
            if not separator:
                issues.append(f"{folder}/{name}: no ':info' part")
            flags = ""
            version = ""
            if separator and info.startswith(("1,", "2,")):
                version, flags = info[0], info[2:]
            elif separator and info:
                issues.append(f"{folder}/{name}: unrecognised info field")
            unknown = sorted(set(flags) - _FLAGS_V2)
            if unknown:
                issues.append(f"{folder}/{name}: unknown flag(s) {''.join(unknown)}")
            if folder == "new" and separator:
                issues.append(f"{folder}/{name}: new/ message carries an info field")
            try:
                size = entry.stat().st_size
            except OSError:
                size = 0
            digest_value = ""
            if 0 < size <= MAX_MESSAGE_BYTES:
                try:
                    digest_value = hashlib.sha256(entry.read_bytes()).hexdigest()
                except OSError:
                    note(payload, f"could not read {folder}/{name}")
            messages.append({
                "folder": folder,
                "identifier": clean(identifier, 200),
                "info_version": version,
                "flags": sorted(set(flags)),
                "size_bytes": size,
                "sha256": digest_value,
            })
            if len(messages) >= MAX_ITEMS:
                limit(payload, f"Maildir listings are capped at {MAX_ITEMS} messages")
                break
    payload["counts"] = counts
    payload["messages"] = messages
    payload["issues"] = issues[:MAX_ITEMS]
    limit(payload, "Files are opened for reading only; no Maildir flag, name or file is modified")
    return payload


# ---------------------------------------------------------------------------
# G-0383: EMLX


def analyse_emlx(data: bytes, *, name: str = "") -> dict[str, Any]:
    """Describe an Apple EMLX message by header, body and attachment structure."""
    payload = result("emlx", "G-0383")
    raw = as_bytes(data, label="emlx")
    payload["source_bytes"] = len(raw)
    payload["sha256"] = digest(raw)
    head = raw[:16384].lower()
    apple = b"x-apple-mail-raw" in head
    if not apple and not name.casefold().endswith(".emlx"):
        note(payload, "No Apple EMLX marker was found; treated as a generic RFC 822 message")
    payload["apple_raw_headers"] = apple
    split = raw.find(b"\r\n\r\n")
    length = 4
    if split < 0:
        split = raw.find(b"\n\n")
        length = 2
    if split >= 0:
        header_bytes, body = raw[:split], raw[split + length:]
    else:
        cursor = 0
        for line in raw.splitlines(keepends=True):
            if line[:1] in (b" ", b"\t"):
                cursor += len(line)
                continue
            if b":" not in line.split(b"\n", 1)[0]:
                break
            cursor += len(line)
        header_bytes, body = raw[:cursor], raw[cursor:]
        note(payload, "No blank header/body separator: EMLX chunks were delimited by header syntax")
    try:
        message = _parse(raw if split >= 0 else header_bytes + b"\n\n" + body)
    except ValidationError as error:
        note(payload, str(error))
        message = _parse(b"")
    names = [clean(key, 200).casefold() for key in message.keys()]
    raw_chunks = [str(value) for key, value in message.items() if key.casefold().startswith("x-apple-mail-raw")]
    if raw_chunks:
        try:
            rebuilt = _parse(("\n".join(raw_chunks) + "\n\n").encode("utf-8", "replace"))
        except ValidationError:
            rebuilt = message
        note(payload, f"{len(raw_chunks)} X-Apple-Mail-Raw chunk(s) were concatenated in memory for structural reading only")
        if not any(part.get_filename() for part in rebuilt.walk()):
            rebuilt = message
    else:
        rebuilt = message
    attachments: list[dict[str, Any]] = []
    for part in rebuilt.walk():
        if part.is_multipart():
            continue
        disposition = (part.get_content_disposition() or "").casefold()
        if not part.get_filename() and disposition != "attachment":
            continue
        try:
            payload_bytes = part.get_payload(decode=True) or b""
        except (ValueError, LookupError):
            payload_bytes = b""
        attachments.append({
            "content_type": part.get_content_type()[:100],
            "size_bytes": len(payload_bytes),
            "sha256": hashlib.sha256(payload_bytes).hexdigest(),
            "name_present": bool(part.get_filename()),
        })
    payload["headers"] = {
        "names": sorted(set(names))[:MAX_ITEMS],
        "count": len(names),
        "message_id": clean(rebuilt.get("Message-ID", ""), 400),
        "date": clean(rebuilt.get("Date", ""), 100),
        "content_type": rebuilt.get_content_type()[:100],
    }
    payload["body"] = {
        "bytes": len(body),
        "sha256": hashlib.sha256(body).hexdigest(),
    }
    payload["attachments"] = attachments[:MAX_ITEMS]
    payload["attachment_count"] = len(attachments)
    limit(payload, "Attachments are hashed in memory; none is extracted, opened or executed")
    return payload


# ---------------------------------------------------------------------------
# G-0384: attachment transfer encodings and declared sizes


def mime_attachment_encodings(data: bytes) -> dict[str, Any]:
    """Check MIME transfer encodings against declared and decoded sizes."""
    payload = result("mime", "G-0384")
    raw = as_bytes(data, label="message")
    message = _parse(raw)
    items: list[dict[str, Any]] = []
    issues: list[str] = []
    for index, part in enumerate(message.walk()):
        if part.is_multipart():
            continue
        encoding = clean(part.get("Content-Transfer-Encoding", "7bit"), 80).casefold() or "7bit"
        declared_raw = clean(part.get("Content-Length", ""), 40)
        declared = int(declared_raw) if declared_raw.isdigit() else None
        encoded = part.get_payload(decode=False)
        encoded_bytes = encoded.encode("utf-8", "replace") if isinstance(encoded, str) else b""
        try:
            decoded = part.get_payload(decode=True) or b""
        except (ValueError, LookupError, AssertionError):
            decoded = b""
            issues.append(f"part {index}: cannot decode {encoding} payload")
        problems: list[str] = []
        if declared is not None and declared != len(decoded):
            problems.append(f"declared {declared} bytes, decoded {len(decoded)}")
        if encoding == "base64":
            compact = re.sub(rb"\s", b"", encoded_bytes)
            if re.search(rb"[^A-Za-z0-9+/=]", compact):
                problems.append("base64 payload contains characters outside the alphabet")
            if len(compact) % 4:
                problems.append("base64 payload length is not a multiple of 4")
        elif encoding == "quoted-printable":
            if re.search(rb"=(?![0-9A-Fa-f]{2}|\r?\n)", encoded_bytes):
                problems.append("malformed quoted-printable escape")
        elif encoding not in ("7bit", "8bit", "binary", "base64", "quoted-printable"):
            problems.append(f"unknown transfer encoding {encoding}")
        items.append({
            "index": index,
            "content_type": part.get_content_type()[:100],
            "transfer_encoding": encoding,
            "declared_bytes": declared,
            "encoded_bytes": len(encoded_bytes),
            "decoded_bytes": len(decoded),
            "sha256": hashlib.sha256(decoded).hexdigest(),
            "problems": problems,
        })
        for problem in problems:
            issues.append(f"part {index}: {problem}")
    payload["parts"] = items[:MAX_ITEMS]
    payload["counts"] = {"parts": len(items), "issues": len(issues)}
    payload["issues"] = issues[:MAX_ITEMS]
    if len(items) >= MAX_ITEMS:
        limit(payload, f"MIME part listings are capped at {MAX_ITEMS} items")
    limit(payload, "Payloads are decoded in memory for size checks only; nothing is written or opened")
    return payload


# ---------------------------------------------------------------------------
# G-0385: header anomalies


def mime_header_anomalies(data: bytes) -> dict[str, Any]:
    """Detect repeated and malformed headers in an archived message."""
    payload = result("mime", "G-0385")
    raw = as_bytes(data, label="message")
    split = raw.find(b"\r\n\r\n")
    if split >= 0:
        header_bytes = raw[:split]
    else:
        header_bytes = raw.split(b"\n\n", 1)[0]
    names: list[str] = []
    malformed: list[dict[str, Any]] = []
    current = ""
    for number, line in enumerate(header_bytes.splitlines(), 1):
        if _HEADER_CONT.match(line):
            if not current:
                malformed.append({"line": number, "kind": "orphan-continuation"})
            continue
        if _CONTROL_BYTES.search(line):
            malformed.append({"line": number, "kind": "control-character"})
        if len(line) > 998:
            malformed.append({"line": number, "kind": "overlong-line"})
        if b":" not in line:
            malformed.append({"line": number, "kind": "missing-colon"})
            current = ""
            continue
        raw_name, _, value = line.partition(b":")
        name = clean(raw_name.decode("latin-1"), 200).casefold()
        if raw_name != raw_name.strip() or not name:
            malformed.append({"line": number, "kind": "whitespace-or-empty-name"})
        if any(ord(char) > 127 for char in raw_name.decode("latin-1")):
            malformed.append({"line": number, "kind": "non-ascii-name"})
        if not value.strip():
            malformed.append({"line": number, "kind": "empty-value"})
        names.append(name)
        current = name
    counts = Counter(names)
    duplicates = [
        {"name": name, "count": count, "allowed_multiple": name in _MULTIPLE_HEADERS}
        for name, count in sorted(counts.items()) if count > 1
    ]
    payload["header_count"] = len(names)
    payload["unique_names"] = len(counts)
    payload["duplicates"] = duplicates[:MAX_ITEMS]
    payload["malformed"] = malformed[:MAX_ITEMS]
    payload["issues"] = [
        f"repeated header {item['name']} ({item['count']}x)"
        for item in duplicates if not item["allowed_multiple"]
    ][:MAX_ITEMS]
    payload["counts"] = {"duplicates": len(duplicates), "malformed": len(malformed)}
    if len(malformed) >= MAX_ITEMS:
        limit(payload, f"Malformed header listings are capped at {MAX_ITEMS} items")
    limit(payload, "Only the raw header block is inspected; no header is rewritten")
    return payload


# ---------------------------------------------------------------------------
# G-0386: repeated messages


def _normalised_body(raw: bytes) -> str:
    try:
        message = _parse(raw)
    except ValidationError:
        message = _parse(b"")
    chunks: list[str] = []
    for part in message.walk():
        if part.is_multipart() or part.get_content_type() != "text/plain":
            continue
        try:
            content = part.get_content()
        except (LookupError, ValueError, AssertionError):
            continue
        if isinstance(content, str):
            chunks.append(content)
    text = "\n".join(chunks)
    lines = [line for line in text.splitlines() if not line.lstrip().startswith(">")]
    return " ".join(" ".join(lines).casefold().split())


def compare_messages(messages: Iterable[bytes]) -> dict[str, Any]:
    """Group repeated messages by Message-ID and normalised body hash."""
    payload = result("mime", "G-0386")
    by_id: dict[str, list[int]] = {}
    by_body: dict[str, list[int]] = {}
    indexes: list[dict[str, Any]] = []
    for index, raw in enumerate(messages):
        if index >= MAX_MESSAGES:
            limit(payload, f"Only the first {MAX_MESSAGES} messages are compared")
            break
        data = as_bytes(raw, label=f"message {index}", maximum=MAX_MESSAGE_BYTES)
        try:
            message = _parse(data)
        except ValidationError:
            message = _parse(b"")
        identifier = clean(message.get("Message-ID", ""), 400)
        if not identifier:
            identifier = "sha256:" + digest(data)
        body = _normalised_body(data)
        body_hash = hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()
        by_id.setdefault(identifier, []).append(index)
        by_body.setdefault(body_hash, []).append(index)
        indexes.append({"index": index, "sha256": digest(data), "bytes": len(data)})
    groups = []
    for kind, mapping in (("message-id", by_id), ("body", by_body)):
        for key, members in sorted(mapping.items()):
            if len(members) > 1:
                groups.append({"kind": kind, "key": key, "count": len(members), "indexes": members})
    payload["messages"] = indexes
    payload["groups"] = groups[:MAX_ITEMS]
    payload["counts"] = {"messages": len(indexes), "repeat_groups": len(groups)}
    limit(payload, "Body normalisation removes quoting and whitespace only; it is a static similarity hint")
    return payload


# ---------------------------------------------------------------------------
# G-0387 to G-0389: proprietary containers needing an external parser


_PST_MAGIC = b"\x21\x42\x44\x4e"  # "!BDN", shared by PST and OST


def _parser_contract(kind: str) -> dict[str, Any]:
    return {
        "container": kind,
        "decoded_by": "documented external parser (not bundled)",
        "required_metadata": ("name", "version", "license", "offline", "read_only"),
        "requirements": [
            "Parser must run offline on a copy of the source or on bytes in memory.",
            "Parser must be read-only and version-pinned with a recorded licence.",
            "No password recovery, credential use or account access is performed.",
        ],
    }


def _proprietary_report(data: bytes, idea: str, kind: str, *, parser_metadata: dict[str, Any] | None) -> dict[str, Any]:
    payload = result(kind, idea)
    raw = as_bytes(data, label=kind)
    payload["source_bytes"] = len(raw)
    payload["sha256"] = digest(raw)
    payload["signature"] = clean(raw[:8].hex())
    payload["requires_external_parser"] = True
    payload["source_modified"] = False
    payload["parser_contract"] = _parser_contract(kind)
    payload["issues"] = []
    if parser_metadata:
        missing = [key for key in _parser_contract(kind)["required_metadata"] if key not in parser_metadata]
        payload["parser_metadata"] = {
            key: clean(str(parser_metadata.get(key, "")), 200)
            for key in _parser_contract(kind)["required_metadata"]
        }
        if missing:
            payload["issues"] = [f"parser metadata is missing: {', '.join(missing)}"]
        elif parser_metadata.get("offline") is not True:
            payload["issues"] = ["parser must declare offline=True"]
    else:
        payload["issues"] = ["no external parser metadata supplied; container is detected only"]
    limit(payload, "The proprietary binary structure is not decoded by this standard-library module")
    limit(payload, "The source is hashed in place; nothing is written, mounted or opened by an external process")
    return payload


def pst_report(data: bytes, *, parser_metadata: dict[str, Any] | None = None) -> dict[str, Any]:
    """Detect an Outlook PST and describe its documented parser contract."""
    payload = _proprietary_report(data, "G-0387", "pst", parser_metadata=parser_metadata)
    raw = as_bytes(data, label="pst")
    if not raw.startswith(_PST_MAGIC):
        payload["issues"].append("signature is not the shared PST/OST '!BDN' magic")
    note(payload, "PST and OST share a signature: the caller supplies the container kind, not a guess")
    return payload


def ost_report(data: bytes, *, parser_metadata: dict[str, Any] | None = None) -> dict[str, Any]:
    """Detect an Outlook OST and require a read-only, licensed parser."""
    payload = _proprietary_report(data, "G-0388", "ost", parser_metadata=parser_metadata)
    raw = as_bytes(data, label="ost")
    if not raw.startswith(_PST_MAGIC):
        payload["issues"].append("signature is not the shared PST/OST '!BDN' magic")
    licence = clean(str((parser_metadata or {}).get("license", "")), 200)
    if not licence:
        payload["issues"].append("OST access requires a documented licence permitting read-only use")
    elif (parser_metadata or {}).get("read_only") is not True:
        payload["issues"].append("parser must be configured read-only for OST")
    note(payload, "OST is treated as a cache: no write-back, synchronisation or account access is attempted")
    return payload


def nsf_report(data: bytes) -> dict[str, Any]:
    """Recognise a Lotus/Domino NSF container and record its parser need."""
    payload = result("nsf", "G-0389")
    raw = as_bytes(data, label="nsf")
    payload["source_bytes"] = len(raw)
    payload["sha256"] = digest(raw)
    signature = raw[:32]
    recognised = signature[:4] == b"\x1a\x00\x00\x00" and (len(signature) >= 28 and signature[24:28] == b"\x20\x00\x00\x00")
    recognised = recognised or b"NSF" in raw[:64]
    payload["recognised"] = recognised
    payload["signature"] = clean(signature.hex())
    payload["needs_specialised_parser"] = True
    payload["parser_contract"] = _parser_contract("nsf")
    if not recognised:
        note(payload, "Bytes do not match the known NSF signatures; result is a negative detection only")
    note(payload, "NSF structures are proprietary and encrypted variants exist: no parsing is attempted")
    limit(payload, "A specialised, offline and read-only parser must be supplied by the caller")
    return payload
