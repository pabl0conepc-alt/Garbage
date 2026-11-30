"""Resumable acquisition and transfer paperwork (catalogue area 01).

This module groups the self-contained acquisition-workflow ideas that are not
covered by :mod:`garbage_intel.acquisition` (device identity, partition table,
clock) or :mod:`garbage_intel.bagit` (BagIt packaging and verification):

* G-0018 -- resume an interrupted acquisition from a map of completed blocks.
* G-0019 -- block map of acquired, ignored, unreadable and pending ranges.
* G-0020 -- record configuration changes between two acquisition attempts.
* G-0023 -- detached, operator-keyed signature of an acquisition manifest.
* G-0024 -- verify detached signatures and report the certificate chain used.
* G-0025 -- optional RFC 3161 timestamp token for an acquisition manifest.
* G-0026 -- distinguish device, host and local-record clock readings.
* G-0028 -- transfer receipt between source and destination custodians.
* G-0029 -- physical seals, seal numbers and operator-reported condition.
* G-0030 -- envelope inspection form before and after transport.
* G-0031 -- photographs of the equipment exterior with one hash per image.
* G-0032 -- media preparation checklist (power, cables, adapters).
* G-0033 -- interface adapters used during acquisition, with identifiers.
* G-0034 -- validate free destination space before a large acquisition.

Everything is standard-library only and offline. The module never opens a
device or an evidence path for writing, never runs an external command, never
contacts a network and never handles personal profiles. Hash inputs are bytes
or values supplied by the caller; the only filesystem access is the read-only
``shutil.disk_usage`` call used by G-0034 when the caller does not provide the
available byte count.

Two deliberate limitations are documented rather than hidden:

* G-0023 uses an HMAC with a secret key held by the operator. It is a detached,
  keyed integrity tag, not a PKI digital signature; the key is never stored or
  returned by this module.
* G-0024 can verify those HMAC tags and can structurally describe an externally
  supplied certificate chain, but it cannot validate a PKCS#7/X.509 signature
  or a trust path: the standard library has no such primitive. Such signatures
  are reported as ``signature_valid=None`` / ``unverified_offline``. G-0025
  likewise verifies the RFC 3161 *message imprint* structurally, not the TSA
  signature. None of these checks replaces an external trust decision.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import shutil
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

from .errors import ValidationError
from .validation import clean_text, choice, json_records

__all__ = [
    "SCHEMA_VERSION",
    "BLOCK_STATES",
    "BlockSpan",
    "BlockMap",
    "build_block_map",
    "resume_plan",
    "config_snapshot",
    "diff_config_snapshots",
    "detach_sign_manifest",
    "verify_detached_signature",
    "timestamp_request_record",
    "parse_timestamp_token",
    "verify_timestamp_token",
    "time_provenance",
    "TransferItem",
    "TransferReceipt",
    "verify_receipt",
    "Seal",
    "seal_inventory",
    "EnvelopeInspection",
    "InspectionCheck",
    "compare_inspections",
    "PhotoRecord",
    "hash_photo",
    "photo_inventory",
    "build_media_checklist",
    "update_media_checklist",
    "checklist_status",
    "Adapter",
    "adapter_inventory",
    "check_destination_capacity",
    "workflow_to_json",
    "to_json",  # compat alias retained for existing importers
]

SCHEMA_VERSION = 1
MAX_TEXT = 300
MAX_LONG_TEXT = 2000
MAX_PATH = 4096
MAX_ITEMS = 1000
MAX_CAPACITY_BYTES = (1 << 63) - 1
MIN_BLOCK_BYTES = 512
MAX_BLOCK_BYTES = 64 * 1024 * 1024
MIN_KEY_BYTES = 16
BLOCK_STATES = ("acquired", "ignored", "unreadable", "pending")
SEAL_CONDITIONS = ("intact", "broken", "damaged", "unknown")
CHECK_RESULTS = ("ok", "not_ok", "not_applicable", "unknown")
CHECKLIST_STATUSES = ("pending", "done", "not_applicable", "blocked")

_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_OFFSET = re.compile(r"[+-](?:0\d|1[0-4]):[0-5]\d\Z")
_IANA = re.compile(r"[A-Za-z_][A-Za-z0-9_+\-]*(?:/[A-Za-z0-9_+\-]+)*\Z")
_ISO = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})\Z")
_GENTIME = re.compile(
    r"(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\.\d+)?Z\Z"
)
_PEM_CERT = re.compile(
    r"-----BEGIN CERTIFICATE-----\s*(.*?)\s*-----END CERTIFICATE-----", re.DOTALL
)

# ASN.1 object identifiers used by RFC 3161 and by common digest algorithms.
OID_TSTINFO = bytes.fromhex("2a864886f70d0109100104")
_DIGEST_OIDS = {
    "1.3.14.3.2.26": "sha1",
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
}
_ALGORITHMS = frozenset(("sha1", "sha256", "sha384", "sha512"))


# ---------------------------------------------------------------------------
# Shared validation helpers
# ---------------------------------------------------------------------------


def _object(
    value: Any,
    allowed: frozenset[str],
    label: str,
    *,
    required: Iterable[str] = (),
) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValidationError(f"{label} must be an object")
    unknown = set(value) - allowed
    if unknown:
        raise ValidationError(
            f"{label} has unknown field(s): {', '.join(sorted(map(str, unknown)))}"
        )
    missing = sorted(set(required) - set(value))
    if missing:
        raise ValidationError(
            f"{label} is missing required field(s): {', '.join(missing)}"
        )
    return value


def _integer(value: Any, field: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{field} must be an integer")
    if not minimum <= value <= maximum:
        raise ValidationError(f"{field} must be between {minimum} and {maximum}")
    return value


def _text(
    value: Any, field: str, *, required: bool = True, max_length: int = MAX_TEXT
) -> str:
    return clean_text(value, field, max_length=max_length, required=required)


def _boolean(value: Any, field: str) -> bool:
    if not isinstance(value, bool):
        raise ValidationError(f"{field} must be a boolean")
    return value


def _digest(value: Any, field: str, *, required: bool = True) -> str:
    text = _text(value, field, required=False, max_length=64).lower()
    if not text:
        if required:
            raise ValidationError(f"{field} must not be empty")
        return ""
    if not _HEX64.fullmatch(text):
        raise ValidationError(f"{field} must be 64 hexadecimal characters")
    return text


def _timestamp(value: Any, field: str, *, required: bool = True) -> tuple[str, datetime]:
    """Return the text as reported and an aware UTC datetime."""
    text = _text(value, field, required=required, max_length=64)
    if not text:
        return "", datetime.now(timezone.utc)
    if not _ISO.fullmatch(text):
        raise ValidationError(f"{field} must be an ISO 8601 timestamp with an offset")
    candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise ValidationError(f"{field} is not a valid timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValidationError(f"{field} must include a time zone offset")
    return text, parsed.astimezone(timezone.utc)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _time_zone(value: Any) -> str:
    """Validate a timezone name or numeric offset without depending on tzdata."""
    text = _text(value, "timezone", max_length=64)
    if text == "UTC" or _OFFSET.fullmatch(text) or _IANA.fullmatch(text):
        return text
    raise ValidationError("timezone must be UTC, a numeric offset or an IANA name")


def _limited_list(value: Any, label: str) -> list[Any]:
    """Materialise a bounded caller-supplied iterable for an inventory."""
    try:
        items = list(value)
    except TypeError as exc:
        raise ValidationError(f"{label} must be an iterable") from exc
    if len(items) > MAX_ITEMS:
        raise ValidationError(f"{label} exceeds {MAX_ITEMS} items")
    return items


def _ranges(value: Any, label: str) -> list[tuple[int, int]]:
    """Normalise ``(start_byte, length_bytes)`` pairs and check for overlaps."""
    if value is None:
        return []
    try:
        items = list(value)  # type: ignore[arg-type]
    except TypeError as exc:
        raise ValidationError(f"{label} must be an iterable of byte ranges") from exc
    result: list[tuple[int, int]] = []
    for index, item in enumerate(items, 1):
        if isinstance(item, Mapping):
            start = _integer(item.get("start_byte"), f"{label}[{index}].start_byte", 0, MAX_CAPACITY_BYTES)
            length = _integer(item.get("length_bytes"), f"{label}[{index}].length_bytes", 0, MAX_CAPACITY_BYTES)
        elif isinstance(item, (tuple, list)) and len(item) == 2:
            start = _integer(item[0], f"{label}[{index}].start_byte", 0, MAX_CAPACITY_BYTES)
            length = _integer(item[1], f"{label}[{index}].length_bytes", 0, MAX_CAPACITY_BYTES)
        else:
            raise ValidationError(f"{label}[{index}] must be (start_byte, length_bytes)")
        if length == 0:
            continue
        result.append((start, start + length))
    result.sort()
    for (start_a, end_a), (start_b, _) in zip(result, result[1:]):
        if start_b < end_a:
            raise ValidationError(f"{label} contains overlapping byte ranges")
    return result


# ---------------------------------------------------------------------------
# G-0019 / G-0018: block map and resume plan
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BlockSpan:
    """One contiguous run of blocks in the same acquisition state."""

    start_byte: int
    length_bytes: int
    state: str
    sha256: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "start_byte", _integer(self.start_byte, "start_byte", 0, MAX_CAPACITY_BYTES)
        )
        object.__setattr__(
            self,
            "length_bytes",
            _integer(self.length_bytes, "length_bytes", 1, MAX_CAPACITY_BYTES),
        )
        object.__setattr__(self, "state", choice(self.state, BLOCK_STATES, "state"))
        object.__setattr__(
            self, "sha256", _digest(self.sha256, "sha256", required=False)
        )

    @classmethod
    def from_dict(cls, value: Any) -> "BlockSpan":
        return cls(
            **_object(
                value,
                frozenset({"start_byte", "length_bytes", "state", "sha256"}),
                "BlockSpan",
                required=("start_byte", "length_bytes", "state"),
            )
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "start_byte": self.start_byte,
            "length_bytes": self.length_bytes,
            "state": self.state,
            "sha256": self.sha256,
        }


@dataclass(frozen=True)
class BlockMap:
    """Complete state map of an interrupted or finished acquisition."""

    total_bytes: int
    block_size: int
    spans: tuple[BlockSpan, ...]

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "total_bytes", _integer(self.total_bytes, "total_bytes", 1, MAX_CAPACITY_BYTES)
        )
        object.__setattr__(
            self,
            "block_size",
            _integer(self.block_size, "block_size", MIN_BLOCK_BYTES, MAX_BLOCK_BYTES),
        )
        if not isinstance(self.spans, (tuple, list)):
            raise ValidationError("spans must be a list of block spans")
        spans: list[BlockSpan] = []
        cursor = 0
        for item in self.spans:
            span = item if isinstance(item, BlockSpan) else BlockSpan.from_dict(item)
            if span.start_byte != cursor:
                raise ValidationError("block spans must be contiguous without gaps")
            cursor = span.start_byte + span.length_bytes
            spans.append(span)
        if cursor != self.total_bytes:
            raise ValidationError("block spans must end exactly at total_bytes")
        object.__setattr__(self, "spans", tuple(spans))

    @classmethod
    def from_dict(cls, value: Any) -> "BlockMap":
        return cls(
            **_object(
                value,
                frozenset({"total_bytes", "block_size", "spans"}),
                "BlockMap",
                required=("total_bytes", "block_size", "spans"),
            )
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_bytes": self.total_bytes,
            "block_size": self.block_size,
            "spans": [span.to_dict() for span in self.spans],
        }

    def bytes_for(self, state: str) -> int:
        choice(state, BLOCK_STATES, "state")
        return sum(span.length_bytes for span in self.spans if span.state == state)


def build_block_map(
    total_bytes: Any,
    block_size: Any,
    *,
    acquired: Any = (),
    ignored: Any = (),
    unreadable: Any = (),
    digests: Any = None,
) -> BlockMap:
    """Build a complete block map from the ranges reported so far (G-0019).

    Every byte of ``[0, total_bytes)`` receives a state; unreported ranges are
    ``pending``. Ranges must be aligned to ``block_size`` except for the final
    short block of a truncated image. ``digests`` maps the start byte of an
    acquired span to its SHA-256; a digest for any other start is rejected so a
    typo cannot silently drop a completed block from the resume plan.
    """
    total = _integer(total_bytes, "total_bytes", 1, MAX_CAPACITY_BYTES)
    size = _integer(block_size, "block_size", MIN_BLOCK_BYTES, MAX_BLOCK_BYTES)
    reported: list[tuple[str, int, int]] = []
    for state, ranges in (
        ("acquired", acquired),
        ("ignored", ignored),
        ("unreadable", unreadable),
    ):
        for start, end in _ranges(ranges, state):
            if end > total or start % size or (end < total and end % size):
                raise ValidationError(f"{state} range is outside the image or unaligned")
            reported.append((state, start, end))

    digest_map: dict[int, str] = {}
    if digests is not None:
        if not isinstance(digests, Mapping):
            raise ValidationError("digests must be a mapping of start byte to SHA-256")
        for key, value in digests.items():
            start = _integer(key, "digests key", 0, MAX_CAPACITY_BYTES)
            if start in digest_map:
                raise ValidationError("duplicate digest start byte")
            digest_map[start] = _digest(value, "digests value")

    boundaries = {0, total}
    for _, start, end in reported:
        boundaries.update((start, end))
    ordered = sorted(boundaries)
    spans: list[BlockSpan] = []
    consumed_digests: set[int] = set()
    for start, end in zip(ordered, ordered[1:]):
        states = [state for state, first, last in reported if first <= start and end <= last]
        if len(set(states)) > 1:
            raise ValidationError("overlapping ranges have different states")
        state = states[0] if states else "pending"
        digest = ""
        if state == "acquired" and start in digest_map:
            digest = digest_map[start]
            consumed_digests.add(start)
        if spans and spans[-1].state == state and not spans[-1].sha256 and not digest:
            previous = spans[-1]
            spans[-1] = BlockSpan(
                previous.start_byte,
                previous.length_bytes + (end - start),
                previous.state,
            )
        else:
            spans.append(BlockSpan(start, end - start, state, digest))
    if leftover := set(digest_map) - consumed_digests:
        raise ValidationError(
            f"digests reference non-acquired span start(s): {sorted(leftover)[:5]}"
        )
    return BlockMap(total_bytes=total, block_size=size, spans=tuple(spans))


def resume_plan(
    block_map: Any,
    *,
    observed_digests: Any = None,
) -> dict[str, Any]:
    """Plan an interrupted acquisition from completed blocks (G-0018).

    ``observed_digests`` maps a span start byte to the SHA-256 recomputed from
    the surviving partial image. When it is supplied, a completed span whose
    digest differs is moved back into the ``pending`` list instead of being
    trusted. The map itself is never modified and no image is opened.
    """
    table = block_map if isinstance(block_map, BlockMap) else BlockMap.from_dict(block_map)
    observed: dict[int, str] = {}
    if observed_digests is not None:
        if not isinstance(observed_digests, Mapping):
            raise ValidationError("observed_digests must be a mapping")
        for key, value in observed_digests.items():
            observed[_integer(key, "observed_digests key", 0, MAX_CAPACITY_BYTES)] = _digest(
                value, "observed_digests value"
            )

    mismatches: list[dict[str, Any]] = []
    pending: list[dict[str, Any]] = []
    verified = 0
    for span in table.spans:
        reacquire = False
        if span.state == "acquired" and span.sha256 and span.start_byte in observed:
            actual = observed[span.start_byte]
            if not hmac.compare_digest(span.sha256, actual):
                mismatches.append(
                    {
                        "start_byte": span.start_byte,
                        "length_bytes": span.length_bytes,
                        "expected": span.sha256,
                        "observed": actual,
                    }
                )
                reacquire = True
            else:
                verified += 1
        if span.state == "pending" or reacquire:
            pending.append(
                {
                    "start_byte": span.start_byte,
                    "length_bytes": span.length_bytes,
                    "reason": "digest_mismatch" if reacquire else "pending",
                }
            )
    next_offset = min((item["start_byte"] for item in pending), default=None)
    return {
        "resumable": not mismatches,
        "total_bytes": table.total_bytes,
        "block_size": table.block_size,
        "completed_bytes": table.bytes_for("acquired") - sum(
            item["length_bytes"] for item in mismatches
        ),
        "ignored_bytes": table.bytes_for("ignored"),
        "unreadable_bytes": table.bytes_for("unreadable"),
        "pending_bytes": sum(item["length_bytes"] for item in pending),
        "verified_spans": verified,
        "next_offset": next_offset,
        "pending_spans": pending,
        "digest_mismatches": mismatches,
        "note": (
            "Only the listed ranges need to be re-read; completed blocks are "
            "trusted only when their recorded digest was re-verified. Nothing "
            "is written to the source device or image."
        ),
    }


# ---------------------------------------------------------------------------
# G-0020: configuration changes between attempts
# ---------------------------------------------------------------------------


def config_snapshot(
    attempt_id: Any,
    *,
    tool: Any,
    tool_version: Any,
    parameters: Any = None,
    settings: Any = None,
    started_at: Any = None,
    notes: Any = "",
) -> dict[str, Any]:
    """Normalise one acquisition attempt's configuration (G-0020)."""
    identifier = _text(attempt_id, "attempt_id", max_length=100)
    values: dict[str, str] = {
        "tool": _text(tool, "tool", max_length=100),
        "tool_version": _text(tool_version, "tool_version", max_length=100),
    }
    for label, source in (("parameters", parameters), ("settings", settings)):
        if source is None:
            continue
        if not isinstance(source, Mapping):
            raise ValidationError(f"{label} must be a mapping")
        for key, value in source.items():
            name = _text(key, f"{label} key", max_length=100)
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", name):
                raise ValidationError(f"invalid {label} key: {name!r}")
            if not isinstance(value, (str, int, float, bool)) or isinstance(value, bool):
                raise ValidationError(f"{label}[{name}] must be text or a number")
            values[f"{label}.{name}"] = _text(str(value), f"{label}[{name}]", max_length=MAX_TEXT)
    started_text = _timestamp(started_at, "started_at", required=False)[0] if started_at else ""
    return {
        "attempt_id": identifier,
        "started_at": started_text,
        "values": dict(sorted(values.items())),
        "notes": _text(notes, "notes", required=False, max_length=MAX_LONG_TEXT),
    }


def diff_config_snapshots(before: Any, after: Any) -> dict[str, Any]:
    """Report configuration changes between two attempts (G-0020)."""
    first = _object(before, frozenset({"attempt_id", "started_at", "values", "notes"}), "before")
    second = _object(after, frozenset({"attempt_id", "started_at", "values", "notes"}), "after")
    old = first.get("values", {})
    new = second.get("values", {})
    if not isinstance(old, Mapping) or not isinstance(new, Mapping):
        raise ValidationError("snapshot values must be a mapping")
    added = [{"key": key, "after": new[key]} for key in sorted(set(new) - set(old))]
    removed = [{"key": key, "before": old[key]} for key in sorted(set(old) - set(new))]
    changed = [
        {"key": key, "before": old[key], "after": new[key]}
        for key in sorted(set(old) & set(new))
        if old[key] != new[key]
    ]
    return {
        "before_attempt": first.get("attempt_id", ""),
        "after_attempt": second.get("attempt_id", ""),
        "changed": bool(added or removed or changed),
        "added": added,
        "removed": removed,
        "modified": changed,
        "count": len(added) + len(removed) + len(changed),
        "note": (
            "A configuration change is a fact to review, not proof that the "
            "two attempts acquired the same or different bytes."
        ),
    }


# ---------------------------------------------------------------------------
# G-0023 / G-0024: detached signature and certificate chain
# ---------------------------------------------------------------------------


def _key_bytes(key: Any) -> bytes:
    if isinstance(key, str):
        raw = key.encode("utf-8")
    elif isinstance(key, (bytes, bytearray)):
        raw = bytes(key)
    else:
        raise ValidationError("key must be a string or bytes")
    if len(raw) < MIN_KEY_BYTES:
        raise ValidationError(f"key must be at least {MIN_KEY_BYTES} bytes")
    return raw


def detach_sign_manifest(
    manifest_bytes: Any,
    *,
    key: Any,
    signer: Any,
    signed_at: Any = None,
) -> dict[str, Any]:
    """Create a detached, operator-keyed tag for a manifest (G-0023).

    The secret ``key`` belongs to the operator and is never written into the
    returned record. The tag covers the exact bytes supplied here. Callers
    must preserve those bytes alongside the manifest to verify it later.
    """
    if not isinstance(manifest_bytes, (bytes, bytearray, memoryview)):
        raise ValidationError("manifest_bytes must be bytes")
    secret = _key_bytes(key)
    label = _text(signer, "signer", max_length=100)
    moment = _timestamp(signed_at, "signed_at", required=False)[0] if signed_at else _now()
    payload = bytes(manifest_bytes)
    return {
        "format": "garbage-detached-hmac/1",
        "algorithm": "HMAC-SHA256",
        "manifest_sha256": hashlib.sha256(payload).hexdigest(),
        "signature": hmac.new(secret, payload, hashlib.sha256).hexdigest(),
        "signer": label,
        "signed_at": moment,
        "note": (
            "Keyed integrity tag created with an operator-held secret; it is "
            "not a PKI digital signature and does not identify a person."
        ),
    }


def _oid_text(content: bytes) -> str:
    if not content:
        raise ValueError("empty OID")
    first = content[0]
    arcs = [2, first - 80] if first >= 80 else [first // 40, first % 40]
    value = 0
    for byte in content[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(value)
            value = 0
    if value:
        raise ValueError("truncated OID")
    return ".".join(str(arc) for arc in arcs)


def _der_tlv(data: bytes, offset: int, depth: int = 0) -> tuple[int, bytes, int]:
    """Read one definite-length DER TLV with bounds and depth limits."""
    if depth > 12 or offset + 2 > len(data):
        raise ValueError("DER element is truncated")
    tag = data[offset]
    if tag & 0x1F == 0x1F:
        raise ValueError("high-tag-number DER is not supported")
    first = data[offset + 1]
    if first < 0x80:
        length, header = first, 2
    else:
        count = first & 0x7F
        if not 1 <= count <= 4:
            raise ValueError("unsupported DER length form")
        if offset + 2 + count > len(data):
            raise ValueError("DER length is truncated")
        length = int.from_bytes(data[offset + 2 : offset + 2 + count], "big")
        header = 2 + count
    end = offset + header + length
    if length < 0 or end > len(data):
        raise ValueError("DER element exceeds the supplied data")
    return tag, data[offset + header : end], end


def _der_children(value: bytes) -> list[tuple[int, bytes]]:
    children: list[tuple[int, bytes]] = []
    offset = 0
    while offset < len(value):
        tag, content, offset = _der_tlv(value, offset)
        children.append((tag, content))
    return children


def _find_tst_info(data: bytes) -> bytes:
    """Locate the TSTInfo OCTET STRING next to the CMS id-ct-TSTInfo OID."""

    def walk(value: bytes, depth: int) -> bytes | None:
        if depth > 12:
            return None
        try:
            children = _der_children(value)
        except ValueError:
            return None
        for index, (tag, content) in enumerate(children):
            if tag == 0x06 and content == OID_TSTINFO:
                for following_tag, following in children[index + 1 :]:
                    if following_tag == 0xA0:
                        inner = _der_children(following)
                        if inner and inner[0][0] == 0x04:
                            return inner[0][1]
                return None
            found = walk(content, depth + 1)
            if found is not None:
                return found
        return None

    result = walk(data, 0)
    if result is None:
        raise ValueError("no RFC 3161 TSTInfo found in the token")
    return result


def _generalized_time(raw: bytes, issues: list[str]) -> str:
    text = raw.decode("ascii", errors="replace")
    match = _GENTIME.fullmatch(text)
    if not match:
        issues.append("TSTInfo genTime is not a valid UTC GeneralizedTime")
        return text[:64]
    year, month, day, hour, minute, second, fraction = match.groups()
    microsecond = int((fraction or ".0")[1:].ljust(6, "0")[:6])
    try:
        moment = datetime(
            int(year), int(month), int(day), int(hour), int(minute), int(second),
            microsecond, tzinfo=timezone.utc,
        )
    except ValueError:
        issues.append("TSTInfo genTime has out-of-range fields")
        return text
    return moment.isoformat().replace("+00:00", "Z")


def parse_timestamp_token(token: Any) -> dict[str, Any]:
    """Structurally parse an RFC 3161 TimeStampToken supplied by the caller.

    This is a read-only DER walk. It extracts the TSTInfo fields needed to
    check the message imprint; it does not verify the TSA signature or any
    certificate and never contacts a timestamp authority.
    """
    if not isinstance(token, (bytes, bytearray, memoryview)):
        raise ValidationError("timestamp token must be bytes")
    raw = bytes(token)
    if not raw or len(raw) > 8 * 1024 * 1024:
        raise ValidationError("timestamp token must be between 1 byte and 8 MiB")
    issues: list[str] = []
    try:
        info = _find_tst_info(raw)
        top = _der_children(info)
        if not top or top[0][0] != 0x30:
            raise ValueError("TSTInfo is not a SEQUENCE")
        fields = _der_children(top[0][1])
        if len(fields) < 5:
            raise ValueError("TSTInfo lacks mandatory fields")
        version = int.from_bytes(fields[0][1], "big")
        policy = _oid_text(fields[1][1])
        imprint = _der_children(fields[2][1])
        if len(imprint) < 2 or imprint[0][0] != 0x30 or imprint[1][0] != 0x04:
            raise ValueError("messageImprint is malformed")
        algorithm_fields = _der_children(imprint[0][1])
        if not algorithm_fields or algorithm_fields[0][0] != 0x06:
            raise ValueError("messageImprint algorithm is missing")
        imprint_oid = _oid_text(algorithm_fields[0][1])
        serial = int.from_bytes(fields[3][1], "big")
        gen_time = _generalized_time(fields[4][1], issues)
        ordering: bool | None = None
        nonce: int | None = None
        for tag, content in fields[5:]:
            if tag == 0x01:
                ordering = bool(content[0]) if content else None
            elif tag == 0x02:
                nonce = int.from_bytes(content, "big")
    except (ValueError, IndexError, UnicodeDecodeError) as exc:
        return {"valid": False, "issues": [f"invalid timestamp token: {exc}"]}
    algorithm = _DIGEST_OIDS.get(imprint_oid)
    if algorithm is None:
        issues.append(f"unsupported messageImprint algorithm OID: {imprint_oid}")
    return {
        "valid": not issues,
        "version": version,
        "policy_oid": policy,
        "imprint_algorithm_oid": imprint_oid,
        "imprint_algorithm": algorithm,
        "message_imprint_hex": imprint[1][1].hex(),
        "serial_number": serial,
        "gen_time": gen_time,
        "ordering": ordering,
        "nonce": nonce,
        "issues": issues,
        "signature_verified": False,
        "note": "Structurally parsed offline; the TSA signature and trust path are not verified.",
    }


def timestamp_request_record(
    manifest_bytes: Any, *, algorithm: str = "sha256", nonce: Any = None
) -> dict[str, Any]:
    """Describe a RFC 3161 request for an operator-controlled TSA (G-0025).

    No request is sent and no token is created here: the caller may hand this
    description to an approved external tool. Only the manifest digest leaves
    the workstation in such a flow, never the evidence itself.
    """
    if not isinstance(manifest_bytes, (bytes, bytearray, memoryview)):
        raise ValidationError("manifest_bytes must be bytes")
    name = choice(algorithm, tuple(sorted(_ALGORITHMS)), "algorithm")
    payload = hashlib.new(name, bytes(manifest_bytes)).digest()
    nonce_value = None
    if nonce is not None:
        nonce_value = _integer(nonce, "nonce", 0, MAX_CAPACITY_BYTES)
    return {
        "format": "garbage-tsa-request/1",
        "algorithm": name,
        "message_imprint_hex": payload.hex(),
        "message_imprint_bytes": len(payload),
        "nonce": nonce_value,
        "note": "Description only; no network request is made by this module.",
    }


def verify_timestamp_token(token: Any, manifest_bytes: Any) -> dict[str, Any]:
    """Check a token's message imprint against a manifest, offline (G-0025)."""
    if not isinstance(manifest_bytes, (bytes, bytearray, memoryview)):
        raise ValidationError("manifest_bytes must be bytes")
    parsed = parse_timestamp_token(token)
    payload = bytes(manifest_bytes)
    result: dict[str, Any] = {
        "valid": False,
        "imprint_matches": False,
        "manifest_sha256": hashlib.sha256(payload).hexdigest(),
        "token": parsed,
        "signature_verified": False,
        "issues": list(parsed.get("issues", [])),
        "note": (
            "Matches the RFC 3161 message imprint only. The TSA signature and "
            "certificate trust path require an external, trusted verifier."
        ),
    }
    if not parsed.get("valid"):
        return result
    algorithm = parsed["imprint_algorithm"]
    if algorithm not in _ALGORITHMS:
        return result
    expected = hashlib.new(algorithm, payload).hexdigest()
    result["computed_imprint_hex"] = expected
    result["imprint_matches"] = hmac.compare_digest(expected, parsed["message_imprint_hex"])
    result["valid"] = result["imprint_matches"]
    return result


def _describe_chain(chain: Any) -> dict[str, Any]:
    """Structurally describe an operator-supplied PEM certificate chain."""
    report: dict[str, Any] = {
        "used": False,
        "entries": [],
        "ordered": False,
        "trust_validated": False,
        "issues": [],
    }
    if chain is None:
        return report
    if isinstance(chain, str):
        blocks = [match.group(1) for match in _PEM_CERT.finditer(chain)]
    elif isinstance(chain, (bytes, bytearray)):
        text = bytes(chain).decode("ascii", errors="replace")
        blocks = [match.group(1) for match in _PEM_CERT.finditer(text)]
    elif isinstance(chain, Iterable) and not isinstance(chain, Mapping):
        blocks = []
        for item in chain:
            if not isinstance(item, (str, bytes, bytearray)):
                report["issues"].append("chain entries must be PEM strings")
                return report
            text = item if isinstance(item, str) else bytes(item).decode("ascii", errors="replace")
            blocks.extend(match.group(1) for match in _PEM_CERT.finditer(text))
    else:
        report["issues"].append("certificate_chain must be PEM text or an iterable of PEM texts")
        return report
    if not blocks:
        report["issues"].append("no PEM CERTIFICATE block found")
        return report
    if len(blocks) > 16:
        report["issues"].append("certificate chain exceeds 16 entries")
        return report
    entries: list[dict[str, Any]] = []
    for index, block in enumerate(blocks):
        try:
            der = base64.b64decode("".join(block.split()), validate=True)
            top = _der_tlv(der, 0)
            if top[0] != 0x30:
                raise ValueError("certificate is not a DER SEQUENCE")
            parts = _der_children(top[1])
            if len(parts) != 3 or parts[0][0] != 0x30 or parts[1][0] != 0x30:
                raise ValueError("certificate does not contain tbsCertificate/signature")
            algorithm_fields = _der_children(parts[1][1])
            algorithm_oid = (
                _oid_text(algorithm_fields[0][1])
                if algorithm_fields and algorithm_fields[0][0] == 0x06
                else ""
            )
        except (ValueError, IndexError, binascii.Error) as exc:
            report["issues"].append(f"certificate {index + 1} is malformed: {exc}")
            continue
        entries.append(
            {
                "index": index + 1,
                "sha256": hashlib.sha256(der).hexdigest(),
                "der_bytes": len(der),
                "signature_algorithm_oid": algorithm_oid,
            }
        )
    report["entries"] = entries
    report["used"] = bool(entries)
    report["ordered"] = len(entries) == len(blocks)
    report["issues"].append(
        "No cryptographic signature or trust path was validated offline; "
        "the chain is reported in the order supplied by the operator."
    )
    return report


def verify_detached_signature(
    manifest_bytes: Any,
    record: Any,
    *,
    key: Any = None,
) -> dict[str, Any]:
    """Verify a detached signature record and report its chain (G-0024).

    A G-0023 HMAC record is verified cryptographically when ``key`` is given.
    Any other record is an external signature: this module does not claim to
    verify it offline, but still describes the PEM chain supplied with it.
    """
    if not isinstance(manifest_bytes, (bytes, bytearray, memoryview)):
        raise ValidationError("manifest_bytes must be bytes")
    data = _object(
        record,
        frozenset(
            {
                "format", "algorithm", "manifest_sha256", "signature", "signer",
                "signed_at", "note", "certificate_chain", "signature_algorithm",
            }
        ),
        "signature record",
    )
    payload = bytes(manifest_bytes)
    digest = hashlib.sha256(payload).hexdigest()
    algorithm = data.get("algorithm", "")
    issues: list[str] = []
    try:
        declared = _digest(data.get("manifest_sha256"), "manifest_sha256", required=False)
    except ValidationError:
        declared = ""
        issues.append("the record's manifest_sha256 is not a SHA-256 digest")
    if not declared:
        issues.append("the record does not declare a manifest SHA-256 digest")
    elif declared != digest:
        issues.append("manifest digest does not match the supplied bytes")
    if algorithm == "HMAC-SHA256":
        try:
            signature = _digest(data.get("signature"), "signature")
        except ValidationError:
            signature = ""
            issues.append("the record's HMAC tag is not a SHA-256 digest")
        if key is None:
            signature_valid = None
            issues.append("operator key is required to verify an HMAC tag")
        elif not signature:
            signature_valid = False
        else:
            expected = hmac.new(_key_bytes(key), payload, hashlib.sha256).hexdigest()
            signature_valid = hmac.compare_digest(signature, expected)
            if not signature_valid:
                issues.append("HMAC tag does not match the operator key")
    else:
        signature_valid = None
        issues.append(
            "external signature cannot be cryptographically verified with the "
            "standard library; use an approved offline verifier"
        )
    core_problem = bool(issues)
    chain = _describe_chain(data.get("certificate_chain"))
    valid = signature_valid is True and declared == digest and not core_problem
    if valid:
        status = "verified"
    elif not declared:
        status = "manifest_digest_missing"
    elif signature_valid is None and algorithm == "HMAC-SHA256" and declared == digest:
        status = "key_missing"
    else:
        status = "unverified_offline"
    return {
        "valid": valid,
        "signature_valid": signature_valid,
        "algorithm": algorithm,
        "manifest_sha256": digest,
        "manifest_declared_sha256": declared,
        "chain": chain,
        "issues": issues + chain["issues"],
        "status": status,
    }


# ---------------------------------------------------------------------------
# G-0026: three distinct clock readings
# ---------------------------------------------------------------------------


def time_provenance(
    device_time: Any,
    host_time: Any,
    *,
    recorded_at: Any = None,
    timezone_name: Any = "UTC",
    notes: Any = "",
) -> dict[str, Any]:
    """Keep device, host and local-record clocks separate (G-0026).

    A wrong device clock is recorded as evidence, never silently corrected.
    The deltas are arithmetic on the supplied readings; they do not establish
    which clock, if any, is accurate.
    """
    device_text, device_dt = _timestamp(device_time, "device_time")
    host_text, host_dt = _timestamp(host_time, "host_time")
    record_text, record_dt = _timestamp(recorded_at, "recorded_at", required=False) if recorded_at else ("", None)
    return {
        "device": {"source": "device", "reported": device_text, "utc": device_dt.isoformat().replace("+00:00", "Z")},
        "host": {"source": "host", "reported": host_text, "utc": host_dt.isoformat().replace("+00:00", "Z")},
        "record": {"source": "local_record", "reported": record_text, "utc": record_dt.isoformat().replace("+00:00", "Z") if record_dt else ""},
        "device_minus_host_seconds": int(round((device_dt - host_dt).total_seconds())),
        "record_minus_host_seconds": int(round((record_dt - host_dt).total_seconds())) if record_dt else None,
        "timezone": _time_zone(timezone_name),
        "notes": _text(notes, "notes", required=False, max_length=MAX_LONG_TEXT),
        "note": "The three readings are kept distinct; no clock is assumed to be correct.",
    }


# ---------------------------------------------------------------------------
# G-0028 / G-0029 / G-0030 / G-0031: custody and transport paperwork
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TransferItem:
    reference: str
    sha256: str
    size_bytes: int = 0

    def __post_init__(self) -> None:
        object.__setattr__(self, "reference", _text(self.reference, "reference", max_length=200))
        object.__setattr__(self, "sha256", _digest(self.sha256, "sha256"))
        object.__setattr__(
            self, "size_bytes", _integer(self.size_bytes, "size_bytes", 0, MAX_CAPACITY_BYTES)
        )

    @classmethod
    def from_dict(cls, value: Any) -> "TransferItem":
        return cls(
            **_object(
                value,
                frozenset({"reference", "sha256", "size_bytes"}),
                "TransferItem",
                required=("reference", "sha256"),
            )
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "reference": self.reference,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
        }


@dataclass(frozen=True)
class TransferReceipt:
    """Receipt between a source and destination custodian (G-0028)."""

    receipt_id: str
    case_reference: str
    source_custodian: str
    destination_custodian: str
    handed_over_at: str
    items: tuple[TransferItem, ...]
    received_at: str = ""
    seal_numbers: tuple[str, ...] = ()
    notes: str = ""

    def __post_init__(self) -> None:
        for field in (
            "receipt_id", "case_reference", "source_custodian", "destination_custodian",
        ):
            object.__setattr__(self, field, _text(getattr(self, field), field, max_length=200))
        object.__setattr__(self, "handed_over_at", _timestamp(self.handed_over_at, "handed_over_at")[0])
        object.__setattr__(self, "received_at", _timestamp(self.received_at, "received_at", required=False)[0])
        if not isinstance(self.items, (tuple, list)):
            raise ValidationError("items must be a list of transfer items")
        items = tuple(
            item if isinstance(item, TransferItem) else TransferItem.from_dict(item)
            for item in self.items
        )
        if not items:
            raise ValidationError("items must not be empty")
        if len({item.reference for item in items}) != len(items):
            raise ValidationError("transfer item references must be unique")
        object.__setattr__(self, "items", items)
        seals: list[str] = []
        for value in self.seal_numbers or ():
            seals.append(_text(value, "seal_numbers item", max_length=100))
        object.__setattr__(self, "seal_numbers", tuple(seals))
        object.__setattr__(
            self, "notes", _text(self.notes, "notes", required=False, max_length=MAX_LONG_TEXT)
        )

    @classmethod
    def from_dict(cls, value: Any) -> "TransferReceipt":
        return cls(
            **_object(
                value,
                frozenset(
                    {
                        "receipt_id", "case_reference", "source_custodian",
                        "destination_custodian", "handed_over_at", "items",
                        "received_at", "seal_numbers", "notes",
                    }
                ),
                "TransferReceipt",
                required=(
                    "receipt_id", "case_reference", "source_custodian",
                    "destination_custodian", "handed_over_at", "items",
                ),
            )
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "case_reference": self.case_reference,
            "source_custodian": self.source_custodian,
            "destination_custodian": self.destination_custodian,
            "handed_over_at": self.handed_over_at,
            "items": [item.to_dict() for item in self.items],
            "received_at": self.received_at,
            "seal_numbers": list(self.seal_numbers),
            "notes": self.notes,
        }


def verify_receipt(receipt: Any, observed: Any) -> dict[str, Any]:
    """Compare a transfer receipt with hashes supplied by the receiver."""
    document = receipt if isinstance(receipt, TransferReceipt) else TransferReceipt.from_dict(receipt)
    if not isinstance(observed, Mapping):
        raise ValidationError("observed must be a mapping of reference to SHA-256")
    matches: list[str] = []
    mismatches: list[dict[str, Any]] = []
    missing: list[str] = []
    for item in document.items:
        if item.reference not in observed:
            missing.append(item.reference)
            continue
        actual = _digest(observed[item.reference], "observed digest")
        if hmac.compare_digest(item.sha256, actual):
            matches.append(item.reference)
        else:
            mismatches.append(
                {"reference": item.reference, "expected": item.sha256, "observed": actual}
            )
    return {
        "receipt_id": document.receipt_id,
        "consistent": not mismatches and not missing,
        "matches": matches,
        "mismatches": mismatches,
        "missing": missing,
        "item_count": len(document.items),
        "note": "Custodian names are roles supplied by the operator, not personal profiles.",
    }


@dataclass(frozen=True)
class Seal:
    """A physical seal applied to an envelope or device (G-0029)."""

    seal_number: str
    location: str
    condition: str
    observed_at: str
    observed_by: str = ""
    seal_type: str = "tamper-evident"
    notes: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "seal_number", _text(self.seal_number, "seal_number", max_length=100))
        object.__setattr__(self, "location", _text(self.location, "location", max_length=200))
        object.__setattr__(self, "condition", choice(self.condition, SEAL_CONDITIONS, "condition"))
        object.__setattr__(self, "observed_at", _timestamp(self.observed_at, "observed_at")[0])
        for field in ("observed_by", "seal_type"):
            object.__setattr__(self, field, _text(getattr(self, field), field, required=False, max_length=100))
        object.__setattr__(
            self, "notes", _text(self.notes, "notes", required=False, max_length=MAX_LONG_TEXT)
        )

    @classmethod
    def from_dict(cls, value: Any) -> "Seal":
        return cls(
            **_object(
                value,
                frozenset(
                    {
                        "seal_number", "location", "condition", "observed_at",
                        "observed_by", "seal_type", "notes",
                    }
                ),
                "Seal",
                required=("seal_number", "location", "condition", "observed_at"),
            )
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "seal_number": self.seal_number,
            "location": self.location,
            "condition": self.condition,
            "observed_at": self.observed_at,
            "observed_by": self.observed_by,
            "seal_type": self.seal_type,
            "notes": self.notes,
        }


def seal_inventory(seals: Any) -> dict[str, Any]:
    """Group recorded seals by number and visual condition (G-0029)."""
    items = _limited_list(seals, "seals")
    records = tuple(item if isinstance(item, Seal) else Seal.from_dict(item) for item in items)
    numbers = [record.seal_number for record in records]
    duplicates = sorted({number for number in numbers if numbers.count(number) > 1})
    by_condition = {
        condition: sum(1 for record in records if record.condition == condition)
        for condition in SEAL_CONDITIONS
    }
    return {
        "count": len(records),
        "by_condition": by_condition,
        "duplicate_numbers": duplicates,
        "seals": [record.to_dict() for record in records],
        "note": "Condition is the operator's visual report, not an instrumented measurement.",
    }


@dataclass(frozen=True)
class InspectionCheck:
    name: str
    result: str
    notes: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", _text(self.name, "name", max_length=200))
        object.__setattr__(self, "result", choice(self.result, CHECK_RESULTS, "result"))
        object.__setattr__(
            self, "notes", _text(self.notes, "notes", required=False, max_length=MAX_LONG_TEXT)
        )

    @classmethod
    def from_dict(cls, value: Any) -> "InspectionCheck":
        return cls(
            **_object(
                value,
                frozenset({"name", "result", "notes"}),
                "InspectionCheck",
                required=("name", "result"),
            )
        )

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "result": self.result, "notes": self.notes}


@dataclass(frozen=True)
class EnvelopeInspection:
    """Inspection of the outer envelope before or after transport (G-0030)."""

    phase: str
    envelope_id: str
    inspected_at: str
    checks: tuple[InspectionCheck, ...]
    inspected_by: str = ""
    notes: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "phase", choice(self.phase, ("before", "after"), "phase"))
        object.__setattr__(self, "envelope_id", _text(self.envelope_id, "envelope_id", max_length=100))
        object.__setattr__(self, "inspected_at", _timestamp(self.inspected_at, "inspected_at")[0])
        if not isinstance(self.checks, (tuple, list)):
            raise ValidationError("checks must be a list of inspection checks")
        checks = tuple(
            item if isinstance(item, InspectionCheck) else InspectionCheck.from_dict(item)
            for item in self.checks
        )
        if len({check.name for check in checks}) != len(checks):
            raise ValidationError("inspection check names must be unique")
        object.__setattr__(self, "checks", checks)
        object.__setattr__(self, "inspected_by", _text(self.inspected_by, "inspected_by", required=False, max_length=100))
        object.__setattr__(
            self, "notes", _text(self.notes, "notes", required=False, max_length=MAX_LONG_TEXT)
        )

    @classmethod
    def from_dict(cls, value: Any) -> "EnvelopeInspection":
        return cls(
            **_object(
                value,
                frozenset({"phase", "envelope_id", "inspected_at", "checks", "inspected_by", "notes"}),
                "EnvelopeInspection",
                required=("phase", "envelope_id", "inspected_at", "checks"),
            )
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "phase": self.phase,
            "envelope_id": self.envelope_id,
            "inspected_at": self.inspected_at,
            "checks": [check.to_dict() for check in self.checks],
            "inspected_by": self.inspected_by,
            "notes": self.notes,
        }


def compare_inspections(before: Any, after: Any) -> dict[str, Any]:
    """Compare before/after inspection forms for one envelope (G-0030)."""
    first = before if isinstance(before, EnvelopeInspection) else EnvelopeInspection.from_dict(before)
    second = after if isinstance(after, EnvelopeInspection) else EnvelopeInspection.from_dict(after)
    if first.phase != "before" or second.phase != "after":
        raise ValidationError("compare_inspections needs a 'before' and an 'after' form")
    if first.envelope_id != second.envelope_id:
        raise ValidationError("both inspection forms must describe the same envelope")
    first_checks = {check.name: check.result for check in first.checks}
    second_checks = {check.name: check.result for check in second.checks}
    differences = [
        {"name": name, "before": first_checks[name], "after": second_checks[name]}
        for name in sorted(set(first_checks) & set(second_checks))
        if first_checks[name] != second_checks[name]
    ]
    return {
        "envelope_id": first.envelope_id,
        "changed": bool(differences)
        or set(first_checks) != set(second_checks),
        "differences": differences,
        "added_checks": sorted(set(second_checks) - set(first_checks)),
        "removed_checks": sorted(set(first_checks) - set(second_checks)),
        "note": "An unchanged form does not prove that nothing happened in transit.",
    }


@dataclass(frozen=True)
class PhotoRecord:
    """One exterior photograph with its own hash (G-0031)."""

    photo_id: str
    reference: str
    sha256: str
    size_bytes: int
    captured_at: str
    media_type: str = "image/jpeg"
    description: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "photo_id", _text(self.photo_id, "photo_id", max_length=100))
        object.__setattr__(self, "reference", _text(self.reference, "reference", max_length=300))
        object.__setattr__(self, "sha256", _digest(self.sha256, "sha256"))
        object.__setattr__(
            self, "size_bytes", _integer(self.size_bytes, "size_bytes", 1, MAX_CAPACITY_BYTES)
        )
        object.__setattr__(self, "captured_at", _timestamp(self.captured_at, "captured_at")[0])
        object.__setattr__(self, "media_type", _text(self.media_type, "media_type", max_length=100))
        object.__setattr__(
            self, "description", _text(self.description, "description", required=False, max_length=MAX_LONG_TEXT)
        )

    @classmethod
    def from_dict(cls, value: Any) -> "PhotoRecord":
        return cls(
            **_object(
                value,
                frozenset(
                    {
                        "photo_id", "reference", "sha256", "size_bytes",
                        "captured_at", "media_type", "description",
                    }
                ),
                "PhotoRecord",
                required=("photo_id", "reference", "sha256", "size_bytes", "captured_at"),
            )
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "photo_id": self.photo_id,
            "reference": self.reference,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "captured_at": self.captured_at,
            "media_type": self.media_type,
            "description": self.description,
        }


def hash_photo(data: Any, *, photo_id: Any, reference: Any, captured_at: Any, **extra: Any) -> PhotoRecord:
    """Hash photograph bytes supplied by the caller (G-0031).

    The image is not decoded or opened from a path: only its bytes are hashed,
    so no viewer, metadata parser or external tool is involved.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ValidationError("photo data must be bytes")
    payload = bytes(data)
    if not payload:
        raise ValidationError("photo data must not be empty")
    allowed = frozenset({"media_type", "description"})
    unknown = set(extra) - allowed
    if unknown:
        raise ValidationError(f"unknown field(s): {', '.join(sorted(unknown))}")
    return PhotoRecord(
        photo_id=photo_id,
        reference=reference,
        sha256=hashlib.sha256(payload).hexdigest(),
        size_bytes=len(payload),
        captured_at=captured_at,
        media_type=extra.get("media_type", "image/jpeg"),
        description=extra.get("description", ""),
    )


def photo_inventory(photos: Any) -> dict[str, Any]:
    """Summarise exterior photographs and flag duplicate hashes (G-0031)."""
    items = _limited_list(photos, "photos")
    records = tuple(
        item if isinstance(item, PhotoRecord) else PhotoRecord.from_dict(item) for item in items
    )
    digests = [record.sha256 for record in records]
    return {
        "count": len(records),
        "total_bytes": sum(record.size_bytes for record in records),
        "unique_hashes": len(set(digests)),
        "duplicate_hashes": sorted({digest for digest in digests if digests.count(digest) > 1}),
        "photos": [record.to_dict() for record in records],
        "note": "Hashes cover the exact supplied bytes; no image content is inspected.",
    }


# ---------------------------------------------------------------------------
# G-0032 / G-0033: preparation and adapters
# ---------------------------------------------------------------------------

_MEDIA_CHECKS: tuple[tuple[str, str], ...] = (
    ("power", "Power supply and uninterrupted source confirmed"),
    ("cables", "Data cables inspected and recorded"),
    ("adapters", "Interface adapters identified and recorded"),
    ("write_blocker", "Write-protection verified where policy requires it"),
    ("destination", "Destination capacity validated before acquisition"),
    ("labels", "Envelope and evidence labels prepared"),
)


def build_media_checklist() -> dict[str, Any]:
    """Create a fresh media preparation checklist (G-0032)."""
    return {
        "schema_version": SCHEMA_VERSION,
        "items": [
            {"id": identifier, "label": label, "status": "pending", "notes": ""}
            for identifier, label in _MEDIA_CHECKS
        ],
        "note": "A local working document; nothing here changes a device or a case.",
    }


def update_media_checklist(checklist: Any, updates: Any) -> dict[str, Any]:
    """Return a new checklist with validated statuses and notes (G-0032).

    Every item is validated and copied explicitly rather than through a JSON
    round trip: non-serialisable values and non-object items are rejected with
    ``ValidationError`` instead of escaping as ``TypeError``/``AttributeError``.
    The input mapping is never mutated.
    """
    if not isinstance(checklist, Mapping):
        raise ValidationError("checklist must be a mapping")
    items = checklist.get("items")
    if not isinstance(items, list):
        raise ValidationError("checklist items must be a list")
    if len(items) > MAX_ITEMS:
        raise ValidationError(f"checklist exceeds {MAX_ITEMS} items")
    if not isinstance(updates, Mapping):
        raise ValidationError("updates must be a mapping")

    clean_items: list[dict[str, Any]] = []
    known: set[str] = set()
    for index, item in enumerate(items, 1):
        if not isinstance(item, Mapping):
            raise ValidationError(f"checklist item {index} must be an object")
        identifier = _text(item.get("id"), f"checklist item {index} id", max_length=100)
        if identifier in known:
            raise ValidationError(f"duplicate checklist item id: {identifier}")
        known.add(identifier)
        clean = dict(item)
        clean["id"] = identifier
        clean["label"] = _text(
            item.get("label", ""), f"checklist item {identifier} label",
            required=False, max_length=MAX_TEXT,
        )
        clean["status"] = choice(item.get("status", "pending"), CHECKLIST_STATUSES, "status")
        clean["notes"] = _text(
            item.get("notes", ""), f"checklist item {identifier} notes",
            required=False, max_length=MAX_LONG_TEXT,
        )
        clean_items.append(clean)

    if set(updates) - known:
        raise ValidationError(f"unknown checklist item(s): {sorted(set(updates) - known)}")
    result = dict(checklist)
    result["items"] = clean_items
    for item in clean_items:
        if item["id"] not in updates:
            continue
        change = updates[item["id"]]
        if isinstance(change, str):
            change = {"status": change}
        if not isinstance(change, Mapping):
            raise ValidationError(f"update for {item['id']} must be a mapping or status string")
        item["status"] = choice(change.get("status", item["status"]), CHECKLIST_STATUSES, "status")
        item["notes"] = _text(
            change.get("notes", item["notes"]), "notes",
            required=False, max_length=MAX_LONG_TEXT,
        )
    return result


def checklist_status(checklist: Any) -> dict[str, Any]:
    """Summarise a preparation checklist without mutating it (G-0032)."""
    if not isinstance(checklist, Mapping) or not isinstance(checklist.get("items"), list):
        raise ValidationError("checklist must contain an items list")
    items = checklist["items"]
    if len(items) > MAX_ITEMS:
        raise ValidationError(f"checklist exceeds {MAX_ITEMS} items")
    counts = {status: 0 for status in CHECKLIST_STATUSES}
    for item in items:
        if not isinstance(item, Mapping):
            raise ValidationError("checklist items must be objects")
        counts[choice(item.get("status", "pending"), CHECKLIST_STATUSES, "status")] += 1
    return {
        "counts": counts,
        "total": len(items),
        "ready": counts["done"] + counts["not_applicable"] == len(items),
        "outstanding": [
            item.get("id") for item in items if item.get("status") in ("pending", "blocked")
        ],
    }


@dataclass(frozen=True)
class Adapter:
    """An interface adapter used during acquisition (G-0033)."""

    identifier: str
    kind: str
    used_for: str = ""
    notes: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "identifier", _text(self.identifier, "identifier", max_length=200))
        object.__setattr__(self, "kind", choice(self.kind, (
            "usb", "usb-c", "sata", "nvme", "ide", "scsi", "ethernet", "other"
        ), "kind"))
        object.__setattr__(self, "used_for", _text(self.used_for, "used_for", required=False, max_length=MAX_TEXT))
        object.__setattr__(
            self, "notes", _text(self.notes, "notes", required=False, max_length=MAX_LONG_TEXT)
        )

    @classmethod
    def from_dict(cls, value: Any) -> "Adapter":
        return cls(
            **_object(
                value,
                frozenset({"identifier", "kind", "used_for", "notes"}),
                "Adapter",
                required=("identifier", "kind"),
            )
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "identifier": self.identifier,
            "kind": self.kind,
            "used_for": self.used_for,
            "notes": self.notes,
        }


def adapter_inventory(adapters: Any) -> dict[str, Any]:
    """Group adapters by interface kind and flag repeated identifiers (G-0033)."""
    items = _limited_list(adapters, "adapters")
    records = tuple(item if isinstance(item, Adapter) else Adapter.from_dict(item) for item in items)
    identifiers = [record.identifier for record in records]
    by_kind: dict[str, int] = {}
    for record in records:
        by_kind[record.kind] = by_kind.get(record.kind, 0) + 1
    return {
        "count": len(records),
        "by_kind": dict(sorted(by_kind.items())),
        "duplicate_identifiers": sorted(
            {value for value in identifiers if identifiers.count(value) > 1}
        ),
        "adapters": [record.to_dict() for record in records],
        "note": "Identifiers describe equipment, not people or accounts.",
    }


# ---------------------------------------------------------------------------
# G-0034: destination capacity
# ---------------------------------------------------------------------------


def check_destination_capacity(
    required_bytes: Any,
    destination: Any = None,
    *,
    available_bytes: Any = None,
    reserve_bytes: Any = 0,
) -> dict[str, Any]:
    """Check free destination space before a large acquisition (G-0034).

    With ``available_bytes`` the check is pure. Otherwise the free space of
    ``destination`` is read with ``shutil.disk_usage``; the path is never
    created or written to. ``reserve_bytes`` accounts for temporary indices
    and verification copies the caller expects to need.
    """
    required = _integer(required_bytes, "required_bytes", 1, MAX_CAPACITY_BYTES)
    reserve = _integer(reserve_bytes, "reserve_bytes", 0, MAX_CAPACITY_BYTES)
    if isinstance(destination, os.PathLike):
        destination = os.fspath(destination)
    if available_bytes is not None:
        available = _integer(available_bytes, "available_bytes", 0, MAX_CAPACITY_BYTES)
        source = "caller"
        destination_text = _text(destination, "destination", required=False, max_length=MAX_PATH) if destination is not None else ""
    else:
        if destination is None:
            raise ValidationError("destination is required when available_bytes is not supplied")
        destination_text = _text(destination, "destination", max_length=MAX_PATH)
        try:
            available = shutil.disk_usage(destination_text).free
        except OSError as exc:
            raise ValidationError(f"cannot read free space for destination: {exc}") from exc
        source = "disk_usage"
    needed = required + reserve
    shortfall = max(0, needed - available)
    return {
        "sufficient": shortfall == 0,
        "required_bytes": required,
        "reserve_bytes": reserve,
        "needed_bytes": needed,
        "available_bytes": available,
        "headroom_bytes": max(0, available - needed),
        "shortfall_bytes": shortfall,
        "source": source,
        "destination": destination_text,
        "checked_at": _now(),
        "note": (
            "A passing check describes free space at the moment of the call; "
            "it does not reserve space or guarantee later availability."
        ),
    }


# ---------------------------------------------------------------------------
# Deterministic JSON serialisation
# ---------------------------------------------------------------------------

_RECORDS = (
    BlockSpan, BlockMap, TransferItem, TransferReceipt, Seal,
    InspectionCheck, EnvelopeInspection, PhotoRecord, Adapter,
)


def workflow_to_json(value: Any) -> str:
    """Serialise one workflow record to deterministic JSON text."""
    return json_records(value, _RECORDS, "acquisition workflow record")


to_json = workflow_to_json  # W8-FIX-01: compat alias for the shared name
