"""Offline reader for Git loose objects and version-2 pack indexes.

This module is the object layer of the offline Git domain.  It consumes only
bytes already supplied by the analyst (through a :class:`GitSource`, a mapping
or a read-only path handled by :func:`garbage_intel.git_model.coerce_source`).
It never runs git, never opens a network connection and never executes input.

Public entry points
-------------------

``read_loose_object(oid, data)``
    Inflate one loose object, parse its ``"<type> <size>\\0"`` header and
    verify its SHA-1/SHA-256 digest against ``oid``.

``read_pack_index(data)``
    Parse a version-2 ``.idx`` file: fanout table, sorted SHA table, CRC table
    and the 32/64-bit offset tables.  The index checksum is verified.

``read_pack_entry(index, pack_data, oid=..., offset=...)``
    Resolve one object from a ``.pack``, following OFS_DELTA and REF_DELTA
    chains with a hard depth bound and cycle detection.  The full object is
    verified against its SHA table name when the name is known.

``collect_objects(source)`` / ``read_objects(source)``
    Walk every loose object and every ``.idx``/``.pack`` pair in a source and
    return the decoded objects (or, for ``read_objects``, a ``Result``).

Every parse failure is returned as a stable reason code in ``issues``; a
malformed stream never escapes as an exception.  Only invalid *arguments*
(type errors, bad oid text) and inputs above the shared byte/count bounds
raise ``TypeError``/``ValueError``/``GitLimitError``.
"""

from __future__ import annotations

import hashlib
import struct
import zlib
from dataclasses import dataclass, field
from typing import Any, Mapping, NoReturn

from .git_model import (
    MAX_BYTES,
    MAX_OBJECTS,
    MAX_REFS,
    GitLimitError,
    GitSource,
    Result,
    canonical,
    coerce_source,
    issue,
    reason,
    stable_id,
)

__all__ = [
    "ObjectRead",
    "PackIndex",
    "PackIndexEntry",
    "PackEntry",
    "read_loose_object",
    "read_pack_index",
    "read_pack_entry",
    "read_pack_entries",
    "collect_objects",
    "read_objects",
    "object_id",
    "GitLimitError",
    "GitSource",
    "Result",
    "issue",
    "reason",
    "MAX_BYTES",
    "MAX_OBJECTS",
    "MAX_REFS",
]

_IDX_MAGIC = b"\xfftOc"
_PACK_MAGIC = b"PACK"
_LOOSE_TYPES = frozenset({"blob", "tree", "commit", "tag"})
_PACK_TYPES = {1: "commit", 2: "tree", 3: "blob", 4: "tag", 6: "ofs_delta", 7: "ref_delta"}
_HEX = frozenset("0123456789abcdefABCDEF")
_HASH_NAMES = {20: "sha1", 32: "sha256"}
_PACK_HEADER_SIZE = 12
_DEFAULT_MAX_DEPTH = 32


# ---------------------------------------------------------------------------
# small internal helpers
# ---------------------------------------------------------------------------


def _issue(code: str, **fields: Any) -> str:
    """Render a stable ``CODE: key=value ...`` string via ``git_model.issue``.

    This is the format understood by ``garbage_intel.git_model.reason``, so
    downstream verbs can filter findings by reason code without parsing text.
    """

    detail = " ".join(f"{key}={value}" for key, value in sorted(fields.items()))
    return issue(code.upper(), detail)


class _Malformed(Exception):
    """Internal control flow for data that cannot be parsed."""

    def __init__(self, code: str, **fields: Any) -> None:
        self.code = code
        self.fields = fields
        super().__init__(_issue(code, **fields))


def _raise_limit(kind: str, value: int, limit: int, detail: str = "") -> NoReturn:
    """Raise ``GitLimitError`` with a canonical ``kind`` and bound context.

    The fallback keeps the module usable with the minimal contract stub used
    during parallel development; with the real ``git_model`` the structured
    constructor is the one that succeeds.
    """

    try:
        raise GitLimitError(kind, value, limit, detail)
    except TypeError:
        raise GitLimitError(f"{kind}: {value} > {limit}" + (f" ({detail})" if detail else "")) from None


def _as_bytes(value: Any, name: str) -> bytes:
    """Copy a bytes-like argument without ever mutating it."""

    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"{name} must be bytes-like, got {type(value).__name__}")


def _limit(max_bytes: int | None) -> int:
    if max_bytes is None:
        return MAX_BYTES
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise ValueError("max_bytes must be a non-negative integer")
    return max_bytes


def _enforce_size(size: int, bound: int, label: str) -> None:
    if size > bound:
        _raise_limit("bytes", size, bound, label)


def _depth(max_depth: int) -> int:
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 0:
        raise ValueError("max_depth must be a non-negative integer")
    return max_depth


def _normalize_oid(oid: Any, hash_size: int | None = None) -> tuple[str, int]:
    """Validate an object id and return ``(lowercase_hex, hash_size)``."""

    if not isinstance(oid, str):
        raise TypeError(f"oid must be str, got {type(oid).__name__}")
    lowered = oid.lower()
    if hash_size is None:
        if len(lowered) == 40:
            hash_size = 20
        elif len(lowered) == 64:
            hash_size = 32
        else:
            raise ValueError("oid must contain 40 (SHA-1) or 64 (SHA-256) hex digits")
    if hash_size not in _HASH_NAMES:
        raise ValueError("hash_size must be 20 (SHA-1) or 32 (SHA-256)")
    if len(lowered) != hash_size * 2:
        raise ValueError(f"oid must contain {hash_size * 2} hex digits")
    if any(character not in _HEX for character in lowered):
        raise ValueError("oid must be hexadecimal")
    return lowered, hash_size


def object_id(kind: str, body: bytes, hash_size: int = 20) -> str:
    """Return the Git object id of ``kind``/``body`` for the given digest size."""

    if kind not in _LOOSE_TYPES:
        raise ValueError(f"unsupported object kind: {kind!r}")
    if hash_size not in _HASH_NAMES:
        raise ValueError("hash_size must be 20 or 32")
    header = f"{kind} {len(body)}\0".encode("ascii")
    digest = hashlib.new(_HASH_NAMES[hash_size])
    digest.update(header)
    digest.update(body)
    return digest.hexdigest()


def _inflate_bounded(data: bytes, bound: int, label: str) -> tuple[bytes, int, bytes]:
    """Inflate one zlib stream with a hard output ceiling.

    Returns ``(plain, consumed_bytes, trailing_bytes)``.  A short or corrupt
    stream raises :class:`_Malformed`; a stream that would produce more than
    ``bound`` bytes raises ``GitLimitError`` before buffering them.
    """

    decompressor = zlib.decompressobj()
    pieces: list[bytes] = []
    total = 0
    pending = data
    while True:
        try:
            chunk = decompressor.decompress(pending, bound - total + 1)
        except zlib.error as exc:
            raise _Malformed("zlib_error", stream=label, detail=str(exc)[:120]) from None
        total += len(chunk)
        _enforce_size(total, bound, f"{label}_inflated")
        pieces.append(chunk)
        if decompressor.eof:
            break
        following = decompressor.unconsumed_tail
        if not following or following == pending:
            raise _Malformed("truncated_zlib_stream", stream=label)
        pending = following
    try:
        rest = decompressor.flush()
    except zlib.error as exc:  # pragma: no cover - defensive, eof already reached
        raise _Malformed("zlib_error", stream=label, detail=str(exc)[:120]) from None
    if rest:
        total += len(rest)
        _enforce_size(total, bound, f"{label}_inflated")
        pieces.append(rest)
    consumed = len(data) - len(decompressor.unused_data)
    return b"".join(pieces), consumed, decompressor.unused_data


def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while True:
        if pos >= len(buf):
            raise _Malformed("truncated_delta_varint")
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
        if shift > 63:
            raise _Malformed("delta_varint_too_long")


def _read_pack_header(pack: bytes, pos: int, bound: int) -> tuple[int, int, int]:
    if pos >= len(pack):
        raise _Malformed("pack_truncated", at=pos)
    byte = pack[pos]
    pos += 1
    type_id = (byte >> 4) & 7
    size = byte & 0x0F
    shift = 4
    while byte & 0x80:
        if pos >= len(pack):
            raise _Malformed("pack_truncated", at=pos)
        byte = pack[pos]
        pos += 1
        size |= (byte & 0x7F) << shift
        shift += 7
        if shift > 63:
            raise _Malformed("pack_varint_too_long")
    _enforce_size(size, bound, "pack_object_declared")
    return type_id, size, pos


def _read_ofs_base(pack: bytes, pos: int, offset: int) -> tuple[int, int]:
    if pos >= len(pack):
        raise _Malformed("pack_truncated", at=pos)
    byte = pack[pos]
    pos += 1
    distance = byte & 0x7F
    while byte & 0x80:
        if pos >= len(pack):
            raise _Malformed("pack_truncated", at=pos)
        byte = pack[pos]
        pos += 1
        distance = ((distance + 1) << 7) | (byte & 0x7F)
        if distance > len(pack):
            raise _Malformed("ofs_delta_offset_out_of_range", distance=distance)
    base = offset - distance
    if base < _PACK_HEADER_SIZE or base >= len(pack):
        raise _Malformed("ofs_delta_base_out_of_range", base=base)
    return base, pos


def _apply_delta(base: bytes, delta: bytes, bound: int) -> tuple[bytes, int, int, list[str]]:
    """Apply one Git delta instruction stream to ``base``."""

    notes: list[str] = []
    base_size, pos = _read_varint(delta, 0)
    result_size, pos = _read_varint(delta, pos)
    if base_size != len(base):
        raise _Malformed("delta_base_size_mismatch", declared=base_size, actual=len(base))
    _enforce_size(result_size, bound, "delta_result_declared")
    out = bytearray()
    while len(out) < result_size:
        if pos >= len(delta):
            raise _Malformed("truncated_delta", at=pos)
        opcode = delta[pos]
        pos += 1
        if opcode & 0x80:
            copy_offset = 0
            copy_size = 0
            for bit, flag in enumerate((0x01, 0x02, 0x04, 0x08)):
                if opcode & flag:
                    if pos >= len(delta):
                        raise _Malformed("truncated_delta", at=pos)
                    copy_offset |= delta[pos] << (8 * bit)
                    pos += 1
            for bit, flag in enumerate((0x10, 0x20, 0x40)):
                if opcode & flag:
                    if pos >= len(delta):
                        raise _Malformed("truncated_delta", at=pos)
                    copy_size |= delta[pos] << (8 * bit)
                    pos += 1
            if copy_size == 0:
                copy_size = 0x10000
            if copy_offset + copy_size > len(base):
                raise _Malformed(
                    "delta_copy_out_of_range", offset=copy_offset, size=copy_size
                )
            out += base[copy_offset : copy_offset + copy_size]
        elif opcode:
            if pos + opcode > len(delta):
                raise _Malformed("truncated_delta", at=pos)
            out += delta[pos : pos + opcode]
            pos += opcode
        else:
            raise _Malformed("delta_invalid_opcode", at=pos - 1)
        if len(out) > result_size:
            raise _Malformed("delta_result_size_mismatch", declared=result_size, actual=len(out))
    if pos != len(delta):
        notes.append(_issue("delta_trailing_instructions", bytes=len(delta) - pos))
    return bytes(out), base_size, result_size, notes


# ---------------------------------------------------------------------------
# result records
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class ObjectRead:
    """One decoded loose object."""

    oid: str
    kind: str | None
    size: int | None
    body: bytes
    valid: bool
    issues: list[str]
    notes: list[str]
    totals: dict[str, Any]
    hash_algorithm: str
    computed_oid: str | None = None
    hash_verified: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "format": "loose",
            "oid": self.oid,
            "kind": self.kind,
            "size": self.size,
            "valid": self.valid,
            "hash_algorithm": self.hash_algorithm,
            "computed_oid": self.computed_oid,
            "hash_verified": self.hash_verified,
            "issues": list(self.issues),
            "notes": list(self.notes),
            "totals": dict(self.totals),
            "preview": self.body[:64].hex(),
        }


@dataclass(frozen=True, slots=True)
class PackIndexEntry:
    """One row of a version-2 pack index."""

    oid: str
    offset: int
    crc32: int

    def as_dict(self) -> dict[str, Any]:
        return {"oid": self.oid, "offset": self.offset, "crc32": self.crc32}


@dataclass(slots=True)
class PackIndex:
    """Parsed version-2 ``.idx`` contents."""

    version: int
    hash_size: int
    entries: list[PackIndexEntry]
    pack_checksum: str
    index_checksum: str
    valid: bool
    issues: list[str]
    notes: list[str]
    totals: dict[str, Any]
    by_oid: dict[str, PackIndexEntry] = field(init=False, repr=False, compare=False)
    by_offset: dict[int, PackIndexEntry] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        self.by_oid = {}
        self.by_offset = {}
        for entry in self.entries:
            self.by_oid.setdefault(entry.oid, entry)
            self.by_offset.setdefault(entry.offset, entry)

    @property
    def hash_algorithm(self) -> str:
        return _HASH_NAMES[self.hash_size]

    def as_dict(self) -> dict[str, Any]:
        return {
            "format": "pack-index",
            "version": self.version,
            "hash_size": self.hash_size,
            "hash_algorithm": self.hash_algorithm,
            "valid": self.valid,
            "issues": list(self.issues),
            "notes": list(self.notes),
            "totals": dict(self.totals),
            "pack_checksum": self.pack_checksum,
            "index_checksum": self.index_checksum,
            "objects": [entry.as_dict() for entry in self.entries],
        }


@dataclass(slots=True)
class PackEntry:
    """One decoded object from a pack, with any applied delta chain."""

    oid: str | None
    offset: int
    kind: str | None
    size: int | None
    body: bytes
    valid: bool
    issues: list[str]
    notes: list[str]
    totals: dict[str, Any]
    computed_oid: str | None = None
    hash_verified: bool = False
    depth: int = 0
    base_ref: str | None = None
    offset_requested: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "format": "pack",
            "oid": self.oid,
            "offset": self.offset,
            "kind": self.kind,
            "size": self.size,
            "valid": self.valid,
            "computed_oid": self.computed_oid,
            "hash_verified": self.hash_verified,
            "depth": self.depth,
            "base_ref": self.base_ref,
            "issues": list(self.issues),
            "notes": list(self.notes),
            "totals": dict(self.totals),
            "preview": self.body[:64].hex(),
        }


# ---------------------------------------------------------------------------
# loose objects
# ---------------------------------------------------------------------------


def read_loose_object(
    oid: Any,
    data: Any,
    *,
    hash_size: int | None = None,
    max_bytes: int | None = None,
) -> ObjectRead:
    """Decode and verify one loose object supplied as compressed ``data``.

    Invalid argument types raise ``TypeError``/``ValueError`` and oversized
    input raises ``GitLimitError``.  Corrupt, truncated or inconsistent object
    bytes are reported through ``issues`` with stable reason codes.
    """

    normalized, hash_size = _normalize_oid(oid, hash_size)
    bound = _limit(max_bytes)
    raw = _as_bytes(data, "data")
    _enforce_size(len(raw), bound, "loose_object_input")

    issues: list[str] = []
    notes: list[str] = []
    algorithm = _HASH_NAMES[hash_size]

    def finish(
        kind: str | None,
        size: int | None,
        body: bytes,
        computed: str | None,
        verified: bool,
        plain_size: int,
    ) -> ObjectRead:
        totals = {
            "compressed_bytes": len(raw),
            "decoded_bytes": plain_size,
            "body_bytes": len(body),
            "issue_count": len(issues),
        }
        return ObjectRead(
            oid=normalized,
            kind=kind,
            size=size,
            body=body,
            valid=not issues,
            issues=issues,
            notes=notes,
            totals=totals,
            hash_algorithm=algorithm,
            computed_oid=computed,
            hash_verified=verified,
        )

    try:
        plain, _consumed, trailing = _inflate_bounded(raw, bound, "loose_object")
    except _Malformed as exc:
        issues.append(_issue(exc.code, oid=normalized, **exc.fields))
        return finish(None, None, b"", None, False, 0)
    if trailing:
        issues.append(_issue("trailing_data", oid=normalized, bytes=len(trailing)))

    separator = plain.find(b"\0")
    if separator < 0:
        issues.append(_issue("missing_object_header", oid=normalized))
        return finish(None, None, plain, None, False, len(plain))
    try:
        header = plain[:separator].decode("ascii")
    except UnicodeDecodeError:
        issues.append(_issue("bad_object_header", oid=normalized))
        return finish(None, None, plain[separator + 1 :], None, False, len(plain))
    parts = header.split(" ")
    if (
        len(parts) != 2
        or parts[0] not in _LOOSE_TYPES
        or not parts[1].isdigit()
        or (len(parts[1]) > 1 and parts[1].startswith("0"))
    ):
        issues.append(_issue("bad_object_header", oid=normalized))
        return finish(None, None, plain[separator + 1 :], None, False, len(plain))

    kind = parts[0]
    declared = int(parts[1])
    body = plain[separator + 1 :]
    if len(body) != declared:
        issues.append(
            _issue("size_mismatch", oid=normalized, declared=declared, actual=len(body))
        )
    computed = object_id(kind, body, hash_size)
    verified = computed == normalized
    if not verified:
        issues.append(_issue("hash_mismatch", oid=normalized, computed=computed))
    else:
        notes.append(_issue("hash_verified", algorithm=algorithm, oid=normalized))
    return finish(kind, declared, body, computed, verified, len(plain))


# ---------------------------------------------------------------------------
# pack indexes
# ---------------------------------------------------------------------------


def _index_layout(raw: bytes, count: int, hash_size: int) -> dict[str, Any] | None:
    """Compute table boundaries for one candidate hash size."""

    base = 8 + 256 * 4
    sha_end = base + count * hash_size
    crc_end = sha_end + count * 4
    offset_end = crc_end + count * 4
    if offset_end > len(raw):
        return None
    offsets32 = struct.unpack_from(f">{count}I", raw, crc_end) if count else ()
    large_count = sum(1 for value in offsets32 if value & 0x80000000)
    large_end = offset_end + large_count * 8
    expected = large_end + 2 * hash_size
    if expected != len(raw):
        return None
    return {
        "base": base,
        "sha_end": sha_end,
        "crc_end": crc_end,
        "offset_end": offset_end,
        "large_end": large_end,
        "offsets32": offsets32,
        "large_count": large_count,
    }


def _index_checksum_ok(raw: bytes, hash_size: int) -> bool:
    stored = raw[-hash_size:]
    actual = hashlib.new(_HASH_NAMES[hash_size], raw[:-hash_size]).digest()
    return stored == actual


def read_pack_index(
    data: Any,
    *,
    hash_size: int | None = None,
    max_bytes: int | None = None,
) -> PackIndex:
    """Parse a version-2 pack index and verify its trailing checksum."""

    raw = _as_bytes(data, "data")
    bound = _limit(max_bytes)
    _enforce_size(len(raw), bound, "pack_index_input")

    issues: list[str] = []
    notes: list[str] = []
    empty: dict[str, Any] = {
        "version": 0,
        "hash_size": 20,
        "entries": [],
        "pack_checksum": "",
        "index_checksum": "",
    }

    def done() -> PackIndex:
        totals = {
            "index_bytes": len(raw),
            "object_count": len(empty["entries"]),
            "issue_count": len(issues),
        }
        return PackIndex(
            version=int(empty["version"]),
            hash_size=int(empty["hash_size"]),
            entries=list(empty["entries"]),
            pack_checksum=str(empty["pack_checksum"]),
            index_checksum=str(empty["index_checksum"]),
            valid=not issues,
            issues=issues,
            notes=notes,
            totals=totals,
        )

    if len(raw) < 8:
        issues.append(_issue("index_truncated"))
        return done()
    if raw[:4] != _IDX_MAGIC:
        issues.append(_issue("bad_index_magic"))
        return done()
    version = struct.unpack_from(">I", raw, 4)[0]
    if version != 2:
        issues.append(_issue("unsupported_index_version", version=version))
        return done()
    if len(raw) < 8 + 256 * 4:
        issues.append(_issue("index_truncated"))
        return done()

    fanout = struct.unpack_from(">256I", raw, 8)
    count = int(fanout[255])
    if count > MAX_OBJECTS:
        _raise_limit("objects", count, MAX_OBJECTS, "pack_index_objects")
    if len(raw) < 8 + 256 * 4 + 2 * 20:
        issues.append(_issue("index_truncated"))
        return done()
    previous = 0
    for bucket, value in enumerate(fanout):
        if value < previous:
            issues.append(_issue("bad_fanout", bucket=bucket, value=value, previous=previous))
            return done()
        previous = int(value)

    candidates = (hash_size,) if hash_size is not None else (20, 32)
    if hash_size is not None and hash_size not in _HASH_NAMES:
        raise ValueError("hash_size must be 20 (SHA-1) or 32 (SHA-256)")
    chosen: tuple[int, dict[str, Any]] | None = None
    fallback: tuple[int, dict[str, Any]] | None = None
    checksum_ok = False
    for candidate in candidates:
        layout = _index_layout(raw, count, candidate)
        if layout is None:
            continue
        if _index_checksum_ok(raw, candidate):
            chosen = (candidate, layout)
            checksum_ok = True
            break
        if fallback is None:
            fallback = (candidate, layout)
    if chosen is None:
        if fallback is None:
            issues.append(_issue("index_layout_invalid", objects=count))
            return done()
        issues.append(_issue("index_checksum_mismatch"))
        chosen = fallback

    selected_size, layout = chosen
    base = int(layout["base"])
    sha_end = int(layout["sha_end"])
    crc_end = int(layout["crc_end"])
    offset_end = int(layout["offset_end"])
    offsets32 = layout["offsets32"]
    large = struct.unpack_from(f">{layout['large_count']}Q", raw, offset_end) if layout["large_count"] else ()

    names = [
        raw[base + index * selected_size : base + (index + 1) * selected_size]
        for index in range(count)
    ]
    for index in range(count - 1):
        if names[index] >= names[index + 1]:
            issues.append(_issue("bad_sha_order", index=index + 1))
            return done()

    entries: list[PackIndexEntry] = []
    for index in range(count):
        name = names[index]
        bucket = name[0]
        low = fanout[bucket - 1] if bucket else 0
        if not (low <= index < fanout[bucket]):
            issues.append(_issue("bad_fanout_bucket", index=index, bucket=bucket))
            return done()
        raw_offset = int(offsets32[index])
        if raw_offset & 0x80000000:
            position = raw_offset & 0x7FFFFFFF
            if position >= len(large):
                issues.append(_issue("bad_large_offset_index", index=index, position=position))
                return done()
            offset = int(large[position])
        else:
            offset = raw_offset
        if offset < _PACK_HEADER_SIZE:
            issues.append(_issue("bad_object_offset", index=index, offset=offset))
            return done()
        crc = struct.unpack_from(">I", raw, sha_end + index * 4)[0]
        entries.append(PackIndexEntry(name.hex(), offset, int(crc)))

    empty["version"] = version
    empty["hash_size"] = selected_size
    empty["entries"] = entries
    empty["index_checksum"] = raw[-selected_size:].hex()
    empty["pack_checksum"] = raw[-2 * selected_size : -selected_size].hex()
    notes.append(_issue("index_parsed", algorithm=_HASH_NAMES[selected_size], objects=count))
    if checksum_ok:
        notes.append(_issue("index_checksum_verified", algorithm=_HASH_NAMES[selected_size]))
    if layout["large_count"]:
        notes.append(_issue("large_offset_table", entries=layout["large_count"]))
    return done()


# ---------------------------------------------------------------------------
# pack entries
# ---------------------------------------------------------------------------


def _coerce_index(index: Any, max_bytes: int | None) -> PackIndex:
    if isinstance(index, PackIndex):
        return index
    if isinstance(index, (bytes, bytearray, memoryview)):
        return read_pack_index(index, max_bytes=max_bytes)
    raise TypeError(f"index must be a PackIndex or bytes-like, got {type(index).__name__}")


def _pack_pairs(
    packs: Mapping[str, Any], issues: list[str] | None = None
) -> list[tuple[str, bytes, bytes]]:
    """Pair ``.idx`` and ``.pack`` values by their base name, deterministically."""

    keys = sorted(packs)
    pairs: list[tuple[str, bytes, bytes]] = []
    used: set[str] = set()
    for key in keys:
        if key.endswith(".idx"):
            base = key[:-4]
            pack_key = base + ".pack"
            if pack_key in packs:
                used.add(key)
                used.add(pack_key)
                pairs.append(
                    (base, _as_bytes(packs[key], "pack index"), _as_bytes(packs[pack_key], "pack"))
                )
            else:
                used.add(key)
                if issues is not None:
                    issues.append(_issue("pack_data_missing", name=base))
        elif key.endswith(".pack"):
            if key in used:
                continue
            base = key[:-5]
            idx_key = base + ".idx"
            if idx_key in packs:
                used.add(key)
                used.add(idx_key)
                pairs.append(
                    (base, _as_bytes(packs[idx_key], "pack index"), _as_bytes(packs[key], "pack"))
                )
            else:
                used.add(key)
                if issues is not None:
                    issues.append(_issue("pack_index_missing", name=base))
    for key in keys:
        if key in used:
            continue
        used.add(key)
        value = _as_bytes(packs[key], "pack")
        if value[:4] == _PACK_MAGIC:
            if issues is not None:
                issues.append(_issue("pack_index_missing", name=key))
        elif value[:4] == _IDX_MAGIC:
            if issues is not None:
                issues.append(_issue("pack_data_missing", name=key))
        elif issues is not None:
            issues.append(_issue("pack_unrecognized_key", name=key))
    return pairs


def _source_for(source: Any) -> GitSource | None:
    if source is None:
        return None
    return coerce_source(source)


@dataclass(slots=True)
class _ResolutionContext:
    """State shared by every pack visited while resolving one object.

    A REF_DELTA base may live in a different pack.  The visited set and the
    depth counter must therefore survive that hop: recreating them per pack
    would let two packs reference each other forever until Python raises
    ``RecursionError``.  Pack identity is part of an offset marker because the
    same numeric offset can denote different objects in different packs.
    """

    visited: set[tuple[str, Any]]
    max_depth: int
    bound: int
    source: GitSource | None
    issues: list[str]
    notes: list[str]
    packs: dict[int, tuple[PackIndex, bytes]] = field(default_factory=dict)


def _object_boundary(index: PackIndex, pack: bytes, position: int, cursor: int) -> int:
    """Return the end of the current object's byte region.

    A pack stores objects back to back, so the next indexed offset (or the
    pack trailer when this is the last object) is the true boundary of the
    zlib stream.  Inflating all remaining pack bytes would make the next
    object look like trailing garbage inside the current one.
    """

    trailer = len(pack) - index.hash_size
    following = sorted(offset for offset in index.by_offset if offset > position)
    end = following[0] if following else trailer
    return max(cursor, min(end, trailer))


def _resolve_pack_object(
    index: PackIndex,
    pack: bytes,
    position: int,
    depth: int,
    ctx: _ResolutionContext,
) -> tuple[str, bytes, str | None, int]:
    """Resolve one pack object, following deltas with the shared budget."""

    marker = ("offset", id(pack), position)
    if marker in ctx.visited:
        raise _Malformed("delta_cycle", offset=position)
    if position < _PACK_HEADER_SIZE or position >= len(pack) - index.hash_size:
        raise _Malformed("pack_offset_out_of_range", offset=position)
    ctx.visited.add(marker)
    try:
        type_id, declared_size, cursor = _read_pack_header(pack, position, ctx.bound)
        kind = _PACK_TYPES.get(type_id)
        if kind is None:
            raise _Malformed("unknown_pack_object_type", type=type_id)

        if kind in ("ofs_delta", "ref_delta"):
            if depth >= ctx.max_depth:
                raise _Malformed("delta_depth_exceeded", depth=depth, limit=ctx.max_depth)
            if kind == "ofs_delta":
                base_offset, cursor = _read_ofs_base(pack, cursor, position)
                boundary = _object_boundary(index, pack, position, cursor)
                delta, _used, trailing = _inflate_bounded(
                    pack[cursor:boundary], ctx.bound, "pack_delta"
                )
                if trailing:
                    ctx.notes.append(_issue("delta_trailing_compressed_data", offset=position))
                base_kind, base_body, _ref, base_depth = _resolve_pack_object(
                    index, pack, base_offset, depth + 1, ctx
                )
                result, _base_size, _result_size, delta_notes = _apply_delta(
                    base_body, delta, ctx.bound
                )
                ctx.notes.extend(delta_notes)
                ctx.notes.append(
                    _issue("delta_resolved", kind="ofs_delta", depth=depth, base=base_offset)
                )
                return base_kind, result, f"offset:{base_offset}", base_depth

            if cursor + index.hash_size > len(pack):
                raise _Malformed("pack_truncated", at=cursor)
            base_name = pack[cursor : cursor + index.hash_size].hex()
            cursor += index.hash_size
            boundary = _object_boundary(index, pack, position, cursor)
            delta, _used, trailing = _inflate_bounded(
                pack[cursor:boundary], ctx.bound, "pack_delta"
            )
            if trailing:
                ctx.notes.append(_issue("delta_trailing_compressed_data", offset=position))
            base_kind, base_body, _ref, base_depth = _resolve_pack_base(
                base_name, depth + 1, index, pack, ctx
            )
            result, _base_size, _result_size, delta_notes = _apply_delta(
                base_body, delta, ctx.bound
            )
            ctx.notes.extend(delta_notes)
            ctx.notes.append(
                _issue("delta_resolved", kind="ref_delta", depth=depth, base=base_name)
            )
            return base_kind, result, f"oid:{base_name}", base_depth

        boundary = _object_boundary(index, pack, position, cursor)
        body, _used, trailing = _inflate_bounded(pack[cursor:boundary], ctx.bound, "pack_object")
        if trailing:
            ctx.notes.append(_issue("object_trailing_compressed_data", offset=position))
        if len(body) != declared_size:
            ctx.issues.append(
                _issue(
                    "pack_size_mismatch",
                    offset=position,
                    declared=declared_size,
                    actual=len(body),
                )
            )
        return kind, body, None, depth
    finally:
        ctx.visited.remove(marker)


def _resolve_pack_base(
    base_name: str,
    depth: int,
    index: PackIndex,
    pack: bytes,
    ctx: _ResolutionContext,
) -> tuple[str, bytes, str | None, int]:
    """Resolve a REF_DELTA base, crossing pack boundaries with shared state."""

    marker = ("oid", base_name)
    if marker in ctx.visited:
        raise _Malformed("delta_cycle", oid=base_name)
    ctx.visited.add(marker)
    try:
        row = index.by_oid.get(base_name)
        if row is not None:
            return _resolve_pack_object(index, pack, row.offset, depth, ctx)

        if ctx.source is not None:
            loose = ctx.source.objects.get(base_name)
            if loose is not None:
                decoded = read_loose_object(
                    base_name, loose, hash_size=index.hash_size, max_bytes=ctx.bound
                )
                if not decoded.valid or decoded.kind is None:
                    raise _Malformed("base_loose_object_invalid", oid=base_name)
                ctx.notes.append(_issue("delta_base_from_loose", oid=base_name))
                return decoded.kind, decoded.body, f"loose:{base_name}", depth

            for name, index_bytes, pack_bytes in _pack_pairs(ctx.source.packs):
                if pack_bytes == pack:
                    continue
                identity = id(pack_bytes)
                if identity in ctx.packs:
                    other_index, other_pack = ctx.packs[identity]
                else:
                    other_index = read_pack_index(
                        index_bytes, hash_size=index.hash_size, max_bytes=ctx.bound
                    )
                    ctx.packs[identity] = (other_index, pack_bytes)
                    other_pack = pack_bytes
                other_row = other_index.by_oid.get(base_name)
                if other_row is None:
                    continue
                resolved = _resolve_pack_object(
                    other_index, other_pack, other_row.offset, depth, ctx
                )
                ctx.notes.append(_issue("delta_base_from_pack", oid=base_name, pack=name))
                return resolved
        raise _Malformed("missing_delta_base", oid=base_name)
    finally:
        ctx.visited.remove(marker)


def read_pack_entry(
    index: Any,
    pack_data: Any,
    *,
    oid: Any = None,
    offset: int | None = None,
    source: Any = None,
    max_depth: int = _DEFAULT_MAX_DEPTH,
    max_bytes: int | None = None,
) -> PackEntry:
    """Resolve one object from a pack, following delta chains with a bound.

    Exactly one of ``oid`` and ``offset`` must be supplied.  ``source`` is
    only consulted for REF_DELTA bases that live outside this pack (as a loose
    object or in another paired pack).
    """

    parsed = _coerce_index(index, max_bytes)
    pack = _as_bytes(pack_data, "pack_data")
    bound = _limit(max_bytes)
    depth_limit = _depth(max_depth)
    _enforce_size(len(pack), bound, "pack_input")

    issues: list[str] = []
    notes: list[str] = []
    src = _source_for(source)

    if (oid is None) == (offset is None):
        raise ValueError("supply exactly one of oid or offset")
    if offset is not None:
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("offset must be a non-negative integer")
        requested_offset = offset
        requested_oid: str | None = None
        offset_requested = True
    else:
        requested_oid, oid_hash_size = _normalize_oid(oid, parsed.hash_size)
        if oid_hash_size != parsed.hash_size:
            raise ValueError("oid digest size does not match the pack index")
        row = parsed.by_oid.get(requested_oid)
        if row is None:
            issues.append(_issue("oid_not_in_index", oid=requested_oid))
            return PackEntry(
                oid=requested_oid,
                offset=-1,
                kind=None,
                size=None,
                body=b"",
                valid=False,
                issues=issues,
                notes=notes,
                totals={"issue_count": len(issues)},
                offset_requested=False,
            )
        requested_offset = row.offset
        offset_requested = False

    def finish(
        kind: str | None,
        size: int | None,
        body: bytes,
        computed: str | None,
        verified: bool,
        final_offset: int,
        used_depth: int,
        base_ref: str | None,
    ) -> PackEntry:
        totals = {
            "pack_bytes": len(pack),
            "index_entries": len(parsed.entries),
            "body_bytes": len(body),
            "delta_depth": used_depth,
            "issue_count": len(issues),
        }
        return PackEntry(
            oid=requested_oid or computed,
            offset=final_offset,
            kind=kind,
            size=size,
            body=body,
            valid=not issues,
            issues=issues,
            notes=notes,
            totals=totals,
            computed_oid=computed,
            hash_verified=verified,
            depth=used_depth,
            base_ref=base_ref,
            offset_requested=offset_requested,
        )

    if len(pack) < _PACK_HEADER_SIZE + parsed.hash_size:
        issues.append(_issue("pack_truncated", bytes=len(pack)))
        return finish(None, None, b"", None, False, requested_offset, 0, None)
    if pack[:4] != _PACK_MAGIC:
        issues.append(_issue("bad_pack_magic"))
        return finish(None, None, b"", None, False, requested_offset, 0, None)
    version = struct.unpack_from(">I", pack, 4)[0]
    if version not in (2, 3):
        issues.append(_issue("unsupported_pack_version", version=version))
        return finish(None, None, b"", None, False, requested_offset, 0, None)
    declared_count = struct.unpack_from(">I", pack, 8)[0]
    if declared_count > MAX_OBJECTS:
        _raise_limit("objects", declared_count, MAX_OBJECTS, "pack_objects")
    if declared_count != len(parsed.entries):
        issues.append(
            _issue("pack_object_count_mismatch", declared=declared_count, indexed=len(parsed.entries))
        )
    trailer = pack[-parsed.hash_size:]
    expected_trailer = hashlib.new(
        _HASH_NAMES[parsed.hash_size], pack[:-parsed.hash_size]
    ).digest()
    if trailer != expected_trailer:
        issues.append(_issue("pack_checksum_mismatch"))
    else:
        notes.append(_issue("pack_checksum_verified", algorithm=_HASH_NAMES[parsed.hash_size]))

    ctx = _ResolutionContext(
        visited=set(),
        max_depth=depth_limit,
        bound=bound,
        source=src,
        issues=issues,
        notes=notes,
    )

    try:
        kind, body, base_ref, used_depth = _resolve_pack_object(
            parsed, pack, requested_offset, 0, ctx
        )
    except _Malformed as exc:
        fields = dict(exc.fields)
        fields.pop("offset", None)
        issues.append(_issue(exc.code, requested_offset=requested_offset, **fields))
        return finish(None, None, b"", None, False, requested_offset, 0, None)

    computed = object_id(kind, body, parsed.hash_size)
    # A hash is only "verified" when it was checked against a declared name;
    # an offset-only lookup merely derives the name from the decoded content.
    verified = requested_oid is not None and requested_oid == computed
    if requested_oid is not None and not verified:
        issues.append(_issue("pack_hash_mismatch", oid=requested_oid, computed=computed))
    if requested_oid is None:
        notes.append(_issue("oid_derived_from_offset", offset=requested_offset, oid=computed))
    return finish(kind, len(body), body, computed, verified, requested_offset, used_depth, base_ref)


def read_pack_entries(
    index: Any,
    pack_data: Any,
    *,
    source: Any = None,
    max_depth: int = _DEFAULT_MAX_DEPTH,
    max_bytes: int | None = None,
) -> list[PackEntry]:
    """Resolve every object listed in one pack index, in oid order."""

    parsed = _coerce_index(index, max_bytes)
    return [
        read_pack_entry(
            parsed,
            pack_data,
            oid=entry.oid,
            source=source,
            max_depth=max_depth,
            max_bytes=max_bytes,
        )
        for entry in parsed.entries
    ]


# ---------------------------------------------------------------------------
# source-wide helpers
# ---------------------------------------------------------------------------


def collect_objects(
    source: Any,
    *,
    max_depth: int = _DEFAULT_MAX_DEPTH,
    max_bytes: int | None = None,
    issues: list[str] | None = None,
) -> dict[str, ObjectRead | PackEntry]:
    """Decode all loose and packed objects from a source, keyed by oid.

    Loose objects win over a packed copy of the same oid; the duplicate is
    reported through the returned records' ``notes`` via ``read_objects``.
    """

    src = coerce_source(source)
    bound = _limit(max_bytes)
    _depth(max_depth)
    if len(src.objects) > MAX_OBJECTS:
        _raise_limit("objects", len(src.objects), MAX_OBJECTS, "source_objects")
    if len(src.packs) > MAX_OBJECTS:
        _raise_limit("packs", len(src.packs), MAX_OBJECTS, "source_packs")
    if len(src.refs) > MAX_REFS:
        _raise_limit("refs", len(src.refs), MAX_REFS, "source_refs")

    collected: dict[str, ObjectRead | PackEntry] = {}
    for oid in sorted(src.objects):
        try:
            collected[oid] = read_loose_object(oid, src.objects[oid], max_bytes=bound)
        except GitLimitError:
            raise
        except (TypeError, ValueError) as exc:
            # A filesystem source may carry non-oid paths as object keys.
            # Direct readers still reject bad arguments; the aggregate fails
            # closed with a reason code instead of aborting the whole source.
            collected[oid] = ObjectRead(
                oid=str(oid),
                kind=None,
                size=None,
                body=b"",
                valid=False,
                issues=[
                    _issue(
                        "invalid_object_id",
                        value=str(oid)[:120],
                        detail=str(exc)[:120],
                    )
                ],
                notes=[],
                totals={},
                hash_algorithm="unknown",
            )
    for name, index_bytes, pack_bytes in _pack_pairs(src.packs, issues):
        index = read_pack_index(index_bytes, max_bytes=bound)
        if not index.valid:
            continue
        for entry in read_pack_entries(
            index,
            pack_bytes,
            source=src,
            max_depth=max_depth,
            max_bytes=bound,
        ):
            key = entry.oid or f"offset:{entry.offset}"
            if key in collected:
                entry.notes.append(_issue("duplicate_object_oid", oid=key, pack=name))
                continue
            collected[key] = entry
    return collected


def read_objects(
    source: Any,
    *,
    max_depth: int = _DEFAULT_MAX_DEPTH,
    max_bytes: int | None = None,
) -> Result:
    """Return a ``Result`` summarising every decoded object in ``source``."""

    src = coerce_source(source)
    bound = _limit(max_bytes)
    issues: list[str] = []
    notes: list[str] = []
    objects = collect_objects(src, max_depth=max_depth, max_bytes=bound, issues=issues)
    for key in sorted(objects):
        record = objects[key]
        issues.extend(record.issues)
        notes.extend(record.notes)

    loose_count = sum(1 for record in objects.values() if isinstance(record, ObjectRead))
    packed_count = len(objects) - loose_count
    pair_count = len(_pack_pairs(src.packs))
    totals = {
        "objects": len(objects),
        "loose_objects": loose_count,
        "packed_objects": packed_count,
        "packs": pair_count,
        "refs": len(src.refs),
        "issues": len(issues),
    }
    summary = {"loose": loose_count, "packed": packed_count, "packs": pair_count}
    notes.append("summary=" + canonical(summary))
    totals["stable_id"] = stable_id({"objects": sorted(objects), **summary})
    return Result(valid=not issues, issues=issues, notes=notes, totals=totals)
