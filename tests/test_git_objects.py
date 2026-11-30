"""Tests for the offline Git loose-object and pack reader (P02/T002).

Every fixture below is built from hand-crafted bytes with ``zlib``, ``hashlib``
and ``struct``; no git subprocess, network access or on-disk repository is
used.
"""

from __future__ import annotations

import copy
import hashlib
import json
import struct
import unittest
import zlib

from garbage_intel.git_objects import (
    MAX_BYTES,
    MAX_OBJECTS,
    ObjectRead,
    PackEntry,
    PackIndex,
    collect_objects,
    object_id,
    read_loose_object,
    read_objects,
    read_pack_entry,
    read_pack_entries,
    read_pack_index,
)

_IDX_MAGIC = b"\xfftOc"
_TYPE_IDS = {"commit": 1, "tree": 2, "blob": 3, "tag": 4}


# ---------------------------------------------------------------------------
# fixture builders
# ---------------------------------------------------------------------------


def _digest_name(hash_size: int) -> str:
    return "sha1" if hash_size == 20 else "sha256"


def _loose_bytes(kind: str, body: bytes, hash_size: int = 20) -> tuple[str, bytes]:
    """Return ``(oid, zlib-compressed loose object bytes)``."""

    plain = f"{kind} {len(body)}\0".encode("ascii") + body
    return hashlib.new(_digest_name(hash_size), plain).hexdigest(), zlib.compress(plain)


def _pack_object_header(type_id: int, size: int) -> bytes:
    """Encode a pack object header (type in bits 4-6, size as a varint)."""

    byte = (type_id << 4) | (size & 0x0F)
    size >>= 4
    out = bytearray()
    while size:
        out.append(byte | 0x80)
        byte = size & 0x7F
        size >>= 7
    out.append(byte)
    return bytes(out)


def _ofs_distance(distance: int) -> bytes:
    """Encode an OFS_DELTA base distance (inverse of Git's decoder)."""

    low: list[int] = []
    while distance >= 128:
        low.append(distance & 0x7F)
        distance = (distance >> 7) - 1
    values = [distance] + list(reversed(low))
    return bytes(value | 0x80 if index < len(values) - 1 else value for index, value in enumerate(values))


def _delta_insert(base_size: int, result: bytes) -> bytes:
    """A delta that discards the base and inserts ``result``."""

    return bytes([base_size, len(result)]) + bytes([len(result)]) + result


def _delta_copy(base: bytes, result_size: int, offset: int, size: int) -> bytes:
    """A delta that copies one slice from the base."""

    opcode = 0x80
    arguments = bytearray()
    for bit, flag in enumerate((0x01, 0x02, 0x04, 0x08)):
        byte = (offset >> (8 * bit)) & 0xFF
        if byte:
            opcode |= flag
            arguments.append(byte)
    for bit, flag in enumerate((0x10, 0x20, 0x40)):
        byte = (size >> (8 * bit)) & 0xFF
        if byte:
            opcode |= flag
            arguments.append(byte)
    return bytes([len(base), result_size, opcode]) + bytes(arguments)


def _build_pack(records: list[tuple[bytes, bytes]], hash_size: int = 20) -> tuple[bytes, list[int]]:
    """Return ``(pack_bytes, offsets)`` for a list of pre-encoded objects."""

    body = b"PACK" + struct.pack(">II", 2, len(records))
    offsets: list[int] = []
    for header, compressed in records:
        offsets.append(len(body))
        body += header + compressed
    body += hashlib.new(_digest_name(hash_size), body).digest()
    return body, offsets


def _build_index(
    oids: list[bytes],
    offsets32: list[int],
    large: list[int] | None = None,
    hash_size: int = 20,
    *,
    checksum: bool = True,
) -> bytes:
    """Build a version-2 index from raw digest bytes and 32-bit offsets."""

    large = large or []
    counts = [0] * 256
    for oid in oids:
        counts[oid[0]] += 1
    fanout: list[int] = []
    running = 0
    for value in counts:
        running += value
        fanout.append(running)
    body = _IDX_MAGIC + struct.pack(">I", 2) + struct.pack(">256I", *fanout)
    body += b"".join(oids)
    body += b"".join(struct.pack(">I", 0) for _ in oids)
    body += b"".join(struct.pack(">I", value) for value in offsets32)
    body += b"".join(struct.pack(">Q", value) for value in large)
    body += b"\x22" * hash_size  # pack checksum (not used by the reader)
    if checksum:
        body += hashlib.new(_digest_name(hash_size), body).digest()
    else:
        body += b"\x00" * hash_size
    return body


def _index_for(oids: list[bytes], offsets: list[int], hash_size: int = 20, **kwargs) -> bytes:
    return _build_index(oids, offsets, hash_size=hash_size, **kwargs)


def _source(loose: dict[str, bytes] | None = None, packs: dict[str, bytes] | None = None) -> dict:
    return {
        "root": None,
        "objects": loose or {},
        "refs": {},
        "packed_refs": None,
        "packs": packs or {},
    }


# ---------------------------------------------------------------------------
# loose objects
# ---------------------------------------------------------------------------


class LooseObjectTests(unittest.TestCase):
    def test_sha1_blob_roundtrip(self):
        body = b"hello from an offline fixture"
        oid, raw = _loose_bytes("blob", body)
        result = read_loose_object(oid, raw)
        self.assertTrue(result.valid, result.issues)
        self.assertEqual((result.kind, result.size, result.body), ("blob", len(body), body))
        self.assertTrue(result.hash_verified)
        self.assertEqual(result.computed_oid, oid)
        self.assertEqual(result.hash_algorithm, "sha1")
        self.assertEqual(result.totals["body_bytes"], len(body))
        self.assertTrue(any("HASH_VERIFIED" in note for note in result.notes))
        self.assertIsInstance(result, ObjectRead)

    def test_sha256_and_non_blob_kinds(self):
        for kind in ("tree", "commit", "tag"):
            with self.subTest(kind=kind):
                body = b"\x00payload" * 3
                oid, raw = _loose_bytes(kind, body, hash_size=32)
                result = read_loose_object(oid, raw)
                self.assertTrue(result.valid, result.issues)
                self.assertEqual(result.hash_algorithm, "sha256")
                self.assertEqual(result.kind, kind)
                self.assertEqual(result.body, body)

    def test_uppercase_oid_is_normalized(self):
        oid, raw = _loose_bytes("blob", b"case")
        result = read_loose_object(oid.upper(), raw)
        self.assertTrue(result.valid, result.issues)
        self.assertEqual(result.oid, oid)

    def test_corrupt_zlib_is_an_issue(self):
        oid, _ = _loose_bytes("blob", b"x")
        result = read_loose_object(oid, b"\x78\x9cnot-zlib")
        self.assertFalse(result.valid)
        self.assertTrue(any(code.startswith("ZLIB_ERROR") for code in result.issues), result.issues)
        self.assertIsNone(result.kind)
        self.assertEqual(result.body, b"")

    def test_truncated_zlib_is_an_issue(self):
        oid, raw = _loose_bytes("blob", b"x" * 200)
        result = read_loose_object(oid, raw[:6])
        self.assertFalse(result.valid)
        self.assertTrue(
            any(code.startswith("TRUNCATED_ZLIB_STREAM") for code in result.issues), result.issues
        )

    def test_hash_mismatch_is_an_issue(self):
        _oid, raw = _loose_bytes("blob", b"tampered")
        wrong = "0" * 40
        result = read_loose_object(wrong, raw)
        self.assertFalse(result.valid)
        self.assertTrue(any(code.startswith("HASH_MISMATCH") for code in result.issues), result.issues)
        self.assertEqual(result.body, b"tampered")
        self.assertFalse(result.hash_verified)

    def test_size_mismatch_is_an_issue(self):
        plain = b"blob 99\0short"
        oid = hashlib.sha1(plain).hexdigest()
        result = read_loose_object(oid, zlib.compress(plain))
        self.assertFalse(result.valid)
        self.assertTrue(any(code.startswith("SIZE_MISMATCH") for code in result.issues), result.issues)
        self.assertEqual(result.size, 99)

    def test_bad_header_and_missing_separator(self):
        plain = b"banana 3\0abc"
        oid = hashlib.sha1(plain).hexdigest()
        result = read_loose_object(oid, zlib.compress(plain))
        self.assertFalse(result.valid)
        self.assertTrue(any(code.startswith("BAD_OBJECT_HEADER") for code in result.issues))
        no_nul = zlib.compress(b"blob 3abc")
        self.assertTrue(
            any(
                code.startswith("MISSING_OBJECT_HEADER")
                for code in read_loose_object("1" * 40, no_nul).issues
            )
        )
        leading_zero = b"blob 03\0abc"
        self.assertTrue(
            any(
                code.startswith("BAD_OBJECT_HEADER")
                for code in read_loose_object(
                    hashlib.sha1(leading_zero).hexdigest(), zlib.compress(leading_zero)
                ).issues
            )
        )

    def test_trailing_compressed_data_is_reported(self):
        oid, raw = _loose_bytes("blob", b"tail")
        result = read_loose_object(oid, raw + b"junk")
        self.assertFalse(result.valid)
        self.assertTrue(any(code.startswith("TRAILING_DATA") for code in result.issues))

    def test_oversized_input_and_inflation_raise_limit(self):
        oid, raw = _loose_bytes("blob", b"x" * 500)
        with self.assertRaises(Exception) as caught:
            read_loose_object(oid, raw, max_bytes=8)
        self.assertEqual(type(caught.exception).__name__, "GitLimitError")
        with self.assertRaises(Exception) as caught:
            read_loose_object(oid, zlib.compress(b"y" * 5000), max_bytes=100)
        self.assertEqual(type(caught.exception).__name__, "GitLimitError")

    def test_invalid_arguments(self):
        with self.assertRaises(TypeError):
            read_loose_object("a" * 40, "not bytes")
        with self.assertRaises(TypeError):
            read_loose_object(42, b"data")
        with self.assertRaises(ValueError):
            read_loose_object("zz" * 20, b"data")
        with self.assertRaises(ValueError):
            read_loose_object("a" * 39, b"data")
        with self.assertRaises(ValueError):
            read_loose_object("a" * 40, b"data", max_bytes=-1)

    def test_as_dict_is_bounded_and_deterministic(self):
        body = b"sensitive-ish-payload" * 10
        oid, raw = _loose_bytes("blob", body)
        first = read_loose_object(oid, raw).as_dict()
        second = read_loose_object(oid, raw).as_dict()
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))
        self.assertNotIn(body.hex(), json.dumps(first))
        self.assertEqual(first["format"], "loose")
        self.assertEqual(len(first["preview"]), 128)


# ---------------------------------------------------------------------------
# pack indexes
# ---------------------------------------------------------------------------


class PackIndexTests(unittest.TestCase):
    def test_v2_sha1_index(self):
        oids = sorted(bytes.fromhex(object_id("blob", str(index).encode())) for index in range(3))
        raw = _index_for(oids, [12, 100, 250])
        index = read_pack_index(raw)
        self.assertTrue(index.valid, index.issues)
        self.assertEqual(index.version, 2)
        self.assertEqual(index.hash_size, 20)
        self.assertEqual(index.hash_algorithm, "sha1")
        self.assertEqual([row.oid for row in index.entries], [oid.hex() for oid in oids])
        self.assertEqual([row.offset for row in index.entries], [12, 100, 250])
        self.assertEqual(index.by_oid[oids[1].hex()].offset, 100)
        self.assertEqual(index.totals["object_count"], 3)
        self.assertTrue(any("INDEX_CHECKSUM" in note for note in index.notes))

    def test_v2_sha256_index(self):
        oids = sorted(
            bytes.fromhex(object_id("blob", str(index).encode(), hash_size=32)) for index in range(2)
        )
        raw = _index_for(oids, [12, 4096], hash_size=32)
        index = read_pack_index(raw)
        self.assertTrue(index.valid, index.issues)
        self.assertEqual(index.hash_size, 32)
        self.assertEqual(index.hash_algorithm, "sha256")
        self.assertEqual(len(index.entries), 2)

    def test_large_offset_table(self):
        oid = bytes.fromhex(object_id("blob", b"large"))
        raw = _build_index([oid], [0x80000000], large=[1 << 33])
        index = read_pack_index(raw)
        self.assertTrue(index.valid, index.issues)
        self.assertEqual(index.entries[0].offset, 1 << 33)
        self.assertTrue(any(code.startswith("LARGE_OFFSET_TABLE") for code in index.notes))

    def test_bad_magic_version_and_truncation(self):
        good = _index_for([bytes.fromhex(object_id("blob", b"x"))], [12])
        magic_bad = read_pack_index(b"XXXX" + good[4:])
        self.assertTrue(any(code.startswith("BAD_INDEX_MAGIC") for code in magic_bad.issues))
        version_bad = read_pack_index(good[:4] + struct.pack(">I", 3) + good[8:])
        self.assertTrue(
            any(code.startswith("UNSUPPORTED_INDEX_VERSION") for code in version_bad.issues)
        )
        truncated = read_pack_index(_IDX_MAGIC + struct.pack(">I", 2) + b"\x00" * 16)
        self.assertTrue(any(code.startswith("INDEX_TRUNCATED") for code in truncated.issues))
        self.assertFalse(truncated.valid)

    def test_checksum_failure_is_reported_but_entries_remain(self):
        oid = bytes.fromhex(object_id("blob", b"checksum"))
        raw = _index_for([oid], [12], checksum=False)
        index = read_pack_index(raw)
        self.assertFalse(index.valid)
        self.assertTrue(any(code.startswith("INDEX_CHECKSUM_MISMATCH") for code in index.issues))
        self.assertEqual(len(index.entries), 1)

    def test_unsorted_sha_table(self):
        a = bytes.fromhex(object_id("blob", b"a"))
        b = bytes.fromhex(object_id("blob", b"b"))
        raw = _index_for(list(reversed(sorted([a, b]))), [12, 50])
        index = read_pack_index(raw)
        self.assertFalse(index.valid)
        self.assertTrue(any(code.startswith("BAD_SHA_ORDER") for code in index.issues))

    def test_bad_fanout(self):
        oid = bytes.fromhex(object_id("blob", b"fanout"))
        raw = bytearray(_index_for([oid], [12]))
        struct.pack_into(">I", raw, 8 + 4 * 10, 99)
        index = read_pack_index(bytes(raw))
        self.assertFalse(index.valid)
        self.assertTrue(any(code.startswith("BAD_FANOUT") for code in index.issues))

    def test_bad_object_offset(self):
        oid = bytes.fromhex(object_id("blob", b"offset"))
        raw = _index_for([oid], [4])
        index = read_pack_index(raw)
        self.assertFalse(index.valid)
        self.assertTrue(any(code.startswith("BAD_OBJECT_OFFSET") for code in index.issues))

    def test_oversized_declared_count_and_input(self):
        raw = _IDX_MAGIC + struct.pack(">I", 2) + struct.pack(">256I", *([0] * 255 + [MAX_OBJECTS + 1]))
        with self.assertRaises(Exception) as caught:
            read_pack_index(raw)
        self.assertEqual(type(caught.exception).__name__, "GitLimitError")
        with self.assertRaises(Exception) as caught:
            read_pack_index(b"x" * (MAX_BYTES + 1))
        self.assertEqual(type(caught.exception).__name__, "GitLimitError")

    def test_invalid_arguments_and_as_dict(self):
        with self.assertRaises(TypeError):
            read_pack_index(1)
        with self.assertRaises(ValueError):
            read_pack_index(_index_for([bytes.fromhex(object_id("blob", b"x"))], [12]), hash_size=16)
        raw = _index_for([bytes.fromhex(object_id("blob", b"x"))], [12])
        first = read_pack_index(raw).as_dict()
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(read_pack_index(raw).as_dict(), sort_keys=True))
        self.assertEqual(first["objects"][0]["offset"], 12)
        self.assertIsInstance(read_pack_index(raw), PackIndex)


# ---------------------------------------------------------------------------
# pack entries and deltas
# ---------------------------------------------------------------------------


class PackEntryTests(unittest.TestCase):
    def _direct_pack(self, body: bytes, kind: str = "blob", hash_size: int = 20):
        header = _pack_object_header(_TYPE_IDS[kind], len(body))
        pack, offsets = _build_pack([(header, zlib.compress(body))], hash_size)
        oid = bytes.fromhex(object_id(kind, body, hash_size))
        index = _index_for([oid], offsets, hash_size)
        return pack, index, oid, offsets[0]

    def test_direct_object_by_oid_and_offset(self):
        body = b"the quick brown fox"
        pack, index, oid, offset = self._direct_pack(body)
        by_oid = read_pack_entry(index, pack, oid=oid.hex())
        self.assertTrue(by_oid.valid, by_oid.issues)
        self.assertEqual((by_oid.kind, by_oid.body, by_oid.size), ("blob", body, len(body)))
        self.assertTrue(by_oid.hash_verified)
        self.assertEqual(by_oid.computed_oid, oid.hex())
        by_offset = read_pack_entry(index, pack, offset=offset)
        self.assertTrue(by_offset.valid, by_offset.issues)
        self.assertEqual(by_offset.oid, oid.hex())
        self.assertFalse(by_offset.hash_verified)
        self.assertTrue(any(code.startswith("OID_DERIVED_FROM_OFFSET") for code in by_offset.notes))
        self.assertIsInstance(by_oid, PackEntry)

    def test_ofs_delta_chain(self):
        base = b"abcdefgh"
        result = b"abcdefXYZ"
        base_header = _pack_object_header(3, len(base))
        delta = _delta_copy(base, len(result), 0, 6) + bytes([3]) + b"XYZ"
        base_bytes = zlib.compress(base)
        base_offset = 12
        delta_offset = base_offset + len(base_header) + len(base_bytes)
        delta_header = _pack_object_header(6, len(delta)) + _ofs_distance(delta_offset - base_offset)
        pack, _ = _build_pack(
            [(base_header, base_bytes), (delta_header, zlib.compress(delta))]
        )
        base_oid = bytes.fromhex(object_id("blob", base))
        delta_oid = bytes.fromhex(object_id("blob", result))
        pairs = sorted([(base_oid, base_offset), (delta_oid, delta_offset)])
        index = _index_for([pair[0] for pair in pairs], [pair[1] for pair in pairs])
        entry = read_pack_entry(index, pack, oid=delta_oid.hex())
        self.assertTrue(entry.valid, entry.issues)
        self.assertEqual(entry.body, result)
        self.assertEqual(entry.kind, "blob")
        self.assertEqual(entry.depth, 1)
        self.assertEqual(entry.base_ref, f"offset:{base_offset}")
        self.assertTrue(entry.hash_verified)

    def test_ref_delta_via_index(self):
        base = b"base-body"
        result = b"replaced"
        base_header = _pack_object_header(3, len(base))
        delta = _delta_insert(len(base), result)
        base_oid = bytes.fromhex(object_id("blob", base))
        base_bytes = zlib.compress(base)
        base_offset = 12
        delta_offset = base_offset + len(base_header) + len(base_bytes)
        delta_header = _pack_object_header(7, len(delta)) + base_oid
        pack, _ = _build_pack([(base_header, base_bytes), (delta_header, zlib.compress(delta))])
        delta_oid = bytes.fromhex(object_id("blob", result))
        pairs = sorted([(base_oid, base_offset), (delta_oid, delta_offset)])
        index = _index_for([pair[0] for pair in pairs], [pair[1] for pair in pairs])
        entry = read_pack_entry(index, pack, oid=delta_oid.hex())
        self.assertTrue(entry.valid, entry.issues)
        self.assertEqual(entry.body, result)
        self.assertEqual(entry.base_ref, f"oid:{base_oid.hex()}")
        self.assertEqual(entry.totals["delta_depth"], 1)

    def test_ref_delta_base_from_loose_object(self):
        base = b"loose-base"
        result = b"from-loose"
        base_oid, loose = _loose_bytes("blob", base)
        raw_base = bytes.fromhex(base_oid)
        delta = _delta_insert(len(base), result)
        delta_header = _pack_object_header(7, len(delta)) + raw_base
        pack, offsets = _build_pack([(delta_header, zlib.compress(delta))])
        delta_oid = bytes.fromhex(object_id("blob", result))
        index = _index_for([delta_oid], offsets)
        entry = read_pack_entry(
            index, pack, oid=delta_oid.hex(), source=_source({base_oid: loose})
        )
        self.assertTrue(entry.valid, entry.issues)
        self.assertEqual(entry.body, result)
        self.assertTrue(any(code.startswith("DELTA_BASE_FROM_LOOSE") for code in entry.notes))

    def test_delta_depth_bound(self):
        bodies = [b"zero", b"one", b"two", b"three"]
        records: list[tuple[bytes, bytes]] = []
        offsets: list[int] = []
        current_offset = 12
        oids: list[bytes] = []
        for index, body in enumerate(bodies):
            if index == 0:
                header = _pack_object_header(3, len(body))
                compressed = zlib.compress(body)
            else:
                previous = bodies[index - 1]
                delta = _delta_insert(len(previous), body)
                header = _pack_object_header(6, len(delta)) + _ofs_distance(
                    current_offset - offsets[-1]
                )
                compressed = zlib.compress(delta)
            offsets.append(current_offset)
            current_offset += len(header) + len(compressed)
            records.append((header, compressed))
            oids.append(bytes.fromhex(object_id("blob", body)))
        pack, _ = _build_pack(records)
        order = sorted(range(len(oids)), key=lambda i: oids[i])
        index = _index_for([oids[i] for i in order], [offsets[i] for i in order])
        deepest = oids[-1].hex()
        shallow = read_pack_entry(index, pack, oid=deepest, max_depth=1)
        self.assertFalse(shallow.valid)
        self.assertTrue(
            any(code.startswith("DELTA_DEPTH_EXCEEDED") for code in shallow.issues), shallow.issues
        )
        deep = read_pack_entry(index, pack, oid=deepest, max_depth=3)
        self.assertTrue(deep.valid, deep.issues)
        self.assertEqual(deep.body, bodies[-1])
        self.assertEqual(deep.depth, 3)

    def test_delta_cycle_is_an_issue(self):
        delta = _delta_insert(4, b"abcd")
        header = _pack_object_header(6, len(delta)) + _ofs_distance(0)
        pack, offsets = _build_pack([(header, zlib.compress(delta))])
        oid = bytes.fromhex(object_id("blob", b"abcd"))
        index = _index_for([oid], offsets)
        entry = read_pack_entry(index, pack, oid=oid.hex())
        self.assertFalse(entry.valid)
        self.assertTrue(any(code.startswith("DELTA_CYCLE") for code in entry.issues), entry.issues)

    def test_missing_delta_base_and_bad_pack(self):
        base_oid = bytes.fromhex(object_id("blob", b"absent"))
        delta = _delta_insert(6, b"result")
        header = _pack_object_header(7, len(delta)) + base_oid
        pack, offsets = _build_pack([(header, zlib.compress(delta))])
        delta_oid = bytes.fromhex(object_id("blob", b"result"))
        index = _index_for([delta_oid], offsets)
        entry = read_pack_entry(index, pack, oid=delta_oid.hex())
        self.assertFalse(entry.valid)
        self.assertTrue(any(code.startswith("MISSING_DELTA_BASE") for code in entry.issues))
        bad = read_pack_entry(index, b"NOTPACK" + pack[4:], oid=delta_oid.hex())
        self.assertTrue(any(code.startswith("BAD_PACK_MAGIC") for code in bad.issues))
        short = read_pack_entry(index, b"PACK", oid=delta_oid.hex())
        self.assertTrue(any(code.startswith("PACK_TRUNCATED") for code in short.issues))

    def test_multi_object_pack_has_no_spurious_trailing_data_notes(self):
        # Each object is stored back-to-back; the next object's header is not
        # trailing bytes of the current object's zlib stream (D07/B7).
        bodies = [b"first", b"second object", b"third payload"]
        records = [
            (_pack_object_header(3, len(body)), zlib.compress(body)) for body in bodies
        ]
        pack, offsets = _build_pack(records)
        oids = [bytes.fromhex(object_id("blob", body)) for body in bodies]
        order = sorted(range(len(oids)), key=lambda i: oids[i])
        index = _index_for([oids[i] for i in order], [offsets[i] for i in order])
        entries = read_pack_entries(index, pack)
        self.assertTrue(all(entry.valid for entry in entries), [e.issues for e in entries])
        self.assertEqual([entry.body for entry in entries], [bodies[i] for i in order])
        for entry in entries:
            with self.subTest(offset=entry.offset):
                self.assertFalse(
                    any("TRAILING_COMPRESSED_DATA" in note for note in entry.notes),
                    entry.notes,
                )

    def test_cross_pack_ref_delta_cycle_is_reported(self):
        # Two packs referencing each other must fail closed through the
        # shared visited set, never through RecursionError (D05/B1).
        oid_a = "a" * 40
        oid_b = "b" * 40
        delta = _delta_insert(0, b"x")
        header_a = _pack_object_header(7, len(delta)) + bytes.fromhex(oid_b)
        header_b = _pack_object_header(7, len(delta)) + bytes.fromhex(oid_a)
        pack_a, offsets_a = _build_pack([(header_a, zlib.compress(delta))])
        pack_b, offsets_b = _build_pack([(header_b, zlib.compress(delta))])
        index_a = _index_for([bytes.fromhex(oid_a)], offsets_a)
        index_b = _index_for([bytes.fromhex(oid_b)], offsets_b)
        source = _source(
            {},
            {"a.idx": index_a, "a.pack": pack_a, "b.idx": index_b, "b.pack": pack_b},
        )
        entry = read_pack_entry(index_a, pack_a, oid=oid_a, source=source)
        self.assertFalse(entry.valid)
        self.assertTrue(
            any(code.startswith("DELTA_CYCLE") for code in entry.issues), entry.issues
        )

    def test_cross_pack_delta_depth_budget_is_shared(self):
        count = 6
        oids = [f"{index + 1:040x}" for index in range(count)]
        packs: dict[str, bytes] = {}
        first_index = None
        first_pack = None
        for group, (start, end) in enumerate(((0, 1), (2, 3), (4, 5))):
            records: list[tuple[bytes, bytes]] = []
            for index in range(start, end + 1):
                if index == count - 1:
                    header = _pack_object_header(3, len(b"terminal"))
                    compressed = zlib.compress(b"terminal")
                else:
                    delta = _delta_insert(0, b"x")
                    header = _pack_object_header(7, len(delta)) + bytes.fromhex(oids[index + 1])
                    compressed = zlib.compress(delta)
                records.append((header, compressed))
            pack, offsets = _build_pack(records)
            index_bytes = _index_for(
                [bytes.fromhex(oids[i]) for i in range(start, end + 1)], offsets
            )
            packs[f"pack{group}.idx"] = index_bytes
            packs[f"pack{group}.pack"] = pack
            if group == 0:
                first_index, first_pack = index_bytes, pack
        source = _source({}, packs)
        entry = read_pack_entry(
            first_index, first_pack, oid=oids[0], source=source, max_depth=2
        )
        self.assertFalse(entry.valid)
        self.assertTrue(
            any(code.startswith("DELTA_DEPTH_EXCEEDED") for code in entry.issues),
            entry.issues,
        )

    def test_cross_pack_ref_delta_base_still_resolves(self):
        base = b"cross-pack-base"
        result = b"resolved-across-packs"
        base_oid = bytes.fromhex(object_id("blob", base))
        delta = _delta_insert(len(base), result)
        delta_oid = bytes.fromhex(object_id("blob", result))
        base_pack, base_offsets = _build_pack(
            [(_pack_object_header(3, len(base)), zlib.compress(base))]
        )
        delta_pack, delta_offsets = _build_pack(
            [(_pack_object_header(7, len(delta)) + base_oid, zlib.compress(delta))]
        )
        index_b = _index_for([base_oid], base_offsets)
        index_a = _index_for([delta_oid], delta_offsets)
        source = _source(
            {},
            {"a.idx": index_a, "a.pack": delta_pack, "b.idx": index_b, "b.pack": base_pack},
        )
        entry = read_pack_entry(index_a, delta_pack, oid=delta_oid.hex(), source=source)
        self.assertTrue(entry.valid, entry.issues)
        self.assertEqual(entry.body, result)
        self.assertTrue(entry.hash_verified)
        self.assertTrue(any("DELTA_BASE_FROM_PACK" in note for note in entry.notes))

    def test_read_pack_entries_iterates_index(self):
        bodies = [b"alpha", b"beta"]
        records = [
            (_pack_object_header(3, len(body)), zlib.compress(body)) for body in bodies
        ]
        pack, offsets = _build_pack(records)
        oids = [bytes.fromhex(object_id("blob", body)) for body in bodies]
        order = sorted(range(len(oids)), key=lambda i: oids[i])
        index = _index_for([oids[i] for i in order], [offsets[i] for i in order])
        entries = read_pack_entries(index, pack)
        self.assertEqual([entry.body for entry in entries], [bodies[i] for i in order])
        self.assertTrue(all(entry.valid for entry in entries))

    def test_invalid_pack_entry_arguments(self):
        body = b"args"
        pack, index, oid, offset = self._direct_pack(body)
        with self.assertRaises(ValueError):
            read_pack_entry(index, pack)
        with self.assertRaises(ValueError):
            read_pack_entry(index, pack, oid=oid.hex(), offset=offset)
        with self.assertRaises(TypeError):
            read_pack_entry("not an index", pack, oid=oid.hex())
        with self.assertRaises(TypeError):
            read_pack_entry(index, 1, oid=oid.hex())
        with self.assertRaises(ValueError):
            read_pack_entry(index, pack, oid=oid.hex(), max_depth=-1)
        missing = read_pack_entry(index, pack, oid="f" * 40)
        self.assertFalse(missing.valid)
        self.assertTrue(any(code.startswith("OID_NOT_IN_INDEX") for code in missing.issues))


# ---------------------------------------------------------------------------
# source-wide orchestration
# ---------------------------------------------------------------------------


class SourceTests(unittest.TestCase):
    def _pack_fixture(self):
        body = b"packed-payload"
        header = _pack_object_header(3, len(body))
        pack, offsets = _build_pack([(header, zlib.compress(body))])
        oid = bytes.fromhex(object_id("blob", body))
        index = _index_for([oid], offsets)
        return body, oid.hex(), {"pack-test.idx": index, "pack-test.pack": pack}

    def test_read_objects_aggregate(self):
        loose_body = b"loose-payload"
        loose_oid, loose_raw = _loose_bytes("blob", loose_body)
        packed_body, packed_oid, packs = self._pack_fixture()
        source = _source({loose_oid: loose_raw}, packs)
        result = read_objects(source)
        self.assertTrue(result.valid, result.issues)
        self.assertEqual(result.totals["objects"], 2)
        self.assertEqual(result.totals["loose_objects"], 1)
        self.assertEqual(result.totals["packed_objects"], 1)
        self.assertEqual(result.totals["packs"], 1)
        self.assertIn("stable_id", result.totals)
        as_dict = result.as_dict()
        self.assertEqual(as_dict["valid"], True)
        self.assertEqual(as_dict["totals"]["objects"], 2)

    def test_collect_objects_and_corrupt_source(self):
        bad_oid = "f" * 40
        objects = collect_objects(_source({bad_oid: b"not zlib"}))
        self.assertEqual(list(objects), [bad_oid])
        self.assertFalse(objects[bad_oid].valid)
        result = read_objects(_source({bad_oid: b"not zlib"}))
        self.assertFalse(result.valid)
        self.assertTrue(any(code.startswith("ZLIB_ERROR") for code in result.issues))

    def test_invalid_object_key_is_an_issue_not_an_exception(self):
        # Filesystem mode can carry non-oid paths as object keys; the
        # aggregate must fail closed with a reason code, not abort.
        result = read_objects(_source({"info/refs": b"junk"}))
        self.assertFalse(result.valid)
        self.assertTrue(any(code.startswith("INVALID_OBJECT_ID") for code in result.issues))

    def test_missing_pack_half_is_reported(self):
        body, oid, packs = self._pack_fixture()
        result = read_objects(_source({}, {"pack-test.idx": packs["pack-test.idx"]}))
        self.assertFalse(result.valid)
        self.assertTrue(any(code.startswith("PACK_DATA_MISSING") for code in result.issues))

    def test_input_is_never_mutated(self):
        loose_oid, loose_raw = _loose_bytes("blob", b"immutable")
        _body, oid, packs = self._pack_fixture()
        source = _source({loose_oid: loose_raw}, packs)
        snapshot = copy.deepcopy(source)
        collect_objects(source)
        read_objects(source)
        self.assertEqual(source, snapshot)

    def test_oversized_source_counts_raise_limit(self):
        huge = {f"{index:040x}": b"" for index in range(MAX_OBJECTS + 1)}
        with self.assertRaises(Exception) as caught:
            collect_objects(_source(huge))
        self.assertEqual(type(caught.exception).__name__, "GitLimitError")


if __name__ == "__main__":
    unittest.main()
