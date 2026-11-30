"""Catalogue area 22: local JSONL, Parquet footer and incremental imports."""

import hashlib
import json
import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from garbage_intel import bulk_import


def _varint(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _zigzag(value):
    return _varint((value << 1) ^ (value >> 63))


def _binary(value):
    raw = value.encode("utf-8") if isinstance(value, str) else value
    return _varint(len(raw)) + raw


def _struct(fields):
    out = bytearray()
    last = 0
    for field_id, kind, payload in fields:
        delta = field_id - last
        if 0 < delta <= 15:
            out.append((delta << 4) | kind)
        else:
            out.append(kind)
            out.extend(_zigzag(field_id))
        out.extend(payload)
        last = field_id
    out.append(0)
    return bytes(out)


def _sequence(items, kind):
    if len(items) < 15:
        header = bytes([(len(items) << 4) | kind])
    else:
        header = bytes([0xF0 | kind]) + _varint(len(items))
    return header + b"".join(items)


def _schema_element(name, type_id, repetition=1, num_children=0, converted=None):
    fields = [
        (4, 8, _binary(name)),
        (1, 4, _zigzag(type_id)),
        (3, 4, _zigzag(repetition)),
        (5, 4, _zigzag(num_children)),
    ]
    if converted is not None:
        fields.append((6, 4, _zigzag(converted)))
    return _struct(fields)


def _parquet_bytes(*, encrypted=False):
    schema = [
        _schema_element("id", 2, repetition=0, converted=18),
        _schema_element("name", 6, repetition=1, converted=0),
    ]
    row_group = _struct(
        [
            (1, 9, _sequence([], 12)),
            (2, 6, _zigzag(900)),
            (3, 6, _zigzag(42)),
        ]
    )
    pairs = [
        _struct([(1, 8, _binary("writer")), (2, 8, _binary("synthetic"))]),
        _struct([(1, 8, _binary("note")), (2, 8, _binary("no data pages"))]),
    ]
    fields = [
        (1, 4, _zigzag(2)),
        (2, 9, _sequence(schema, 12)),
        (3, 6, _zigzag(42)),
        (4, 9, _sequence([row_group], 12)),
        (5, 9, _sequence(pairs, 12)),
        (6, 8, _binary("synthetic-parquet-writer")),
    ]
    if encrypted:
        fields.append((8, 12, _struct([])))
    footer = _struct(fields)
    return (
        b"PAR1" + b"\x00" * 4096 + footer + struct.pack("<I", len(footer)) + b"PAR1"
    )


class _CountingFile:
    """Wraps a binary handle and records how many bytes were read."""

    def __init__(self, handle, reads):
        self._handle = handle
        self.reads = reads

    def read(self, size=-1):
        chunk = self._handle.read(size)
        self.reads.append(len(chunk))
        return chunk

    def seek(self, offset, whence=0):
        return self._handle.seek(offset, whence)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return self._handle.__exit__(*exc)


class JsonlTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.directory = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_streams_one_json_value_per_line(self):
        path = self.directory / "records.jsonl"
        path.write_text(
            '{"id": 1, "name": "São Paulo"}\n\n{"id": 2}\n',
            encoding="utf-8",
        )
        self.assertEqual(
            list(bulk_import.iter_jsonl(path)),
            [{"id": 1, "name": "São Paulo"}, {"id": 2}],
        )

    def test_accepts_crlf_and_final_line_without_newline(self):
        path = self.directory / "records.jsonl"
        path.write_bytes(b'{"id": 1}\r\n{"id": 2}')
        self.assertEqual(
            list(bulk_import.iter_jsonl(path)), [{"id": 1}, {"id": 2}]
        )

    def test_start_offset_skips_previous_lines(self):
        path = self.directory / "records.jsonl"
        path.write_text('{"id": 1}\n{"id": 2}\n{"id": 3}\n', encoding="utf-8")
        offsets = [
            start
            for start, _end, _no, _raw, _done in bulk_import._iter_jsonl_lines(
                path, 0, 1024
            )
        ]
        self.assertEqual(
            list(bulk_import.iter_jsonl(path, start_offset=offsets[1])),
            [{"id": 2}, {"id": 3}],
        )

    def test_line_limit_is_in_bytes(self):
        path = self.directory / "records.jsonl"
        path.write_bytes(b'"aaaaaaaaaa"\n')
        self.assertEqual(list(bulk_import.iter_jsonl(path, max_line_bytes=12)), ["aaaaaaaaaa"])
        with self.assertRaisesRegex(
            bulk_import.LineTooLongError, "line 1 exceeds 11 bytes"
        ):
            list(bulk_import.iter_jsonl(path, max_line_bytes=11))

    def test_crlf_line_at_the_byte_limit_is_accepted(self):
        path = self.directory / "records.jsonl"
        path.write_bytes(b'"aaaaaaaaaa"\r\n')
        self.assertEqual(
            list(bulk_import.iter_jsonl(path, max_line_bytes=12)),
            ["aaaaaaaaaa"],
        )
        with self.assertRaisesRegex(bulk_import.LineTooLongError, "line 1"):
            list(bulk_import.iter_jsonl(path, max_line_bytes=11))

    def test_invalid_json_and_utf8_are_reported_with_line_number(self):
        path = self.directory / "records.jsonl"
        path.write_bytes(b'{"ok": 1}\n{bad json}\n')
        with self.assertRaisesRegex(
            bulk_import.InvalidJsonLineError, "line 2"
        ):
            list(bulk_import.iter_jsonl(path))

        path.write_bytes(b'{"ok": 1}\n\xff\xfe\n')
        with self.assertRaisesRegex(
            bulk_import.InvalidJsonLineError, "line 2"
        ):
            list(bulk_import.iter_jsonl(path))

    def test_rejects_bad_paths_and_budgets(self):
        with self.assertRaises(FileNotFoundError):
            list(bulk_import.iter_jsonl(self.directory / "missing.jsonl"))
        with self.assertRaisesRegex(ValueError, "not a regular file"):
            list(bulk_import.iter_jsonl(self.directory))
        with self.assertRaisesRegex(ValueError, "max_line_bytes"):
            list(bulk_import.iter_jsonl(self.directory / "x", max_line_bytes=0))


class ParquetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.directory = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_reads_footer_metadata_only(self):
        path = self.directory / "dataset.parquet"
        raw = _parquet_bytes()
        path.write_bytes(raw)
        reads = []
        with patch.object(
            bulk_import,
            "_open_binary",
            side_effect=lambda target: _CountingFile(open(target, "rb"), reads),
        ):
            result = bulk_import.read_parquet_metadata(path)

        self.assertEqual(result["signature"], "PAR1")
        self.assertEqual(result["size_bytes"], len(raw))
        self.assertEqual(result["version"], 2)
        self.assertEqual(result["num_rows"], 42)
        self.assertEqual(result["num_row_groups"], 1)
        self.assertEqual(result["created_by"], "synthetic-parquet-writer")
        self.assertEqual(
            result["key_value_metadata"],
            {"writer": "synthetic", "note": "no data pages"},
        )
        self.assertEqual(
            [field["name"] for field in result["schema"]], ["id", "name"]
        )
        self.assertEqual(result["schema"][0]["type"], "INT64")
        self.assertEqual(result["schema"][0]["repetition_type"], "REQUIRED")
        self.assertEqual(result["schema"][0]["converted_type"], "INT_64")
        self.assertEqual(result["schema"][1]["type"], "BYTE_ARRAY")
        self.assertEqual(result["schema"][1]["converted_type"], "UTF8")
        # Head (4) + tail (8) + footer; the 4096-byte data region is untouched.
        self.assertEqual(sum(reads), result["footer_bytes"] + 12)
        self.assertEqual(
            result["footer_offset"], 4 + 4096
        )

    def test_rejects_wrong_magic_and_bad_footer(self):
        path = self.directory / "dataset.parquet"
        path.write_bytes(b"not a parquet file at all")
        with self.assertRaisesRegex(bulk_import.BulkImportError, "PAR1"):
            bulk_import.read_parquet_metadata(path)

        raw = _parquet_bytes()
        path.write_bytes(raw[:-2])
        with self.assertRaisesRegex(bulk_import.BulkImportError, "PAR1"):
            bulk_import.read_parquet_metadata(path)

        path.write_bytes(raw)
        with self.assertRaisesRegex(bulk_import.BulkImportError, "limit"):
            bulk_import.read_parquet_metadata(path, max_footer_bytes=8)

    def test_rejects_encrypted_footer(self):
        path = self.directory / "encrypted.parquet"
        path.write_bytes(_parquet_bytes(encrypted=True))
        with self.assertRaisesRegex(bulk_import.BulkImportError, "encrypted"):
            bulk_import.read_parquet_metadata(path)

    def test_rejects_malformed_footer_field_types(self):
        # A scalar where a list is expected used to escape as a raw TypeError.
        path = self.directory / "malformed.parquet"
        for field_id, field, message in (
            (2, (2, 4, _zigzag(5)), "schema"),
            (5, (5, 4, _zigzag(7)), "metadata"),
            (4, (4, 4, _zigzag(9)), "row groups"),
        ):
            valid = {
                2: (2, 9, _sequence([], 12)),
                4: (4, 9, _sequence([], 12)),
                5: (5, 9, _sequence([], 12)),
            }
            valid[field_id] = field
            valid[1] = (1, 4, _zigzag(2))
            valid[3] = (3, 6, _zigzag(1))
            footer = _struct([valid[key] for key in sorted(valid)])
            path.write_bytes(
                b"PAR1" + b"\x00" * 8 + footer
                + struct.pack("<I", len(footer)) + b"PAR1"
            )
            with self.assertRaisesRegex(bulk_import.BulkImportError, message):
                bulk_import.read_parquet_metadata(path)


class IncrementalReaderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.directory = Path(self.tmp.name)
        self.path = self.directory / "feed.jsonl"
        self.state_path = self.directory / "state" / "bulk-import.json"

    def tearDown(self):
        self.tmp.cleanup()

    def test_reads_new_records_only_and_persists_state(self):
        self.path.write_text('{"id": 1}\n{"id": 2}\n', encoding="utf-8")
        first = bulk_import.IncrementalReader(self.state_path)
        self.assertEqual(first.read_new(self.path), [{"id": 1}, {"id": 2}])

        resumed = bulk_import.IncrementalReader(self.state_path)
        self.assertEqual(resumed.read_new(self.path), [])
        snapshot = resumed.snapshot(self.path)
        self.assertEqual(len(snapshot["uuid"]), 32)
        self.assertEqual(snapshot["offset"], self.path.stat().st_size)
        self.assertEqual(snapshot["mtime_ns"], self.path.stat().st_mtime_ns)
        self.assertEqual(snapshot["line_number"], 2)
        self.assertEqual(
            snapshot["frame"],
            hashlib.sha256(b'{"id": 2}').hexdigest(),
        )
        self.assertEqual(snapshot["identity"][0], self.path.stat().st_dev)

        with self.state_path.open(encoding="utf-8") as handle:
            saved = json.load(handle)
        self.assertEqual(saved["version"], 1)
        self.assertEqual(saved["files"][os.path.abspath(str(self.path))]["uuid"], snapshot["uuid"])

        with self.path.open("a", encoding="utf-8") as handle:
            handle.write('{"id": 3}\n')
        self.assertEqual(resumed.read_new(self.path), [{"id": 3}])
        self.assertEqual(resumed.read_new(self.path), [])

    def test_holds_partial_line_until_newline_arrives(self):
        self.path.write_bytes(b'{"id": 1}\n{"id":')
        reader = bulk_import.IncrementalReader(self.state_path)
        self.assertEqual(reader.read_new(self.path), [{"id": 1}])
        self.assertEqual(
            reader.snapshot(self.path)["offset"], len(b'{"id": 1}\n')
        )
        with self.path.open("ab") as handle:
            handle.write(b' 2}\n')
        self.assertEqual(reader.read_new(self.path), [{"id": 2}])

    def test_detects_truncation(self):
        self.path.write_text('{"id": 1}\n{"id": 2}\n', encoding="utf-8")
        reader = bulk_import.IncrementalReader(self.state_path)
        reader.read_new(self.path)
        self.path.write_text('{"id": 1}\n', encoding="utf-8")
        with self.assertRaisesRegex(bulk_import.FileTruncatedError, "shrank"):
            reader.read_new(self.path)

    def test_detects_rotation_and_can_reset(self):
        self.path.write_text('{"id": 1}\n', encoding="utf-8")
        reader = bulk_import.IncrementalReader(self.state_path)
        reader.read_new(self.path)

        replacement = self.directory / "rotated.jsonl"
        replacement.write_text('{"id": 9}\n', encoding="utf-8")
        os.replace(replacement, self.path)
        with self.assertRaisesRegex(bulk_import.FileRotatedError, "rotated"):
            reader.read_new(self.path)

        reader.reset(self.path)
        self.assertEqual(reader.read_new(self.path), [{"id": 9}])

    def test_detects_symlink_repoint_as_rotation(self):
        first = self.directory / "first.jsonl"
        second = self.directory / "second.jsonl"
        first.write_text('{"id": 1}\n', encoding="utf-8")
        second.write_text('{"id": 9}\n', encoding="utf-8")
        link = self.directory / "feed-link.jsonl"
        link.symlink_to(first)
        reader = bulk_import.IncrementalReader()
        self.assertEqual(reader.read_new(link), [{"id": 1}])

        temporary = self.directory / "link.tmp"
        temporary.symlink_to(second)
        os.replace(temporary, link)
        # The path still exists and has a new inode: this is a rotation, not
        # an unrelated file to import from byte zero (which would duplicate).
        with self.assertRaisesRegex(bulk_import.FileRotatedError, "rotated"):
            reader.read_new(link)
        reader.reset(link)
        self.assertEqual(reader.read_new(link), [{"id": 9}])

    def test_detects_same_size_in_place_change(self):
        self.path.write_text('{"id": 1}\n', encoding="utf-8")
        reader = bulk_import.IncrementalReader(self.state_path)
        reader.read_new(self.path)
        changed = self.path.stat().st_mtime_ns + 1_000_000_000
        os.utime(self.path, ns=(changed, changed))
        with self.assertRaisesRegex(bulk_import.FileChangedError, "in place"):
            reader.read_new(self.path)

    def test_batches_without_losing_records(self):
        self.path.write_text(
            '{"id": 1}\n{"id": 2}\n{"id": 3}\n', encoding="utf-8"
        )
        reader = bulk_import.IncrementalReader(self.state_path, max_records=1)
        self.assertEqual(reader.read_new(self.path), [{"id": 1}])
        self.assertEqual(reader.read_new(self.path), [{"id": 2}])
        self.assertEqual(reader.read_new(self.path), [{"id": 3}])
        self.assertEqual(reader.read_new(self.path), [])

    def test_corrupt_state_is_not_silently_ignored(self):
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self.state_path.write_text("{broken", encoding="utf-8")
        with self.assertRaisesRegex(bulk_import.BulkImportError, "incremental state"):
            bulk_import.IncrementalReader(self.state_path)

    def test_memory_only_reader_keeps_state_in_process(self):
        self.path.write_text('{"id": 1}\n', encoding="utf-8")
        reader = bulk_import.IncrementalReader()
        self.assertEqual(reader.read_new(self.path), [{"id": 1}])
        self.assertEqual(reader.read_new(self.path), [])
        self.assertFalse(self.state_path.exists())


if __name__ == "__main__":
    unittest.main()
