"""Footer-only inspection of Parquet and Arrow IPC files.

Parquet footers use a small Thrift-compact reader; Arrow IPC footers use a
bounded FlatBuffers reader.  Both are implemented with the standard library,
read from bytes in memory and never decode page or record-batch bodies.
"""

from __future__ import annotations

import struct
from typing import Any

from ..errors import ValidationError
from ._common import MAX_ITEMS, clean, limit, note, result

MAX_DEPTH = 32
MAX_COLLECTION = 20_000
MAX_STRING_BYTES = 4096

_PARQUET_TYPES = {
    0: "BOOLEAN", 1: "INT32", 2: "INT64", 3: "INT96", 4: "FLOAT",
    5: "DOUBLE", 6: "BYTE_ARRAY", 7: "FIXED_LEN_BYTE_ARRAY",
}
_PARQUET_REPETITION = {0: "REQUIRED", 1: "OPTIONAL", 2: "REPEATED"}
_PARQUET_CONVERTED = {
    0: "UTF8", 1: "MAP", 2: "MAP_KEY_VALUE", 3: "LIST", 4: "ENUM", 5: "DECIMAL",
    6: "DATE", 7: "TIME_MILLIS", 8: "TIME_MICROS", 9: "TIMESTAMP_MILLIS",
    10: "TIMESTAMP_MICROS", 11: "UINT_8", 12: "UINT_16", 13: "UINT_32",
    14: "UINT_64", 15: "INT_8", 16: "INT_16", 17: "INT_32", 18: "INT_64",
    19: "JSON", 20: "BSON", 21: "INTERVAL",
}
_ARROW_TYPES = {
    1: "Null", 2: "Int", 3: "FloatingPoint", 4: "Binary", 5: "Utf8", 6: "Bool",
    7: "Decimal", 8: "Date", 9: "Time", 10: "Timestamp", 11: "Interval",
    12: "List", 13: "Struct", 14: "Union", 15: "FixedSizeBinary",
    16: "FixedSizeList", 17: "Map", 18: "Duration", 19: "LargeBinary",
    20: "LargeUtf8", 21: "LargeList", 22: "RunEndEncoded", 23: "BinaryView",
    24: "Utf8View", 25: "ListView", 26: "LargeListView",
}
_ARROW_PRECISION = {0: "HALF", 1: "SINGLE", 2: "DOUBLE"}
_ARROW_UNIT = {0: "SECOND", 1: "MILLISECOND", 2: "MICROSECOND", 3: "NANOSECOND"}
_ARROW_DATE_UNIT = {0: "DAY", 1: "MILLISECOND"}


class _FormatError(ValueError):
    """A footer does not follow the expected binary structure."""


# ---------------------------------------------------------------------------
# Thrift compact protocol (subset sufficient for Parquet FileMetaData)


class _CompactReader:
    def __init__(self, data: bytes, pos: int = 0, end: int | None = None) -> None:
        self.data = data
        self.pos = pos
        self.end = len(data) if end is None else end

    def _byte(self) -> int:
        if self.pos >= self.end:
            raise _FormatError("truncated compact value")
        value = self.data[self.pos]
        self.pos += 1
        return value

    def _varint(self) -> int:
        value = 0
        for shift in range(0, 70, 7):
            byte = self._byte()
            value |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return value
        raise _FormatError("varint is too long")

    def _zigzag(self) -> int:
        value = self._varint()
        return (value >> 1) ^ -(value & 1)

    def _binary(self) -> bytes:
        length = self._varint()
        if length > MAX_STRING_BYTES or self.pos + length > self.end:
            raise _FormatError("binary field exceeds its bounds")
        value = self.data[self.pos : self.pos + length]
        self.pos += length
        return value

    def _value(self, kind: int, depth: int, *, inline_bool: bool | None = None) -> Any:
        if kind in (1, 2):
            if inline_bool is not None:
                return inline_bool
            return self._byte() == 1
        if kind == 3:
            byte = self._byte()
            return byte - 256 if byte > 127 else byte
        if kind in (4, 5, 6):
            return self._zigzag()
        if kind == 7:
            if self.pos + 8 > self.end:
                raise _FormatError("truncated double")
            value = struct.unpack_from("<d", self.data, self.pos)[0]
            self.pos += 8
            return value
        if kind == 8:
            return self._binary()
        if kind in (9, 10):
            header = self._byte()
            count, element = header >> 4, header & 0x0F
            if count == 15:
                count = self._varint()
            if count > MAX_COLLECTION or depth > MAX_DEPTH:
                raise _FormatError("collection is too large or deeply nested")
            return [self._value(element, depth + 1) for _ in range(count)]
        if kind == 11:
            count = self._varint()
            if count > MAX_COLLECTION or depth > MAX_DEPTH:
                raise _FormatError("map is too large or deeply nested")
            mapping: dict[Any, Any] = {}
            if count:
                types = self._byte()
                key_kind, value_kind = types >> 4, types & 0x0F
                for _ in range(count):
                    key = self._value(key_kind, depth + 1)
                    mapping[str(key)] = self._value(value_kind, depth + 1)
            return mapping
        if kind == 12:
            return self._struct(depth + 1)
        raise _FormatError(f"unsupported compact type {kind}")

    def _struct(self, depth: int = 0) -> dict[int, Any]:
        if depth > MAX_DEPTH:
            raise _FormatError("struct nesting limit exceeded")
        fields: dict[int, Any] = {}
        previous = 0
        while self.pos < self.end:
            header = self._byte()
            if header == 0:
                return fields
            delta, kind = header >> 4, header & 0x0F
            identifier = previous + delta if delta else self._zigzag()
            previous = identifier
            fields[identifier] = self._value(kind, depth + 1, inline_bool=True if kind == 1 else (False if kind == 2 else None))
        raise _FormatError("unterminated struct")

    def struct(self) -> dict[int, Any]:
        return self._struct()


def _text(value: Any) -> str:
    if isinstance(value, bytes):
        return clean(value.decode("utf-8", "replace"), MAX_STRING_BYTES)
    return clean(value, MAX_STRING_BYTES)


def _preview(value: Any) -> str:
    if not isinstance(value, bytes):
        return ""
    return value[:16].hex()


# ---------------------------------------------------------------------------
# G-0395: Parquet


def analyse_parquet(data: bytes) -> dict[str, Any]:
    """Read the Parquet footer: schema, row groups and column statistics."""
    payload = result("parquet", "G-0395")
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    if not isinstance(data, bytes):
        raise ValidationError("parquet data must be bytes-like")
    payload["source_bytes"] = len(data)
    if not data.startswith(b"PAR1") or data[-4:] != b"PAR1":
        note(payload, "PAR1 magic is missing; the file may be encrypted or truncated")
        return payload
    if len(data) < 12:
        note(payload, "File is too short to contain a Parquet footer")
        return payload
    length = struct.unpack_from("<I", data, len(data) - 8)[0]
    if length <= 0 or length > len(data) - 12:
        note(payload, "Footer length is invalid; no metadata decoded")
        return payload
    footer = data[len(data) - 8 - length : len(data) - 8]
    payload["footer_bytes"] = len(footer)
    try:
        meta = _CompactReader(footer).struct()
    except _FormatError as error:
        note(payload, f"Thrift-compact footer could not be read: {error}")
        return payload
    payload["version"] = meta.get(1)
    payload["created_by"] = _text(meta.get(6, b""))
    payload["num_rows"] = meta.get(3)
    schema: list[dict[str, Any]] = []
    for index, element in enumerate(meta.get(2) or []):
        if not isinstance(element, dict) or index >= MAX_ITEMS:
            break
        schema.append({
            "index": index,
            "name": _text(element.get(4, b"")),
            "physical_type": _PARQUET_TYPES.get(element.get(1), "unknown"),
            "repetition": _PARQUET_REPETITION.get(element.get(3), "unknown"),
            "converted_type": _PARQUET_CONVERTED.get(element.get(6), ""),
            "num_children": element.get(5, 0),
            "type_length": element.get(2, 0),
            "scale": element.get(7, 0),
            "precision": element.get(8, 0),
            "logical_type_present": 10 in element,
        })
    payload["schema"] = schema
    row_groups: list[dict[str, Any]] = []
    issues: list[str] = []
    rows_seen = 0
    for index, group in enumerate(meta.get(4) or []):
        if not isinstance(group, dict) or index >= MAX_ITEMS:
            break
        columns: list[dict[str, Any]] = []
        for column in group.get(1) or []:
            if not isinstance(column, dict) or len(columns) >= MAX_ITEMS:
                break
            details = column.get(3) if isinstance(column.get(3), dict) else {}
            stats = details.get(12) if isinstance(details.get(12), dict) else {}
            columns.append({
                "path": [_text(item) for item in (details.get(3) or [])][:20],
                "physical_type": _PARQUET_TYPES.get(details.get(1), "unknown"),
                "codec": details.get(4),
                "encodings": [item for item in (details.get(2) or []) if isinstance(item, int)][:30],
                "num_values": details.get(5),
                "total_uncompressed_size": details.get(6),
                "total_compressed_size": details.get(7),
                "data_page_offset": details.get(9),
                "dictionary_page_offset": details.get(11),
                "statistics": {
                    "null_count": stats.get(3),
                    "distinct_count": stats.get(4),
                    "min_hex": _preview(stats.get(2) or stats.get(6)),
                    "max_hex": _preview(stats.get(1) or stats.get(5)),
                    "min_exact": stats.get(8),
                    "max_exact": stats.get(7),
                } if stats else None,
            })
        rows = group.get(3)
        rows_seen += rows if isinstance(rows, int) else 0
        row_groups.append({
            "index": index,
            "num_rows": rows,
            "total_byte_size": group.get(2),
            "total_compressed_size": group.get(6),
            "file_offset": group.get(5),
            "columns": columns,
            "column_count": len(columns),
        })
    payload["row_groups"] = row_groups
    payload["statistics_present"] = sum(1 for group in row_groups for column in group["columns"] if column["statistics"])
    if isinstance(meta.get(3), int) and rows_seen != meta.get(3):
        issues.append(f"row-group rows ({rows_seen}) differ from footer num_rows ({meta.get(3)})")
    if row_groups and any(group["column_count"] != row_groups[0]["column_count"] for group in row_groups[1:]):
        issues.append("row groups have different column counts")
    payload["issues"] = issues[:MAX_ITEMS]
    payload["counts"] = {
        "schema_elements": len(schema),
        "row_groups": len(row_groups),
        "columns": sum(group["column_count"] for group in row_groups),
        "key_value_pairs": min(len(meta.get(5) or []), MAX_ITEMS),
    }
    limit(payload, "Only the Thrift-compact footer is read; data pages, dictionaries and column indexes are not decoded")
    limit(payload, "Statistics are shown as truncated hexadecimal previews, never decompressed or executed")
    return payload


# ---------------------------------------------------------------------------
# FlatBuffers reader for Arrow IPC metadata


class _Flat:
    """Bounded random access to the small subset of FlatBuffers Arrow uses."""

    def __init__(self, data: bytes, base: int = 0) -> None:
        self.data = data
        self.base = base

    def _check(self, pos: int, size: int) -> None:
        if pos < 0 or size < 0 or pos + size > len(self.data):
            raise _FormatError("FlatBuffer offset outside the footer")

    def u8(self, pos: int) -> int:
        self._check(pos, 1)
        return self.data[pos]

    def u16(self, pos: int) -> int:
        self._check(pos, 2)
        return struct.unpack_from("<H", self.data, pos)[0]

    def u32(self, pos: int) -> int:
        self._check(pos, 4)
        return struct.unpack_from("<I", self.data, pos)[0]

    def i32(self, pos: int) -> int:
        self._check(pos, 4)
        return struct.unpack_from("<i", self.data, pos)[0]

    def i64(self, pos: int) -> int:
        self._check(pos, 8)
        return struct.unpack_from("<q", self.data, pos)[0]

    def indirect(self, pos: int) -> int:
        offset = self.u32(pos)
        target = pos + offset
        self._check(target, 1)
        return target

    def field(self, table: int, slot: int) -> int:
        """Return the absolute field position, or 0 when the slot is absent."""
        vtable = table - self.i32(table)
        self._check(vtable, 4)
        size = self.u16(vtable)
        if 4 + 2 * slot >= size:
            return 0
        offset = self.u16(vtable + 4 + 2 * slot)
        if not offset:
            return 0
        position = table + offset
        self._check(position, 1)
        return position

    def vector(self, pos: int) -> tuple[int, int]:
        start = self.indirect(pos)
        count = self.u32(start)
        if count > MAX_COLLECTION:
            raise _FormatError("FlatBuffer vector is too large")
        self._check(start + 4, count * 4)
        return start + 4, count

    def string(self, pos: int) -> str:
        start = self.indirect(pos)
        count = self.u32(start)
        if count > MAX_STRING_BYTES:
            raise _FormatError("FlatBuffer string is too large")
        self._check(start + 4, count)
        return self.data[start + 4 : start + 4 + count].decode("utf-8", "replace")


def _arrow_type(fb: _Flat, field: int, depth: int, issues: list[str]) -> dict[str, Any]:
    tag = fb.u8(fb.field(field, 2)) if fb.field(field, 2) else 0
    name = _ARROW_TYPES.get(tag, f"unknown-{tag}")
    detail: dict[str, Any] = {"type": name}
    value_pos = fb.field(field, 3)
    if value_pos:
        try:
            table = fb.indirect(value_pos)
            if tag == 2:
                width = fb.field(table, 0)
                detail["bit_width"] = fb.i32(width) if width else 0
                signed = fb.field(table, 1)
                detail["signed"] = bool(fb.u8(signed)) if signed else False
            elif tag == 3:
                precision = fb.field(table, 0)
                detail["precision"] = _ARROW_PRECISION.get(fb.u8(precision), "unknown") if precision else "unknown"
            elif tag == 7:
                for slot, key in ((0, "precision"), (1, "scale"), (2, "bit_width")):
                    position = fb.field(table, slot)
                    if position:
                        detail[key] = fb.i32(position)
            elif tag == 8:
                unit = fb.field(table, 0)
                detail["unit"] = _ARROW_DATE_UNIT.get(fb.u8(unit), "unknown") if unit else "unknown"
            elif tag in (9, 10, 18):
                unit = fb.field(table, 0)
                detail["unit"] = _ARROW_UNIT.get(fb.u8(unit), "unknown") if unit else "unknown"
                if tag == 10:
                    tz = fb.field(table, 1)
                    detail["timezone_declared"] = bool(tz and fb.string(tz))
            elif tag == 15:
                width = fb.field(table, 0)
                detail["byte_width"] = fb.i32(width) if width else 0
            elif tag == 16:
                size = fb.field(table, 0)
                detail["list_size"] = fb.i32(size) if size else 0
            elif tag == 17:
                sorted_pos = fb.field(table, 0)
                detail["keys_sorted"] = bool(fb.u8(sorted_pos)) if sorted_pos else False
        except _FormatError as error:
            issues.append(f"type detail for {name}: {error}")
    if tag and name.startswith("unknown"):
        issues.append(f"unknown Arrow union type tag {tag}")
    value_tag = fb.u8(fb.field(field, 2)) if fb.field(field, 2) else 0
    if value_pos and value_tag != tag:
        issues.append("Arrow union type tag does not match the stored type table")
    children_pos = fb.field(field, 5)
    children: list[dict[str, Any]] = []
    if children_pos and depth < MAX_DEPTH:
        try:
            start, count = fb.vector(children_pos)
            for index in range(min(count, 200)):
                child = fb.indirect(start + 4 * index)
                children.append(_arrow_field(fb, child, depth + 1, issues))
        except _FormatError as error:
            issues.append(f"children vector: {error}")
    detail["children"] = children
    return detail


def _arrow_field(fb: _Flat, table: int, depth: int, issues: list[str]) -> dict[str, Any]:
    name_pos = fb.field(table, 0)
    name = fb.string(name_pos) if name_pos else ""
    nullable_pos = fb.field(table, 1)
    return {
        "name": clean(name, MAX_STRING_BYTES),
        "nullable": bool(fb.u8(nullable_pos)) if nullable_pos else False,
        **_arrow_type(fb, table, depth, issues),
    }


def _batches(fb: _Flat, root: int, raw: bytes, issues: list[str]) -> list[dict[str, Any]]:
    position = fb.field(root, 4)
    if not position:
        return []
    try:
        start, count = fb.vector(position)
    except _FormatError as error:
        issues.append(f"record batch vector: {error}")
        return []
    batches: list[dict[str, Any]] = []
    for index in range(min(count, MAX_ITEMS)):
        block = fb.indirect(start + 4 * index)
        offset_pos, length_pos, body_pos = fb.field(block, 0), fb.field(block, 1), fb.field(block, 2)
        if not offset_pos:
            continue
        offset = fb.i64(offset_pos)
        meta_length = fb.i32(length_pos) if length_pos else 0
        body_length = fb.i64(body_pos) if body_pos else 0
        rows = None
        for candidate in (offset, offset + 4):
            if candidate < 0 or candidate + 8 > len(raw):
                continue
            if raw[candidate : candidate + 4] == b"\xff\xff\xff\xff":
                candidate += 4
            if candidate + 8 > len(raw):
                continue
            declared = struct.unpack_from("<i", raw, candidate)[0]
            if 4 <= declared <= len(raw) - candidate - 4:
                meta_start = candidate + 4
                try:
                    message = _Flat(raw, meta_start).indirect(meta_start)
                    fb_message = _Flat(raw, meta_start)
                    header_type = fb_message.u8(fb_message.field(message, 1)) if fb_message.field(message, 1) else 0
                    header = fb_message.field(message, 2)
                    if header_type == 3 and header:
                        batch = fb_message.indirect(header)
                        length_pos = fb_message.field(batch, 0)
                        if length_pos:
                            rows = fb_message.i64(length_pos)
                except _FormatError:
                    rows = None
                if rows is not None:
                    break
        batches.append({
            "index": index,
            "offset": offset,
            "metadata_bytes": meta_length,
            "body_bytes": body_length,
            "rows": rows,
        })
    return batches


def analyse_arrow_ipc(data: bytes) -> dict[str, Any]:
    """Read the Arrow IPC footer: schema fields, types and batch dimensions."""
    payload = result("arrow-ipc", "G-0396")
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    if not isinstance(data, bytes):
        raise ValidationError("Arrow IPC data must be bytes-like")
    payload["source_bytes"] = len(data)
    if data[:6] != b"ARROW1":
        note(payload, "Leading ARROW1 magic is missing")
        return payload
    trailer = len(data)
    if data[-6:] == b"ARROW1":
        length_pos = trailer - 10
    elif len(data) >= 8 and data[-8:-2] == b"ARROW1":
        length_pos = trailer - 12
    else:
        note(payload, "Trailing ARROW1 magic is missing")
        return payload
    if length_pos < 4:
        note(payload, "Footer length cannot be located")
        return payload
    footer_length = struct.unpack_from("<i", data, length_pos)[0]
    if footer_length <= 0 or length_pos - footer_length < 6:
        note(payload, "Footer length is invalid")
        return payload
    footer_start = length_pos - footer_length
    footer = data[footer_start:length_pos]
    fb = _Flat(footer)
    issues: list[str] = []
    try:
        root = fb.indirect(0)
        fields_pos = fb.field(root, 1)
        fields: list[dict[str, Any]] = []
        if fields_pos:
            start, count = fb.vector(fields_pos)
            for index in range(min(count, MAX_ITEMS)):
                fields.append(_arrow_field(fb, fb.indirect(start + 4 * index), 0, issues))
        endian_pos = fb.field(root, 0)
        payload["endianness"] = fb.u8(endian_pos) if endian_pos else 0
        batches = _batches(fb, root, data, issues)
    except _FormatError as error:
        note(payload, f"FlatBuffers footer could not be read: {error}")
        return payload
    rows = [item["rows"] for item in batches if isinstance(item["rows"], int)]
    payload["fields"] = fields
    payload["record_batches"] = batches
    payload["issues"] = issues[:MAX_ITEMS]
    payload["counts"] = {
        "top_level_fields": len(fields),
        "nested_fields": sum(len(item.get("children", [])) for item in fields),
        "record_batches": len(batches),
        "rows": sum(rows) if rows else None,
    }
    limit(payload, "Only Arrow metadata is read: record bodies, dictionaries and compression are not decoded")
    limit(payload, "Row counts come from record-batch metadata when readable; otherwise they are reported as null")
    return payload
