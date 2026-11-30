"""Local, dependency-free readers for large JSON Lines and Parquet files.

Catalogue area 22: G-1051 (bounded streaming of JSON Lines), G-1052 (Parquet
footer metadata without third-party packages) and G-1053 (incremental reads of
files that grew). Everything here works on local files only: no network, no
optional packages and no writes to the data files.

The Parquet reader implements just enough of the Thrift compact protocol to
decode the ``FileMetaData`` structure stored in the footer. It does not read
data pages, decompression, column statistics or page indexes. See
``docs/BULK_IMPORT.md`` for the exact limits.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import struct
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterator

from .errors import ValidationError

__all__ = [
    "BulkImportError",
    "LineTooLongError",
    "InvalidJsonLineError",
    "FileTruncatedError",
    "FileRotatedError",
    "FileChangedError",
    "ReaderState",
    "IncrementalReader",
    "iter_jsonl",
    "read_parquet_metadata",
]

DEFAULT_MAX_LINE_BYTES = 8 * 1024 * 1024
MAX_LINE_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_FOOTER_BYTES = 16 * 1024 * 1024
MAX_FOOTER_BYTES = 128 * 1024 * 1024
DEFAULT_MAX_RECORDS = 10_000
MAX_STATE_FILE_BYTES = 8 * 1024 * 1024
STATE_VERSION = 1

_PAR1 = b"PAR1"
_THRIFT_MAX_DEPTH = 32
_THRIFT_MAX_ITEMS = 1_000_000
_THRIFT_MAX_BINARY = 16 * 1024 * 1024

_TYPE_NAMES = {
    0: "BOOLEAN",
    1: "INT32",
    2: "INT64",
    3: "INT96",
    4: "FLOAT",
    5: "DOUBLE",
    6: "BYTE_ARRAY",
    7: "FIXED_LEN_BYTE_ARRAY",
}
_REPETITION_NAMES = {0: "REQUIRED", 1: "OPTIONAL", 2: "REPEATED"}
_CONVERTED_NAMES = {
    0: "UTF8",
    1: "MAP",
    2: "MAP_KEY_VALUE",
    3: "LIST",
    4: "ENUM",
    5: "DECIMAL",
    6: "DATE",
    7: "TIME_MILLIS",
    8: "TIME_MICROS",
    9: "TIMESTAMP_MILLIS",
    10: "TIMESTAMP_MICROS",
    11: "UINT_8",
    12: "UINT_16",
    13: "UINT_32",
    14: "UINT_64",
    15: "INT_8",
    16: "INT_16",
    17: "INT_32",
    18: "INT_64",
    19: "JSON",
    20: "BSON",
    21: "INTERVAL",
}


class BulkImportError(ValidationError):
    """A local bulk-import failure that is safe to display to the operator."""

    code = "BULK_IMPORT_ERROR"


class LineTooLongError(BulkImportError):
    """A JSONL line exceeded the configured byte budget."""


class InvalidJsonLineError(BulkImportError):
    """A JSONL line could not be decoded as UTF-8 JSON."""


class FileTruncatedError(BulkImportError):
    """The tracked file shrank since the last read."""


class FileRotatedError(BulkImportError):
    """The path now points to a different file (new inode/device)."""


class FileChangedError(BulkImportError):
    """The tracked file changed in place without growing."""


def _open_binary(path: str | Path):
    """Single entry point for binary reads, kept patchable by local tests."""
    return open(path, "rb")


def _stat_file(path: str | Path) -> os.stat_result:
    info = os.stat(path)
    if not stat.S_ISREG(info.st_mode):
        raise ValidationError(f"{path} is not a regular file")
    return info


def _bounded_int(value: object, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{name} must be an integer")
    if not minimum <= value <= maximum:
        raise ValidationError(f"{name} must be between {minimum} and {maximum}")
    return value


def _decode_line(raw: bytes, line_no: int) -> Any:
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise InvalidJsonLineError(
            f"invalid JSON on line {line_no}: {error}"
        ) from error


def _iter_jsonl_lines(
    path: str | Path,
    start_offset: int,
    max_line_bytes: int,
    line_number_base: int = 0,
) -> Iterator[tuple[int, int, int, bytes, bool]]:
    """Yield ``(start, end, line_no, content, terminated)`` without decoding.

    A line is capped while it is read: ``readline`` never asks for more than
    ``max_line_bytes + 2`` bytes (the extra two cover ``\\r\\n``), so an
    oversized line cannot exhaust memory. The cap is on the content bytes,
    excluding the line ending.
    """
    info = _stat_file(path)
    if start_offset < 0:
        raise ValidationError("start_offset must not be negative")
    if start_offset > info.st_size:
        raise ValidationError("start_offset is beyond the end of the file")

    offset = start_offset
    with _open_binary(path) as handle:
        handle.seek(start_offset)
        while True:
            chunk = handle.readline(max_line_bytes + 2)
            if not chunk:
                break
            line_no = line_number_base + 1
            line_number_base += 1
            terminated = chunk.endswith(b"\n")
            content = chunk[:-1] if terminated else chunk
            if content.endswith(b"\r"):
                content = content[:-1]
            if len(content) > max_line_bytes:
                raise LineTooLongError(
                    f"line {line_no} exceeds {max_line_bytes} bytes"
                )
            end = offset + len(chunk)
            yield offset, end, line_no, content, terminated
            offset = end


def iter_jsonl(
    path: str | Path,
    *,
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
    skip_blank_lines: bool = True,
    start_offset: int = 0,
) -> Iterator[Any]:
    """Stream one decoded JSON value per line from a local JSONL file (G-1051).

    Line numbers in errors are counted from ``start_offset``. The final line
    is accepted even without a trailing newline; ``IncrementalReader`` is
    stricter and waits for the newline before consuming a record.
    """
    budget = _bounded_int(
        max_line_bytes, "max_line_bytes", 1, MAX_LINE_BYTES
    )
    _bounded_int(start_offset, "start_offset", 0, 2**63 - 1)
    for _start, _end, line_no, content, _terminated in _iter_jsonl_lines(
        path, start_offset, budget
    ):
        if skip_blank_lines and not content.strip():
            continue
        yield _decode_line(content, line_no)


class _CompactReader:
    """Minimal reader for the Thrift compact protocol used by Parquet."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0
        self._depth = 0
        self._items = 0

    @property
    def pos(self) -> int:
        return self._pos

    def _take(self, count: int) -> bytes:
        if count < 0 or self._pos + count > len(self._data):
            raise BulkImportError("truncated Parquet footer metadata")
        chunk = self._data[self._pos : self._pos + count]
        self._pos += count
        return chunk

    def _byte(self) -> int:
        return self._take(1)[0]

    def _varint(self) -> int:
        value = 0
        shift = 0
        while True:
            byte = self._byte()
            value |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return value
            shift += 7
            if shift > 63:
                raise BulkImportError("malformed varint in Parquet footer")

    def _zigzag(self) -> int:
        value = self._varint()
        return (value >> 1) ^ -(value & 1)

    def _binary(self) -> bytes:
        length = self._varint()
        if length > _THRIFT_MAX_BINARY:
            raise BulkImportError("oversized string in Parquet footer")
        self._items += 1
        return self._take(length)

    def _enter(self) -> None:
        self._depth += 1
        if self._depth > _THRIFT_MAX_DEPTH:
            raise BulkImportError("Parquet footer metadata is nested too deeply")

    def _leave(self) -> None:
        self._depth -= 1

    def _count(self, amount: int) -> None:
        self._items += amount
        if self._items > _THRIFT_MAX_ITEMS:
            raise BulkImportError("Parquet footer contains too many items")

    def _value(self, kind: int, *, collection: bool = False) -> Any:
        if kind in (1, 2):
            if not collection:
                return kind == 1
            flag = self._byte()
            if flag not in (1, 2):
                raise BulkImportError("invalid boolean in Parquet footer")
            return flag == 1
        if kind == 3:
            return struct.unpack("<b", self._take(1))[0]
        if kind in (4, 5, 6):
            return self._zigzag()
        if kind == 7:
            return struct.unpack("<d", self._take(8))[0]
        if kind == 8:
            return self._binary()
        if kind in (9, 10):
            return self._sequence()
        if kind == 11:
            return self._mapping()
        if kind == 12:
            return self.struct()
        raise BulkImportError(
            f"unsupported Thrift compact type {kind} in Parquet footer"
        )

    def _sequence(self) -> list[Any]:
        self._enter()
        try:
            header = self._byte()
            size = header >> 4
            kind = header & 0x0F
            if size == 15:
                size = self._varint()
            self._count(size)
            return [self._value(kind, collection=True) for _ in range(size)]
        finally:
            self._leave()

    def _mapping(self) -> dict[Any, Any]:
        self._enter()
        try:
            size = self._varint()
            self._count(size * 2)
            if size == 0:
                return {}
            kinds = self._byte()
            key_kind, value_kind = kinds >> 4, kinds & 0x0F
            result: dict[Any, Any] = {}
            for _ in range(size):
                key = self._value(key_kind, collection=True)
                value = self._value(value_kind, collection=True)
                try:
                    result[key] = value
                except TypeError as error:
                    raise BulkImportError(
                        "unhashable map key in Parquet footer"
                    ) from error
            return result
        finally:
            self._leave()

    def struct(self) -> dict[int, Any]:
        self._enter()
        try:
            fields: dict[int, Any] = {}
            last_id = 0
            while True:
                header = self._byte()
                if header == 0:
                    return fields
                delta = header >> 4
                kind = header & 0x0F
                field_id = last_id + delta if delta else self._zigzag()
                last_id = field_id
                fields[field_id] = self._value(kind)
        finally:
            self._leave()


def _text(value: object) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def _enum_name(names: dict[int, str], value: object) -> str | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return names.get(value)


def read_parquet_metadata(
    path: str | Path,
    *,
    max_footer_bytes: int = DEFAULT_MAX_FOOTER_BYTES,
) -> dict[str, Any]:
    """Read only the Parquet footer and return its minimal metadata (G-1052).

    The file is checked for the leading and trailing ``PAR1`` magic. The
    footer is the Thrift-compact ``FileMetaData`` structure, whose length is
    stored as a little-endian 32-bit integer immediately before the trailing
    magic. Data pages are never touched.
    """
    budget = _bounded_int(
        max_footer_bytes, "max_footer_bytes", 1, MAX_FOOTER_BYTES
    )
    info = _stat_file(path)
    size = info.st_size
    if size < 12:
        raise BulkImportError("file is too small to be a Parquet file")

    with _open_binary(path) as handle:
        if handle.read(4) != _PAR1:
            raise BulkImportError("missing PAR1 signature at the start")
        handle.seek(size - 8)
        tail = handle.read(8)
        if len(tail) != 8 or tail[4:] != _PAR1:
            raise BulkImportError("missing PAR1 signature at the end")
        footer_length = struct.unpack("<I", tail[:4])[0]
        if footer_length == 0:
            raise BulkImportError("Parquet footer length is zero")
        if footer_length > budget:
            raise BulkImportError(
                f"Parquet footer of {footer_length} bytes exceeds the "
                f"{budget}-byte limit"
            )
        footer_offset = size - 8 - footer_length
        if footer_offset < 4:
            raise BulkImportError("Parquet footer length exceeds file size")
        handle.seek(footer_offset)
        footer = handle.read(footer_length)
        if len(footer) != footer_length:
            raise BulkImportError("truncated Parquet footer")

    fields = _CompactReader(footer).struct()
    if 8 in fields:
        raise BulkImportError("encrypted Parquet footers are not supported")

    # A malformed footer must fail as BulkImportError, never as a raw TypeError
    # from iterating a non-list field. Field 2 is FileMetaData.schema (a list).
    schema_field = fields.get(2)
    if not isinstance(schema_field, list):
        raise BulkImportError("invalid schema list in Parquet footer")
    schema = []
    for element in schema_field:
        if not isinstance(element, dict):
            continue
        schema.append(
            {
                "name": _text(element.get(4)),
                "type": _enum_name(_TYPE_NAMES, element.get(1)),
                "repetition_type": _enum_name(
                    _REPETITION_NAMES, element.get(3)
                ),
                "converted_type": _enum_name(
                    _CONVERTED_NAMES, element.get(6)
                ),
                "num_children": element.get(5)
                if isinstance(element.get(5), int)
                and not isinstance(element.get(5), bool)
                else None,
            }
        )

    metadata_field = fields.get(5)
    if not isinstance(metadata_field, list):
        raise BulkImportError("invalid key/value metadata in Parquet footer")
    row_groups = fields.get(4)
    if row_groups is not None and not isinstance(row_groups, list):
        raise BulkImportError("invalid row groups in Parquet footer")
    key_values: dict[str, str] = {}
    for pair in metadata_field:
        if isinstance(pair, dict):
            key = _text(pair.get(1))
            if key is not None:
                key_values[key] = _text(pair.get(2)) or ""

    return {
        "signature": "PAR1",
        "size_bytes": size,
        "footer_offset": footer_offset,
        "footer_bytes": footer_length,
        "version": fields.get(1)
        if isinstance(fields.get(1), int)
        and not isinstance(fields.get(1), bool)
        else None,
        "num_rows": fields.get(3)
        if isinstance(fields.get(3), int)
        and not isinstance(fields.get(3), bool)
        else None,
        "num_row_groups": len(row_groups) if isinstance(row_groups, list) else 0,
        "created_by": _text(fields.get(6)),
        "schema": schema,
        "key_value_metadata": key_values,
    }


@dataclass
class ReaderState:
    """Local checkpoint for one tracked file (G-1053)."""

    uuid: str
    identity: list[int]
    size: int
    offset: int
    mtime_ns: int
    frame: str | None = None
    line_number: int = 0


class IncrementalReader:
    """Return only the records appended since the previous read (G-1053).

    The checkpoint is a local JSON file (or memory only when ``state_path``
    is omitted). It stores a per-file UUID, device/inode identity, byte
    offset, mtime, file size and a SHA-256 frame of the last consumed line.
    Rotation, truncation and ambiguous in-place rewrites raise instead of
    silently importing duplicates.
    """

    def __init__(
        self,
        state_path: str | Path | None = None,
        *,
        max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
        max_records: int = DEFAULT_MAX_RECORDS,
    ) -> None:
        self.max_line_bytes = _bounded_int(
            max_line_bytes, "max_line_bytes", 1, MAX_LINE_BYTES
        )
        self.max_records = _bounded_int(
            max_records, "max_records", 1, 2**31 - 1
        )
        self.state_path = (
            Path(state_path).expanduser() if state_path is not None else None
        )
        self._states: dict[str, ReaderState] = {}
        if self.state_path is not None and self.state_path.exists():
            self._load()

    def _load(self) -> None:
        assert self.state_path is not None
        try:
            if self.state_path.stat().st_size > MAX_STATE_FILE_BYTES:
                raise BulkImportError("incremental state file is too large")
            with self.state_path.open("r", encoding="utf-8") as handle:
                payload = json.load(handle)
            if not isinstance(payload, dict) or payload.get("version") != STATE_VERSION:
                raise BulkImportError("unsupported incremental state version")
            files = payload.get("files")
            if not isinstance(files, dict):
                raise BulkImportError("incremental state has no files map")
            for name, raw in files.items():
                if not isinstance(name, str) or not isinstance(raw, dict):
                    raise BulkImportError("invalid incremental state entry")
                identity = raw.get("identity")
                if (
                    not isinstance(identity, list)
                    or len(identity) != 2
                    or any(
                        isinstance(item, bool) or not isinstance(item, int)
                        for item in identity
                    )
                ):
                    raise BulkImportError("invalid file identity in state")
                for field in ("size", "offset", "mtime_ns", "line_number"):
                    value = raw.get(field)
                    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                        raise BulkImportError(f"invalid {field} in state")
                if not isinstance(raw.get("uuid"), str):
                    raise BulkImportError("invalid UUID in state")
                self._states[name] = ReaderState(
                    uuid=raw["uuid"],
                    identity=list(identity),
                    size=raw["size"],
                    offset=raw["offset"],
                    mtime_ns=raw["mtime_ns"],
                    frame=raw.get("frame")
                    if isinstance(raw.get("frame"), str)
                    else None,
                    line_number=raw["line_number"],
                )
        except (OSError, ValueError) as error:
            if isinstance(error, BulkImportError):
                raise
            raise BulkImportError(
                f"cannot load incremental state: {error}"
            ) from error

    def _save(self) -> None:
        if self.state_path is None:
            return
        payload = {
            "version": STATE_VERSION,
            "files": {
                name: asdict(state) for name, state in self._states.items()
            },
        }
        parent = self.state_path.parent
        parent.mkdir(parents=True, exist_ok=True)
        temporary = parent / f".{self.state_path.name}.{os.getpid()}.tmp"
        try:
            with temporary.open("w", encoding="utf-8") as handle:
                json.dump(payload, handle, ensure_ascii=False, indent=2)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.state_path)
        except OSError as error:
            try:
                temporary.unlink()
            except OSError:
                pass
            raise BulkImportError(
                f"cannot save incremental state: {error}"
            ) from error

    @staticmethod
    def _state_key(path: str | Path) -> str:
        """Key a checkpoint by the path the caller uses, without resolving it.

        Keying by ``realpath`` hides symlink rotation: repointing the symlink
        produces a *new* realpath, so the new target looks like an unrelated
        file and is silently re-imported from byte zero. The file identity is
        still taken from the resolved target (see ``read_new``).
        """
        return os.path.abspath(str(path))

    def _lookup_state(self, key: str) -> tuple[str, ReaderState | None]:
        """Return the state for ``key``, adopting legacy realpath-keyed states."""
        state = self._states.get(key)
        if state is not None:
            return key, state
        real = os.path.realpath(key)
        if real != key and real in self._states:
            # Earlier versions stored symlink checkpoints under the resolved
            # target path. Keep the old entry as well so other aliases of the
            # same file do not lose their position.
            state = self._states[real]
            self._states[key] = state
            return key, state
        return key, None

    def snapshot(self, path: str | Path) -> dict[str, Any] | None:
        """Return a copy of the checkpoint for a path, if one exists."""
        key, state = self._lookup_state(self._state_key(path))
        return asdict(state) if state is not None else None

    def reset(self, path: str | Path | None = None) -> None:
        """Forget one file, or every tracked file, after an explicit decision."""
        if path is None:
            self._states.clear()
        else:
            key = self._state_key(path)
            self._states.pop(key, None)
            real = os.path.realpath(key)
            if real != key:
                self._states.pop(real, None)
        self._save()

    def read_new(
        self,
        path: str | Path,
        *,
        max_records: int | None = None,
    ) -> list[Any]:
        """Return records appended since the last successful read.

        A partial final line without a newline is not consumed: its bytes stay
        pending until the newline arrives. Records are returned as a list so
        the checkpoint is only committed after decoding succeeded; use
        ``max_records`` to bound the batch.
        """
        budget = (
            self.max_records
            if max_records is None
            else _bounded_int(max_records, "max_records", 1, 2**31 - 1)
        )
        key, state = self._lookup_state(self._state_key(path))
        info = _stat_file(key)
        identity = [info.st_dev, info.st_ino]

        if state is None:
            state = ReaderState(
                uuid=uuid.uuid4().hex,
                identity=identity,
                size=0,
                offset=0,
                mtime_ns=info.st_mtime_ns,
            )
            self._states[key] = state
        else:
            if state.identity != identity:
                raise FileRotatedError(
                    f"{path} was rotated or replaced; call reset() to re-read it"
                )
            if info.st_size < state.size:
                raise FileTruncatedError(
                    f"{path} shrank from {state.size} to {info.st_size} bytes; "
                    "call reset() to re-read it"
                )
            if (
                info.st_size == state.size
                and info.st_mtime_ns != state.mtime_ns
            ):
                raise FileChangedError(
                    f"{path} changed in place without growing; "
                    "call reset() to re-read it"
                )
            if (
                info.st_size == state.size
                and info.st_mtime_ns == state.mtime_ns
                and state.offset >= info.st_size
            ):
                return []

        records: list[Any] = []
        end = state.offset
        frame = state.frame
        line_number = state.line_number
        for start, line_end, line_no, content, terminated in _iter_jsonl_lines(
            key, state.offset, self.max_line_bytes, state.line_number
        ):
            if not terminated:
                break
            if len(records) >= budget:
                break
            end = line_end
            line_number = line_no
            if not content.strip():
                continue
            records.append(_decode_line(content, line_no))
            frame = hashlib.sha256(content).hexdigest()

        state.offset = end
        state.frame = frame
        state.line_number = line_number
        state.size = info.st_size
        state.mtime_ns = info.st_mtime_ns
        self._save()
        return records
