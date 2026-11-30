"""Thread-safe, disk-backed parser cache with a composite cache key.

G-1178 / G-1179 (catalog area 24).

A cache key is composed of three independent factors:

* SHA-256 of the input bytes;
* the parser version string;
* SHA-256 of the canonical JSON representation of the parser options.

A value is reused only when all three factors are identical. Changing the
parser, its options or the input bytes yields a different key (a miss) instead
of returning a stale result, so no global purge is needed on a version bump.

The module is deliberately self-contained: standard library only, no coupling
with existing parsers and no changes to their results. Callers opt in and wrap
their own parse function. See ``docs/PARSER_CACHE.md``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import tempfile
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

FORMAT_VERSION = 1
DEFAULT_MAX_ENTRIES = 128
DEFAULT_MAX_SIZE_BYTES = 64 * 1024 * 1024
DEFAULT_DIRECTORY_NAME = "garbage-intel-parser-cache"

_CACHE_SUFFIX = ".cache"
_TMP_PREFIX = ".tmp-"
_TMP_SUFFIX = ".tmp"
_METADATA_FIELDS = (
    "key",
    "input_sha256",
    "parser_version",
    "options_sha256",
    "created_at",
    "last_access",
    "access_seq",
    "size_bytes",
)


def _utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _as_bytes(data: object, field: str) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise TypeError(f"{field} must be bytes-like")


def _json_serializer(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")


def _json_deserializer(payload: bytes) -> Any:
    return json.loads(payload.decode("utf-8"))


def canonical_options_hash(options: Mapping[str, Any] | None) -> str:
    """Return the SHA-256 of the canonical JSON form of ``options``.

    Keys are sorted at every level and separators are compact so that
    insertion order never affects the digest. Non-JSON values fall back to
    their string form; pass plain JSON-compatible options for stable keys.
    """

    canonical = json.dumps(
        dict(options or {}),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class CacheKey:
    """The three cache-key factors plus a filesystem-safe identifier."""

    input_sha256: str
    parser_version: str
    options_sha256: str
    identifier: str

    def __str__(self) -> str:
        return self.identifier


def make_key(
    data: bytes | bytearray | memoryview,
    *,
    parser_version: str,
    options: Mapping[str, Any] | None = None,
) -> CacheKey:
    """Build the composite key for one input, parser version and options."""

    if not isinstance(parser_version, str) or not parser_version:
        raise ValueError("parser_version must be a non-empty string")
    input_digest = hashlib.sha256(_as_bytes(data, "data")).hexdigest()
    options_digest = canonical_options_hash(options)
    composite = ":".join(
        (
            f"garbage-parser-cache-v{FORMAT_VERSION}",
            parser_version,
            input_digest,
            options_digest,
        )
    )
    return CacheKey(
        input_sha256=input_digest,
        parser_version=parser_version,
        options_sha256=options_digest,
        identifier=hashlib.sha256(composite.encode("utf-8")).hexdigest(),
    )


class ParserCache:
    """A thread-safe cache of parser results stored as JSON envelopes.

    ``directory`` defaults to a temp-directory subfolder but should be set to
    an application-owned, access-restricted path. Each entry is one
    ``<identifier>.cache`` file holding metadata (hashes, timestamps, size and
    an LRU sequence) plus a base64-encoded payload. The module never logs
    payloads or input bytes.

    Serialization defaults to JSON. Supply ``serializer`` and ``deserializer``
    callables for parser results that are not JSON-compatible; only use an
    unsafe codec such as ``pickle`` with a private, trusted directory.
    """

    def __init__(
        self,
        directory: str | Path | None = None,
        *,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        max_size_bytes: int = DEFAULT_MAX_SIZE_BYTES,
        serializer: Callable[[Any], bytes] | None = None,
        deserializer: Callable[[bytes], Any] | None = None,
    ) -> None:
        if not isinstance(max_entries, int) or isinstance(max_entries, bool):
            raise TypeError("max_entries must be an integer")
        if max_entries < 1:
            raise ValueError("max_entries must be at least 1")
        if not isinstance(max_size_bytes, int) or isinstance(max_size_bytes, bool):
            raise TypeError("max_size_bytes must be an integer")
        if max_size_bytes < 1:
            raise ValueError("max_size_bytes must be at least 1")

        self.directory = (
            Path(directory)
            if directory is not None
            else Path(tempfile.gettempdir()) / DEFAULT_DIRECTORY_NAME
        )
        self.max_entries = max_entries
        self.max_size_bytes = max_size_bytes
        self._serializer = serializer or _json_serializer
        self._deserializer = deserializer or _json_deserializer
        self._lock = threading.RLock()
        self.directory.mkdir(parents=True, exist_ok=True)
        with self._lock:
            self._seq = max(
                (int(raw["access_seq"]) for _, raw in self._scan()), default=0
            )

    # -- public API -----------------------------------------------------

    def get(
        self,
        data: bytes | bytearray | memoryview,
        *,
        parser_version: str,
        options: Mapping[str, Any] | None = None,
        default: Any = None,
    ) -> Any:
        """Return the cached value or ``default`` on a miss.

        Pass a unique sentinel as ``default`` when ``None`` itself may be a
        cached value. Corrupt or incompatible entries count as misses and are
        discarded.
        """

        key = make_key(data, parser_version=parser_version, options=options)
        with self._lock:
            path = self._entry_path(key)
            raw = self._read_raw(path, key)
            if raw is None:
                self._discard(path)
                return default
            try:
                payload = base64.b64decode(raw["payload"], validate=True)
                value = self._deserializer(payload)
            except Exception:
                self._discard(path)
                return default
            raw["last_access"] = _utc_now()
            raw["access_seq"] = self._next_seq()
            self._write_raw(path, raw)
            return value

    def put(
        self,
        data: bytes | bytearray | memoryview,
        value: Any,
        *,
        parser_version: str,
        options: Mapping[str, Any] | None = None,
    ) -> CacheKey:
        """Store ``value`` and return its composite key, evicting LRU entries."""

        key = make_key(data, parser_version=parser_version, options=options)
        payload = _as_bytes(self._serializer(value), "serializer output")
        if len(payload) > self.max_size_bytes:
            raise ValueError(
                "serialized value exceeds max_size_bytes; raise the limit "
                "or cache a smaller representation"
            )
        with self._lock:
            now = _utc_now()
            seq = self._next_seq()
            raw = self._envelope(key, payload, now, now, seq)
            self._write_raw(self._entry_path(key), raw)
            self._enforce_limits(protected=key.identifier)
        return key

    def invalidate(
        self,
        data_or_key: bytes | bytearray | memoryview | CacheKey,
        *,
        parser_version: str | None = None,
        options: Mapping[str, Any] | None = None,
    ) -> bool:
        """Remove one exact key. Return ``True`` when an entry was removed.

        Accepts either a :class:`CacheKey` (returned by :meth:`put`) or input
        bytes, in which case ``parser_version`` is required. Overwriting a key
        with :meth:`put` also replaces the old entry.
        """

        if isinstance(data_or_key, CacheKey):
            key = data_or_key
        else:
            if not isinstance(parser_version, str) or not parser_version:
                raise ValueError(
                    "parser_version is required when invalidating by input bytes"
                )
            key = make_key(
                data_or_key, parser_version=parser_version, options=options
            )
        with self._lock:
            return self._discard(self._entry_path(key))

    def clear(self) -> int:
        """Remove every cached entry (explicit maintenance only)."""

        with self._lock:
            removed = 0
            for path in self.directory.glob(f"*{_CACHE_SUFFIX}"):
                if self._discard(path):
                    removed += 1
            for path in self.directory.glob(f"{_TMP_PREFIX}*{_TMP_SUFFIX}"):
                self._discard(path)
            return removed

    def metadata(self, key: CacheKey) -> dict[str, Any] | None:
        """Return metadata for ``key`` without its payload, or ``None``."""

        with self._lock:
            raw = self._read_raw(self._entry_path(key), key)
            if raw is None:
                return None
            return {field: raw[field] for field in _METADATA_FIELDS}

    def keys(self) -> list[CacheKey]:
        """Return live keys ordered from least to most recently used."""

        with self._lock:
            entries = sorted(self._scan(), key=lambda item: item[1]["access_seq"])
            return [
                CacheKey(
                    input_sha256=raw["input_sha256"],
                    parser_version=raw["parser_version"],
                    options_sha256=raw["options_sha256"],
                    identifier=raw["key"],
                )
                for _, raw in entries
            ]

    def stats(self) -> dict[str, Any]:
        """Return non-sensitive counters for diagnostics."""

        with self._lock:
            entries = self._scan()
            return {
                "entries": len(entries),
                "total_bytes": sum(int(raw["size_bytes"]) for _, raw in entries),
                "max_entries": self.max_entries,
                "max_size_bytes": self.max_size_bytes,
                "directory": str(self.directory),
            }

    def __len__(self) -> int:
        return self.stats()["entries"]

    # -- internals ------------------------------------------------------

    def _entry_path(self, key: CacheKey) -> Path:
        return self.directory / f"{key.identifier}{_CACHE_SUFFIX}"

    def _next_seq(self) -> int:
        self._seq += 1
        return self._seq

    @staticmethod
    def _envelope(
        key: CacheKey,
        payload: bytes,
        created_at: str,
        last_access: str,
        seq: int,
    ) -> dict[str, Any]:
        return {
            "format_version": FORMAT_VERSION,
            "key": key.identifier,
            "input_sha256": key.input_sha256,
            "parser_version": key.parser_version,
            "options_sha256": key.options_sha256,
            "created_at": created_at,
            "last_access": last_access,
            "access_seq": seq,
            "size_bytes": len(payload),
            "payload": base64.b64encode(payload).decode("ascii"),
        }

    @staticmethod
    def _read_raw(path: Path, key: CacheKey | None = None) -> dict[str, Any] | None:
        try:
            with path.open("r", encoding="utf-8") as handle:
                raw = json.load(handle)
        except (OSError, ValueError, UnicodeError):
            return None
        if not isinstance(raw, dict) or raw.get("format_version") != FORMAT_VERSION:
            return None
        for field in (
            "key",
            "input_sha256",
            "parser_version",
            "options_sha256",
            "created_at",
            "last_access",
            "payload",
        ):
            if not isinstance(raw.get(field), str):
                return None
        for field in ("access_seq", "size_bytes"):
            value = raw.get(field)
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                return None
        if key is not None and raw["key"] != key.identifier:
            return None
        return raw

    def _write_raw(self, path: Path, raw: dict[str, Any]) -> None:
        fd, tmp_name = tempfile.mkstemp(
            dir=self.directory, prefix=_TMP_PREFIX, suffix=_TMP_SUFFIX
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(raw, handle, ensure_ascii=False, separators=(",", ":"))
            os.replace(tmp_name, path)
        except BaseException:
            self._discard(Path(tmp_name))
            raise

    @staticmethod
    def _discard(path: Path) -> bool:
        try:
            path.unlink()
            return True
        except FileNotFoundError:
            return False
        except OSError:
            return False

    def _scan(self) -> list[tuple[Path, dict[str, Any]]]:
        entries: list[tuple[Path, dict[str, Any]]] = []
        for path in self.directory.glob(f"*{_CACHE_SUFFIX}"):
            raw = self._read_raw(path)
            if raw is None or path.stem != raw["key"]:
                continue
            entries.append((path, raw))
        return entries

    def _enforce_limits(self, protected: str) -> None:
        entries = self._scan()
        count = len(entries)
        total = sum(int(raw["size_bytes"]) for _, raw in entries)
        candidates = sorted(
            (
                (int(raw["access_seq"]), raw["last_access"], path, int(raw["size_bytes"]))
                for path, raw in entries
                if path.stem != protected
            ),
            key=lambda item: (item[0], item[1]),
        )
        for _, _, path, size in candidates:
            if count <= self.max_entries and total <= self.max_size_bytes:
                return
            if self._discard(path):
                count -= 1
                total -= size
