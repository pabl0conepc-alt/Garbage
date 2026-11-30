"""Offline assurance helpers for reliability, packaging and release work.

This module implements the parts of catalogue area 24 (G-1185..G-1200) that can
be performed locally with the Python standard library alone. It covers fuzzy
header exercise (G-1186), a minimized synthetic crash corpus (G-1187),
sanitizer/static-analysis build and CI *plans* plus offline validation of CI
configuration text (G-1188, G-1189, G-1190), build-tool verification for a
release (G-1191), static validation of a zipapp for a network-free environment
(G-1194), install-path probes (G-1195), an upgrade matrix over every migration
prefix (G-1196), API compatibility policy checks (G-1197), route contract
generation and diffing (G-1198), benchmark snapshots with regression detection
(G-1199) and an opt-in low-RAM memory profile (G-1200).

Nothing here opens a socket, resolves a name, executes a compiled helper,
downloads a tool, reads a credential or writes outside an explicitly supplied
path. Fuzz payloads are synthetic bytes generated from a fixed seed; the crash
corpus stores only byte strings supplied by the caller. Callers that pass a
parser callable are responsible for it being a pure, offline function -- this
module never imports or runs a parser on its own.

Items already covered elsewhere are deliberately *not* duplicated:
``parser_limits`` (G-1185), ``tools/release_manifest.py`` (G-1192/G-1193).
"""

from __future__ import annotations

import ast
import base64
import difflib
import hashlib
import importlib.util
import json
import os
import random
import re
import shutil
import sqlite3
import stat
import sys
import tempfile
import time
import zipfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

MAX_PAYLOAD_BYTES = 64 * 1024
MAX_FUZZ_CASES = 128
MAX_CORPUS_ENTRIES = 64
MAX_CORPUS_PAYLOAD_BYTES = 8 * 1024
MAX_ARCHIVE_BYTES = 4 * 1024 * 1024


def _clean_text(value: object, limit: int = 160) -> str:
    """Collapse control characters and truncate; never echoes raw payloads."""

    text = str(value)
    text = re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+", " ", text)
    return text.strip()[:limit]


def _bounded_int(name: str, value: int, maximum: int, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    if value < minimum or value > maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value


def _source_text(source: str | Path) -> str:
    """Return source code from a caller-supplied path or literal text.

    The public helpers below document ``str | Path`` inputs; callers following
    that contract with a filename as a plain string used to get an empty AST
    (and, for the API report, a false "compatible" verdict). A short single-line
    string naming an existing file is now read from disk, while any other
    string is still treated as literal source text. Never guesses or downloads
    anything: only the exact path handed by the caller is opened.
    """

    if isinstance(source, Path):
        return source.read_text(encoding="utf-8")
    if isinstance(source, str):
        if "\n" not in source and "\r" not in source and len(source) <= 4096:
            try:
                candidate = Path(source)
                if candidate.is_file():
                    return candidate.read_text(encoding="utf-8")
            except (OSError, ValueError):
                pass
        return source
    raise TypeError("source must be a string or a Path")


# ---------------------------------------------------------------------------
# G-1186: deterministic fuzz harness for header/structure parsers
# ---------------------------------------------------------------------------

HEADER_TEMPLATES: dict[str, bytes] = {
    "elf": b"\x7fELF",
    "pe": b"MZ",
    "png": b"\x89PNG\r\n\x1a\n",
    "zip": b"PK\x03\x04",
    "gzip": b"\x1f\x8b\x08",
    "sqlite": b"SQLite format 3\x00",
    "xml": b"<?xml ",
    "json": b'{"',
}

_FUZZ_ALPHABET = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ {}\x00\xff"


@dataclass(frozen=True, slots=True)
class FuzzCase:
    """A reproducible synthetic case; the payload is rebuilt from ``seed``."""

    name: str
    seed: int
    size: int
    header: bytes

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "seed": self.seed,
            "size": self.size,
            "header_hex": self.header.hex(),
        }


def make_fuzz_cases(seed: int = 1186, count: int = 32, size: int = 512) -> tuple[FuzzCase, ...]:
    """Build deterministic metadata for synthetic header-mutation cases (G-1186).

    No file is read and no real sample is used: every case is defined by a
    magic prefix, a size and an integer seed.
    """

    seed = _bounded_int("seed", seed, 2**31 - 1)
    count = _bounded_int("count", count, MAX_FUZZ_CASES, 1)
    size = _bounded_int("size", size, MAX_PAYLOAD_BYTES, 16)
    rng = random.Random(seed)
    templates = tuple(HEADER_TEMPLATES.items())
    cases: list[FuzzCase] = []
    for index in range(count):
        label, header = templates[index % len(templates)]
        cases.append(
            FuzzCase(
                name=f"{label}-{index:03d}",
                seed=rng.randrange(2**31),
                size=size,
                header=header,
            )
        )
    return tuple(cases)


def fuzz_payload(case: FuzzCase) -> bytes:
    """Rebuild one bounded synthetic payload from a :class:`FuzzCase` (G-1186)."""

    if not isinstance(case, FuzzCase):
        raise TypeError("case must be a FuzzCase")
    rng = random.Random(case.seed)
    data = bytearray(case.header[: case.size])
    data.extend(_FUZZ_ALPHABET[rng.randrange(len(_FUZZ_ALPHABET))] for _ in range(case.size - len(data)))
    rounds = min(8, max(1, case.size // 64))
    for _ in range(rounds):
        position = rng.randrange(len(data))
        kind = rng.randrange(4)
        if kind == 0:
            data[position] = rng.getrandbits(8)
        elif kind == 1 and len(data) > 1:
            del data[position:]
        elif kind == 2:
            data.insert(position, rng.getrandbits(8))
        else:
            data[position:position] = case.header
        if len(data) > case.size:
            del data[case.size :]
        if len(data) < case.size:
            data.extend(
                _FUZZ_ALPHABET[rng.randrange(len(_FUZZ_ALPHABET))]
                for _ in range(case.size - len(data))
            )
        prefix = case.header[: case.size]
        data[: len(prefix)] = prefix
    return bytes(data)


def fuzz_parsers(
    parsers: Mapping[str, Callable[[bytes], Any]],
    cases: Sequence[FuzzCase] | None = None,
    max_seconds: float = 2.0,
) -> dict[str, Any]:
    """Run pure parser callables against synthetic cases and record outcomes (G-1186).

    Only exception class names and short, sanitised messages are retained. The
    time budget is checked cooperatively between cases; a parser that hangs
    inside one call is outside the scope of this in-process helper (see the
    subprocess-isolation note in the docs).
    """

    if not isinstance(parsers, Mapping) or not parsers:
        raise ValueError("parsers must be a non-empty mapping")
    if isinstance(max_seconds, bool) or not isinstance(max_seconds, (int, float)) or max_seconds <= 0:
        raise ValueError("max_seconds must be a positive number")
    if cases is None:
        cases = make_fuzz_cases()
    cases = tuple(cases)
    if not cases or len(cases) > MAX_FUZZ_CASES:
        raise ValueError(f"cases must contain 1..{MAX_FUZZ_CASES} entries")

    started = time.perf_counter()
    results: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    stopped_reason: str | None = None
    for label, parser in parsers.items():
        if not callable(parser):
            raise TypeError(f"parser {_clean_text(label, 40)!r} is not callable")
        for case in cases:
            if time.perf_counter() - started > max_seconds:
                stopped_reason = "time-budget-exhausted"
                break
            payload = fuzz_payload(case)
            call_start = time.perf_counter()
            try:
                result = parser(payload)
            except Exception as exc:  # noqa: BLE001 - the harness reports failures
                entry = {
                    "parser": _clean_text(label, 60),
                    "case": case.name,
                    "ok": False,
                    "exception": type(exc).__name__,
                    "message": _clean_text(exc, 120),
                    "elapsed_ms": round((time.perf_counter() - call_start) * 1000, 3),
                }
                failures.append(entry)
            else:
                entry = {
                    "parser": _clean_text(label, 60),
                    "case": case.name,
                    "ok": True,
                    "exception": None,
                    "message": None,
                    "result_type": type(result).__name__,
                    "elapsed_ms": round((time.perf_counter() - call_start) * 1000, 3),
                }
            results.append(entry)
        if stopped_reason:
            break
    return {
        "schema_version": 1,
        "cases": [case.to_dict() for case in cases],
        "parsers": [_clean_text(label, 60) for label in parsers],
        "results": results,
        "failures": failures,
        "stopped_reason": stopped_reason,
        "ok": not failures and stopped_reason is None,
    }


# ---------------------------------------------------------------------------
# G-1187: minimized crash corpus
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CrashRecord:
    """One minimized, replayable failure specification."""

    case_id: str
    parser: str
    payload: bytes
    exception: str
    seed: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "parser": self.parser,
            "payload_base64": base64.b64encode(self.payload).decode("ascii"),
            "exception": self.exception,
            "seed": self.seed,
        }


class CrashCorpus:
    """In-memory corpus of deterministic, minimized crash reproducers (G-1187).

    Records can be exported to JSON so a test module can keep a static corpus
    without embedding real-world samples. All byte strings are bounded.
    """

    def __init__(
        self,
        max_entries: int = MAX_CORPUS_ENTRIES,
        max_payload_bytes: int = MAX_CORPUS_PAYLOAD_BYTES,
    ) -> None:
        self.max_entries = _bounded_int("max_entries", max_entries, 512, 1)
        self.max_payload_bytes = _bounded_int(
            "max_payload_bytes", max_payload_bytes, MAX_PAYLOAD_BYTES, 1
        )
        self._records: dict[str, CrashRecord] = {}

    def record(
        self,
        case_id: str,
        parser: str,
        payload: bytes,
        exception: str,
        seed: int = 0,
    ) -> CrashRecord:
        if not isinstance(case_id, str) or not 1 <= len(case_id) <= 80 or not case_id.strip():
            raise ValueError("case_id must be a non-empty string of at most 80 characters")
        if not isinstance(parser, str) or not 1 <= len(parser) <= 80 or not parser.strip():
            raise ValueError("parser must be a non-empty string of at most 80 characters")
        if not isinstance(payload, (bytes, bytearray)):
            raise TypeError("payload must be bytes")
        payload = bytes(payload)
        if not payload or len(payload) > self.max_payload_bytes:
            raise ValueError(f"payload must contain 1..{self.max_payload_bytes} bytes")
        if not isinstance(exception, str) or not exception.strip():
            raise ValueError("exception must be a non-empty exception class name")
        if case_id not in self._records and len(self._records) >= self.max_entries:
            raise ValueError("corpus is full")
        record = CrashRecord(
            case_id=_clean_text(case_id, 80),
            parser=_clean_text(parser, 80),
            payload=payload,
            exception=_clean_text(exception, 80),
            seed=_bounded_int("seed", seed, 2**31 - 1),
        )
        self._records[record.case_id] = record
        return record

    @staticmethod
    def _fails(parser: Callable[[bytes], Any], payload: bytes, exception: str) -> bool:
        try:
            parser(payload)
        except Exception as exc:  # noqa: BLE001 - minimisation accepts only the same class
            return type(exc).__name__ == exception
        return False

    def minimize(
        self,
        case_id: str,
        parser: Callable[[bytes], Any],
        max_calls: int = 256,
    ) -> dict[str, Any]:
        """Shrink a recorded payload while the same exception still reproduces."""

        if not callable(parser):
            raise TypeError("parser must be callable")
        max_calls = _bounded_int("max_calls", max_calls, 4096, 1)
        record = self._records.get(case_id)
        if record is None:
            raise KeyError(f"unknown case: {_clean_text(case_id, 40)}")
        original_size = len(record.payload)
        best = record.payload
        calls = 0
        chunk = 2
        while calls < max_calls and chunk <= len(best):
            width = max(1, len(best) // chunk)
            changed = False
            position = 0
            while position < len(best) and calls < max_calls:
                candidate = best[:position] + best[position + width :]
                if not candidate:
                    position += width
                    continue
                calls += 1
                if self._fails(parser, candidate, record.exception):
                    best = candidate
                    changed = True
                else:
                    position += width
            chunk = 2 if changed else chunk * 2
        minimized = replace(record, payload=best)
        self._records[case_id] = minimized
        return {
            "case_id": case_id,
            "original_bytes": original_size,
            "minimized_bytes": len(best),
            "calls": calls,
            "reproduces": self._fails(parser, best, record.exception),
            "payload_base64": base64.b64encode(best).decode("ascii"),
        }

    def replay(self, parser: Callable[[bytes], Any]) -> dict[str, Any]:
        """Replay every recorded case against a parser, without changing it."""

        if not callable(parser):
            raise TypeError("parser must be callable")
        entries: list[dict[str, Any]] = []
        for record in self._records.values():
            started = time.perf_counter()
            try:
                parser(record.payload)
            except Exception as exc:  # noqa: BLE001 - replay reports the class
                reproduced = type(exc).__name__ == record.exception
                observed = type(exc).__name__
            else:
                reproduced = False
                observed = None
            entries.append(
                {
                    "case_id": record.case_id,
                    "parser": record.parser,
                    "reproduced": reproduced,
                    "expected_exception": record.exception,
                    "observed_exception": observed,
                    "elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
                }
            )
        return {"entries": entries, "all_reproduced": all(e["reproduced"] for e in entries)}

    def report(self) -> dict[str, Any]:
        return {
            "max_entries": self.max_entries,
            "max_payload_bytes": self.max_payload_bytes,
            "count": len(self._records),
            "entries": [
                {
                    "case_id": r.case_id,
                    "parser": r.parser,
                    "exception": r.exception,
                    "bytes": len(r.payload),
                    "seed": r.seed,
                }
                for r in self._records.values()
            ],
        }

    def to_json(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "max_entries": self.max_entries,
            "max_payload_bytes": self.max_payload_bytes,
            "records": [r.to_dict() for r in self._records.values()],
        }

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> CrashCorpus:
        if not isinstance(data, Mapping) or data.get("schema_version") != 1:
            raise ValueError("unsupported corpus schema")
        corpus = cls(
            max_entries=int(data.get("max_entries", MAX_CORPUS_ENTRIES)),
            max_payload_bytes=int(data.get("max_payload_bytes", MAX_CORPUS_PAYLOAD_BYTES)),
        )
        records = data.get("records", [])
        if not isinstance(records, Sequence) or len(records) > corpus.max_entries:
            raise ValueError("invalid record list")
        for item in records:
            if not isinstance(item, Mapping):
                raise ValueError("invalid record")
            payload = base64.b64decode(item.get("payload_base64", ""), validate=True)
            corpus.record(
                case_id=str(item.get("case_id", "")),
                parser=str(item.get("parser", "")),
                payload=payload,
                exception=str(item.get("exception", "")),
                seed=int(item.get("seed", 0)),
            )
        return corpus


# ---------------------------------------------------------------------------
# G-1188 / G-1189 / G-1190 / G-1191: build, CI and toolchain assurance
# ---------------------------------------------------------------------------

_SANITIZER_FLAGS = {
    "asan": {
        "c": ["-O1", "-g", "-fno-omit-frame-pointer", "-fsanitize=address"],
        "cxx": ["-O1", "-g", "-fno-omit-frame-pointer", "-fsanitize=address"],
        "ld": ["-fsanitize=address"],
    },
    "ubsan": {
        "c": ["-O1", "-g", "-fno-sanitize-recover=all", "-fsanitize=undefined"],
        "cxx": ["-O1", "-g", "-fno-sanitize-recover=all", "-fsanitize=undefined"],
        "ld": ["-fsanitize=undefined"],
    },
    "asan+ubsan": {
        "c": [
            "-O1",
            "-g",
            "-fno-omit-frame-pointer",
            "-fno-sanitize-recover=undefined",
            "-fsanitize=address,undefined",
        ],
        "cxx": [
            "-O1",
            "-g",
            "-fno-omit-frame-pointer",
            "-fno-sanitize-recover=undefined",
            "-fsanitize=address,undefined",
        ],
        "ld": ["-fsanitize=address,undefined"],
    },
}
_ALLOWED_FLAG_PREFIXES = (
    "-O1",
    "-g",
    "-fno-omit-frame-pointer",
    "-fno-sanitize-recover",
    "-fsanitize=",
)


@dataclass(frozen=True, slots=True)
class ToolRequirement:
    name: str
    purpose: str
    group: str
    required: bool


BUILD_TOOLS: tuple[ToolRequirement, ...] = (
    ToolRequirement("python3", "run the standard-library suite", "core", True),
    ToolRequirement("make", "orchestrate the optional native build", "core", True),
    ToolRequirement("cc", "build the C helper", "native", False),
    ToolRequirement("c++", "build the C++ helper", "native", False),
    ToolRequirement("cargo", "build and test the Rust helper", "native", False),
    ToolRequirement("clang", "sanitizer-capable C compiler", "sanitizer", False),
    ToolRequirement("clang++", "sanitizer-capable C++ compiler", "sanitizer", False),
    ToolRequirement("cppcheck", "static analysis of C/C++ sources", "analysis", False),
    ToolRequirement("cargo-clippy", "static analysis of Rust sources", "analysis", False),
)

STATIC_ANALYSIS_PLAN: tuple[dict[str, str], ...] = (
    {"language": "C", "tool": "cppcheck", "command": "cppcheck --enable=warning --std=c11 native/c"},
    {"language": "C++", "tool": "cppcheck", "command": "cppcheck --enable=warning native/cpp"},
    {
        "language": "Rust",
        "tool": "cargo-clippy",
        "command": "cargo clippy --manifest-path native/rust/Cargo.toml -- -D warnings",
    },
)


def sanitizer_plan(profile: str = "asan+ubsan") -> dict[str, Any]:
    """Return an executable-as-data sanitizer build plan (G-1188); never runs a command."""

    flags = _SANITIZER_FLAGS.get(profile)
    if flags is None:
        raise ValueError(f"unknown sanitizer profile: {_clean_text(profile, 40)!r}")
    for kind in ("c", "cxx", "ld"):
        for flag in flags[kind]:
            if not flag.startswith(_ALLOWED_FLAG_PREFIXES):
                raise ValueError(f"flag outside the curated allowlist: {flag}")
    return {
        "schema_version": 1,
        "profile": profile,
        "c_flags": list(flags["c"]),
        "cxx_flags": list(flags["cxx"]),
        "link_flags": list(flags["ld"]),
        "rust_note": (
            "Rust sanitizers need a nightly toolchain and -Z sanitizer; the "
            "stable release build is left unchanged."
        ),
        "steps": [
            f"make -C native clean",
            (
                "make -C native STRICT=1 "
                f"CFLAGS='{' '.join(flags['c'])}' "
                f"CXXFLAGS='{' '.join(flags['cxx'])}' "
                f"LDFLAGS='{' '.join(flags['ld'])}'"
            ),
            "GARBAGE_NATIVE_DIR=native/build python3 -m unittest tests.test_native -v",
        ],
    }


def build_tool_inventory(
    available: Mapping[str, str | None] | None = None,
) -> dict[str, Any]:
    """Report which curated build tools are present (G-1191), without invoking them."""

    if available is not None and not isinstance(available, Mapping):
        raise TypeError("available must be a mapping or None")
    entries: list[dict[str, Any]] = []
    missing: list[str] = []
    for requirement in BUILD_TOOLS:
        path = (
            available.get(requirement.name)
            if available is not None
            else shutil.which(requirement.name)
        )
        present = bool(path)
        entry = {
            "name": requirement.name,
            "purpose": requirement.purpose,
            "group": requirement.group,
            "required": requirement.required,
            "present": present,
            "path": _clean_text(path, 160) if present else None,
        }
        entries.append(entry)
        if requirement.required and not present:
            missing.append(requirement.name)
    return {
        "schema_version": 1,
        "tools": entries,
        "missing_required": missing,
        "ok": not missing,
    }


def release_toolchain_report(
    available: Mapping[str, str | None] | None = None,
    python_version: str | None = None,
) -> dict[str, Any]:
    """Verify the local build dependencies recorded for a release (G-1191)."""

    version = python_version or ".".join(str(part) for part in sys.version_info[:3])
    parts = version.split(".")
    if len(parts) != 3 or not all(part.isdigit() for part in parts):
        raise ValueError("python_version must be MAJOR.MINOR.PATCH")
    if int(parts[0]) < 3 or (int(parts[0]) == 3 and int(parts[1]) < 10):
        raise ValueError("Python 3.10 or newer is required")
    inventory = build_tool_inventory(available)
    return {
        "schema_version": 1,
        "python": {"version": version, "compatible": True},
        "tools": inventory["tools"],
        "missing_required": inventory["missing_required"],
        "ok": inventory["ok"],
    }


def ci_assurance_plan(profile: str = "asan+ubsan") -> dict[str, Any]:
    """Describe sanitizer and static-analysis CI steps as inert data (G-1189/G-1190)."""

    sanitized = sanitizer_plan(profile)
    return {
        "schema_version": 1,
        "profile": profile,
        "native": {
            "steps": sanitized["steps"],
            "c_flags": sanitized["c_flags"],
            "cxx_flags": sanitized["cxx_flags"],
        },
        "static_analysis": [dict(item) for item in STATIC_ANALYSIS_PLAN],
        "note": "Commands are documentation only; this module never starts CI or a process.",
    }


def check_ci_config(text: str | Path, profile: str = "asan+ubsan") -> dict[str, Any]:
    """Statically check that CI configuration text includes the planned steps (G-1189/G-1190)."""

    plan = sanitizer_plan(profile)
    if isinstance(text, Path):
        content = text.read_text(encoding="utf-8", errors="replace")
    elif isinstance(text, str):
        content = text
    else:
        raise TypeError("text must be a string or a Path")
    required = {
        "sanitizer-flags": plan["c_flags"][-1],
        "sanitizer-make": "make -C native",
        "native-tests": "python3 -m unittest tests.test_native",
        "static-c-cpp": "cppcheck",
        "static-rust": "clippy",
    }
    found = {key: token in content for key, token in required.items()}
    missing = [key for key, present in found.items() if not present]
    return {
        "schema_version": 1,
        "profile": profile,
        "found": found,
        "missing": missing,
        "ok": not missing,
    }


# ---------------------------------------------------------------------------
# G-1194: offline static validation of a zipapp
# ---------------------------------------------------------------------------

REQUIRED_ZIPAPP_MEMBERS = ("__main__.py", "garbage_intel/__init__.py")
_SENSITIVE_SUFFIXES = (".pyc", ".pyo", ".pem", ".key", ".p12", ".pfx", ".kdbx")
_NETWORK_MODULES = frozenset({"socket", "ssl", "http", "urllib", "requests", "httpx", "aiohttp"})


def _import_modules(node: ast.AST) -> tuple[str, ...]:
    if isinstance(node, ast.Import):
        return tuple(alias.name.split(".")[0] for alias in node.names)
    if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
        return (node.module.split(".")[0],)
    return ()


_INTERNAL_ROOTS = frozenset({"__main__", "garbage_intel", "web", "native", "tools", "scripts"})


def inspect_zipapp(path: str | Path, max_bytes: int = MAX_ARCHIVE_BYTES) -> dict[str, Any]:
    """Validate a zipapp for a clean, network-free environment without running it (G-1194).

    This checks CRC, archive paths, a self-contained import graph and an
    embedded ``MANIFEST.sha256`` when present. It never extracts to disk,
    imports archive code or opens a network connection.
    """

    max_bytes = _bounded_int("max_bytes", max_bytes, 32 * 1024 * 1024, 1024)
    archive = Path(path)
    if not archive.is_file():
        raise FileNotFoundError(f"zipapp not found: {archive}")
    issues: list[str] = []
    declared: set[str] = set()
    total = 0
    with zipfile.ZipFile(archive) as bundle:
        infos = bundle.infolist()
        for info in infos:
            name = info.filename
            declared.add(name)
            total += info.file_size
            if name.startswith("/") or "\\" in name or re.match(r"^[A-Za-z]:", name):
                issues.append(f"unsafe archive path: {_clean_text(name, 80)}")
            if ".." in name.split("/"):
                issues.append(f"parent segment in archive path: {_clean_text(name, 80)}")
            if name.endswith(_SENSITIVE_SUFFIXES):
                issues.append(f"disallowed file in archive: {_clean_text(name, 80)}")
        if total > max_bytes:
            issues.append("archive declares more bytes than the inspection budget")
        elif bundle.testzip() is not None:
            issues.append("CRC failure in archive member")

        for member in REQUIRED_ZIPAPP_MEMBERS:
            if member not in declared:
                issues.append(f"missing required member: {member}")

        third_party: set[str] = set()
        network_imports: set[str] = set()
        read = 0
        for info in infos:
            if not info.filename.endswith(".py"):
                continue
            if read + info.file_size > max_bytes:
                issues.append("source inspection budget exhausted")
                break
            source = bundle.read(info.filename)
            read += len(source)
            try:
                tree = ast.parse(source, filename=info.filename)
            except SyntaxError as exc:
                issues.append(f"syntax error in {_clean_text(info.filename, 80)}: line {exc.lineno}")
                continue
            for node in ast.walk(tree):
                for module in _import_modules(node):
                    if module not in sys.stdlib_module_names and module not in _INTERNAL_ROOTS:
                        third_party.add(module)
            for node in ast.walk(tree):
                for module in _import_modules(node):
                    if module in _NETWORK_MODULES:
                        network_imports.add(f"{info.filename}:{module}")

        if network_imports:
            issues.append("network imports: " + ", ".join(sorted(network_imports)))
        if third_party:
            issues.append("third-party imports: " + ", ".join(sorted(third_party)))

        manifest = {
            "present": False,
            "entries": 0,
            "missing": [],
            "mismatches": [],
            "verified": 0,
        }
        if "MANIFEST.sha256" in declared:
            manifest["present"] = True
            text = bundle.read("MANIFEST.sha256").decode("utf-8", "replace")
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                pieces = line.split()
                if len(pieces) < 2 or not re.fullmatch(r"[0-9a-f]{64}", pieces[0]):
                    issues.append("malformed manifest line")
                    continue
                name = pieces[-1]
                manifest["entries"] += 1
                if name not in declared:
                    manifest["missing"].append(_clean_text(name, 80))
                    continue
                digest = hashlib.sha256(bundle.read(name)).hexdigest()
                if digest != pieces[0]:
                    manifest["mismatches"].append(_clean_text(name, 80))
                else:
                    manifest["verified"] += 1
            if manifest["missing"] or manifest["mismatches"]:
                issues.append("manifest verification failed")
    return {
        "schema_version": 1,
        "archive": archive.name,
        "member_count": len(declared),
        "issues": issues,
        "third_party_imports": sorted(third_party),
        "top_level_network_imports": sorted(network_imports),
        "manifest": manifest,
        "ok": not issues,
    }


# ---------------------------------------------------------------------------
# G-1195: install-path profiles
# ---------------------------------------------------------------------------

INSTALL_PATH_PROFILES = ("plain", "spaces", "unicode", "restricted")
_PROBE_NAMES = {
    "plain": "plain",
    "spaces": "dir with spaces",
    "unicode": "diretório-λ-日本",
    "restricted": "restricted-dir",
}
_PROBE_SOURCE = "VALUE = 1185\n"


def check_install_paths(profiles: Sequence[str] | None = None) -> dict[str, Any]:
    """Probe importability from awkward paths, including restricted mode (G-1195).

    All writes happen inside a temporary directory created with a spaced
    prefix; the tiny probe module is generated by this function.
    """

    selected = tuple(INSTALL_PATH_PROFILES if profiles is None else profiles)
    if not selected or any(name not in INSTALL_PATH_PROFILES for name in selected):
        raise ValueError(f"profiles must be a subset of {INSTALL_PATH_PROFILES}")
    entries: list[dict[str, Any]] = []
    issues: list[str] = []
    with tempfile.TemporaryDirectory(prefix="garbage install probe ") as root:
        for index, profile in enumerate(selected):
            directory = Path(root) / _PROBE_NAMES[profile]
            directory.mkdir(parents=True)
            module_path = directory / "probe_module.py"
            module_path.write_text(_PROBE_SOURCE, encoding="utf-8")
            mode_before = stat.S_IMODE(directory.stat().st_mode)
            restricted = profile == "restricted" and os.name == "posix"
            if restricted:
                os.chmod(directory, 0o500)
            module_name = f"_w3_24c_probe_{index}"
            entry: dict[str, Any] = {"profile": profile, "path": directory.name}
            try:
                spec = importlib.util.spec_from_file_location(module_name, module_path)
                if spec is None or spec.loader is None:
                    entry["ok"] = False
                    issues.append(f"{profile}: could not create import spec")
                else:
                    module = importlib.util.module_from_spec(spec)
                    sys.modules[module_name] = module
                    spec.loader.exec_module(module)
                    entry["ok"] = getattr(module, "VALUE", None) == 1185
                    if not entry["ok"]:
                        issues.append(f"{profile}: probe module returned an unexpected value")
                    sys.modules.pop(module_name, None)
                entry["bytes_round_trip"] = module_path.read_bytes() == _PROBE_SOURCE.encode("utf-8")
            except Exception as exc:  # noqa: BLE001 - report path-specific failures
                entry["ok"] = False
                entry["error"] = _clean_text(type(exc).__name__, 80)
                issues.append(f"{profile}: {_clean_text(type(exc).__name__, 80)}")
                sys.modules.pop(module_name, None)
            finally:
                if restricted:
                    os.chmod(directory, 0o700)
            entry["mode_before"] = oct(mode_before)
            entry["restricted_applied"] = restricted
            entries.append(entry)
    return {"schema_version": 1, "entries": entries, "issues": issues, "ok": not issues}


# ---------------------------------------------------------------------------
# G-1196: upgrade matrix over every migration prefix
# ---------------------------------------------------------------------------


def upgrade_matrix(versions: Sequence[int] | None = None) -> dict[str, Any]:
    """Build each released schema prefix and upgrade it to the current schema (G-1196).

    A prefix is constructed by actually applying the first ``version``
    migrations on a temporary SQLite file; ``db.initialize()`` then applies the
    remainder. ``schema_audit.audit_schema()`` checks the result. The
    application database is never touched.
    """

    from . import db, schema_audit

    total = len(db.MIGRATIONS)
    selected = tuple(range(total + 1)) if versions is None else tuple(versions)
    if not selected:
        raise ValueError("versions must not be empty")
    for version in selected:
        if isinstance(version, bool) or not isinstance(version, int) or not 0 <= version <= total:
            raise ValueError(f"version must be between 0 and {total}")
    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="garbage-upgrade-") as root:
        for version in sorted(set(selected)):
            database = Path(root) / f"v{version:03d}.sqlite3"
            connection = sqlite3.connect(database)
            connection.row_factory = sqlite3.Row
            try:
                connection.executescript(db.BASE_SCHEMA)
                for number, description, apply in db.MIGRATIONS[:version]:
                    apply(connection)
                    connection.execute(
                        """INSERT INTO schema_migrations (version, description, applied_at)
                           VALUES (?, ?, ?)""",
                        (number, description, "2000-01-01T00:00:00+00:00"),
                    )
                connection.commit()
            finally:
                connection.close()
            try:
                db.initialize(database)
                report = schema_audit.audit_schema(database)
                issues: list[str] = []
                if not report["consistent"]:
                    if report["missing_tables"]:
                        issues.append("missing tables")
                    if report["missing_indexes"]:
                        issues.append("missing indexes")
                    if report["missing_columns"]:
                        issues.append("missing columns")
                    if report["api_model_issues"]:
                        issues.append("API model fields missing")
                entry = {
                    "version": version,
                    "description": db.MIGRATIONS[version - 1][1] if version else "empty database",
                    "consistent": bool(report["consistent"]),
                    "issues": issues,
                }
            except Exception as exc:  # noqa: BLE001 - one bad version is a report, not a crash
                entry = {
                    "version": version,
                    "description": "",
                    "consistent": False,
                    "issues": [_clean_text(type(exc).__name__, 80)],
                }
            results.append(entry)
    return {
        "schema_version": 1,
        "highest_version": total,
        "versions": results,
        "ok": all(entry["consistent"] for entry in results),
    }


# ---------------------------------------------------------------------------
# G-1197: API compatibility policy
# ---------------------------------------------------------------------------


def _default_text(node: ast.AST | None) -> str:
    return " = " + ast.unparse(node) if node is not None else ""


def _annotation_text(node: ast.AST | None) -> str:
    return ": " + ast.unparse(node) if node is not None else ""


def _signature(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    arguments = node.args
    positional = arguments.posonlyargs + arguments.args
    defaults = list(arguments.defaults)
    offset = len(positional) - len(defaults)
    parts: list[str] = []
    for index, argument in enumerate(positional):
        text = argument.arg + _annotation_text(argument.annotation)
        if index >= offset:
            text += _default_text(defaults[index - offset])
        parts.append(text)
        if arguments.posonlyargs and index == len(arguments.posonlyargs) - 1:
            # Keep the "/" separator in the fingerprint: otherwise turning a
            # positional-only parameter into a regular one is invisible.
            parts.append("/")
    if arguments.vararg:
        parts.append("*" + arguments.vararg.arg + _annotation_text(arguments.vararg.annotation))
    elif arguments.kwonlyargs:
        parts.append("*")
    for argument, default in zip(arguments.kwonlyargs, arguments.kw_defaults):
        parts.append(argument.arg + _annotation_text(argument.annotation) + _default_text(default))
    if arguments.kwarg:
        parts.append("**" + arguments.kwarg.arg + _annotation_text(arguments.kwarg.annotation))
    prefix = "async " if isinstance(node, ast.AsyncFunctionDef) else ""
    return f"{prefix}({', '.join(parts)})"


def extract_api_surface(source: str | Path) -> dict[str, str]:
    """Extract public module functions/classes and signatures via AST only (G-1197)."""

    tree = ast.parse(_source_text(source))
    surface: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not node.name.startswith("_"):
            surface[node.name] = _signature(node)
        elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
            surface[node.name] = "class"
            for member in node.body:
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)) and not member.name.startswith("_"):
                    surface[f"{node.name}.{member.name}"] = _signature(member)
    return surface


def compare_api_surfaces(
    old: Mapping[str, str],
    new: Mapping[str, str],
    change: str = "minor",
) -> dict[str, Any]:
    """Apply a simple semver-style policy to two extracted public surfaces."""

    if change not in ("patch", "minor", "major"):
        raise ValueError("change must be patch, minor or major")
    removed = sorted(set(old) - set(new))
    added = sorted(set(new) - set(old))
    changed = sorted(name for name in set(old) & set(new) if old[name] != new[name])
    breaking = removed + changed
    if change == "patch":
        ok = not breaking and not added
    elif change == "minor":
        ok = not breaking
    else:
        ok = True
    issues = [f"removed: {name}" for name in removed]
    issues.extend(f"changed: {name}" for name in changed)
    if change == "patch":
        issues.extend(f"added: {name}" for name in added)
    if ok:
        verdict = "allowed"
    elif change == "patch" and not breaking:
        verdict = "requires-minor-bump"
    else:
        verdict = "requires-major-bump"
    return {
        "schema_version": 1,
        "change": change,
        "added": added,
        "removed": removed,
        "changed": changed,
        "issues": issues,
        "ok": ok,
        "verdict": verdict,
    }


def api_compatibility_report(
    old_source: str | Path,
    new_source: str | Path,
    change: str = "minor",
) -> dict[str, Any]:
    return compare_api_surfaces(
        extract_api_surface(old_source), extract_api_surface(new_source), change
    )


# ---------------------------------------------------------------------------
# G-1198: route contracts generated from source, with diffing
# ---------------------------------------------------------------------------

_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"})


def _string_value(node: ast.AST | None, constants: Mapping[str, str]) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        pieces: list[str] = []
        for value in node.values:
            if isinstance(value, ast.Constant):
                pieces.append(str(value.value))
            elif (
                isinstance(value, ast.FormattedValue)
                and isinstance(value.value, ast.Name)
                and value.value.id in constants
            ):
                pieces.append(constants[value.value.id])
            else:
                pieces.append("*")
        return "".join(pieces)
    return None


def _expression_text(node: ast.AST | None, constants: Mapping[str, str]) -> str:
    value = _string_value(node, constants)
    return value if value is not None else (ast.unparse(node) if node is not None else "")


def extract_routes(source: str | Path) -> list[dict[str, str]]:
    """Extract routes from a ``ROUTES`` table and decorators, statically (G-1198).

    Patterns such as ``rf"^/api/items/{_ID_PATTERN}$"`` are resolved from
    module-level string constants; unresolved pieces become ``*``. No module is
    imported and no handler is called.
    """

    tree = ast.parse(_source_text(source))
    constants: dict[str, str] = {}
    for node in tree.body:
        target: ast.expr | None = None
        value: ast.expr | None = None
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target, value = node.targets[0], node.value
        elif isinstance(node, ast.AnnAssign):
            target, value = node.target, node.value
        if isinstance(target, ast.Name) and isinstance(value, ast.Constant) and isinstance(value.value, str):
            constants[target.id] = value.value

    routes: list[dict[str, str]] = []
    for node in tree.body:
        target = None
        value = None
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target, value = node.targets[0], node.value
        elif isinstance(node, ast.AnnAssign):
            target, value = node.target, node.value
        if not isinstance(target, ast.Name) or target.id != "ROUTES" or not isinstance(value, (ast.Tuple, ast.List)):
            continue
        for element in value.elts:
            if not isinstance(element, (ast.Tuple, ast.List)) or len(element.elts) < 3:
                continue
            method = _string_value(element.elts[0], constants)
            if method not in _HTTP_METHODS:
                continue
            pattern_node = element.elts[1]
            if isinstance(pattern_node, ast.Call) and pattern_node.args:
                pattern_node = pattern_node.args[0]
            routes.append(
                {
                    "method": method,
                    "path": _expression_text(pattern_node, constants),
                    "handler": _expression_text(element.elts[2], constants),
                    "body_limit": _expression_text(
                        element.elts[3] if len(element.elts) > 3 else None, constants
                    ),
                    "source": "ROUTES",
                }
            )

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in node.decorator_list:
            if (
                not isinstance(decorator, ast.Call)
                or not isinstance(decorator.func, ast.Attribute)
                or decorator.func.attr.upper() not in _HTTP_METHODS
                or not decorator.args
            ):
                continue
            routes.append(
                {
                    "method": decorator.func.attr.upper(),
                    "path": _expression_text(decorator.args[0], constants),
                    "handler": node.name,
                    "body_limit": "",
                    "source": "decorator",
                }
            )
    return sorted(routes, key=lambda item: (item["path"], item["method"], item["handler"], item["source"]))


def render_route_contracts(routes: Sequence[Mapping[str, str]]) -> str:
    def cell(value: str) -> str:
        return _clean_text(value, 160).replace("|", "\\|")

    lines = [
        "# API route contracts",
        "",
        "| Method | Path | Handler | Body limit | Source |",
        "| --- | --- | --- | --- | --- |",
    ]
    for route in routes:
        lines.append(
            "| {method} | {path} | {handler} | {limit} | {source} |".format(
                method=cell(route.get("method", "")),
                path=cell(route.get("path", "")),
                handler=cell(route.get("handler", "")),
                limit=cell(route.get("body_limit", "")),
                source=cell(route.get("source", "")),
            )
        )
    return "\n".join(lines) + "\n"


def diff_route_contracts(before: str, after: str) -> str:
    """Unified diff between two rendered contract documents."""

    return "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile="before",
            tofile="after",
            n=2,
        )
    )


def check_route_contracts(source: str | Path, expected_document: str) -> dict[str, Any]:
    routes = extract_routes(source)
    rendered = render_route_contracts(routes)
    difference = diff_route_contracts(expected_document, rendered)
    return {
        "schema_version": 1,
        "route_count": len(routes),
        "diff": difference,
        "ok": not difference,
    }


# ---------------------------------------------------------------------------
# G-1199: benchmark snapshots and regression detection
# ---------------------------------------------------------------------------


def normalize_benchmark_report(report: Mapping[str, Any]) -> dict[str, dict[str, float | int]]:
    """Flatten a ``tools/benchmark.py`` JSON report into stable metrics."""

    if not isinstance(report, Mapping):
        raise TypeError("report must be a mapping")
    metrics: dict[str, dict[str, float | int]] = {}
    for result in report.get("results", []) or []:
        if not isinstance(result, Mapping):
            continue
        dataset = result.get("dataset") or {}
        engines = result.get("engines") or {}
        for engine_name, engine in engines.items():
            if not isinstance(engine, Mapping) or not engine.get("available"):
                continue
            median = engine.get("median_seconds")
            peak = engine.get("peak_bytes")
            if not isinstance(median, (int, float)) or not isinstance(peak, (int, float)):
                continue
            key = "{}|{}|{}|{}".format(
                result.get("parser", ""), dataset.get("kind", ""),
                dataset.get("size_bytes", ""), engine_name,
            )
            metrics[key] = {
                "median_seconds": round(float(median), 9),
                "peak_bytes": int(peak),
            }
    return metrics


def snapshot_id(metrics: Mapping[str, Any]) -> str:
    canonical = json.dumps(metrics, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _as_metrics(value: Mapping[str, Any] | Any) -> dict[str, dict[str, float | int]]:
    if isinstance(value, Mapping) and "results" in value:
        return normalize_benchmark_report(value)
    if not isinstance(value, Mapping):
        raise TypeError("snapshot must be a mapping")
    return {str(key): dict(item) for key, item in value.items()}


def compare_benchmark_snapshots(
    baseline: Mapping[str, Any],
    current: Mapping[str, Any],
    time_tolerance: float = 0.20,
    peak_tolerance: float = 0.20,
) -> dict[str, Any]:
    """Compare two snapshots and report time/memory regressions (G-1199)."""

    if any(
        isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0
        for value in (time_tolerance, peak_tolerance)
    ):
        raise ValueError("tolerances must be non-negative numbers")
    old = _as_metrics(baseline)
    new = _as_metrics(current)
    regressions: list[dict[str, Any]] = []
    improvements: list[dict[str, Any]] = []
    for key in sorted(set(old) & set(new)):
        before_time = float(old[key]["median_seconds"])
        after_time = float(new[key]["median_seconds"])
        before_peak = float(old[key]["peak_bytes"])
        after_peak = float(new[key]["peak_bytes"])
        # A zero (or nonsensical negative) baseline is not a free pass: a real
        # measurement appearing where none existed is itself a regression.
        reasons: list[str] = []
        if before_time <= 0 < after_time:
            reasons.append("no usable baseline time")
        if before_peak <= 0 < after_peak:
            reasons.append("no usable baseline peak")
        time_delta = (after_time - before_time) / before_time if before_time > 0 else 0.0
        peak_delta = (after_peak - before_peak) / before_peak if before_peak > 0 else 0.0
        entry = {
            "key": key,
            "time_delta": round(time_delta, 6),
            "peak_delta": round(peak_delta, 6),
        }
        if reasons:
            entry["reasons"] = reasons
        if reasons or time_delta > time_tolerance or peak_delta > peak_tolerance:
            entry["kind"] = "regression"
            regressions.append(entry)
        elif time_delta < -time_tolerance or peak_delta < -peak_tolerance:
            entry["kind"] = "improvement"
            improvements.append(entry)
        else:
            entry["kind"] = "stable"
    added = sorted(set(new) - set(old))
    missing = sorted(set(old) - set(new))
    return {
        "schema_version": 1,
        "baseline_id": snapshot_id(old),
        "current_id": snapshot_id(new),
        "regressions": regressions,
        "improvements": improvements,
        "added": added,
        "missing": missing,
        "ok": not regressions and not missing,
    }


def write_benchmark_snapshot(metrics: Mapping[str, Any], path: str | Path) -> Path:
    """Write a snapshot JSON to an explicitly supplied path only."""

    normalized = _as_metrics(metrics)
    destination = Path(path)
    payload = {
        "schema_version": 1,
        "snapshot_id": snapshot_id(normalized),
        "metrics": normalized,
    }
    destination.write_text(
        json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=True) + "\n",
        encoding="utf-8",
    )
    return destination


def read_benchmark_snapshot(path: str | Path) -> dict[str, Any]:
    source = Path(path)
    data = json.loads(source.read_text(encoding="utf-8"))
    if not isinstance(data, Mapping) or data.get("schema_version") != 1:
        raise ValueError("unsupported benchmark snapshot schema")
    metrics = _as_metrics(data.get("metrics", {}))
    declared = data.get("snapshot_id")
    if declared != snapshot_id(metrics):
        raise ValueError("snapshot id does not match its metrics")
    return metrics


# ---------------------------------------------------------------------------
# G-1200: opt-in low-RAM profile
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class MemoryProfile:
    name: str
    max_expansion_bytes: int
    max_items: int
    max_string_bytes: int
    max_number_digits: int
    cache_entries: int
    batch_size: int
    preview_bytes: int
    max_workers: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "max_expansion_bytes": self.max_expansion_bytes,
            "max_items": self.max_items,
            "max_string_bytes": self.max_string_bytes,
            "max_number_digits": self.max_number_digits,
            "cache_entries": self.cache_entries,
            "batch_size": self.batch_size,
            "preview_bytes": self.preview_bytes,
            "max_workers": self.max_workers,
        }


STANDARD_PROFILE = MemoryProfile(
    name="standard",
    max_expansion_bytes=64 * 1024 * 1024,
    max_items=100_000,
    max_string_bytes=8 * 1024 * 1024,
    max_number_digits=10_000,
    cache_entries=256,
    batch_size=512,
    preview_bytes=1024 * 1024,
    max_workers=8,
)
ECONOMY_PROFILE = MemoryProfile(
    name="economy",
    max_expansion_bytes=8 * 1024 * 1024,
    max_items=5_000,
    max_string_bytes=512 * 1024,
    max_number_digits=2_000,
    cache_entries=32,
    batch_size=64,
    preview_bytes=64 * 1024,
    max_workers=2,
)
MEMORY_PROFILES = {"standard": STANDARD_PROFILE, "economy": ECONOMY_PROFILE}


def memory_profile(name: str = "economy") -> MemoryProfile:
    """Return a frozen preset (G-1200); no global setting is changed."""

    if name not in MEMORY_PROFILES:
        raise ValueError(f"unknown memory profile: {_clean_text(name, 40)!r}")
    return MEMORY_PROFILES[name]


def profile_limits(profile: MemoryProfile) -> Any:
    """Translate a profile into ``parser_limits.Limits`` for explicit callers (G-1200)."""

    from .parser_limits import Limits

    if not isinstance(profile, MemoryProfile):
        raise TypeError("profile must be a MemoryProfile")
    return Limits(
        max_depth=min(64, profile.max_items),
        max_items=profile.max_items,
        max_string_bytes=profile.max_string_bytes,
        max_number_digits=profile.max_number_digits,
        max_expansion_bytes=profile.max_expansion_bytes,
    )


def profile_settings(profile: MemoryProfile) -> dict[str, Any]:
    """Return opt-in cache/parallelism settings for a caller to apply (G-1200)."""

    if not isinstance(profile, MemoryProfile):
        raise TypeError("profile must be a MemoryProfile")
    return {
        "cache_entries": profile.cache_entries,
        "batch_size": profile.batch_size,
        "preview_bytes": profile.preview_bytes,
        "max_workers": profile.max_workers,
    }


def economy_for_ram(total_mb: int) -> MemoryProfile:
    """Suggest a profile from an explicitly declared RAM size (G-1200)."""

    # Any positive amount is meaningful: a 64 MB budget must still suggest the
    # economy profile instead of being rejected as an invalid request.
    total_mb = _bounded_int("total_mb", total_mb, 1024 * 1024, 1)
    return ECONOMY_PROFILE if total_mb < 2048 else STANDARD_PROFILE
