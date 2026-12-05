"""Optional native helpers with strict loading rules and Python fallbacks.

No library is downloaded or loaded implicitly from a user-controlled file. Only
``GARBAGE_NATIVE_DIR`` or the repository's ``native/build`` directory is used.
A missing library, wrong platform or architecture, ABI mismatch or missing
symbol simply disables that engine; the Python reference then answers the call.

Every failed load leaves a diagnostic explaining *why* the engine is absent.
:func:`native_status`, :func:`native_diagnostics` and :func:`fallback_message`
expose those explanations to callers, while :func:`fallback_notice` logs the
same clear message at DEBUG level when a module takes the Python path.
"""

from __future__ import annotations

import ctypes
import ipaddress
import logging
import math
import os
import platform
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

# The C summary gained the fragment tallies, and a build from before that
# change would report ``fragments`` as zero instead of "this build does not
# know them". Raising the C ABI makes the loader reject such a build and run
# the Python reference; the C++ and Rust layouts did not change.
NATIVE_ABI_VERSION = 2
GRAPH_ABI_VERSION = 1
RUST_ABI_VERSION = 1
_LOGGER = logging.getLogger(__name__)
_FLAG = {
    "pie": 1 << 0,
    "nx": 1 << 1,
    "relro": 1 << 2,
    "bind_now": 1 << 3,
    "canary": 1 << 4,
    "fortify": 1 << 5,
    "aslr": 1 << 6,
    "cfg": 1 << 7,
    "high_entropy_va": 1 << 8,
    "exec_stack": 1 << 9,
    "stripped": 1 << 10,
    "relocations": 1 << 11,
}
_RELRO = {0: "none", 1: "partial", 2: "full"}
_STACK = {0: "unknown", 1: "nx", 2: "executable"}

# Symbols exported by a build that matches this loader. Optional features share
# the base ABI but may be absent from an older build.
_ABI_SYMBOLS = {
    "c_file_intelligence": "gi_native_abi_version",
    "cpp_graph_metrics": "gi_graph_abi_version",
    "rust_similarity": "gi_rust_abi_version",
}
_DIAGNOSTICS: dict[str, dict[str, str]] = {}

# Set by reload_native() at import time; declared here so helpers can inspect
# them without relying on definition order.
_C: ctypes.CDLL | None = None
_CPP: ctypes.CDLL | None = None
_RUST: ctypes.CDLL | None = None
_CPP_ANALYTICS: ctypes.CDLL | None = None
_C_FUZZY: ctypes.CDLL | None = None
_C_PCAP = False
_C_PCAP_FLOWS = False
_RUST_SIGNATURES: ctypes.CDLL | None = None
_RUST_TYPOSQUAT: ctypes.CDLL | None = None

_ELF_MACHINES = {3: "x86", 40: "arm", 62: "x86_64", 183: "arm64", 21: "ppc64", 22: "s390x", 243: "riscv64"}
_MACHO_CPUS = {7: "x86", 0x01000007: "x86_64", 12: "arm", 0x0100000C: "arm64"}
_PE_MACHINES = {0x014C: "x86", 0x8664: "x86_64", 0xAA64: "arm64", 0x01C4: "arm"}
_ARCH_ALIASES = {
    "amd64": "x86_64",
    "x64": "x86_64",
    "i386": "x86",
    "i486": "x86",
    "i586": "x86",
    "i686": "x86",
    "aarch64": "arm64",
    "armv7l": "arm",
    "armv8l": "arm64",
    "ppc64le": "ppc64",
}


class _Hardening(ctypes.Structure):
    _fields_ = [
        ("abi_version", ctypes.c_uint32),
        ("format", ctypes.c_uint32),
        ("bits", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("relro", ctypes.c_uint32),
        ("stack", ctypes.c_uint32),
        ("section_count", ctypes.c_uint32),
        ("symbol_table", ctypes.c_uint32),
        ("detail", ctypes.c_char * 192),
    ]


class _PcapName(ctypes.Structure):
    _fields_ = [
        ("kind", ctypes.c_uint32),
        ("aux", ctypes.c_uint32),
        ("value", ctypes.c_char * 192),
    ]


class _PcapSummary(ctypes.Structure):
    _fields_ = [
        ("abi_version", ctypes.c_uint32),
        ("format", ctypes.c_uint32),
        ("link_type", ctypes.c_uint32),
        ("packet_count", ctypes.c_uint32),
        ("ipv4_count", ctypes.c_uint32),
        ("ipv6_count", ctypes.c_uint32),
        ("tcp_count", ctypes.c_uint32),
        ("udp_count", ctypes.c_uint32),
        ("icmp_count", ctypes.c_uint32),
        ("arp_count", ctypes.c_uint32),
        ("other_count", ctypes.c_uint32),
        ("name_count", ctypes.c_uint32),
        ("names_truncated", ctypes.c_uint32),
        ("truncated", ctypes.c_uint32),
        ("captured_bytes", ctypes.c_uint64),
        ("first_timestamp_us", ctypes.c_uint64),
        ("last_timestamp_us", ctypes.c_uint64),
        ("detail", ctypes.c_char * 128),
        ("fragment_first_count", ctypes.c_uint32),
        ("fragment_later_count", ctypes.c_uint32),
    ]


class _PcapFlow(ctypes.Structure):
    _fields_ = [
        ("family", ctypes.c_uint32),
        ("protocol", ctypes.c_uint32),
        ("source_port", ctypes.c_uint32),
        ("destination_port", ctypes.c_uint32),
        ("packets", ctypes.c_uint64),
        ("bytes", ctypes.c_uint64),
        ("source", ctypes.c_ubyte * 16),
        ("destination", ctypes.c_ubyte * 16),
    ]


class _GraphMetrics(ctypes.Structure):
    _fields_ = [
        ("abi_version", ctypes.c_uint32),
        ("nodes", ctypes.c_uint64),
        ("edges", ctypes.c_uint64),
        ("components", ctypes.c_uint64),
        ("isolates", ctypes.c_uint64),
        ("self_loops", ctypes.c_uint64),
        ("reciprocal_edges", ctypes.c_uint64),
        ("degree_sum", ctypes.c_uint64),
        ("max_degree", ctypes.c_uint64),
        ("max_degree_node", ctypes.c_uint32),
        ("density", ctypes.c_double),
    ]


def _normalize_architecture(machine: str) -> str:
    """Map platform.machine() spellings onto the names used by binary headers."""
    value = str(machine or "").strip().lower().replace("-", "_").replace(" ", "")
    return _ARCH_ALIASES.get(value, value or "unknown")


def native_platform() -> dict[str, Any]:
    """Describe the host this loader targets, using only the standard library."""
    system = str(sys.platform)
    os_name = os.name
    # ``sys.platform`` is the precise discriminator and can be patched in
    # tests; ``os.name`` is only the fallback for exotic interpreters.
    if system == "darwin":
        family, suffix = "macos", ".dylib"
    elif system == "linux":
        family, suffix = "linux", ".so"
    elif system.startswith("win") or os_name == "nt":
        family, suffix = "windows", ".dll"
    elif os_name == "posix":
        family, suffix = "posix", ".so"
    else:
        family, suffix = "unknown", ".so"
    return {
        "system": system,
        "os": os_name,
        "platform": family,
        "machine": str(platform.machine()),
        "architecture": _normalize_architecture(platform.machine()),
        "pointer_bits": struct.calcsize("P") * 8,
        "library_suffix": suffix,
    }


def _library_names(stem: str) -> tuple[str, ...]:
    """Prefer the host's native suffix, but accept a mislabelled compatible build."""
    info = native_platform()
    if info["platform"] == "windows":
        return (f"{stem}.dll",)
    if info["platform"] == "macos":
        return (f"lib{stem}.dylib", f"lib{stem}.so")
    return (f"lib{stem}.so", f"lib{stem}.dylib")


def _build_directories() -> list[Path]:
    configured = os.environ.get("GARBAGE_NATIVE_DIR", "").strip()
    if configured:
        return [Path(configured).expanduser()]
    return [Path(__file__).resolve().parent.parent / "native" / "build"]


def _image_details(path: Path) -> dict[str, Any]:
    """Read ELF/Mach-O/PE headers to identify a candidate before loading it."""
    try:
        with path.open("rb") as handle:
            header = handle.read(4096)
    except OSError as exc:
        return {"format": "unreadable", "architecture": "unknown", "pointer_bits": 0, "error": str(exc)}
    if header[:4] == b"\x7fELF" and len(header) >= 20:
        endian = "<" if header[5] == 1 else ">"
        (machine,) = struct.unpack_from(endian + "H", header, 18)
        return {
            "format": "elf",
            "architecture": _ELF_MACHINES.get(machine, "unknown"),
            "pointer_bits": {1: 32, 2: 64}.get(header[4], 0),
        }
    macho32 = (b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce")
    macho64 = (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
    if header[:4] in macho32 + macho64:
        endian = "<" if header[:4] in (macho32[0], macho64[0]) else ">"
        cputype = struct.unpack_from(endian + "I", header, 4)[0] if len(header) >= 8 else 0
        return {
            "format": "macho",
            "architecture": _MACHO_CPUS.get(cputype, "unknown"),
            "pointer_bits": 64 if header[:4] in macho64 else 32,
        }
    if header[:4] in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
        return {"format": "macho", "architecture": "universal", "pointer_bits": 0}
    if header[:2] == b"MZ" and len(header) >= 0x40:
        (offset,) = struct.unpack_from("<I", header, 0x3C)
        if offset + 6 <= len(header) and header[offset : offset + 4] == b"PE\x00\x00":
            (machine,) = struct.unpack_from("<H", header, offset + 4)
            return {
                "format": "pe",
                "architecture": _PE_MACHINES.get(machine, "unknown"),
                "pointer_bits": 64 if machine in (0x8664, 0xAA64) else 32,
            }
    return {"format": "unknown", "architecture": "unknown", "pointer_bits": 0}


def _platform_mismatch(info: dict[str, Any], image: dict[str, Any]) -> tuple[str, str] | None:
    """Return a reason and message when a build cannot run on this host."""
    expected = {
        "linux": "elf",
        "posix": "elf",
        "macos": "macho",
        "windows": "pe",
    }.get(info["platform"])
    kind = image["format"]
    if expected and kind in {"elf", "macho", "pe"} and kind != expected:
        return (
            "wrong-platform",
            f"binary format {kind} does not match this host ({info['platform']} expects {expected})",
        )
    architecture = image["architecture"]
    if (
        architecture not in {"unknown", "universal"}
        and info["architecture"] != "unknown"
        and architecture != info["architecture"]
    ):
        return (
            "wrong-architecture",
            f"binary architecture {architecture} does not match this host ({info['architecture']})",
        )
    if image["pointer_bits"] and image["pointer_bits"] != info["pointer_bits"]:
        return (
            "wrong-pointer-width",
            f"binary is {image['pointer_bits']}-bit but Python is {info['pointer_bits']}-bit",
        )
    return None


def _diagnose(
    engine: str, reason: str, message: str, *, path: str = "", severity: str = "error"
) -> None:
    """Keep and DEBUG-log the reason an engine is (un)available."""
    record = {
        "engine": engine,
        "reason": reason,
        "message": message,
        "path": path,
        "severity": severity,
    }
    _DIAGNOSTICS[engine] = record
    _LOGGER.debug("%s: %s", engine, message)


def _load(stem: str, engine: str = "") -> ctypes.CDLL | None:
    engine = engine or next(
        (name for name, value in _ABI_SYMBOLS.items() if value and stem in value), stem
    )
    info = native_platform()
    attempted: list[str] = []
    candidate_seen = False
    for directory in _build_directories():
        for name in _library_names(stem):
            path = directory / name
            attempted.append(str(path))
            if not path.is_file():
                continue
            candidate_seen = True
            mismatch = _platform_mismatch(info, _image_details(path))
            if mismatch is not None:
                reason, message = mismatch
                _diagnose(engine, reason, f"{path}: {message}; using Python fallback", path=str(path))
                continue
            try:
                library = ctypes.CDLL(str(path))
            except OSError as exc:
                _diagnose(engine, "load-error", f"could not load {path}: {exc}; using Python fallback", path=str(path))
                continue
            return library
    # A file that exists but was skipped or failed already has a more specific
    # diagnostic; do not replace it with the generic "no build" message.
    if not candidate_seen:
        shown = ", ".join(attempted[:6]) or "(no candidate paths)"
        _diagnose(
            engine,
            "missing-library",
            f"native {engine} engine unavailable: no compatible build at {shown}; "
            "build locally with 'make -C native' or set GARBAGE_NATIVE_DIR to a build "
            "directory; using Python fallback",
        )
    return None


def _check_abi(
    library: ctypes.CDLL,
    symbol: str,
    engine: str,
    expected: int = NATIVE_ABI_VERSION,
) -> bool:
    """Reject a library whose C ABI version differs from this loader."""
    try:
        version = getattr(library, symbol)
        version.restype = ctypes.c_uint32
        actual = int(version())
    except AttributeError:
        _diagnose(
            engine, "missing-abi-symbol",
            f"{symbol} is not exported by the native build; using Python fallback",
        )
        return False
    except (OSError, TypeError, ValueError, ctypes.ArgumentError) as exc:
        _diagnose(
            engine, "invalid-abi-symbol",
            f"{symbol} could not be called ({exc}); using Python fallback",
        )
        return False
    if actual != expected:
        _diagnose(
            engine, "abi-mismatch",
            f"{symbol} reports ABI {actual}, expected {expected}; "
            "rebuild with 'make -C native'; using Python fallback",
        )
        return False
    return True


def _bind(
    library: ctypes.CDLL,
    engine: str,
    specs: dict[str, tuple[list[Any], Any]],
    *,
    optional: bool = False,
) -> bool:
    """Configure ctypes signatures; an absent symbol disables only its feature."""
    for name, (argtypes, restype) in specs.items():
        try:
            function = getattr(library, name)
            function.argtypes = argtypes
            function.restype = restype
        except AttributeError:
            _diagnose(
                engine,
                "optional-symbols-absent" if optional else "missing-symbol",
                f"{name} is not exported by the native build; "
                + ("optional native feature disabled, base engine still active" if optional else "using Python fallback"),
                severity="info" if optional else "error",
            )
            return False
    return True


def _configure_c(library: ctypes.CDLL) -> ctypes.CDLL | None:
    global _C_PCAP, _C_PCAP_FLOWS
    _C_PCAP = False
    _C_PCAP_FLOWS = False
    if library is None or not _check_abi(library, _ABI_SYMBOLS["c_file_intelligence"], "c_file_intelligence"):
        return None
    pointer_double = ctypes.POINTER(ctypes.c_double)
    specs = {
        "gi_entropy": ([ctypes.c_char_p, ctypes.c_size_t, pointer_double], ctypes.c_int),
        "gi_hardening_scan": (
            [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int, ctypes.POINTER(_Hardening)],
            ctypes.c_int,
        ),
    }
    if not _bind(library, "c_file_intelligence", specs):
        return None
    pcap_specs = {
        "gi_pcap_scan": (
            [
                ctypes.c_char_p,
                ctypes.c_size_t,
                ctypes.POINTER(_PcapSummary),
                ctypes.POINTER(_PcapName),
                ctypes.c_size_t,
                ctypes.POINTER(ctypes.c_size_t),
            ],
            ctypes.c_int,
        )
    }
    _C_PCAP = _bind(library, "c_pcap_triage", pcap_specs, optional=True)
    flow_specs = {
        "gi_pcap_conversations": (
            [
                ctypes.c_char_p,
                ctypes.c_size_t,
                ctypes.POINTER(_PcapFlow),
                ctypes.c_size_t,
                ctypes.POINTER(ctypes.c_size_t),
                ctypes.POINTER(ctypes.c_uint32),
            ],
            ctypes.c_int,
        )
    }
    _C_PCAP_FLOWS = _bind(library, "c_pcap_flows", flow_specs, optional=True)
    return library


def _configure_cpp(library: ctypes.CDLL) -> ctypes.CDLL | None:
    if library is None or not _check_abi(
        library,
        _ABI_SYMBOLS["cpp_graph_metrics"],
        "cpp_graph_metrics",
        GRAPH_ABI_VERSION,
    ):
        return None
    pointer_u32 = ctypes.POINTER(ctypes.c_uint32)
    specs = {
        "gi_graph_metrics_calculate": (
            [ctypes.c_size_t, pointer_u32, pointer_u32, ctypes.c_size_t, ctypes.POINTER(_GraphMetrics)],
            ctypes.c_int,
        )
    }
    return library if _bind(library, "cpp_graph_metrics", specs) else None


def _configure_rust(library: ctypes.CDLL) -> ctypes.CDLL | None:
    if library is None or not _check_abi(
        library,
        _ABI_SYMBOLS["rust_similarity"],
        "rust_similarity",
        RUST_ABI_VERSION,
    ):
        return None
    specs = {
        "gi_domain_distance": (
            [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint32],
            ctypes.c_int32,
        ),
        "gi_domain_skeleton": (
            [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t],
            ctypes.c_int32,
        ),
    }
    return library if _bind(library, "rust_similarity", specs) else None


def _initialize(stem: str, configure: Any, engine: str) -> ctypes.CDLL | None:
    library = _load(stem, engine)
    if library is None:
        return None
    configured = configure(library)
    if configured is not None and engine not in _DIAGNOSTICS:
        _diagnose(engine, "loaded", f"native {engine} engine loaded from {stem}", severity="info")
    return configured


def is_available(engine: str) -> bool:
    """Whether an engine is currently usable, including optional features."""
    return {
        "c_file_intelligence": _C is not None,
        "cpp_graph_metrics": _CPP is not None,
        "cpp_graph_analytics": _CPP_ANALYTICS is not None,
        "c_similarity_digests": _C_FUZZY is not None,
        "rust_signature_scan": _RUST_SIGNATURES is not None,
        "rust_typosquat": _RUST_TYPOSQUAT is not None,
        "rust_similarity": _RUST is not None,
    }.get(engine, False)


def native_diagnostics() -> list[dict[str, str]]:
    """Explain, per engine, why the last load succeeded or failed."""
    return [dict(_DIAGNOSTICS[name]) for name in sorted(_DIAGNOSTICS)]


def fallback_message(engine: str) -> str:
    """A clear, caller-facing explanation of why ``engine`` is unavailable."""
    record = _DIAGNOSTICS.get(engine)
    if record is not None and record["reason"] != "loaded":
        return record["message"]
    if is_available(engine):
        return f"native {engine} engine is loaded"
    return (
        f"native {engine} engine unavailable: no compatible build was loaded; "
        "build locally with 'make -C native' or set GARBAGE_NATIVE_DIR; "
        "using Python fallback"
    )


def fallback_notice(engine: str) -> str:
    """Return and DEBUG-log why a module is taking the Python path."""
    if is_available(engine):
        message = (
            f"native {engine} engine is loaded but could not process this input; "
            "using Python fallback"
        )
    else:
        message = fallback_message(engine)
    _LOGGER.debug("fallback: %s", message)
    return message


def native_status() -> dict[str, Any]:
    """Return which native engines loaded and why the others did not."""
    return {
        "abi_version": NATIVE_ABI_VERSION,
        "engines": {
            "c_file_intelligence": is_available("c_file_intelligence"),
            "cpp_graph_metrics": is_available("cpp_graph_metrics"),
            "cpp_graph_analytics": is_available("cpp_graph_analytics"),
            "c_similarity_digests": is_available("c_similarity_digests"),
            "rust_signature_scan": is_available("rust_signature_scan"),
            "rust_typosquat": is_available("rust_typosquat"),
            "rust_similarity": is_available("rust_similarity"),
        },
        "directory": str(_build_directories()[-1]),
        "platform": native_platform(),
        "diagnostics": native_diagnostics(),
        "fallback": "python",
    }


def _as_bytes(data: bytes | bytearray | memoryview) -> bytes:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("native input must be bytes")
    return bytes(data)


def entropy(data: bytes | bytearray | memoryview) -> float | None:
    """Return native Shannon entropy, or None when the C engine is absent."""
    if _C is None:
        return None
    payload = _as_bytes(data)
    out = ctypes.c_double()
    if _C.gi_entropy(payload, len(payload), ctypes.byref(out)) != 0:
        return None
    value = float(out.value)
    if not math.isfinite(value) or value < 0.0 or value > 8.0:
        return None
    return value


def hardening_raw(kind: str, data: bytes | bytearray | memoryview) -> dict[str, Any] | None:
    """Return raw native hardening flags, or None when unavailable."""
    formats = {"elf": 1, "pe": 2}
    if _C is None or kind not in formats:
        return None
    payload = _as_bytes(data)
    result = _Hardening()
    status = _C.gi_hardening_scan(
        payload, len(payload), formats[kind], ctypes.byref(result)
    )
    if status != 0 or int(result.abi_version) != NATIVE_ABI_VERSION:
        return None
    flags = int(result.flags)
    return {
        "engine": "c-native",
        "format": "elf" if result.format == 1 else "pe",
        "bits": int(result.bits),
        "flags": {name: bool(flags & bit) for name, bit in _FLAG.items()},
        "relro": _RELRO.get(int(result.relro), "unknown"),
        "stack": _STACK.get(int(result.stack), "unknown"),
        "section_count": int(result.section_count),
        "symbol_table": bool(result.symbol_table),
        "detail": result.detail.decode("ascii", errors="replace"),
    }


# Shared graph caps. The graph view applies the same numbers when it prepares
# its payload (see entities.graph_payload). One definition here means the native
# and Python helpers always receive the same, bounded input.
GRAPH_MAX_NODES = 5000
GRAPH_MAX_EDGES = 15000


def canonical_graph(
    nodes: list[Mapping[str, Any]], edges: list[Mapping[str, Any]]
) -> tuple[list[str], list[int], list[int], dict[str, int] | None]:
    """Normalise raw node/edge rows before either backend sees them.

    Node ids are kept once in first-appearance order. Edges with an endpoint
    outside the kept set are ignored; self-loops and parallel edges are kept
    because ``graph_metrics`` reports them. When a cap is exceeded, the most
    connected nodes (ties resolved by first appearance) and then the first
    edges between them are kept. The last value describes what was dropped, or
    is ``None`` when the input already fit.
    """
    identifiers: list[str] = []
    seen: set[str] = set()
    for node in nodes:
        identifier = str(node.get("id", ""))
        if identifier in seen:
            continue
        seen.add(identifier)
        identifiers.append(identifier)
    index = {identifier: position for position, identifier in enumerate(identifiers)}
    pairs: list[tuple[int, int]] = []
    for edge in edges:
        source = index.get(str(edge.get("source_entity_id", "")))
        target = index.get(str(edge.get("target_entity_id", "")))
        if source is None or target is None:
            continue
        pairs.append((source, target))

    truncated: dict[str, int] | None = None
    if len(identifiers) > GRAPH_MAX_NODES or len(pairs) > GRAPH_MAX_EDGES:
        degree = [0] * len(identifiers)
        for source, target in pairs:
            degree[source] += 1
            degree[target] += 1
        ranked = sorted(
            range(len(identifiers)), key=lambda position: (-degree[position], position)
        )
        kept_positions = sorted(ranked[:GRAPH_MAX_NODES])
        keep = set(kept_positions)
        kept_pairs = [(s, t) for s, t in pairs if s in keep and t in keep]
        if len(kept_pairs) > GRAPH_MAX_EDGES:
            kept_pairs = kept_pairs[:GRAPH_MAX_EDGES]
        truncated = {
            "nodes_total": len(identifiers),
            "edges_total": len(pairs),
            "nodes_shown": len(kept_positions),
            "edges_shown": len(kept_pairs),
        }
        remap = {position: new for new, position in enumerate(kept_positions)}
        identifiers = [identifiers[position] for position in kept_positions]
        pairs = [(remap[source], remap[target]) for source, target in kept_pairs]

    return (
        identifiers,
        [source for source, _ in pairs],
        [target for _, target in pairs],
        truncated,
    )


def _timestamp_us(value: int) -> str | None:
    if not value:
        return None
    try:
        return datetime.fromtimestamp(value / 1_000_000, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def pcap_scan(data: bytes | bytearray | memoryview) -> dict[str, Any] | None:
    """Return native PCAP triage, or None when the C parser is absent."""
    if _C is None or not _C_PCAP:
        return None
    payload = _as_bytes(data)
    summary = _PcapSummary()
    names = (_PcapName * 192)()
    written = ctypes.c_size_t()
    status = _C.gi_pcap_scan(
        payload,
        len(payload),
        ctypes.byref(summary),
        names,
        len(names),
        ctypes.byref(written),
    )
    if status != 0 or int(summary.abi_version) != NATIVE_ABI_VERSION:
        return None
    kind_names = {1: "dns", 2: "tls_sni", 3: "http_host"}
    items = []
    for index in range(min(int(written.value), len(names))):
        item = names[index]
        kind = kind_names.get(int(item.kind), "other")
        entry = {
            "kind": kind,
            "value": item.value.decode("ascii", errors="replace"),
        }
        if kind == "dns":
            entry["qtype"] = int(item.aux)
        items.append(entry)
    items.sort(key=lambda item: (item["kind"], item["value"], item.get("qtype", 0)))
    return {
        "engine": "c-native",
        "format": "pcap" if summary.format == 1 else "pcapng",
        "link_type": int(summary.link_type),
        "packet_count": int(summary.packet_count),
        "captured_bytes": int(summary.captured_bytes),
        "protocols": {
            "ipv4": int(summary.ipv4_count),
            "ipv6": int(summary.ipv6_count),
            "tcp": int(summary.tcp_count),
            "udp": int(summary.udp_count),
            "icmp": int(summary.icmp_count),
        },
        "fragments": {
            "first": int(summary.fragment_first_count),
            "later": int(summary.fragment_later_count),
        },
        "names": items,
        "first_timestamp": _timestamp_us(int(summary.first_timestamp_us)),
        "last_timestamp": _timestamp_us(int(summary.last_timestamp_us)),
        "truncated": bool(summary.truncated),
        "names_truncated": bool(summary.names_truncated),
        "detail": summary.detail.decode("ascii", errors="replace"),
    }


def _flow_address(family: int, raw: Any) -> str:
    size = 4 if family == 4 else 16
    packed = bytes(bytearray(raw[:size]))
    return str(ipaddress.ip_address(packed))


def pcap_flows(data: bytes | bytearray | memoryview) -> dict[str, Any] | None:
    """Return native directional conversations, or None when unavailable."""
    if _C is None or not _C_PCAP_FLOWS:
        return None
    payload = _as_bytes(data)
    flows = (_PcapFlow * 256)()
    written = ctypes.c_size_t()
    truncated = ctypes.c_uint32()
    status = _C.gi_pcap_conversations(
        payload,
        len(payload),
        flows,
        len(flows),
        ctypes.byref(written),
        ctypes.byref(truncated),
    )
    if status != 0:
        return None
    items = []
    for index in range(min(int(written.value), len(flows))):
        flow = flows[index]
        family = int(flow.family)
        items.append(
            {
                "family": family,
                "protocol": int(flow.protocol),
                "source": _flow_address(family, flow.source),
                "destination": _flow_address(family, flow.destination),
                "source_port": int(flow.source_port),
                "destination_port": int(flow.destination_port),
                "packets": int(flow.packets),
                "bytes": int(flow.bytes),
            }
        )
    return {"engine": "c-native", "truncated": bool(truncated.value), "flows": items}


def graph_metrics(nodes: list[Mapping[str, Any]], edges: list[Mapping[str, Any]]) -> dict[str, Any]:
    """Compute graph facts natively when possible, otherwise in Python."""
    identifiers, sources, targets, truncated = canonical_graph(nodes, edges)

    if _CPP is not None:
        source_array = (ctypes.c_uint32 * len(sources))(*sources)
        target_array = (ctypes.c_uint32 * len(targets))(*targets)
        metrics = _GraphMetrics()
        status = _CPP.gi_graph_metrics_calculate(
            len(identifiers),
            source_array,
            target_array,
            len(sources),
            ctypes.byref(metrics),
        )
        if status == 0 and int(metrics.abi_version) == GRAPH_ABI_VERSION:
            max_node = int(metrics.max_degree_node)
            return {
                "engine": "cpp-native",
                "nodes": int(metrics.nodes),
                "edges": int(metrics.edges),
                "components": int(metrics.components),
                "isolates": int(metrics.isolates),
                "self_loops": int(metrics.self_loops),
                "reciprocal_edges": int(metrics.reciprocal_edges),
                "degree_sum": int(metrics.degree_sum),
                "max_degree": int(metrics.max_degree),
                "max_degree_node": identifiers[max_node] if max_node < len(identifiers) else "",
                "density": float(metrics.density),
                "truncated": truncated,
            }

    return {**_python_graph_metrics(identifiers, sources, targets), "truncated": truncated}


def _python_graph_metrics(
    identifiers: list[str], sources: list[int], targets: list[int]
) -> dict[str, Any]:
    count = len(identifiers)
    degrees = [0] * count
    parents = list(range(count))

    def find(value: int) -> int:
        while parents[value] != value:
            parents[value] = parents[parents[value]]
            value = parents[value]
        return value

    directed = set(zip(sources, targets))
    self_loops = 0
    for source, target in zip(sources, targets):
        degrees[source] += 1
        degrees[target] += 1
        if source == target:
            self_loops += 1
        left, right = find(source), find(target)
        if left != right:
            parents[right] = left
    components = len({find(index) for index in range(count)}) if count else 0
    isolates = sum(1 for degree in degrees if degree == 0)
    max_degree = max(degrees) if degrees else 0
    max_node = degrees.index(max_degree) if degrees else 0
    reciprocal = sum(
        1 for source, target in zip(sources, targets) if (target, source) in directed
    )
    possible = count * (count - 1) if count > 1 else 1
    return {
        "engine": "python-fallback",
        "nodes": count,
        "edges": len(sources),
        "components": components,
        "isolates": isolates,
        "self_loops": self_loops,
        "reciprocal_edges": reciprocal,
        "degree_sum": sum(degrees),
        "max_degree": max_degree,
        "max_degree_node": identifiers[max_node] if identifiers else "",
        "density": min(1.0, len(sources) / possible),
    }


def _ascii_bytes(value: str, limit: int) -> bytes | None:
    """Encode text for an ASCII-only Rust helper, or None to use Python.

    Lossy encoding would silently change the string (for example ``"páypal"``
    would become ``b"pypal"`` or replacement bytes), so the Rust result could
    not match the Unicode-aware reference. Returning None makes callers fall
    back instead.
    """
    try:
        encoded = value.encode("ascii")
    except UnicodeEncodeError:
        return None
    return encoded[:limit]


def domain_distance(left: str, right: str, max_distance: int = 2) -> int | None:
    """Return native bounded edit distance, or None when Rust is unavailable."""
    if _RUST is None:
        return None
    left_bytes = _ascii_bytes(left, 253)
    right_bytes = _ascii_bytes(right, 253)
    if left_bytes is None or right_bytes is None:
        return None
    value = int(
        _RUST.gi_domain_distance(
            left_bytes,
            len(left_bytes),
            right_bytes,
            len(right_bytes),
            max(0, int(max_distance)),
        )
    )
    return value if value >= 0 else None


def domain_skeleton(value: str) -> str | None:
    """Return native skeleton, or None when Rust is unavailable."""
    if _RUST is None:
        return None
    payload = _ascii_bytes(value, 253)
    if payload is None:
        return None
    output = ctypes.create_string_buffer(256)
    length = int(
        _RUST.gi_domain_skeleton(
            payload, len(payload), ctypes.cast(output, ctypes.c_char_p), len(output)
        )
    )
    if length < 0:
        return None
    return output.raw[:length].decode("ascii", errors="replace")


def python_domain_distance(left: str, right: str, max_distance: int = 2) -> int:
    """Reference OSA Damerau-Levenshtein implementation used as fallback."""
    left = left[:253].lower()
    right = right[:253].lower()
    if abs(len(left) - len(right)) > max_distance:
        return max_distance + 1
    if left == right:
        return 0
    previous_previous = [0] * (len(right) + 1)
    previous = list(range(len(right) + 1))
    for row in range(1, len(left) + 1):
        current = [row] + [0] * len(right)
        for column in range(1, len(right) + 1):
            substitution = 0 if left[row - 1] == right[column - 1] else 1
            value = min(
                previous[column] + 1,
                current[column - 1] + 1,
                previous[column - 1] + substitution,
            )
            if (
                row > 1
                and column > 1
                and left[row - 1] == right[column - 2]
                and left[row - 2] == right[column - 1]
            ):
                value = min(value, previous_previous[column - 2] + 1)
            current[column] = value
        if min(current) > max_distance:
            return max_distance + 1
        previous_previous, previous = previous, current
    return previous[-1]


def python_domain_skeleton(value: str) -> str:
    """Reference skeleton used when the Rust engine is absent."""
    result: list[str] = []
    for raw in value[:253].lower():
        if raw == "-":
            continue
        result.append(
            {
                "0": "o",
                "1": "l",
                "3": "e",
                "4": "a",
                "5": "s",
                "7": "t",
                "9": "g",
            }.get(raw, raw)
        )
    return "".join(result)


def python_graph_components(nodes: list[Mapping[str, Any]], edges: list[Mapping[str, Any]]) -> int:
    """Small compatibility helper for callers that only need component count."""
    return int(graph_metrics(nodes, edges)["components"])


# ---------------------------------------------------------------------------
# Graph analytics: centrality, communities and shortest paths.
#
# The Python implementation is the reference. The C++ engine implements the
# same algorithms with the same iteration order, so results match exactly on
# the same input (tests/test_native.py checks parity when the library loads).


def _graph_indexes(
    nodes: list[Mapping[str, Any]], edges: list[Mapping[str, Any]]
) -> tuple[list[str], list[int], list[int], dict[str, int] | None]:
    """Canonical indexes shared by analytics and path finding."""
    return canonical_graph(nodes, edges)


def _simple_adjacency(count: int, sources: list[int], targets: list[int]) -> list[list[int]]:
    """Undirected, sorted neighbour lists without self-loops or duplicates."""
    neighbours: list[set[int]] = [set() for _ in range(count)]
    for source, target in zip(sources, targets):
        if source == target:
            continue
        neighbours[source].add(target)
        neighbours[target].add(source)
    return [sorted(items) for items in neighbours]


def python_centrality(
    count: int, sources: list[int], targets: list[int]
) -> tuple[list[float], list[float], list[float]]:
    adjacency = _simple_adjacency(count, sources, targets)
    scale = 1.0 / (count - 1) if count > 1 else 0.0
    degree = [len(items) * scale for items in adjacency]
    betweenness = [0.0] * count
    harmonic = [0.0] * count
    for start in range(count):
        # Brandes (2001), unweighted, one BFS per source.
        stack: list[int] = []
        predecessors: list[list[int]] = [[] for _ in range(count)]
        sigma = [0.0] * count
        distance = [-1] * count
        sigma[start] = 1.0
        distance[start] = 0
        queue = [start]
        head = 0
        while head < len(queue):
            current = queue[head]
            head += 1
            stack.append(current)
            for neighbour in adjacency[current]:
                if distance[neighbour] < 0:
                    distance[neighbour] = distance[current] + 1
                    queue.append(neighbour)
                if distance[neighbour] == distance[current] + 1:
                    sigma[neighbour] += sigma[current]
                    predecessors[neighbour].append(current)
        reach = 0.0
        for node in range(count):
            if distance[node] > 0:
                reach += 1.0 / distance[node]
        harmonic[start] = reach * scale
        delta = [0.0] * count
        while stack:
            node = stack.pop()
            for predecessor in predecessors[node]:
                delta[predecessor] += (sigma[predecessor] / sigma[node]) * (1.0 + delta[node])
            if node != start:
                betweenness[node] += delta[node]
    # Undirected pairs are counted twice; normalise by (n-1)(n-2).
    norm = 1.0 / ((count - 1) * (count - 2)) if count > 2 else 0.0
    return degree, [value * norm for value in betweenness], harmonic


def python_communities(
    count: int, sources: list[int], targets: list[int], max_levels: int = 16
) -> tuple[list[int], float]:
    """Deterministic Louvain (Blondel et al., 2008) on the undirected graph."""
    if count == 0:
        return [], 0.0
    # Level graph: weighted adjacency with self-loops for aggregated nodes.
    # Same simple graph as the centrality measures: one unit per entity pair.
    weights: list[dict[int, float]] = [
        {neighbour: 1.0 for neighbour in items}
        for items in _simple_adjacency(count, sources, targets)
    ]
    total = sum(sum(row.values()) for row in weights)  # = 2m
    membership = list(range(count))
    if total == 0.0:
        return membership, 0.0
    graph = weights
    for _ in range(max_levels):
        size = len(graph)
        strength = [sum(row.values()) for row in graph]
        community = list(range(size))
        totals = strength[:]
        improved = False
        for _pass in range(100):
            moved = False
            for node in range(size):
                current = community[node]
                links: dict[int, float] = {}
                for neighbour in sorted(graph[node]):
                    if neighbour == node:
                        continue
                    target_community = community[neighbour]
                    links[target_community] = links.get(target_community, 0.0) + graph[node][neighbour]
                totals[current] -= strength[node]
                best = current
                best_gain = links.get(current, 0.0) - totals[current] * strength[node] / total
                for candidate in sorted(links):
                    gain = links[candidate] - totals[candidate] * strength[node] / total
                    if gain > best_gain + 1e-12:
                        best, best_gain = candidate, gain
                totals[best] += strength[node]
                if best != current:
                    community[node] = best
                    moved = True
                    improved = True
            if not moved:
                break
        if not improved:
            break
        renumber: dict[int, int] = {}
        for node in range(size):
            renumber.setdefault(community[node], len(renumber))
        membership = [renumber[community[item]] for item in membership]
        aggregated: list[dict[int, float]] = [dict() for _ in range(len(renumber))]
        for node in range(size):
            left = renumber[community[node]]
            for neighbour, weight in graph[node].items():
                right = renumber[community[neighbour]]
                aggregated[left][right] = aggregated[left].get(right, 0.0) + weight
        if len(aggregated) == size:
            break
        graph = aggregated
    modularity = _modularity(weights, membership, total)
    return membership, modularity


def _modularity(weights: list[dict[int, float]], membership: list[int], total: float) -> float:
    inside: dict[int, float] = {}
    degrees: dict[int, float] = {}
    for node, row in enumerate(weights):
        label = membership[node]
        degrees[label] = degrees.get(label, 0.0) + sum(row.values())
        for neighbour, weight in row.items():
            if membership[neighbour] == label:
                inside[label] = inside.get(label, 0.0) + weight
    # Plain left-to-right accumulation, matching the C++ loop exactly.
    # ``sum()`` uses compensated summation on Python 3.12+, which can land one
    # ULP away from the native result and round to a different 6th decimal.
    quality = 0.0
    for label in degrees:
        ratio = degrees[label] / total
        quality += inside.get(label, 0.0) / total - ratio * ratio
    return quality


def python_shortest_path(
    count: int, sources: list[int], targets: list[int], start: int, goal: int
) -> list[int]:
    adjacency = _simple_adjacency(count, sources, targets)
    parent = [-1] * count
    seen = [False] * count
    seen[start] = True
    queue = [start]
    head = 0
    while head < len(queue):
        current = queue[head]
        head += 1
        if current == goal:
            break
        for neighbour in adjacency[current]:
            if not seen[neighbour]:
                seen[neighbour] = True
                parent[neighbour] = current
                queue.append(neighbour)
    if not seen[goal]:
        return []
    path = [goal]
    while path[-1] != start:
        path.append(parent[path[-1]])
    return path[::-1]


def graph_analytics(
    nodes: list[Mapping[str, Any]], edges: list[Mapping[str, Any]]
) -> dict[str, Any]:
    """Per-node centrality and community labels, native when available."""
    identifiers, sources, targets, truncated = _graph_indexes(nodes, edges)
    count = len(identifiers)
    result = _native_analytics(count, sources, targets)
    if result is not None:
        degree, betweenness, harmonic, labels, modularity = result
        engine = "cpp-native"
    else:
        degree, betweenness, harmonic = python_centrality(count, sources, targets)
        labels, modularity = python_communities(count, sources, targets)
        engine = "python-fallback"
    sizes: dict[int, int] = {}
    for label in labels:
        sizes[label] = sizes.get(label, 0) + 1
    return {
        "engine": engine,
        "communities": len(sizes),
        "modularity": round(modularity, 6),
        "truncated": truncated,
        "nodes": {
            identifiers[position]: {
                "degree": round(degree[position], 6),
                "betweenness": round(betweenness[position], 6),
                "harmonic": round(harmonic[position], 6),
                "community": labels[position],
                "community_size": sizes[labels[position]],
            }
            for position in range(count)
        },
    }


def shortest_path(
    nodes: list[Mapping[str, Any]], edges: list[Mapping[str, Any]], start_id: str, goal_id: str
) -> dict[str, Any]:
    identifiers, sources, targets, truncated = _graph_indexes(nodes, edges)
    index = {identifier: position for position, identifier in enumerate(identifiers)}
    if start_id not in index or goal_id not in index:
        return {"engine": "none", "path": [], "hops": None, "truncated": truncated}
    start, goal = index[start_id], index[goal_id]
    path = _native_path(len(identifiers), sources, targets, start, goal)
    engine = "cpp-native"
    if path is None:
        path = python_shortest_path(len(identifiers), sources, targets, start, goal)
        engine = "python-fallback"
    return {
        "engine": engine,
        "path": [identifiers[position] for position in path],
        "hops": len(path) - 1 if path else None,
        "truncated": truncated,
    }


def _native_analytics(
    count: int, sources: list[int], targets: list[int]
) -> tuple[list[float], list[float], list[float], list[int], float] | None:
    if _CPP_ANALYTICS is None:
        return None
    source_array = (ctypes.c_uint32 * len(sources))(*sources)
    target_array = (ctypes.c_uint32 * len(targets))(*targets)
    degree = (ctypes.c_double * count)()
    betweenness = (ctypes.c_double * count)()
    harmonic = (ctypes.c_double * count)()
    labels = (ctypes.c_uint32 * count)()
    modularity = ctypes.c_double()
    status = _CPP_ANALYTICS.gi_graph_centrality(
        count, source_array, target_array, len(sources), degree, betweenness, harmonic
    )
    if status != 0:
        return None
    status = _CPP_ANALYTICS.gi_graph_communities(
        count, source_array, target_array, len(sources), labels, ctypes.byref(modularity)
    )
    if status != 0:
        return None
    return list(degree), list(betweenness), list(harmonic), list(labels), float(modularity.value)


def _native_path(
    count: int, sources: list[int], targets: list[int], start: int, goal: int
) -> list[int] | None:
    if _CPP_ANALYTICS is None:
        return None
    source_array = (ctypes.c_uint32 * len(sources))(*sources)
    target_array = (ctypes.c_uint32 * len(targets))(*targets)
    path = (ctypes.c_uint32 * count)()
    length = ctypes.c_size_t()
    status = _CPP_ANALYTICS.gi_graph_shortest_path(
        count, source_array, target_array, len(sources), start, goal, path, count, ctypes.byref(length)
    )
    if status not in (0, 1):
        return None
    return list(path[: length.value]) if status == 0 else []


def _configure_cpp_analytics(library: ctypes.CDLL | None) -> ctypes.CDLL | None:
    """The analytics symbols are optional: an older build keeps its metrics.

    ``library`` is the C++ engine that already passed the graph ABI check, so
    an ABI mismatch disables analytics with the metrics instead of binding
    symbols from a build this loader does not understand.
    """
    if library is None:
        return None
    pointer_u32 = ctypes.POINTER(ctypes.c_uint32)
    pointer_double = ctypes.POINTER(ctypes.c_double)
    specs = {
        "gi_graph_centrality": (
            [ctypes.c_size_t, pointer_u32, pointer_u32, ctypes.c_size_t,
             pointer_double, pointer_double, pointer_double],
            ctypes.c_int,
        ),
        "gi_graph_communities": (
            [ctypes.c_size_t, pointer_u32, pointer_u32, ctypes.c_size_t,
             pointer_u32, pointer_double],
            ctypes.c_int,
        ),
        "gi_graph_shortest_path": (
            [ctypes.c_size_t, pointer_u32, pointer_u32, ctypes.c_size_t,
             ctypes.c_uint32, ctypes.c_uint32, pointer_u32, ctypes.c_size_t,
             ctypes.POINTER(ctypes.c_size_t)],
            ctypes.c_int,
        ),
    }
    return library if _bind(library, "cpp_graph_analytics", specs, optional=True) else None


# ---------------------------------------------------------------------------
# Similarity digests (C, optional symbols of the file-intelligence library)


def _configure_c_fuzzy(library: ctypes.CDLL | None) -> ctypes.CDLL | None:
    """Bind TLSH/ssdeep from the C engine that already passed the ABI check.

    ``library`` is ``_C`` after ``_configure_c``, which is None for a rejected
    build, so digests follow the same ABI decision as the rest of the engine.
    """
    if library is None:
        return None
    specs = {
        "gi_tlsh": ([ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t], ctypes.c_int),
        "gi_ssdeep": ([ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t], ctypes.c_int),
        "gi_tlsh_distance": ([ctypes.c_char_p, ctypes.c_char_p], ctypes.c_int),
        "gi_ssdeep_compare": ([ctypes.c_char_p, ctypes.c_char_p], ctypes.c_int),
    }
    return library if _bind(library, "c_similarity_digests", specs, optional=True) else None


def fuzzy_digests(data: bytes | bytearray | memoryview) -> dict[str, Any] | None:
    """TLSH and ssdeep from the C engine, or None when it is not built."""
    if _C_FUZZY is None:
        return None
    payload = _as_bytes(data)
    tlsh_out = ctypes.create_string_buffer(80)
    ssdeep_out = ctypes.create_string_buffer(160)
    tlsh_status = _C_FUZZY.gi_tlsh(payload, len(payload), tlsh_out, len(tlsh_out))
    if tlsh_status < 0 or _C_FUZZY.gi_ssdeep(payload, len(payload), ssdeep_out, len(ssdeep_out)) != 0:
        return None
    return {
        "tlsh": tlsh_out.value.decode("ascii") if tlsh_status == 0 else None,
        "ssdeep": ssdeep_out.value.decode("ascii"),
        "engine": "c-native",
    }


def fuzzy_compare(kind: str, left: str, right: str) -> int | None:
    """Native TLSH distance or ssdeep score; None when unavailable or invalid."""
    if _C_FUZZY is None or kind not in {"tlsh", "ssdeep"}:
        return None
    function = _C_FUZZY.gi_tlsh_distance if kind == "tlsh" else _C_FUZZY.gi_ssdeep_compare
    value = function(left.encode("ascii", errors="replace"), right.encode("ascii", errors="replace"))
    return None if value < 0 else int(value)


# ---------------------------------------------------------------------------
# Embedded signature scan (Rust, optional symbol)


class _Signature(ctypes.Structure):
    _fields_ = [("offset", ctypes.c_uint64), ("kind", ctypes.c_uint32), ("extra", ctypes.c_uint32)]


def _configure_rust_signatures(library: ctypes.CDLL | None) -> ctypes.CDLL | None:
    if library is None:
        return None
    specs = {
        "gi_signature_scan": (
            [ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(_Signature), ctypes.c_size_t,
             ctypes.POINTER(ctypes.c_size_t)],
            ctypes.c_int32,
        )
    }
    return library if _bind(library, "rust_signature_scan", specs, optional=True) else None


def signature_scan(data: bytes | bytearray | memoryview) -> tuple[list[tuple[int, int, int]], bool] | None:
    """Native embedded signature scan, or None when Rust is not built."""
    if _RUST_SIGNATURES is None:
        return None
    payload = _as_bytes(data)
    count = ctypes.c_size_t()
    capacity = 1024
    while True:
        records = (_Signature * capacity)()
        status = _RUST_SIGNATURES.gi_signature_scan(payload, len(payload), records, capacity, ctypes.byref(count))
        if status == -2 and count.value > capacity:
            capacity = count.value
            continue
        if status < 0:
            return None
        hits = [(int(record.offset), int(record.kind), int(record.extra)) for record in records[: count.value]]
        return hits, status == 1


# ---------------------------------------------------------------------------
# Typosquatting candidates (Rust, optional symbol)


def _configure_rust_typosquat(library: ctypes.CDLL | None) -> ctypes.CDLL | None:
    if library is None:
        return None
    specs = {
        "gi_typosquat": (
            [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
             ctypes.POINTER(ctypes.c_size_t)],
            ctypes.c_int32,
        )
    }
    return library if _bind(library, "rust_typosquat", specs, optional=True) else None


def typosquat_variants(label: str) -> list[tuple[int, str]] | None:
    """(kind, candidate) pairs from the Rust engine, or None when not built."""
    if _RUST_TYPOSQUAT is None:
        return None
    try:
        payload = label.encode("ascii")
    except UnicodeEncodeError:
        return None  # the Python reference handles Unicode labels
    if not payload or len(payload) > 63:
        return []
    written = ctypes.c_size_t()
    capacity = 64 * 1024
    while True:
        buffer = ctypes.create_string_buffer(capacity)
        status = _RUST_TYPOSQUAT.gi_typosquat(payload, len(payload), buffer, capacity, ctypes.byref(written))
        if status == -2 and written.value > capacity:
            capacity = written.value
            continue
        if status == -3:
            # The label is not a DNS label; the Python reference rejects it
            # with an empty list too, so keep that observable contract.
            return []
        if status < 0:
            return None
        lines = buffer.raw[: written.value].decode("ascii").splitlines()
        return [(int(kind), candidate) for kind, candidate in (line.split("\t", 1) for line in lines)]


def reload_native() -> dict[str, Any]:
    """Re-run the loader and return the resulting status.

    Useful after changing ``GARBAGE_NATIVE_DIR`` (for example in a long-lived
    process) and in tests that inject fake libraries through :func:`_load`.
    Loading is always local: nothing is fetched from the network.
    """
    global _C, _CPP, _RUST, _CPP_ANALYTICS, _C_FUZZY, _RUST_SIGNATURES, _RUST_TYPOSQUAT
    _DIAGNOSTICS.clear()
    _C = _initialize("garbage_c", _configure_c, "c_file_intelligence")
    _CPP = _initialize("garbage_cpp", _configure_cpp, "cpp_graph_metrics")
    _RUST = _initialize("garbage_rust", _configure_rust, "rust_similarity")
    _CPP_ANALYTICS = _configure_cpp_analytics(_CPP)
    _C_FUZZY = _configure_c_fuzzy(_C)
    _RUST_SIGNATURES = _configure_rust_signatures(_RUST)
    _RUST_TYPOSQUAT = _configure_rust_typosquat(_RUST)
    for feature, base in (
        ("cpp_graph_analytics", "cpp_graph_metrics"),
        ("c_similarity_digests", "c_file_intelligence"),
        ("rust_signature_scan", "rust_similarity"),
        ("rust_typosquat", "rust_similarity"),
    ):
        if feature in _DIAGNOSTICS:
            continue
        if is_available(feature):
            _diagnose(feature, "loaded", f"native {feature} engine loaded", severity="info")
        elif not is_available(base):
            _diagnose(
                feature,
                "base-unavailable",
                f"native {feature} engine unavailable: base {base} engine is not loaded; "
                "using Python fallback",
            )
    return native_status()


reload_native()

