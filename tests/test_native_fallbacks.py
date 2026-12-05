"""Loader behaviour with fake libraries: no compiler, no downloads, no network.

These tests inject stand-ins for ``ctypes.CDLL`` symbols and craft tiny binary
headers so ABI, platform, architecture and fallback paths are deterministic on
any host, including hosts with no native build at all.
"""

from __future__ import annotations

import ctypes
import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from garbage_intel import native
from garbage_intel.modules import fuzzy_hash, hardening, typosquat
from garbage_intel.modules.file_intel import _entropy
from garbage_intel.modules.lookalikes import find_domain_lookalikes

# Every module-level engine handle and capability flag the loader sets; a
# missing name leaks a test's fake load into the rest of the suite.
_GLOBALS = (
    "_C", "_CPP", "_RUST", "_CPP_ANALYTICS", "_C_FUZZY",
    "_RUST_SIGNATURES", "_RUST_TYPOSQUAT", "_C_PCAP", "_C_PCAP_FLOWS",
)


class GlobalsListTests(unittest.TestCase):
    def test_saved_globals_cover_every_loader_global(self):
        import ast
        import inspect

        tree = ast.parse(inspect.getsource(native))
        assigned = {
            name
            for node in ast.walk(tree)
            if isinstance(node, ast.Global)
            for name in node.names
        }
        self.assertEqual(set(_GLOBALS), assigned & set(dir(native)) - {"_DIAGNOSTICS"})


class FakeSymbol:
    """Minimal ctypes function stand-in: attributes plus a Python callback."""

    def __init__(self, result=0, *, callback=None):
        self.result = result
        self.callback = callback
        self.argtypes = None
        self.restype = None
        self.calls: list[tuple] = []

    def __call__(self, *args):
        self.calls.append(args)
        if self.callback is not None:
            return self.callback(*args)
        return self.result


class FakeLibrary:
    """Fake shared library whose attributes are FakeSymbol instances."""

    def __init__(self, symbols=None, **extra):
        values = dict(symbols or {})
        values.update(extra)
        for name, value in values.items():
            setattr(self, name, value if isinstance(value, FakeSymbol) else FakeSymbol(value))


def _fake_entropy(_data, _length, out):
    out._obj.value = 7.25
    return 0


def _fake_distance(left, _left_length, right, _right_length, bound):
    return native.python_domain_distance(left.decode("ascii"), right.decode("ascii"), bound)


def _fake_skeleton(payload, _length, output, _capacity):
    value = native.python_domain_skeleton(payload.decode("ascii")).encode("ascii")
    ctypes.memmove(output, value, len(value))
    return len(value)


def complete_libraries() -> dict[str, FakeLibrary]:
    """One fully featured fake build for all three engines."""
    return {
        "garbage_c": FakeLibrary(
            gi_native_abi_version=native.NATIVE_ABI_VERSION,
            gi_entropy=FakeSymbol(callback=_fake_entropy),
            gi_hardening_scan=0,
            gi_tlsh=0,
            gi_ssdeep=0,
            gi_tlsh_distance=0,
            gi_ssdeep_compare=0,
        ),
        "garbage_cpp": FakeLibrary(
            gi_graph_abi_version=native.GRAPH_ABI_VERSION,
            gi_graph_metrics_calculate=0,
            gi_graph_centrality=0,
            gi_graph_communities=0,
            gi_graph_shortest_path=0,
        ),
        "garbage_rust": FakeLibrary(
            gi_rust_abi_version=native.RUST_ABI_VERSION,
            gi_domain_distance=FakeSymbol(callback=_fake_distance),
            gi_domain_skeleton=FakeSymbol(callback=_fake_skeleton),
            gi_signature_scan=0,
            gi_typosquat=0,
        ),
    }


def elf_header(machine: int, bits: int = 64, *, endian: str = "<") -> bytes:
    header = bytearray(20)
    header[:4] = b"\x7fELF"
    header[4] = 2 if bits == 64 else 1
    header[5] = 1 if endian == "<" else 2
    struct.pack_into(endian + "H", header, 18, machine)
    return bytes(header)


def pe_header(machine: int = 0x8664) -> bytes:
    header = bytearray(0x48)
    header[:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, 0x40)
    header[0x40:0x44] = b"PE\x00\x00"
    struct.pack_into("<H", header, 0x44, machine)
    return bytes(header)


def pe_sample() -> bytes:
    """A PE sample long enough for the Python hardening parser."""
    data = bytearray(0x40 + 24 + 0xF0 + 40)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x40)
    data[0x40:0x44] = b"PE\x00\x00"
    struct.pack_into("<H", data, 0x44, 0x8664)
    struct.pack_into("<H", data, 0x46, 0)
    struct.pack_into("<H", data, 0x54, 0xF0)
    struct.pack_into("<H", data, 0x56, 0x22)
    optional = 0x58
    struct.pack_into("<H", data, optional, 0x20B)
    struct.pack_into("<H", data, optional + 68, 3)
    struct.pack_into("<H", data, optional + 70, 0x0140)
    return bytes(data)


class LoaderFallbackTests(unittest.TestCase):
    def setUp(self):
        self._saved = {name: getattr(native, name) for name in _GLOBALS}
        self._saved_diagnostics = dict(native._DIAGNOSTICS)

    def tearDown(self):
        for name, value in self._saved.items():
            setattr(native, name, value)
        native._DIAGNOSTICS.clear()
        native._DIAGNOSTICS.update(self._saved_diagnostics)

    def use_build(self, directory: str | Path) -> None:
        patcher = patch.object(native, "_build_directories", return_value=[Path(directory)])
        patcher.start()
        self.addCleanup(patcher.stop)

    def use_libraries(self, libraries: dict[str, FakeLibrary]) -> None:
        def fake_load(stem: str, engine: str = ""):
            return libraries.get(stem)

        patcher = patch.object(native, "_load", new=fake_load)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_missing_build_has_clear_diagnostics_and_python_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            self.use_build(directory)
            blocker = patch.object(
                native.ctypes, "CDLL", side_effect=AssertionError("no file should be loaded")
            )
            blocker.start()
            self.addCleanup(blocker.stop)
            status = native.reload_native()

        self.assertEqual(status["fallback"], "python")
        self.assertFalse(any(status["engines"].values()))
        for engine in status["engines"]:
            self.assertFalse(native.is_available(engine), engine)
        reasons = {item["engine"]: item for item in status["diagnostics"]}
        base_engines = {"c_file_intelligence", "cpp_graph_metrics", "rust_similarity"}
        for engine in status["engines"]:
            message = reasons[engine]["message"]
            self.assertIn("Python fallback", message, engine)
            if engine in base_engines:
                self.assertEqual(reasons[engine]["reason"], "missing-library", engine)
                self.assertIn("make -C native", message)
                self.assertIn("GARBAGE_NATIVE_DIR", message)
            else:
                self.assertEqual(reasons[engine]["reason"], "base-unavailable", engine)
        self.assertIn("make -C native", native.fallback_message("rust_similarity"))
        self.assertEqual(json.loads(json.dumps(status))["abi_version"], native.NATIVE_ABI_VERSION)

    def test_python_reference_still_answers_when_no_build_exists(self):
        with tempfile.TemporaryDirectory() as directory:
            self.use_build(directory)
            self.use_libraries({})
            native.reload_native()

            candidates = ["paypa1.com", "pay-pal.com", "example.com", "paypal.co"]
            expected_items = find_domain_lookalikes("paypal.com", candidates)["items"]
            self.assertEqual(native.entropy(b"abc"), None)
            self.assertAlmostEqual(_entropy(b"abc"), 1.585, places=3)
            self.assertEqual(fuzzy_hash.similarity_digests(b"abc")["engine"], "python-fallback")
            self.assertEqual(typosquat.label_variants("paypal")[1], "python")
            hardening_result = hardening.describe_hardening("pe", pe_sample())
            self.assertEqual(hardening_result["engine"], "python-fallback")

        # Fake Rust engine delegating to the reference keeps the same items.
        with tempfile.TemporaryDirectory() as directory:
            self.use_build(directory)
            libraries = complete_libraries()
            self.use_libraries(libraries)
            native.reload_native()
            result = find_domain_lookalikes("paypal.com", candidates)
            self.assertEqual(result["engine"], "rust-native")
            self.assertEqual(result["items"], expected_items)

    def test_matching_fake_abi_enables_engines_and_optional_features(self):
        self.use_libraries(complete_libraries())
        status = native.reload_native()
        self.assertTrue(all(status["engines"].values()), status["engines"])
        diagnoses = {item["engine"]: item for item in status["diagnostics"]}
        for engine in status["engines"]:
            self.assertEqual(diagnoses[engine]["reason"], "loaded", engine)
        self.assertEqual(native.entropy(b"abc"), 7.25)
        self.assertEqual(native.domain_distance("paypal.com", "paypa1.com", 2), 1)
        self.assertEqual(
            native.domain_skeleton("paypa1.com"),
            native.python_domain_skeleton("paypa1.com"),
        )

    def test_abi_mismatch_disables_engine_with_actionable_message(self):
        libraries = complete_libraries()
        libraries["garbage_c"].gi_native_abi_version.result = 1
        self.use_libraries(libraries)
        status = native.reload_native()
        self.assertFalse(status["engines"]["c_file_intelligence"])
        self.assertTrue(status["engines"]["rust_similarity"])
        record = native.native_diagnostics()[0]
        self.assertEqual(record["reason"], "abi-mismatch")
        # A build from before the fragment tallies: rejected, not read as zero.
        self.assertIn(
            f"reports ABI 1, expected {native.NATIVE_ABI_VERSION}", record["message"]
        )
        self.assertIn("make -C native", record["message"])
        self.assertIsNone(native.hardening_raw("elf", b"\x7fELF"))
        # The TLSH/ssdeep symbols come from that same rejected build, so the
        # optional feature follows the base engine's ABI decision.
        self.assertFalse(status["engines"]["c_similarity_digests"])
        self.assertIsNone(native.fuzzy_digests(b"content" * 64))
        reasons = {item["engine"]: item["reason"] for item in native.native_diagnostics()}
        self.assertEqual(reasons["c_similarity_digests"], "base-unavailable")

        # Graph analytics are bound from the C++ library that already passed
        # its own ABI check, so a mismatch takes both down together.
        libraries = complete_libraries()
        libraries["garbage_cpp"].gi_graph_abi_version.result = (
            native.GRAPH_ABI_VERSION + 1
        )
        self.use_libraries(libraries)
        status = native.reload_native()
        self.assertFalse(status["engines"]["cpp_graph_metrics"])
        self.assertFalse(status["engines"]["cpp_graph_analytics"])
        self.assertEqual(native.graph_analytics([], [])["engine"], "python-fallback")

    def test_uncallable_abi_symbol_is_reported(self):
        libraries = complete_libraries()
        libraries["garbage_rust"].gi_rust_abi_version.callback = lambda: (_ for _ in ()).throw(
            ValueError("bad version")
        )
        self.use_libraries(libraries)
        native.reload_native()
        record = {item["engine"]: item for item in native.native_diagnostics()}["rust_similarity"]
        self.assertEqual(record["reason"], "invalid-abi-symbol")
        self.assertIn("bad version", record["message"])

    def test_missing_required_symbol_disables_only_that_engine(self):
        libraries = complete_libraries()
        del libraries["garbage_c"].gi_hardening_scan
        self.use_libraries(libraries)
        status = native.reload_native()
        self.assertFalse(status["engines"]["c_file_intelligence"])
        self.assertTrue(status["engines"]["cpp_graph_metrics"])
        record = {item["engine"]: item for item in native.native_diagnostics()}["c_file_intelligence"]
        self.assertEqual(record["reason"], "missing-symbol")
        self.assertIn("gi_hardening_scan", record["message"])
        self.assertEqual(
            native.graph_metrics([{"id": "a"}], [])["engine"], "python-fallback"
        )

    def test_missing_optional_symbols_keep_base_engine(self):
        libraries = complete_libraries()
        del libraries["garbage_rust"].gi_typosquat
        self.use_libraries(libraries)
        status = native.reload_native()
        self.assertTrue(status["engines"]["rust_similarity"])
        self.assertFalse(status["engines"]["rust_typosquat"])
        record = {item["engine"]: item for item in native.native_diagnostics()}["rust_typosquat"]
        self.assertEqual(record["reason"], "optional-symbols-absent")
        self.assertEqual(record["severity"], "info")
        self.assertEqual(typosquat.label_variants("paypal")[1], "python")

    def test_wrong_architecture_is_skipped_before_loading(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "libgarbage_c.so").write_bytes(elf_header(62))
            self.use_build(directory)
            blocker = patch.object(
                native.ctypes, "CDLL", side_effect=AssertionError("must not load wrong arch")
            )
            blocker.start()
            self.addCleanup(blocker.stop)
            machine = patch.object(native.platform, "machine", return_value="aarch64")
            machine.start()
            self.addCleanup(machine.stop)
            # An ELF build on a Mac is the wrong platform before it is the
            # wrong architecture: pin the host to Linux for this case.
            system = patch.object(native.sys, "platform", "linux")
            system.start()
            self.addCleanup(system.stop)
            native.reload_native()

        record = {item["engine"]: item for item in native.native_diagnostics()}["c_file_intelligence"]
        self.assertEqual(record["reason"], "wrong-architecture")
        self.assertIn("x86_64", record["message"])
        self.assertIn("arm64", record["message"])
        self.assertFalse(native.is_available("c_file_intelligence"))

    def test_wrong_platform_is_skipped_before_loading(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "libgarbage_c.so").write_bytes(pe_header())
            self.use_build(directory)
            blocker = patch.object(
                native.ctypes, "CDLL", side_effect=AssertionError("must not load PE on POSIX")
            )
            blocker.start()
            self.addCleanup(blocker.stop)
            # The candidate is named for Linux so the platform check, not the
            # file name, is what the loader rejects on every host.
            system = patch.object(native.sys, "platform", "linux")
            system.start()
            self.addCleanup(system.stop)
            native.reload_native()

        record = {item["engine"]: item for item in native.native_diagnostics()}["c_file_intelligence"]
        self.assertEqual(record["reason"], "wrong-platform")
        self.assertIn("pe", record["message"])

    def test_load_error_message_keeps_os_error(self):
        host = native.native_platform()
        machines = {"x86_64": 62, "arm64": 183, "x86": 3, "arm": 40}
        machine = machines.get(host["architecture"])
        if machine is None or host["platform"] not in {"linux", "posix"}:
            self.skipTest(f"no ELF fixture for {host['architecture']} / {host['platform']}")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "libgarbage_c.so"
            path.write_bytes(elf_header(machine, host["pointer_bits"]))
            self.use_build(directory)
            failure = patch.object(native.ctypes, "CDLL", side_effect=OSError("invalid ELF class"))
            failure.start()
            self.addCleanup(failure.stop)
            native.reload_native()

        record = {item["engine"]: item for item in native.native_diagnostics()}["c_file_intelligence"]
        self.assertEqual(record["reason"], "load-error")
        self.assertIn("invalid ELF class", record["message"])
        self.assertIn(str(path), record["message"])

    def test_compatible_header_is_loaded(self):
        host = native.native_platform()
        machines = {"x86_64": 62, "arm64": 183, "x86": 3, "arm": 40}
        machine = machines.get(host["architecture"])
        if machine is None or host["platform"] not in {"linux", "posix"}:
            self.skipTest(f"no ELF fixture for {host['architecture']} / {host['platform']}")
        libraries = complete_libraries()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "libgarbage_c.so"
            path.write_bytes(elf_header(machine, host["pointer_bits"]))
            self.use_build(directory)
            calls: list[str] = []

            def fake_cdll(name: str):
                calls.append(name)
                return libraries["garbage_c"]

            loader = patch.object(native.ctypes, "CDLL", new=fake_cdll)
            loader.start()
            self.addCleanup(loader.stop)
            native.reload_native()

        self.assertEqual(calls, [str(path)])
        self.assertTrue(native.is_available("c_file_intelligence"))

    def test_platform_detection_and_library_names(self):
        self.assertEqual(native._normalize_architecture("AMD64"), "x86_64")
        self.assertEqual(native._normalize_architecture("aarch64"), "arm64")
        with patch.object(native.sys, "platform", "darwin"), patch.object(
            native.platform, "machine", return_value="arm64"
        ):
            info = native.native_platform()
            self.assertEqual(info["platform"], "macos")
            self.assertEqual(info["library_suffix"], ".dylib")
            self.assertEqual(native._library_names("x")[0], "libx.dylib")
        with patch.object(native.sys, "platform", "win32"):
            self.assertEqual(native._library_names("x"), ("x.dll",))
        with patch.object(native.sys, "platform", "linux"):
            self.assertEqual(native._library_names("x")[0], "libx.so")

    def test_reload_clears_stale_engines(self):
        self.use_libraries(complete_libraries())
        native.reload_native()
        self.assertTrue(native.is_available("rust_similarity"))
        with patch.object(native, "_load", return_value=None):
            status = native.reload_native()
        self.assertFalse(status["engines"]["rust_similarity"])
        self.assertEqual(
            native.fallback_message("rust_similarity").count("Python fallback"), 1
        )

    def test_fallback_notice_mentions_engine_and_reason(self):
        with tempfile.TemporaryDirectory() as directory:
            self.use_build(directory)
            self.use_libraries({})
            native.reload_native()
            message = native.fallback_notice("c_file_intelligence")
        self.assertIn("c_file_intelligence", message)
        self.assertIn("Python fallback", message)
        with self.assertLogs("garbage_intel.native", level="DEBUG") as logs:
            native.fallback_notice("rust_similarity")
        self.assertTrue(any("fallback:" in line for line in logs.output))

    def test_binary_details_reject_truncated_headers(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "candidate.so"
            path.write_bytes(b"\x7fELF\x02\x01")
            self.assertEqual(native._image_details(path)["format"], "unknown")
            path.write_bytes(b"MZ")
            self.assertEqual(native._image_details(path)["format"], "unknown")
            path.write_bytes(pe_header(0xAA64))
            details = native._image_details(path)
        self.assertEqual(details["format"], "pe")
        self.assertEqual(details["architecture"], "arm64")
        self.assertEqual(details["pointer_bits"], 64)


if __name__ == "__main__":
    unittest.main()
