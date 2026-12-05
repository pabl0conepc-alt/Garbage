import ctypes
import math
import os
import random
import struct
import unittest
from pathlib import Path

from garbage_intel import native
from garbage_intel.modules import hardening
from garbage_intel.modules.file_intel import analyze_bytes
from garbage_intel.modules.lookalikes import find_domain_lookalikes
from garbage_intel.modules.pcap_triage import scan_capture

try:
    from pcap_fixtures import classic_pcap, fragmented_pcap, pcapng
except ModuleNotFoundError:  # ``python -m unittest tests.test_native``
    from tests.pcap_fixtures import classic_pcap, fragmented_pcap, pcapng

ROOT = Path(__file__).resolve().parent.parent
BUILD = Path(os.environ.get("GARBAGE_NATIVE_DIR", ROOT / "native" / "build"))
NATIVE_BUILT = all(
    any((BUILD / name).is_file() for name in names)
    for names in (
        ("libgarbage_c.so", "libgarbage_c.dylib", "garbage_c.dll"),
        ("libgarbage_cpp.so", "libgarbage_cpp.dylib", "garbage_cpp.dll"),
        ("libgarbage_rust.so", "libgarbage_rust.dylib", "garbage_rust.dll"),
    )
)


def pe_sample() -> bytes:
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
    directory = optional + 112
    struct.pack_into("<I", data, directory + 5 * 8, 0x2000)
    struct.pack_into("<I", data, directory + 5 * 8 + 4, 12)
    data.extend(b"__security_check_cookie\x00")
    return bytes(data)


@unittest.skipUnless(NATIVE_BUILT, "native libraries are not built")
class NativeEngineTests(unittest.TestCase):
    def test_all_engines_report_their_abi(self):
        status = native.native_status()
        self.assertTrue(all(status["engines"].values()), status)

    def test_native_entropy_matches_python(self):
        data = bytes(range(256)) * 7
        expected = 0.0
        for count in {value: data.count(value) for value in set(data)}.values():
            probability = count / len(data)
            expected -= probability * math.log2(probability)
        self.assertAlmostEqual(native.entropy(data), expected, places=9)

    def test_elf_hardening_matches_python_fallback(self):
        candidates = [Path("/bin/ls"), Path("/usr/bin/env"), Path("/bin/sh")]
        path = next(
            (
                item
                for item in candidates
                if item.is_file() and item.read_bytes()[:4] == b"\x7fELF"
            ),
            None,
        )
        if path is None:
            self.skipTest("no ELF sample on this host")
        data = path.read_bytes()
        native_result = hardening.describe_hardening("elf", data)
        original = native._C
        native._C = None
        try:
            fallback = hardening.describe_hardening("elf", data)
        finally:
            native._C = original
        self.assertEqual(native_result["engine"], "c-native")
        self.assertEqual(fallback["engine"], "python-fallback")
        self.assertEqual(
            [(item["key"], item["status"]) for item in native_result["checks"]],
            [(item["key"], item["status"]) for item in fallback["checks"]],
        )

    def test_pe_hardening_matches_python_fallback(self):
        data = pe_sample()
        native_result = hardening.describe_hardening("pe", data)
        original = native._C
        native._C = None
        try:
            fallback = hardening.describe_hardening("pe", data)
        finally:
            native._C = original
        self.assertEqual(native_result["engine"], "c-native")
        self.assertEqual(
            [(item["key"], item["status"]) for item in native_result["checks"]],
            [(item["key"], item["status"]) for item in fallback["checks"]],
        )
        self.assertEqual(
            next(item for item in native_result["checks"] if item["key"] == "aslr")[
                "status"
            ],
            "enabled",
        )

    def test_truncated_binary_is_rejected_by_both_paths(self):
        self.assertIsNone(hardening.describe_hardening("elf", b"\x7fELF"))
        self.assertIsNone(hardening.describe_hardening("pe", b"MZ"))

    def test_short_elf_prefixes_are_rejected_by_both_paths(self):
        path = next(
            (item for item in (Path("/bin/ls"), Path("/usr/bin/env")) if item.is_file()),
            None,
        )
        if path is None:
            self.skipTest("no ELF sample on this host")
        payload = path.read_bytes()
        for size in (0, 1, 4, 5, 6, 16, 51, 63):
            with self.subTest(size=size):
                data = payload[:size]
                self.assertIsNone(native.hardening_raw("elf", data))
                self.assertIsNone(hardening._elf_raw(data))

    def test_pe_optional_header_edge_cases_match_fallback(self):
        data = bytearray(pe_sample())
        for magic in (0x10B, 0x20B, 0x107, 0x0000):
            with self.subTest(magic=magic):
                struct.pack_into("<H", data, 0x58, magic)
                payload = bytes(data)
                self.assertEqual(
                    native.hardening_raw("pe", payload) is not None,
                    hardening._pe_raw(payload) is not None,
                )
        # A small declared optional size is parsed but, as in Python, the
        # reads remain bounded by the caller buffer.
        struct.pack_into("<H", data, 0x58, 0x20B)
        struct.pack_into("<H", data, 0x54, 2)
        native_raw = native.hardening_raw("pe", bytes(data))
        fallback_raw = hardening._pe_raw(bytes(data))
        self.assertIsNotNone(native_raw)
        self.assertIsNotNone(fallback_raw)
        self.assertEqual(native_raw["flags"], fallback_raw["flags"])

    def test_out_of_range_elf_tables_are_ignored_by_both_paths(self):
        data = bytearray(64)
        data[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<H", data, 16, 3)
        struct.pack_into("<Q", data, 32, 0xFFFFFFFFFFFFFFF0)
        struct.pack_into("<Q", data, 40, 0xFFFFFFFFFFFFFFF0)
        struct.pack_into("<H", data, 54, 56)
        struct.pack_into("<H", data, 56, 3)
        struct.pack_into("<H", data, 58, 64)
        struct.pack_into("<H", data, 60, 3)
        native_raw = native.hardening_raw("elf", bytes(data))
        fallback_raw = hardening._elf_raw(bytes(data))
        self.assertIsNotNone(native_raw)
        self.assertEqual(native_raw["flags"], fallback_raw["flags"])
        self.assertEqual(native_raw["section_count"], fallback_raw["section_count"])

    def test_entropy_matches_python_on_varied_distributions(self):
        for data in (b"\0" * 4096, bytes(range(256)), bytes(range(256)) * 3, b"abc" * 1000):
            with self.subTest(size=len(data)):
                expected = 0.0
                for value in set(data):
                    probability = data.count(value) / len(data)
                    expected -= probability * math.log2(probability)
                self.assertAlmostEqual(native.entropy(data), expected, places=12)

    def test_file_analysis_exposes_hardening(self):
        data = pe_sample()
        analysis = analyze_bytes(data, "sample.exe")
        self.assertEqual(analysis["format"], "pe")
        self.assertIn("hardening", analysis)
        self.assertEqual(analysis["hardening"]["format"], "pe")
        self.assertTrue(analysis["hardening"]["checks"])

    def test_graph_metrics_match_python_fallback(self):
        rng = random.Random(7)
        nodes = [{"id": f"node-{index}"} for index in range(12)]
        edges = []
        for index in range(18):
            source = rng.randrange(len(nodes))
            target = rng.randrange(len(nodes))
            edges.append(
                {
                    "source_entity_id": nodes[source]["id"],
                    "target_entity_id": nodes[target]["id"],
                }
            )
        edges.append(
            {
                "source_entity_id": nodes[1]["id"],
                "target_entity_id": nodes[1]["id"],
            }
        )
        native_result = native.graph_metrics(nodes, edges)
        original = native._CPP
        native._CPP = None
        try:
            fallback = native.graph_metrics(nodes, edges)
        finally:
            native._CPP = original
        self.assertEqual(native_result["engine"], "cpp-native")
        self.assertEqual(fallback["engine"], "python-fallback")
        for key in (
            "nodes",
            "edges",
            "components",
            "isolates",
            "self_loops",
            "reciprocal_edges",
            "degree_sum",
            "max_degree",
            "max_degree_node",
        ):
            self.assertEqual(native_result[key], fallback[key], key)
        self.assertAlmostEqual(native_result["density"], fallback["density"], places=12)

    def test_rust_distance_and_skeleton_match_python(self):
        pairs = [
            ("paypal.com", "paypa1.com"),
            ("google.com", "googel.com"),
            ("example.com", "example.org"),
            ("a.example", "ab.example"),
            ("short", "muchlonger"),
        ]
        for left, right in pairs:
            native_distance = native.domain_distance(left, right, 3)
            original = native._RUST
            native._RUST = None
            try:
                fallback_distance = native.python_domain_distance(left, right, 3)
                fallback_skeleton = native.python_domain_skeleton(left)
            finally:
                native._RUST = original
            self.assertEqual(native_distance, fallback_distance, (left, right))
            self.assertEqual(native.domain_skeleton(left), fallback_skeleton)

    def test_pcap_native_and_fallback_match(self):
        for name, data in (
            ("pcap", classic_pcap()),
            ("pcapng", pcapng()),
            ("fragments", fragmented_pcap()),
        ):
            native_result = scan_capture(data)
            original = native._C_PCAP
            native._C_PCAP = False
            try:
                fallback = scan_capture(data)
            finally:
                native._C_PCAP = original
            self.assertEqual(native_result["engine"], "c-native", name)
            self.assertEqual(fallback["engine"], "python-fallback", name)
            for key in (
                "format",
                "link_type",
                "packet_count",
                "captured_bytes",
                "protocols",
                "fragments",
                "first_timestamp",
                "last_timestamp",
                "truncated",
                "names_truncated",
            ):
                self.assertEqual(native_result[key], fallback[key], (name, key))
            self.assertEqual(
                sorted(native_result["names"], key=lambda item: (item["kind"], item["value"])),
                sorted(fallback["names"], key=lambda item: (item["kind"], item["value"])),
            )
            self.assertEqual(native_result["flows_engine"], "c-native", name)
            self.assertEqual(fallback["flows_engine"], "python-fallback", name)
            self.assertEqual(native_result["flows"], fallback["flows"], name)
            self.assertEqual(
                native_result["flows_truncated"], fallback["flows_truncated"], name
            )

    def test_pcap_names_cover_dns_http_and_tls(self):
        result = scan_capture(classic_pcap())
        names = {(item["kind"], item["value"]) for item in result["names"]}
        self.assertIn(("dns", "example.com"), names)
        self.assertIn(("http_host", "example.org"), names)
        self.assertIn(("tls_sni", "tls.example"), names)
        self.assertEqual(result["protocols"]["tcp"], 2)
        self.assertEqual(result["protocols"]["udp"], 1)

    def test_file_analysis_routes_pcap(self):
        analysis = analyze_bytes(classic_pcap(), "capture.pcap")
        self.assertEqual(analysis["format"], "pcap")
        self.assertEqual(analysis["structure"]["capture"]["packet_count"], 3)
        self.assertEqual(analysis["metadata"]["capture"]["link_type"], 1)

    def test_lookalikes_use_rust_and_fall_back_cleanly(self):
        candidates = ["paypa1.com", "pay-pal.com", "example.com", "paypal.co"]
        native_result = find_domain_lookalikes("paypal.com", candidates)
        self.assertEqual(native_result["engine"], "rust-native")
        original = native._RUST
        native._RUST = None
        try:
            fallback = find_domain_lookalikes("paypal.com", candidates)
        finally:
            native._RUST = original
        self.assertEqual(fallback["engine"], "python-fallback")
        self.assertEqual(native_result["items"], fallback["items"])


@unittest.skipIf(native._RUST is None, "Rust library not built")
class RustInputValidationTests(unittest.TestCase):
    """Malformed inputs must be reported, never silently transformed."""

    def test_non_ascii_inputs_delegate_to_python(self):
        for value in ("páypal", "googleİ", "ＡＢＣ"):
            with self.subTest(value=value):
                self.assertIsNone(native.domain_distance(value, "example.com", 3))
                self.assertIsNone(native.domain_skeleton(value))
                self.assertIsNone(native.typosquat_variants(value))

    def test_invalid_labels_match_the_reference(self):
        from garbage_intel.modules import typosquat

        for label in ("", "-bad", "bad-", "has.dot", "a" * 64, "páypal"):
            with self.subTest(label=label):
                if not label.isascii():
                    self.assertIsNone(native.typosquat_variants(label))
                else:
                    self.assertEqual(native.typosquat_variants(label), typosquat.python_variants(label))


if __name__ == "__main__":
    unittest.main()


class GraphAnalyticsReferenceTests(unittest.TestCase):
    """The Python reference algorithms, checked against hand-computed values."""

    # Two triangles joined by the bridge 2-3, a duplicate edge, a self-loop
    # and the isolate 6.
    N = 7
    SOURCES = [0, 1, 2, 3, 4, 5, 2, 0, 4]
    TARGETS = [1, 2, 0, 4, 5, 3, 3, 1, 4]

    def test_centrality(self):
        degree, betweenness, harmonic = native.python_centrality(self.N, self.SOURCES, self.TARGETS)
        self.assertAlmostEqual(degree[2], 3 / 6)
        self.assertAlmostEqual(degree[6], 0.0)
        # Node 2 lies on the 6 shortest paths between {0, 1} and {3, 4, 5};
        # there are (n-1)(n-2)/2 = 15 pairs it could lie between.
        self.assertAlmostEqual(betweenness[2], 6 / 15)
        self.assertAlmostEqual(betweenness[3], 6 / 15)
        self.assertAlmostEqual(betweenness[0], 0.0)
        self.assertAlmostEqual(harmonic[2], (1 + 1 + 1 + 0.5 + 0.5) / 6)

    def test_communities_and_modularity(self):
        labels, modularity = native.python_communities(self.N, self.SOURCES, self.TARGETS)
        self.assertEqual(labels, [0, 0, 0, 1, 1, 1, 2])
        # m = 7 simple edges; each triangle: 3 internal edges, degree sum 7.
        expected = 2 * (3 / 7 - (7 / 14) ** 2)
        self.assertAlmostEqual(modularity, expected)

    def test_shortest_path(self):
        self.assertEqual(native.python_shortest_path(self.N, self.SOURCES, self.TARGETS, 0, 5), [0, 2, 3, 5])
        self.assertEqual(native.python_shortest_path(self.N, self.SOURCES, self.TARGETS, 0, 6), [])
        self.assertEqual(native.python_shortest_path(self.N, self.SOURCES, self.TARGETS, 4, 4), [4])

    def test_empty_and_edgeless_graphs(self):
        self.assertEqual(native.python_communities(0, [], []), ([], 0.0))
        self.assertEqual(native.python_communities(3, [], []), ([0, 1, 2], 0.0))
        self.assertEqual(native.python_centrality(1, [], []), ([0.0], [0.0], [0.0]))

    def test_graph_analytics_payload(self):
        nodes = [{"id": f"n{index}"} for index in range(self.N)]
        edges = [
            {"source_entity_id": f"n{s}", "target_entity_id": f"n{t}"}
            for s, t in zip(self.SOURCES, self.TARGETS)
        ]
        result = native.graph_analytics(nodes, edges)
        self.assertEqual(result["communities"], 3)
        self.assertEqual(result["nodes"]["n6"]["community_size"], 1)
        path = native.shortest_path(nodes, edges, "n0", "n5")
        self.assertEqual((path["path"], path["hops"]), (["n0", "n2", "n3", "n5"], 3))
        self.assertEqual(native.shortest_path(nodes, edges, "n0", "missing")["path"], [])


@unittest.skipUnless(
    NATIVE_BUILT and native._CPP_ANALYTICS is not None, "C++ graph analytics are not built"
)
class GraphAnalyticsParityTests(unittest.TestCase):
    def test_cpp_matches_python_exactly_on_random_graphs(self):
        generator = random.Random(11)
        for _ in range(150):
            count = generator.randint(1, 50)
            edges = generator.randint(0, count * 4)
            sources = [generator.randrange(count) for _ in range(edges)]
            targets = [generator.randrange(count) for _ in range(edges)]
            degree, betweenness, harmonic, labels, modularity = native._native_analytics(count, sources, targets)
            # Compilers may contract or reorder floating-point operations, so the
            # last bit can differ from Python; anything beyond rounding is a bug.
            for native_values, python_values in zip(
                (degree, betweenness, harmonic), native.python_centrality(count, sources, targets)
            ):
                self.assertEqual(len(native_values), len(python_values))
                for native_value, python_value in zip(native_values, python_values):
                    self.assertAlmostEqual(native_value, python_value, delta=1e-12 * max(1.0, abs(python_value)))
            python_labels, python_modularity = native.python_communities(count, sources, targets)
            self.assertEqual(labels, python_labels)
            self.assertAlmostEqual(modularity, python_modularity, places=12)
            start, goal = generator.randrange(count), generator.randrange(count)
            self.assertEqual(
                native._native_path(count, sources, targets, start, goal),
                native.python_shortest_path(count, sources, targets, start, goal),
            )

    def test_invalid_indexes_are_rejected(self):
        values = (ctypes_array := __import__("ctypes").c_double * 2)()
        u32 = __import__("ctypes").c_uint32
        status = native._CPP_ANALYTICS.gi_graph_centrality(
            2, (u32 * 1)(0), (u32 * 1)(9), 1, values, ctypes_array(), ctypes_array()
        )
        self.assertEqual(status, -2)


@unittest.skipUnless(
    NATIVE_BUILT and native._CPP_ANALYTICS is not None, "C++ graph analytics are not built"
)
class GraphAnalyticsEdgeCaseTests(unittest.TestCase):
    """Boundaries that are easy to miss in the random parity test."""

    def test_empty_graph_native_calls(self):
        analytics = native._CPP_ANALYTICS
        self.assertEqual(
            analytics.gi_graph_centrality(0, None, None, 0, None, None, None), 0
        )
        modularity = ctypes.c_double(123.0)
        self.assertEqual(
            analytics.gi_graph_communities(
                0, None, None, 0, None, ctypes.byref(modularity)
            ),
            0,
        )
        self.assertEqual(modularity.value, 0.0)
        path = (ctypes.c_uint32 * 1)()
        length = ctypes.c_size_t(99)
        self.assertEqual(
            analytics.gi_graph_shortest_path(
                0, None, None, 0, 0, 0, path, 1, ctypes.byref(length)
            ),
            -2,
        )
        self.assertEqual(length.value, 0)
        metrics = native._GraphMetrics()
        self.assertEqual(
            native._CPP.gi_graph_metrics_calculate(
                0, None, None, 0, ctypes.byref(metrics)
            ),
            0,
        )
        self.assertEqual((metrics.nodes, metrics.components, metrics.isolates), (0, 0, 0))
        self.assertEqual(metrics.density, 0.0)

    def test_disconnected_graph_matches_python(self):
        # Two triangles, a bridge-free second component and one isolate.
        sources = [0, 1, 2, 3, 4, 5]
        targets = [1, 2, 0, 4, 5, 3]
        count = 7
        native_values = native._native_analytics(count, sources, targets)
        self.assertIsNotNone(native_values)
        degree, betweenness, harmonic, labels, modularity = native_values
        for actual, expected in zip(
            (degree, betweenness, harmonic),
            native.python_centrality(count, sources, targets),
        ):
            for native_value, python_value in zip(actual, expected):
                self.assertAlmostEqual(native_value, python_value, delta=1e-12)
        self.assertEqual(labels, native.python_communities(count, sources, targets)[0])
        self.assertAlmostEqual(
            modularity, native.python_communities(count, sources, targets)[1], places=12
        )
        # Unreachable goals (other component and isolate) are not an error.
        self.assertEqual(native._native_path(count, sources, targets, 0, 3), [])
        self.assertEqual(native._native_path(count, sources, targets, 0, 6), [])
        self.assertEqual(native._native_path(count, sources, targets, 6, 6), [6])

    def test_capacity_and_limits(self):
        u32 = ctypes.c_uint32
        analytics = native._CPP_ANALYTICS
        sources, targets = (u32 * 2)(0, 1), (u32 * 2)(1, 2)
        path = (u32 * 3)()
        length = ctypes.c_size_t(7)
        self.assertEqual(
            analytics.gi_graph_shortest_path(
                3, sources, targets, 2, 0, 2, path, 2, ctypes.byref(length)
            ),
            -3,
        )
        self.assertEqual(length.value, 0)
        self.assertEqual(
            analytics.gi_graph_shortest_path(
                3, sources, targets, 2, 0, 2, path, 3, ctypes.byref(length)
            ),
            0,
        )
        self.assertEqual(list(path[: length.value]), [0, 1, 2])

        # Native declines oversized work so the Python fallback can take over.
        metrics = native._GraphMetrics()
        self.assertEqual(
            native._CPP.gi_graph_metrics_calculate(
                2_000_001, None, None, 0, ctypes.byref(metrics)
            ),
            -2,
        )
        self.assertEqual(
            native._CPP.gi_graph_metrics_calculate(
                1, None, None, 4_000_001, ctypes.byref(metrics)
            ),
            -2,
        )

    def test_exponential_path_counts_stay_finite(self):
        # Two parallel nodes per layer: a shortest path count of 2^1099 would
        # overflow a plain double and poison betweenness with inf/inf -> NaN.
        layers = 1100
        sources = []
        targets = []
        for layer in range(layers - 1):
            for left in (0, 1):
                for right in (0, 1):
                    sources.append(2 * layer + left)
                    targets.append(2 * (layer + 1) + right)
        result = native._native_analytics(2 * layers, sources, targets)
        self.assertIsNotNone(result)
        degree, betweenness, harmonic, labels, modularity = result
        self.assertTrue(all(map(math.isfinite, degree)))
        self.assertTrue(all(map(math.isfinite, betweenness)))
        self.assertTrue(all(map(math.isfinite, harmonic)))
        self.assertTrue(math.isfinite(modularity))
