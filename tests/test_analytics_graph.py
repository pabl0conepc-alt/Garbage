"""Analytics graph helpers: limits, metric consistency and backend parity."""

import ctypes
import random
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path

from garbage_intel import native
from garbage_intel.analytics import graph_summary, workspace_analytics
from garbage_intel.entities import (
    GRAPH_MAX_EDGES,
    GRAPH_MAX_NODES,
    create_entity,
    create_relationship,
    graph_payload,
    link_entity_to_investigation,
)
from garbage_intel.store import create_investigation, initialize

NATIVE_GRAPH = native.native_status()["engines"]["cpp_graph_analytics"]


@contextmanager
def python_only():
    """Force the reference backend without changing module imports."""
    cpp, cpp_analytics = native._CPP, native._CPP_ANALYTICS
    native._CPP = None
    native._CPP_ANALYTICS = None
    try:
        yield
    finally:
        native._CPP, native._CPP_ANALYTICS = cpp, cpp_analytics


def nodes_of(count):
    return [{"id": f"n{index}"} for index in range(count)]


def edges_of(pairs):
    return [
        {"source_entity_id": f"n{source}", "target_entity_id": f"n{target}"}
        for source, target in pairs
    ]


def node_facts(result):
    return {key: value for key, value in result.items() if key != "engine"}


class GraphFallbackConsistencyTests(unittest.TestCase):
    """Invariants that must hold regardless of which backend is loaded."""

    def test_empty_graph_is_zeroed(self):
        with python_only():
            metrics = native.graph_metrics([], [])
            analytics = native.graph_analytics([], [])
            path = native.shortest_path([], [], "a", "b")
        self.assertEqual(metrics["engine"], "python-fallback")
        for key in ("nodes", "edges", "components", "isolates", "self_loops",
                    "reciprocal_edges", "degree_sum", "max_degree", "density"):
            self.assertEqual(metrics[key], 0, key)
        self.assertEqual(metrics["max_degree_node"], "")
        self.assertEqual((analytics["communities"], analytics["modularity"]), (0, 0.0))
        self.assertEqual(analytics["nodes"], {})
        self.assertEqual((path["engine"], path["path"], path["hops"]), ("none", [], None))

    def test_edgeless_graph_keeps_isolates_as_separate_communities(self):
        with python_only():
            metrics = native.graph_metrics(nodes_of(3), [])
            analytics = native.graph_analytics(nodes_of(3), [])
        self.assertEqual((metrics["nodes"], metrics["components"], metrics["isolates"]), (3, 3, 3))
        self.assertEqual(metrics["density"], 0.0)
        self.assertEqual(analytics["communities"], 3)
        self.assertEqual(analytics["modularity"], 0.0)
        self.assertEqual(sorted(item["community"] for item in analytics["nodes"].values()), [0, 1, 2])

    def test_disconnected_components_and_unreachable_path(self):
        nodes = nodes_of(4)
        edges = edges_of([(0, 1), (2, 3)])
        with python_only():
            metrics = native.graph_metrics(nodes, edges)
            analytics = native.graph_analytics(nodes, edges)
            path = native.shortest_path(nodes, edges, "n0", "n2")
        self.assertEqual((metrics["components"], metrics["isolates"]), (2, 0))
        self.assertEqual(analytics["communities"], 2)
        self.assertEqual(path["path"], [])
        self.assertIsNone(path["hops"])

    def test_duplicate_ids_and_dangling_edges_are_canonicalised(self):
        nodes = [{"id": "dup"}, {"id": "dup"}, {"id": "unique"}]
        edges = [
            {"source_entity_id": "dup", "target_entity_id": "unique"},
            {"source_entity_id": "dup", "target_entity_id": "ghost"},
        ]
        with python_only():
            metrics = native.graph_metrics(nodes, edges)
            analytics = native.graph_analytics(nodes, edges)
            path = native.shortest_path(nodes, edges, "dup", "unique")
        self.assertEqual(metrics["nodes"], 2)
        self.assertEqual(metrics["edges"], 1)
        self.assertEqual(metrics["components"], 1)
        self.assertEqual(set(analytics["nodes"]), {"dup", "unique"})
        self.assertEqual(path["path"], ["dup", "unique"])

    def test_self_loops_and_parallel_edges_only_count_in_metrics(self):
        nodes = nodes_of(2)
        edges = edges_of([(0, 0), (0, 1), (1, 0)])
        with python_only():
            metrics = native.graph_metrics(nodes, edges)
            analytics = native.graph_analytics(nodes, edges)
        self.assertEqual(metrics["self_loops"], 1)
        # Every edge has its reverse present, including the self-loop itself.
        self.assertEqual(metrics["reciprocal_edges"], 3)
        self.assertEqual(metrics["edges"], 3)
        self.assertEqual(metrics["degree_sum"], 6)
        # Analytics use the simple undirected graph: one edge, no loop.
        self.assertEqual(analytics["nodes"]["n0"]["degree"], 1.0)
        self.assertEqual(analytics["communities"], 1)

    def test_metric_invariants_on_random_graphs(self):
        rng = random.Random(23)
        with python_only():
            for _ in range(30):
                count = rng.randint(1, 20)
                pairs = [(rng.randrange(count), rng.randrange(count))
                         for _ in range(rng.randint(0, count * 3))]
                nodes, edges = nodes_of(count), edges_of(pairs)
                metrics = native.graph_metrics(nodes, edges)
                analytics = native.graph_analytics(nodes, edges)
                self.assertEqual(metrics["degree_sum"], 2 * metrics["edges"])
                self.assertEqual(metrics["components"] <= metrics["nodes"], True)
                self.assertLessEqual(metrics["reciprocal_edges"], metrics["edges"])
                self.assertLessEqual(metrics["self_loops"], metrics["edges"])
                self.assertGreaterEqual(metrics["density"], 0.0)
                self.assertLessEqual(metrics["density"], 1.0)
                self.assertEqual(metrics["nodes"], len(analytics["nodes"]))
                self.assertIn(metrics["max_degree_node"], analytics["nodes"])
                sizes: dict[int, int] = {}
                for item in analytics["nodes"].values():
                    sizes[item["community"]] = sizes.get(item["community"], 0) + 1
                self.assertEqual(sum(sizes.values()), metrics["nodes"])
                self.assertTrue(all(
                    item["community_size"] == sizes[item["community"]]
                    for item in analytics["nodes"].values()
                ))

    def test_node_and_edge_caps_are_deterministic(self):
        nodes = nodes_of(GRAPH_MAX_NODES + 1)
        edges = edges_of([(index, index + 1) for index in range(GRAPH_MAX_NODES)]
                         + [(0, GRAPH_MAX_NODES)])
        metrics = native.graph_metrics(nodes, edges)
        self.assertEqual(metrics["nodes"], GRAPH_MAX_NODES)
        self.assertLessEqual(metrics["edges"], GRAPH_MAX_EDGES)
        self.assertEqual(
            metrics["truncated"],
            {
                "nodes_total": GRAPH_MAX_NODES + 1,
                "edges_total": GRAPH_MAX_NODES + 1,
                "nodes_shown": GRAPH_MAX_NODES,
                "edges_shown": metrics["edges"],
            },
        )
        # Canonicalised output is already within the caps: a second pass is a no-op.
        canonical, sources, targets, truncated = native.canonical_graph(nodes, edges)
        again = native.canonical_graph(
            [{"id": identifier} for identifier in canonical],
            edges_of(list(zip(sources, targets))),
        )
        self.assertIsNone(again[3])
        self.assertEqual((again[0], again[1], again[2]), (canonical, sources, targets))

        many_edges = edges_of([(0, 1)] * (GRAPH_MAX_EDGES + 1))
        limited = native.graph_metrics(nodes_of(2), many_edges)
        self.assertEqual(limited["edges"], GRAPH_MAX_EDGES)
        self.assertEqual(limited["truncated"]["edges_total"], GRAPH_MAX_EDGES + 1)


@unittest.skipUnless(NATIVE_GRAPH, "C++ graph analytics are not built")
class GraphParityTests(unittest.TestCase):
    """Native and reference backends must publish identical facts."""

    def test_engine_labels_and_identical_payloads(self):
        shapes = [
            ([], []),
            (nodes_of(1), []),
            (nodes_of(3), []),
            (nodes_of(4), edges_of([(0, 1), (2, 3)])),
            ([{"id": "dup"}, {"id": "dup"}, {"id": "unique"}],
             edges_of([]) + [{"source_entity_id": "dup", "target_entity_id": "unique"}]),
            (nodes_of(2), edges_of([(0, 0), (0, 1), (1, 0)])),
        ]
        for nodes, edges in shapes:
            native_metrics = native.graph_metrics(nodes, edges)
            native_analytics = native.graph_analytics(nodes, edges)
            self.assertEqual(native_metrics["engine"], "cpp-native")
            self.assertEqual(native_analytics["engine"], "cpp-native")
            with python_only():
                python_metrics = native.graph_metrics(nodes, edges)
                python_analytics = native.graph_analytics(nodes, edges)
            self.assertEqual(node_facts(native_metrics), node_facts(python_metrics))
            self.assertEqual(node_facts(native_analytics), node_facts(python_analytics))

            start = nodes[0]["id"] if nodes else "missing"
            goal = nodes[-1]["id"] if nodes else "gone"
            native_path = native.shortest_path(nodes, edges, start, goal)
            with python_only():
                python_path = native.shortest_path(nodes, edges, start, goal)
            self.assertEqual(node_facts(native_path), node_facts(python_path))

    def test_random_graphs_are_bit_identical_after_rounding(self):
        rng = random.Random(31)
        for _ in range(80):
            count = rng.randint(0, 25)
            pairs = [(rng.randrange(count), rng.randrange(count))
                     for _ in range(rng.randint(0, count * 3))] if count else []
            nodes, edges = nodes_of(count), edges_of(pairs)
            native_metrics = native.graph_metrics(nodes, edges)
            native_analytics = native.graph_analytics(nodes, edges)
            with python_only():
                python_metrics = native.graph_metrics(nodes, edges)
                python_analytics = native.graph_analytics(nodes, edges)
            self.assertEqual(node_facts(native_metrics), node_facts(python_metrics))
            self.assertEqual(node_facts(native_analytics), node_facts(python_analytics))

    def test_native_rejects_out_of_range_and_over_limit_input(self):
        values = (ctypes.c_double * 1)()
        u32 = ctypes.c_uint32
        self.assertEqual(
            native._CPP_ANALYTICS.gi_graph_centrality(
                1, (u32 * 1)(0), (u32 * 1)(9), 1, values, values, values
            ),
            -2,
        )
        self.assertEqual(
            native._CPP.gi_graph_metrics_calculate(
                GRAPH_MAX_NODES + 1, None, None, 0, ctypes.byref(native._GraphMetrics())
            ),
            -2,
        )
        self.assertEqual(
            native._CPP.gi_graph_metrics_calculate(
                1, (u32 * 1)(0), (u32 * 1)(0), GRAPH_MAX_EDGES + 1,
                ctypes.byref(native._GraphMetrics()),
            ),
            -2,
        )


class AnalyticsGraphScopeTests(unittest.TestCase):
    """The dashboard's graph facts come from the same scope as its totals."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.database = str(Path(self.directory.name) / "analytics-graph.sqlite3")
        initialize(self.database)

    def tearDown(self):
        self.directory.cleanup()

    def test_graph_summary_is_scoped_and_finite(self):
        case = create_investigation(self.database, "Caso A")["id"]
        other = create_investigation(self.database, "Caso B")["id"]
        left = create_entity(self.database, entity_type="domain", identifier="a.example")
        right = create_entity(self.database, entity_type="ipv4", identifier="192.0.2.1")
        for entity in (left, right):
            link_entity_to_investigation(self.database, case, entity["id"])
        create_relationship(
            self.database,
            source_entity_id=left["id"],
            target_entity_id=right["id"],
            relationship_type="hosted-on",
            investigation_id=case,
        )

        summary = graph_summary(self.database, investigation_id=case)
        self.assertEqual((summary["nodes"], summary["edges"], summary["components"]), (2, 1, 1))
        self.assertEqual((summary["degree_sum"], summary["density"]), (2, 0.5))
        self.assertIsNone(summary["truncated"])
        empty = graph_summary(self.database, investigation_id=other)
        for key in ("nodes", "edges", "components", "isolates", "degree_sum", "density"):
            self.assertEqual(empty[key], 0, key)

    def test_workspace_analytics_reports_the_rendered_graph(self):
        case = create_investigation(self.database, "Caso A")["id"]
        entities = [create_entity(self.database, entity_type="domain", identifier=f"n{index}.example")
                    for index in range(3)]
        for entity in entities:
            link_entity_to_investigation(self.database, case, entity["id"])
        create_relationship(
            self.database,
            source_entity_id=entities[0]["id"],
            target_entity_id=entities[1]["id"],
            relationship_type="related-to",
            investigation_id=case,
        )

        analytics = workspace_analytics(self.database, investigation_id=case, days=7)
        self.assertEqual(analytics["totals"]["entities"], 3)
        self.assertEqual(analytics["totals"]["relationships"], 1)
        graph = analytics["graph"]
        self.assertEqual((graph["nodes"], graph["edges"], graph["components"]), (3, 1, 2))
        self.assertEqual(graph["isolates"], 1)
        self.assertEqual(graph["degree_sum"], 2)
        metrics = graph_payload(self.database, investigation_id=case, compute_analytics=False)
        self.assertIsNone(metrics["analytics"])
        self.assertEqual(metrics["metrics"]["nodes"], graph["nodes"])
        self.assertEqual(metrics["metrics"]["edges"], graph["edges"])


if __name__ == "__main__":
    unittest.main()
