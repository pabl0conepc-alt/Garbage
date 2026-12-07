"""Testes do grupo G15 (grafos e correlação): osint_graph.

Fixtures sintéticas em memória, sem rede ao vivo.
"""

import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_graph as graph


class EntityLinkCandidatesTests(unittest.TestCase):
    def test_shared_attribute_links_pair(self):
        entities = [
            {"id": "e1", "email": "ana@exemplo.com", "nome": "Ana"},
            {"id": "e2", "email": "ANA@exemplo.com", "nome": "Beatriz"},
            {"id": "e3", "email": "outro@exemplo.com", "nome": "Carlos"},
        ]
        result = graph.entity_link_candidates(entities)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["a"], "e1")
        self.assertEqual(result[0]["b"], "e2")
        self.assertEqual(result[0]["shared"], ["email=ana@exemplo.com"])
        self.assertAlmostEqual(result[0]["score"], 1 / 3, places=4)

    def test_type_does_not_count_as_shared_attribute(self):
        entities = [
            {"id": "e1", "type": "pessoa"},
            {"id": "e2", "type": "pessoa"},
        ]
        self.assertEqual(graph.entity_link_candidates(entities), [])

    def test_list_attributes_are_compared_item_by_item(self):
        entities = [
            {"id": "e1", "dominios": ["a.com", "b.com"]},
            {"id": "e2", "dominios": ["b.com", "c.com"]},
        ]
        result = graph.entity_link_candidates(entities)
        self.assertEqual(result[0]["shared"], ["dominios=b.com"])

    def test_min_score_filters_weak_candidates(self):
        entities = [
            {"id": "e1", "email": "a@x.com", "nome": "Ana", "cidade": "Niterói"},
            {"id": "e2", "email": "a@x.com", "nome": "Beatriz", "cidade": "Rio"},
        ]
        self.assertEqual(len(graph.entity_link_candidates(entities, min_score=0.5)), 0)
        self.assertEqual(len(graph.entity_link_candidates(entities, min_score=0.1)), 1)

    def test_invalid_entities_raise(self):
        with self.assertRaises(ValidationError):
            graph.entity_link_candidates("não é lista")
        with self.assertRaises(ValidationError):
            graph.entity_link_candidates([{"nome": "sem id"}])
        with self.assertRaises(ValidationError):
            graph.entity_link_candidates([{"id": "e1"}, {"id": "e1"}])
        with self.assertRaises(ValidationError):
            graph.entity_link_candidates([{"id": "e1"}], min_score=2.0)


class CorroborationScoreTests(unittest.TestCase):
    FINDINGS = [
        {"source": "fonte-a", "value": "93.184.216.34"},
        {"source": "fonte-b", "value": "93.184.216.34"},
        {"source": "fonte-c", "value": "1.2.3.4"},
    ]

    def test_majority_agreement(self):
        result = graph.corroboration_score(self.FINDINGS)
        self.assertAlmostEqual(result["score"], 2 / 3, places=4)
        self.assertEqual(result["sources"], ["fonte-a", "fonte-b", "fonte-c"])
        self.assertEqual(result["agreeing"], 2)
        self.assertEqual(result["consensus"], "93.184.216.34")
        self.assertEqual(result["total_findings"], 3)

    def test_full_agreement_scores_one(self):
        findings = [
            {"source": "a", "claim": "mesmo valor"},
            {"source": "b", "claim": "MESMO VALOR"},
        ]
        self.assertEqual(graph.corroboration_score(findings)["score"], 1.0)

    def test_empty_findings_score_zero(self):
        result = graph.corroboration_score([])
        self.assertEqual(result, {"score": 0.0, "sources": [], "agreeing": 0, "total_findings": 0, "consensus": None})

    def test_invalid_finding_raises(self):
        with self.assertRaises(ValidationError):
            graph.corroboration_score([{"source": "a"}])
        with self.assertRaises(ValidationError):
            graph.corroboration_score([{"value": "x"}])


class AgreementMatrixTests(unittest.TestCase):
    def test_matrix_values(self):
        findings = [
            {"source": "a", "value": "x"},
            {"source": "a", "value": "y"},
            {"source": "b", "value": "x"},
            {"source": "c", "value": "z"},
        ]
        result = graph.agreement_matrix(findings)
        self.assertEqual(result["sources"], ["a", "b", "c"])
        self.assertEqual(result["matrix"]["a"]["a"], 1.0)
        self.assertEqual(result["matrix"]["a"]["b"], 0.5)
        self.assertEqual(result["matrix"]["a"]["c"], 0.0)
        self.assertEqual(result["matrix"]["b"]["a"], 0.5)

    def test_empty_findings(self):
        self.assertEqual(graph.agreement_matrix([]), {"sources": [], "matrix": {}})


class TimelineMergeTests(unittest.TestCase):
    def test_sorts_by_time_and_dedupes(self):
        events = [
            {"timestamp": "2026-12-06T10:00:00Z", "source": "b", "description": "segundo"},
            {"timestamp": "2026-12-06T09:00:00Z", "source": "a", "description": "primeiro"},
            {"timestamp": "2026-12-06T09:00:00Z", "source": "a", "description": "primeiro"},
            {"timestamp": "2026-12-05", "source": "c", "description": "anterior"},
        ]
        result = graph.timeline_merge(events)
        self.assertEqual([event["description"] for event in result], ["anterior", "primeiro", "segundo"])
        self.assertTrue(all(event["timestamp"].endswith("Z") for event in result))

    def test_accepts_epoch_and_datetime(self):
        events = [
            {"timestamp": 1796558400, "source": "a", "description": "época"},  # 2026-12-06T12:00:00Z
            {"timestamp": "2026-12-06T00:00:00Z", "source": "b", "description": "iso"},
        ]
        result = graph.timeline_merge(events)
        self.assertEqual(len(result), 2)
        self.assertEqual(result[0]["description"], "iso")

    def test_input_not_mutated_and_invalid_raises(self):
        events = [{"timestamp": "2026-12-06T09:00:00Z", "source": "a"}]
        graph.timeline_merge(events)
        self.assertEqual(events[0]["timestamp"], "2026-12-06T09:00:00Z")
        with self.assertRaises(ValidationError):
            graph.timeline_merge([{"timestamp": "não é data"}])
        with self.assertRaises(ValidationError):
            graph.timeline_merge([{"source": "a"}])


class PivotChainTests(unittest.TestCase):
    def test_domain_ip_cert_email_chain(self):
        seed = {"type": "domain", "value": "exemplo.com"}
        findings = [
            {"type": "ipv4", "value": "exemplo.com", "related": ["93.184.216.34"], "relation": "resolve"},
            {"type": "certificate", "value": "93.184.216.34", "related": ["cert-123"], "relation": "apresenta"},
            {"type": "email", "value": "cert-123", "related": ["admin@exemplo.com"], "relation": "registrado por"},
        ]
        result = graph.pivot_chain(seed, findings)
        self.assertEqual([step["value"] for step in result], ["exemplo.com", "93.184.216.34", "cert-123", "admin@exemplo.com"])
        self.assertEqual([step["step"] for step in result], [0, 1, 2, 3])
        self.assertEqual(result[1]["via"], "exemplo.com")
        self.assertEqual(result[1]["relation"], "resolve")

    def test_from_to_edges_and_no_cycle(self):
        seed = {"type": "domain", "value": "a.com"}
        findings = [
            {"from": "a.com", "to": "b.com", "to_type": "domain"},
            {"from": "b.com", "to": "a.com", "to_type": "domain"},
        ]
        result = graph.pivot_chain(seed, findings)
        self.assertEqual([step["value"] for step in result], ["a.com", "b.com"])

    def test_unreachable_seed_returns_only_seed(self):
        result = graph.pivot_chain({"type": "domain", "value": "sozinho.com"}, [])
        self.assertEqual(result, [{"step": 0, "type": "domain", "value": "sozinho.com", "via": None, "relation": None}])

    def test_invalid_seed_and_max_steps(self):
        with self.assertRaises(ValidationError):
            graph.pivot_chain({"type": "domain"}, [])
        with self.assertRaises(ValidationError):
            graph.pivot_chain({"type": "domain", "value": "a.com"}, [], max_steps=0)


class FuzzyDuplicateDetectTests(unittest.TestCase):
    def test_near_duplicates_found(self):
        values = ["exemplo.com", "exempl0.com", "exemplo.com.br", "outro.com"]
        result = graph.fuzzy_duplicate_detect(values)
        pairs = {(item["a"], item["b"]) for item in result}
        self.assertIn(("exemplo.com", "exempl0.com"), pairs)
        self.assertNotIn(("exemplo.com", "outro.com"), pairs)
        self.assertTrue(all(item["ratio"] >= 0.85 for item in result))

    def test_identical_values_are_duplicates(self):
        result = graph.fuzzy_duplicate_detect(["abc", "abc"])
        self.assertEqual(result, [{"a": "abc", "b": "abc", "ratio": 1.0}])

    def test_threshold_and_invalid_values(self):
        values = ["gato", "gata"]
        self.assertEqual(graph.fuzzy_duplicate_detect(values, threshold=0.99), [])
        self.assertEqual(len(graph.fuzzy_duplicate_detect(values, threshold=0.5)), 1)
        with self.assertRaises(ValidationError):
            graph.fuzzy_duplicate_detect(["ok", 123])
        with self.assertRaises(ValidationError):
            graph.fuzzy_duplicate_detect(["ok"], threshold=0)


class IndicatorConfidenceTests(unittest.TestCase):
    def test_more_reliable_sources_raise_score(self):
        one = graph.indicator_confidence("93.184.216.34", [{"name": "a", "reliability": 0.9}])
        three = graph.indicator_confidence(
            "93.184.216.34",
            [{"name": "a", "reliability": 0.9}, {"name": "b", "reliability": 0.9}, {"name": "c", "reliability": 0.9}],
        )
        self.assertLess(one["score"], three["score"])
        self.assertEqual(three["score"], 0.9)
        self.assertEqual(three["level"], "alta")
        self.assertEqual(three["sources"], 3)

    def test_quality_mapping_and_levels(self):
        result = graph.indicator_confidence("x", [{"name": "a", "quality": "baixa"}])
        self.assertAlmostEqual(result["score"], 0.3 * 0.6)
        self.assertEqual(result["level"], "muito baixa")
        medium = graph.indicator_confidence("x", [{"name": "a", "quality": "media"}])
        self.assertEqual(medium["level"], "baixa")

    def test_no_sources_and_invalid(self):
        result = graph.indicator_confidence("x", [])
        self.assertEqual(result["score"], 0.0)
        self.assertEqual(result["level"], "muito baixa")
        with self.assertRaises(ValidationError):
            graph.indicator_confidence("", [{"reliability": 0.5}])
        with self.assertRaises(ValidationError):
            graph.indicator_confidence("x", [{"reliability": 1.5}])
        with self.assertRaises(ValidationError):
            graph.indicator_confidence("x", [{"quality": "desconhecida"}])


class GraphDegreeCentralityTests(unittest.TestCase):
    NODES = ["a", "b", "c", "d"]
    EDGES = [("a", "b"), ("a", "c"), ("b", "c")]

    def test_centrality_values(self):
        result = graph.graph_degree_centrality(self.NODES, self.EDGES)
        self.assertEqual(result, {"a": round(2 / 3, 4), "b": round(2 / 3, 4), "c": round(2 / 3, 4), "d": 0.0})

    def test_duplicate_edges_and_self_loops_ignored(self):
        result = graph.graph_degree_centrality(["a", "b"], [("a", "b"), ("a", "b"), ("a", "a")])
        self.assertEqual(result, {"a": 1.0, "b": 1.0})

    def test_dict_edges_and_single_node(self):
        result = graph.graph_degree_centrality(["a", "b"], [{"from": "a", "to": "b"}])
        self.assertEqual(result, {"a": 1.0, "b": 1.0})
        self.assertEqual(graph.graph_degree_centrality(["a"], []), {"a": 0.0})

    def test_unknown_node_raises(self):
        with self.assertRaises(ValidationError):
            graph.graph_degree_centrality(["a"], [("a", "z")])
        with self.assertRaises(ValidationError):
            graph.graph_degree_centrality(["a", "a"], [])


class GraphShortestPathTests(unittest.TestCase):
    NODES = ["a", "b", "c", "d", "e"]
    EDGES = [("a", "b"), ("b", "c"), ("a", "d"), ("d", "c")]

    def test_shortest_path(self):
        self.assertEqual(graph.graph_shortest_path(self.NODES, self.EDGES, "a", "c"), ["a", "b", "c"])

    def test_same_node_and_no_path(self):
        self.assertEqual(graph.graph_shortest_path(self.NODES, self.EDGES, "a", "a"), ["a"])
        self.assertIsNone(graph.graph_shortest_path(self.NODES, self.EDGES, "a", "e"))

    def test_unknown_endpoint_raises(self):
        with self.assertRaises(ValidationError):
            graph.graph_shortest_path(self.NODES, self.EDGES, "a", "z")


class GraphCommunitiesHintTests(unittest.TestCase):
    def test_two_clusters(self):
        nodes = ["a1", "a2", "a3", "b1", "b2", "b3"]
        edges = [("a1", "a2"), ("a2", "a3"), ("a1", "a3"), ("b1", "b2"), ("b2", "b3"), ("b1", "b3")]
        result = graph.graph_communities_hint(nodes, edges)
        self.assertEqual(len(set(result.values())), 2)
        self.assertEqual(result["a1"], result["a2"])
        self.assertEqual(result["b1"], result["b2"])
        self.assertNotEqual(result["a1"], result["b1"])

    def test_isolated_nodes_each_own_community(self):
        result = graph.graph_communities_hint(["a", "b"], [])
        self.assertNotEqual(result["a"], result["b"])

    def test_deterministic_and_connected_is_one(self):
        nodes = ["a", "b", "c"]
        edges = [("a", "b"), ("b", "c")]
        first = graph.graph_communities_hint(nodes, edges)
        second = graph.graph_communities_hint(nodes, edges)
        self.assertEqual(first, second)
        self.assertEqual(len(set(first.values())), 1)

    def test_invalid_edges_raise(self):
        with self.assertRaises(ValidationError):
            graph.graph_communities_hint(["a"], [("a", "z")])


if __name__ == "__main__":
    unittest.main()
