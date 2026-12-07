"""Testes do lote C07 (grupo C): grafo de investigação — candidatas.

Fixtures sintéticas em memória; nenhuma requisição sai para a rede: o
módulo é 100% offline e opera sobre grafos, entidades e achados
fornecidos pelo teste.
"""

import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_graph_cand_c1 as g


def line_graph():
    """Linha a-b-c-d."""
    return ["a", "b", "c", "d"], [("a", "b"), ("b", "c"), ("c", "d")]


def star_graph():
    """Estrela com centro 'h' e 4 folhas."""
    return ["h", "l1", "l2", "l3", "l4"], [
        ("h", "l1"), ("h", "l2"), ("h", "l3"), ("h", "l4"),
    ]


def triangle_graph():
    """Triângulo a-b-c-a."""
    return ["a", "b", "c"], [("a", "b"), ("b", "c"), ("c", "a")]


class EntityResolveTest(unittest.TestCase):
    def test_shared_email_scores_high(self):
        entities = [
            {"id": "e1", "name": "Ana Silva", "email": "ana@exemplo.com"},
            {"id": "e2", "name": "Ana S.", "email": "ana@exemplo.com"},
        ]
        result = g.graph_entity_resolve_candidates(entities)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["a"], "e1")
        self.assertEqual(result[0]["b"], "e2")
        self.assertIn("email=ana@exemplo.com", result[0]["shared"])
        self.assertGreater(result[0]["score"], 0.5)

    def test_min_score_filters(self):
        entities = [
            {"id": "e1", "name": "Ana Silva"},
            {"id": "e2", "name": "Bruno Costa"},
        ]
        self.assertEqual(g.graph_entity_resolve_candidates(entities, min_score=0.9), [])
        self.assertEqual(g.graph_entity_resolve_candidates([]), [])

    def test_invalid_min_score(self):
        with self.assertRaises(ValidationError):
            g.graph_entity_resolve_candidates([{"id": "e1"}], min_score=1.5)
        with self.assertRaises(ValidationError):
            g.graph_entity_resolve_candidates([{"id": "e1"}, {"id": "e1"}])

    def test_alias_match(self):
        entities = [
            {"id": "e1", "name": "Carlos", "aliases": ["Carlinhos"]},
            {"id": "e2", "name": "Carlinhos", "aliases": ["Carlos"]},
        ]
        result = g.graph_entity_resolve_candidates(entities)
        self.assertEqual(len(result), 1)
        self.assertAlmostEqual(result[0]["score"], 1.0)


class EntityMergeSplitTest(unittest.TestCase):
    def test_merge_identical_names(self):
        entities = [
            {"id": "e1", "name": "Ana Silva", "email": "ana@exemplo.com"},
            {"id": "e2", "name": "Ana Silva", "email": "ana@exemplo.com"},
        ]
        result = g.graph_entity_merge_suggest(entities)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["suggestion"], "merge")
        self.assertAlmostEqual(result[0]["score"], 1.0)
        self.assertTrue(result[0]["reasons"])

    def test_merge_threshold_and_invalid(self):
        entities = [
            {"id": "e1", "name": "Ana Silva"},
            {"id": "e2", "name": "Bruno Costa"},
        ]
        self.assertEqual(g.graph_entity_merge_suggest(entities), [])
        with self.assertRaises(ValidationError):
            g.graph_entity_merge_suggest(entities, threshold=-0.1)

    def test_split_conflicting_values(self):
        entity = {"id": "e1", "name": "Ana Silva"}
        findings = [
            {"attribute": "nascimento", "value": "1990-01-01", "source": "fonte A"},
            {"attribute": "nascimento", "value": "1985-06-15", "source": "fonte B"},
            {"attribute": "cidade", "value": "Niterói", "source": "fonte A"},
        ]
        result = g.graph_entity_split_suggest(entity, findings)
        self.assertTrue(result["split_suggested"])
        self.assertEqual(len(result["conflicts"]), 1)
        self.assertEqual(result["conflicts"][0]["attribute"], "nascimento")
        self.assertEqual(result["conflicts"][0]["values"], ["1985-06-15", "1990-01-01"])

    def test_split_no_conflict_and_invalid(self):
        entity = {"id": "e1"}
        findings = [{"attribute": "cidade", "value": "Niterói", "source": "A"}]
        result = g.graph_entity_split_suggest(entity, findings)
        self.assertFalse(result["split_suggested"])
        self.assertEqual(result["conflicts"], [])
        with self.assertRaises(ValidationError):
            g.graph_entity_split_suggest(entity, [{"attribute": "cidade"}])
        with self.assertRaises(ValidationError):
            g.graph_entity_split_suggest({"name": "sem id"}, findings)


class RelationshipTest(unittest.TestCase):
    def test_classify_by_type(self):
        self.assertEqual(
            g.graph_relationship_type_classify({"type": "shared_ip"})["type"], "infraestrutura"
        )
        self.assertEqual(
            g.graph_relationship_type_classify({"type": "follows"})["type"], "social"
        )
        self.assertEqual(
            g.graph_relationship_type_classify({"type": "works_at"})["type"], "organizacional"
        )
        self.assertEqual(
            g.graph_relationship_type_classify({"type": "payment"})["type"], "financeira"
        )
        self.assertEqual(
            g.graph_relationship_type_classify({"type": "co_occurs"})["type"], "temporal"
        )
        self.assertEqual(
            g.graph_relationship_type_classify({"type": "xyz"})["type"], "desconhecida"
        )

    def test_classify_by_attribute_and_invalid(self):
        result = g.graph_relationship_type_classify({"registrant": "Exemplo Ltda."})
        self.assertEqual(result["type"], "infraestrutura")
        self.assertEqual(result["confidence"], 0.6)
        with self.assertRaises(ValidationError):
            g.graph_relationship_type_classify("não é dict")

    def test_strength_full_and_empty(self):
        strong = g.graph_relationship_strength_score(
            {
                "evidence": ["e1", "e2", "e3", "e4", "e5"],
                "sources": ["s1", "s2", "s3"],
                "weight": 1.0,
                "reliability": 1.0,
            }
        )
        self.assertAlmostEqual(strong["score"], 1.0)
        weak = g.graph_relationship_strength_score({})
        self.assertAlmostEqual(weak["score"], 0.25)
        self.assertEqual(weak["components"]["evidence"], 0.0)

    def test_strength_invalid_weight(self):
        with self.assertRaises(ValidationError):
            g.graph_relationship_strength_score({"weight": 2.0})
        with self.assertRaises(ValidationError):
            g.graph_relationship_strength_score({"evidence": "não é lista"})


class TemporalAndPathTest(unittest.TestCase):
    def test_temporal_profile(self):
        edges = [
            {"from": "a", "to": "b", "timestamp": "2024-01-01T00:00:00Z"},
            {"from": "a", "to": "c", "timestamp": "2024-01-11T00:00:00Z"},
            {"from": "b", "to": "c"},
        ]
        result = g.graph_temporal_edge_profile("a", edges)
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["edges_without_timestamp"], 0)
        self.assertEqual(result["first_seen"], "2024-01-01T00:00:00Z")
        self.assertEqual(result["last_seen"], "2024-01-11T00:00:00Z")
        self.assertAlmostEqual(result["span_days"], 10.0)
        self.assertAlmostEqual(result["max_gap_days"], 10.0)

    def test_temporal_profile_empty_and_invalid(self):
        result = g.graph_temporal_edge_profile("z", [("a", "b")])
        self.assertEqual(result["count"], 0)
        self.assertIsNone(result["first_seen"])
        with self.assertRaises(ValidationError):
            g.graph_temporal_edge_profile(
                "a", [{"from": "a", "to": "b", "timestamp": "não é data"}]
            )

    def test_path_risk(self):
        nodes = [
            {"id": "a", "risk": 0.2},
            {"id": "b", "risk": 0.8},
            {"id": "c", "risk": 0.4},
        ]
        edges = [("a", "b"), ("b", "c")]
        result = g.graph_path_risk_score(nodes, edges, ["a", "b", "c"])
        self.assertAlmostEqual(result["avg_risk"], (0.2 + 0.8 + 0.4) / 3, places=4)
        self.assertEqual(result["length"], 2)
        self.assertGreater(result["score"], result["avg_risk"] * 0.7)

    def test_path_risk_broken_and_unknown(self):
        nodes, edges = line_graph()
        with self.assertRaises(ValidationError):
            g.graph_path_risk_score(nodes, edges, ["a", "c"])
        with self.assertRaises(ValidationError):
            g.graph_path_risk_score(nodes, edges, ["a", "zz"])
        with self.assertRaises(ValidationError):
            g.graph_path_risk_score(nodes, edges, ["a"])


class CentralityTest(unittest.TestCase):
    def test_betweenness_line(self):
        nodes, edges = line_graph()
        result = g.graph_betweenness_centrality(nodes, edges)
        self.assertAlmostEqual(result["b"], 2 / 3, places=5)
        self.assertAlmostEqual(result["c"], 2 / 3, places=5)
        self.assertAlmostEqual(result["a"], 0.0)
        self.assertAlmostEqual(result["d"], 0.0)

    def test_betweenness_star_and_invalid(self):
        nodes, edges = star_graph()
        result = g.graph_betweenness_centrality(nodes, edges)
        self.assertAlmostEqual(result["h"], 1.0)
        self.assertAlmostEqual(result["l1"], 0.0)
        self.assertEqual(g.graph_betweenness_centrality(["só"], []), {"só": 0.0})
        with self.assertRaises(ValidationError):
            g.graph_betweenness_centrality(["a"], [("a", "b")])
        with self.assertRaises(ValidationError):
            g.graph_betweenness_centrality(["a", "a"], [])

    def test_closeness_star(self):
        nodes, edges = star_graph()
        result = g.graph_closeness_centrality(nodes, edges)
        self.assertAlmostEqual(result["h"], 1.0)
        self.assertLess(result["l1"], result["h"])
        self.assertAlmostEqual(result["l1"], result["l2"])
        self.assertEqual(g.graph_closeness_centrality(["só"], [])["só"], 0.0)

    def test_eigenvector_star(self):
        nodes, edges = star_graph()
        result = g.graph_eigenvector_centrality_hint(nodes, edges)
        self.assertAlmostEqual(result["h"], 1.0)
        self.assertAlmostEqual(result["l1"], result["l2"])
        self.assertLess(result["l1"], 1.0)
        self.assertGreater(result["l1"], 0.0)
        with self.assertRaises(ValidationError):
            g.graph_eigenvector_centrality_hint(nodes, edges, iterations=0)

    def test_pagerank_star(self):
        nodes, edges = star_graph()
        result = g.graph_pagerank_hint(nodes, edges)
        self.assertAlmostEqual(sum(result.values()), 1.0, places=4)
        self.assertGreater(result["h"], result["l1"])
        self.assertAlmostEqual(result["l1"], result["l2"], places=5)
        with self.assertRaises(ValidationError):
            g.graph_pagerank_hint(nodes, edges, damping=1.5)
        with self.assertRaises(ValidationError):
            g.graph_pagerank_hint(nodes, edges, iterations=-1)

    def test_clustering(self):
        nodes, edges = triangle_graph()
        result = g.graph_clustering_coefficient(nodes, edges)
        self.assertEqual(result, {"a": 1.0, "b": 1.0, "c": 1.0})
        nodes, edges = line_graph()
        result = g.graph_clustering_coefficient(nodes, edges)
        self.assertEqual(result, {"a": 0.0, "b": 0.0, "c": 0.0, "d": 0.0})


class StructureTest(unittest.TestCase):
    def test_bridges_line_and_triangle(self):
        nodes, edges = line_graph()
        bridges = g.graph_bridge_edge_detect(nodes, edges)
        self.assertEqual(bridges, [{"a": "a", "b": "b"}, {"a": "b", "b": "c"}, {"a": "c", "b": "d"}])
        nodes, edges = triangle_graph()
        self.assertEqual(g.graph_bridge_edge_detect(nodes, edges), [])

    def test_articulation_line_star_triangle(self):
        nodes, edges = line_graph()
        self.assertEqual(g.graph_articulation_point_detect(nodes, edges), ["b", "c"])
        nodes, edges = star_graph()
        self.assertEqual(g.graph_articulation_point_detect(nodes, edges), ["h"])
        nodes, edges = triangle_graph()
        self.assertEqual(g.graph_articulation_point_detect(nodes, edges), [])

    def test_connected_components(self):
        result = g.graph_connected_components(
            ["a", "b", "c", "d"], [("a", "b"), ("c", "d")]
        )
        self.assertEqual(result, [["a", "b"], ["c", "d"]])
        result = g.graph_connected_components(["a", "b", "c"], [("a", "b")])
        self.assertEqual(result, [["a", "b"], ["c"]])
        self.assertEqual(g.graph_connected_components([], []), [])

    def test_cycle_detect(self):
        nodes, edges = triangle_graph()
        result = g.graph_cycle_detect(nodes, edges)
        self.assertTrue(result["has_cycle"])
        self.assertEqual(len(result["cycles"]), 1)
        self.assertEqual(result["cycles"][0][0], result["cycles"][0][-1])
        nodes, edges = line_graph()
        result = g.graph_cycle_detect(nodes, edges)
        self.assertFalse(result["has_cycle"])
        self.assertEqual(result["cycles"], [])

    def test_bipartite_by_type(self):
        nodes = [
            {"id": "p1", "type": "pessoa"},
            {"id": "p2", "type": "pessoa"},
            {"id": "o1", "type": "org"},
        ]
        edges = [("p1", "o1"), ("p2", "o1")]
        result = g.graph_bipartite_check(nodes, edges)
        self.assertTrue(result["bipartite"])
        self.assertEqual(result["violations"], [])
        result = g.graph_bipartite_check(nodes, [("p1", "p2")])
        self.assertFalse(result["bipartite"])
        self.assertEqual(len(result["violations"]), 1)
        self.assertEqual(result["violations"][0]["type"], "pessoa")

    def test_bipartite_by_colouring(self):
        nodes = ["a", "b", "c", "d"]
        edges = [("a", "b"), ("b", "c"), ("c", "d"), ("d", "a")]
        result = g.graph_bipartite_check(nodes, edges)
        self.assertTrue(result["bipartite"])
        self.assertEqual(
            sorted(result["partition"]["part_a"] + result["partition"]["part_b"]), nodes
        )
        nodes, edges = triangle_graph()
        result = g.graph_bipartite_check(nodes, edges)
        self.assertFalse(result["bipartite"])
        self.assertTrue(result["violations"])

    def test_neighborhood(self):
        nodes, edges = line_graph()
        result = g.graph_node_neighborhood_extract(nodes, edges, "b", hops=1)
        self.assertEqual(result["nodes"], ["a", "b", "c"])
        self.assertEqual(result["edges"], [["a", "b"], ["b", "c"]])
        result = g.graph_node_neighborhood_extract(nodes, edges, "b", hops=0)
        self.assertEqual(result["nodes"], ["b"])
        self.assertEqual(result["edges"], [])
        with self.assertRaises(ValidationError):
            g.graph_node_neighborhood_extract(nodes, edges, "zz")
        with self.assertRaises(ValidationError):
            g.graph_node_neighborhood_extract(nodes, edges, "b", hops=-1)

    def test_subgraph_seed(self):
        nodes, edges = line_graph()
        result = g.graph_subgraph_extract_seed(nodes, edges, "a", max_nodes=2)
        self.assertEqual(result["nodes"], ["a", "b"])
        self.assertTrue(result["truncated"])
        result = g.graph_subgraph_extract_seed(nodes, edges, "a", max_nodes=50)
        self.assertEqual(result["nodes"], ["a", "b", "c", "d"])
        self.assertFalse(result["truncated"])
        with self.assertRaises(ValidationError):
            g.graph_subgraph_extract_seed(nodes, edges, "a", max_nodes=0)

    def test_evidence_chain(self):
        nodes = ["a", "b", "c"]
        edges = [
            {"from": "a", "to": "b", "type": "shared_ip", "evidence": ["ip 1.2.3.4"], "sources": ["s1"]},
            {"from": "b", "to": "c", "type": "follows", "evidence": [], "sources": ["s2"]},
        ]
        result = g.graph_evidence_chain_build(nodes, edges, "a", "c")
        self.assertEqual(result["path"], ["a", "b", "c"])
        self.assertEqual(result["hops"], 2)
        self.assertEqual(result["total_evidence"], 1)
        self.assertEqual(result["chain"][0]["evidence"], ["ip 1.2.3.4"])
        self.assertEqual(result["chain"][0]["sources"], ["s1"])
        self.assertEqual(result["chain"][1]["type"], "follows")

    def test_evidence_chain_no_path(self):
        nodes, edges = line_graph()
        result = g.graph_evidence_chain_build(["a", "b", "c"], [("a", "b")], "a", "c")
        self.assertIsNone(result["path"])
        self.assertEqual(result["chain"], [])
        with self.assertRaises(ValidationError):
            g.graph_evidence_chain_build(nodes, edges, "a", "zz")

    def test_confidence_propagate(self):
        nodes, edges = line_graph()
        result = g.graph_confidence_propagate(nodes, edges, {"a": 1.0, "d": 0.0}, iterations=1, alpha=0.5)
        # b: 0.5*0.5 + 0.5*média(1.0, 0.5) = 0.625; c: 0.25 + 0.5*média(0.5, 0.0) = 0.375
        self.assertAlmostEqual(result["a"], 0.75)
        self.assertAlmostEqual(result["b"], 0.625)
        self.assertAlmostEqual(result["c"], 0.375)
        self.assertAlmostEqual(result["d"], 0.25)
        same = g.graph_confidence_propagate(nodes, edges, {"a": 0.9}, iterations=0)
        self.assertAlmostEqual(same["a"], 0.9)
        self.assertAlmostEqual(same["b"], 0.5)
        with self.assertRaises(ValidationError):
            g.graph_confidence_propagate(nodes, edges, {"a": 1.2})
        with self.assertRaises(ValidationError):
            g.graph_confidence_propagate(nodes, edges, {}, alpha=1.5)


class FindingsTimelineTest(unittest.TestCase):
    def test_contradiction(self):
        findings = [
            {"claim": "cidade de Ana", "value": "Niterói", "source": "fonte A"},
            {"claim": "cidade de Ana", "value": "São Gonçalo", "source": "fonte B"},
            {"claim": "idade de Ana", "value": "30", "source": "fonte A"},
        ]
        result = g.graph_contradiction_detect(findings)
        self.assertEqual(result["checked"], 3)
        self.assertEqual(len(result["contradictions"]), 1)
        contra = result["contradictions"][0]
        self.assertEqual(contra["claim"], "cidade de ana")
        self.assertEqual(contra["values"], ["niterói", "são gonçalo"])
        self.assertEqual(contra["sources"]["niterói"], ["fonte A"])

    def test_contradiction_none_and_invalid(self):
        findings = [
            {"claim": "cidade", "value": "Niterói", "source": "A"},
            {"claim": "cidade", "value": "Niterói", "source": "B"},
        ]
        self.assertEqual(g.graph_contradiction_detect(findings)["contradictions"], [])
        with self.assertRaises(ValidationError):
            g.graph_contradiction_detect([{"value": "x"}])

    def test_fact_check_verdicts(self):
        corroborated = [
            {"claim": "domínio ativo", "value": "sim", "source": "A"},
            {"claim": "domínio ativo", "value": "sim", "source": "B"},
        ]
        result = g.graph_fact_check_cross_source(corroborated)
        self.assertEqual(result["facts"][0]["verdict"], "corroborado")
        self.assertAlmostEqual(result["facts"][0]["agreement"], 1.0)
        single = [{"claim": "domínio ativo", "value": "sim", "source": "A"}]
        self.assertEqual(
            g.graph_fact_check_cross_source(single)["facts"][0]["verdict"], "fonte única"
        )
        contested = [
            {"claim": "x", "value": "sim", "source": "A"},
            {"claim": "x", "value": "não", "source": "B"},
            {"claim": "x", "value": "talvez", "source": "C"},
        ]
        fact = g.graph_fact_check_cross_source(contested)["facts"][0]
        self.assertEqual(fact["verdict"], "contestado")
        self.assertAlmostEqual(fact["agreement"], 1 / 3, places=4)

    def test_timeline_gap(self):
        events = [
            {"id": "e1", "timestamp": "2024-01-01T00:00:00Z", "label": "início"},
            {"id": "e2", "timestamp": "2024-01-05T00:00:00Z", "label": "meio"},
            {"id": "e3", "timestamp": "2024-03-15T00:00:00Z", "label": "fim"},
        ]
        result = g.graph_timeline_gap_detect(events, min_gap_days=30)
        self.assertEqual(len(result["gaps"]), 1)
        self.assertEqual(result["gaps"][0]["after"], "meio")
        self.assertEqual(result["gaps"][0]["before"], "fim")
        self.assertAlmostEqual(result["gaps"][0]["gap_days"], 70.0)
        self.assertEqual(g.graph_timeline_gap_detect(events, min_gap_days=90)["gaps"], [])

    def test_timeline_gap_invalid(self):
        with self.assertRaises(ValidationError):
            g.graph_timeline_gap_detect([{"timestamp": "ontem"}], min_gap_days=30)
        with self.assertRaises(ValidationError):
            g.graph_timeline_gap_detect([{"label": "sem data"}])
        with self.assertRaises(ValidationError):
            g.graph_timeline_gap_detect([], min_gap_days=-1)

    def test_timeline_cluster(self):
        events = [
            {"id": "e1", "timestamp": "2024-01-01T00:00:00Z"},
            {"id": "e2", "timestamp": "2024-01-03T00:00:00Z"},
            {"id": "e3", "timestamp": "2024-02-01T00:00:00Z"},
            {"id": "e4", "timestamp": "2024-02-02T00:00:00Z"},
        ]
        result = g.graph_timeline_event_cluster(events, window_days=7)
        self.assertEqual(len(result["clusters"]), 2)
        self.assertEqual(result["clusters"][0]["count"], 2)
        self.assertEqual(result["clusters"][1]["count"], 2)
        self.assertEqual(result["events"], 4)
        single = g.graph_timeline_event_cluster(events, window_days=0)
        self.assertEqual(len(single["clusters"]), 4)


class ClusterInfraAttributionTest(unittest.TestCase):
    def test_alias_cluster(self):
        entities = [
            {"id": "e1", "name": "Ana Silva", "aliases": ["Aninha"]},
            {"id": "e2", "name": "Aninha", "email": "ana@exemplo.com"},
            {"id": "e3", "name": "Bruno Costa"},
        ]
        result = g.graph_alias_cluster_build(entities)
        self.assertEqual(len(result["clusters"]), 2)
        merged = next(c for c in result["clusters"] if "e1" in c["members"])
        self.assertEqual(merged["members"], ["e1", "e2"])
        self.assertIn("aninha", merged["names"])
        self.assertEqual(result["singletons"], 1)

    def test_alias_cluster_shared_attribute(self):
        entities = [
            {"id": "e1", "name": "Ana", "email": "ana@exemplo.com"},
            {"id": "e2", "name": "A. S.", "email": "ana@exemplo.com"},
        ]
        result = g.graph_alias_cluster_build(entities)
        self.assertEqual(result["clusters"][0]["members"], ["e1", "e2"])
        with self.assertRaises(ValidationError):
            g.graph_alias_cluster_build([{"id": "e1"}, {"id": "e1"}])

    def test_infrastructure_overlap(self):
        targets = [
            {"id": "t1", "ips": ["1.2.3.4", "5.6.7.8"], "asns": ["AS100"], "domains": ["a.com"]},
            {"id": "t2", "ips": ["1.2.3.4"], "asns": ["AS200"], "registrants": ["Exemplo Ltda."]},
            {"id": "t3", "ips": ["9.9.9.9"], "asns": ["AS100"], "domains": ["b.com"]},
        ]
        result = g.graph_infrastructure_overlap(targets)
        self.assertEqual(len(result), 2)
        first = result[0]
        self.assertEqual((first["a"], first["b"]), ("t1", "t2"))
        self.assertEqual(first["shared"]["ips"], ["1.2.3.4"])
        self.assertEqual(first["score"], 3)
        second = result[1]
        self.assertEqual(second["score"], 2)
        self.assertEqual(g.graph_infrastructure_overlap(targets[:1]), [])

    def test_infrastructure_overlap_invalid(self):
        with self.assertRaises(ValidationError):
            g.graph_infrastructure_overlap([{"id": "t1", "ips": "não é lista"}])
        with self.assertRaises(ValidationError):
            g.graph_infrastructure_overlap([{"id": "t1"}, {"id": "t1"}])

    def test_campaign_cluster(self):
        indicators = [
            {"id": "i1", "hash": "abc", "ttp": "T1059"},
            {"id": "i2", "hash": "abc", "domain": "mal.com"},
            {"id": "i3", "hash": "zzz", "ttp": "T1059"},
            {"id": "i4", "hash": "qqq", "domain": "bom.com"},
        ]
        result = g.graph_campaign_cluster_hint(indicators)
        self.assertEqual(len(result["clusters"]), 2)
        merged = next(c for c in result["clusters"] if "i1" in c["members"])
        self.assertEqual(merged["members"], ["i1", "i2", "i3"])
        self.assertIn("hash=abc", merged["shared"])
        self.assertEqual(result["singletons"], 1)

    def test_attribution_scores(self):
        signals = [
            {"target": "grupo A", "signal": "ttp", "weight": 0.8, "confidence": 1.0},
            {"target": "grupo A", "signal": "infra", "weight": 0.4, "confidence": 0.5},
            {"target": "grupo B", "signal": "ttp", "weight": 0.5},
        ]
        result = g.graph_attribution_signal_score(signals)
        self.assertEqual(result["top"], "grupo A")
        self.assertAlmostEqual(result["scores"]["grupo A"], 1.0)
        self.assertAlmostEqual(result["scores"]["grupo B"], 0.5)
        self.assertEqual(result["ranking"][0]["signals"], 2)
        empty = g.graph_attribution_signal_score([])
        self.assertEqual(empty, {"scores": {}, "ranking": [], "top": None})

    def test_attribution_invalid_weight(self):
        with self.assertRaises(ValidationError):
            g.graph_attribution_signal_score([{"target": "A", "weight": 2.0}])
        with self.assertRaises(ValidationError):
            g.graph_attribution_signal_score([{"target": "A"}])


class DotExportTest(unittest.TestCase):
    def test_dot_basic(self):
        nodes = ["a", "b", "c"]
        edges = [
            {"from": "a", "to": "b", "type": "shared_ip"},
            ("b", "c"),
        ]
        dot = g.graph_export_dot_build(nodes, edges)
        self.assertTrue(dot.startswith("graph G {"))
        self.assertTrue(dot.rstrip().endswith("}"))
        self.assertIn('"a" [label="a"];', dot)
        self.assertIn('"a" -- "b" [label="shared_ip"];', dot)
        self.assertIn('"b" -- "c";', dot)

    def test_dot_escaping_and_self_loop(self):
        nodes = ['a"b', "c"]
        edges = [("a\"b", "a\"b"), ('a"b', "c")]
        dot = g.graph_export_dot_build(nodes, edges)
        self.assertIn(r'"a\"b"', dot)
        self.assertEqual(dot.count("--"), 1)  # auto-laço não é exportado
        self.assertEqual(g.graph_export_dot_build([], []), "graph G {\n}\n")

    def test_dot_invalid(self):
        with self.assertRaises(ValidationError):
            g.graph_export_dot_build(["a"], [("a", "b")])


if __name__ == "__main__":
    unittest.main()
