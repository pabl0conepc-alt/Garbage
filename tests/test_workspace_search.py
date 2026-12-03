"""Workspace search: safe FTS5 queries, ranking, highlighting and index sync.

Covers the public helpers in :mod:`garbage_intel.workspace` without adding any
person-level data or changing the database schema.
"""

from __future__ import annotations

import contextlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

from garbage_intel.db import initialize
from garbage_intel.entities import create_entity, delete_entity, update_entity
from garbage_intel.errors import ConflictError
from garbage_intel.sources import create_source
from garbage_intel.store import add_observation, create_investigation
from garbage_intel.workspace import (
    MAX_QUERY_TERMS,
    SEARCH_MARK_END,
    SEARCH_MARK_START,
    fts_query,
    global_search,
    search_index_status,
    set_module_state,
    sync_search_index,
)


class WorkspaceSearchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.database = str(Path(self.directory.name) / "workspace.sqlite3")
        initialize(self.database)
        self.case = create_investigation(
            self.database,
            "Operação Cobalto",
            "Campanha de phishing contra bancos",
            objective="Investigar o domínio login-secure.example",
        )["id"]
        self.domain = create_entity(
            self.database,
            entity_type="domain",
            identifier="login-secure.example",
            name="login-secure.example",
            description="Página de login falsa",
        )
        self.organisation = create_entity(
            self.database,
            entity_type="organization",
            name="Hosting Alpha",
            description="hospeda login-secure.example",
        )
        create_entity(
            self.database, entity_type="domain", name="100%_literal.example"
        )
        create_source(
            self.database,
            title="Relatório do kit",
            reference="note://relatorio",
            description="detalhes do kit de phishing",
        )
        add_observation(
            self.database,
            self.case,
            title="Nota",
            content="O kit de phishing usa login-secure.example e um formulário falso",
            source_reference="note::observed",
            collection_basis="user-provided",
        )
        with contextlib.closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute(
                """INSERT INTO file_analyses
                   (id, investigation_id, file_name, format, media_type,
                    size_bytes, sha256, analysis_json, created_at)
                   VALUES ('f1', ?, 'relatorio.pdf', 'pdf', 'application/pdf',
                           12, 'deadbeef', '{}', '2026-01-01T00:00:00Z')""",
                (self.case,),
            )

    def _tables(self) -> list[str]:
        with contextlib.closing(sqlite3.connect(self.database)) as connection, connection:
            return [
                row[0]
                for row in connection.execute(
                    """SELECT name FROM sqlite_master
                       WHERE type = 'table' AND name NOT LIKE 'search_index%'
                       ORDER BY name"""
                )
            ]

    def test_query_building_stays_literal_and_bounded(self) -> None:
        self.assertEqual(fts_query("login-secure.example"), '"login-secure.example"*')
        self.assertEqual(fts_query('a "OR" NEAR(b)'), '"a" "OR" "NEAR(b)"*')
        self.assertEqual(fts_query("   ...   "), "")
        self.assertEqual(fts_query('foo"bar'), '"foo" "bar"*')
        self.assertEqual(fts_query("foo\x00bar"), '"foo" "bar"*')
        expression = fts_query(" ".join(f"term{i}" for i in range(20)))
        self.assertIn(f'"term{MAX_QUERY_TERMS - 1}"*', expression)
        self.assertNotIn(f'"term{MAX_QUERY_TERMS}"', expression)

    def test_operators_are_supported_and_never_break_search(self) -> None:
        self.assertEqual(fts_query("alpha OR beta"), '"alpha" OR "beta"*')
        self.assertEqual(fts_query("alpha AND beta"), '"alpha" AND "beta"*')
        self.assertEqual(fts_query("alpha NOT beta"), '"alpha" NOT "beta"*')
        self.assertEqual(fts_query("NOT beta"), '"NOT" "beta"*')
        self.assertEqual(fts_query("alpha AND NOT beta"), '"alpha" NOT "beta"*')
        self.assertEqual(
            fts_query("(alpha OR beta) AND gamma"),
            '("alpha" OR "beta") AND "gamma"*',
        )
        for query in ('"OR" (', "(login OR phishing", "AND OR NOT", "NEAR(login)"):
            with self.subTest(query=query):
                self.assertEqual(global_search(self.database, query)["engine"], "fts5")
        result = global_search(self.database, "phishing OR bulletproof")
        self.assertEqual(result["engine"], "fts5")
        self.assertTrue(any(group["total"] for group in result["groups"]))
        # An operator-only query must not expose every indicator.
        only_operator = global_search(self.database, "AND")
        indicators = next(group for group in only_operator["groups"]
                          if group["key"] == "indicators")
        self.assertEqual(indicators["total"], 0)

    def test_ranking_highlight_and_snippet_are_stable(self) -> None:
        result = global_search(self.database, "login-secure.example")
        self.assertEqual(result["engine"], "fts5")
        best = result["best"]
        self.assertEqual((best[0]["kind"], best[0]["id"]), ("entities", self.domain["id"]))
        self.assertIn(SEARCH_MARK_START, best[0]["title_marked"])
        scores = [item["score"] for item in best]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertTrue(all(score >= 0 for score in scores))
        repeated = global_search(self.database, "login-secure.example")
        self.assertEqual(
            [(item["kind"], item["id"]) for item in best],
            [(item["kind"], item["id"]) for item in repeated["best"]],
        )
        group = next(group for group in result["groups"] if group["key"] == "observations")
        self.assertIn(
            SEARCH_MARK_START + "login-secure.example" + SEARCH_MARK_END,
            group["items"][0]["snippet"],
        )
        kinds = {group["key"] for group in result["groups"]}
        self.assertTrue({"investigations", "entities", "sources", "evidence",
                         "observations", "files", "indicators"}.issubset(kinds))
        self.assertTrue(kinds.isdisjoint({"people", "persons", "username"}))

    def test_diacritics_and_prefix_matching(self) -> None:
        self.assertEqual(global_search(self.database, "operacao")["best"][0]["id"], self.case)
        self.assertEqual(global_search(self.database, "cobal")["best"][0]["id"], self.case)

    def test_snippet_falls_back_to_highlighted_title(self) -> None:
        update_entity(self.database, self.organisation["id"], {"name": "Bulletproof Beta"})
        item = global_search(self.database, "bulletproof")["best"][0]
        self.assertEqual(item["id"], self.organisation["id"])
        self.assertIn(SEARCH_MARK_START + "Bulletproof", item["snippet"])

    def test_index_follows_updates_and_deletes(self) -> None:
        update_entity(self.database, self.organisation["id"], {"name": "Bulletproof Beta"})
        self.assertEqual(
            global_search(self.database, "bulletproof")["best"][0]["id"],
            self.organisation["id"],
        )
        delete_entity(self.database, self.organisation["id"], force=True)
        self.assertEqual(global_search(self.database, "bulletproof")["total"], 0)

    def test_like_fallback_is_tokenised_and_marked(self) -> None:
        tables = self._tables()
        with contextlib.closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("DROP TABLE search_index")
        result = global_search(self.database, "login secure")
        self.assertEqual(result["engine"], "like")
        groups = {group["key"]: group for group in result["groups"]}
        self.assertGreaterEqual(groups["entities"]["total"], 1)
        marked = {
            item["title"]: item["title_marked"] for item in groups["entities"]["items"]
        }
        title = marked["login-secure.example"]
        self.assertIn(SEARCH_MARK_START + "login", title)
        self.assertIn(SEARCH_MARK_START + "secure", title)
        self.assertIn("files", groups)

        # LIKE wildcards from the user are literal text, not patterns.
        escaped = global_search(self.database, "100%_literal.example")
        self.assertEqual(escaped["engine"], "like")
        entities = next(group for group in escaped["groups"] if group["key"] == "entities")
        self.assertEqual(entities["total"], 1)
        self.assertEqual(entities["items"][0]["title"], "100%_literal.example")
        self.assertEqual(self._tables(), tables)

    def test_sync_repairs_missing_triggers_and_drifted_rows(self) -> None:
        self.assertTrue(search_index_status(self.database)["in_sync"])
        with contextlib.closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("DELETE FROM search_index")
            connection.execute("DROP TRIGGER search_entities_update")
        tables = self._tables()
        broken = search_index_status(self.database)
        self.assertFalse(broken["in_sync"])
        entities = next(source for source in broken["sources"] if source["kind"] == "entities")
        self.assertIn("search_entities_update", entities["missing_triggers"])

        report = sync_search_index(self.database)
        self.assertTrue(report["in_sync"])
        self.assertEqual(
            set(report["repaired"]),
            {source["kind"] for source in broken["sources"] if source["records"]},
        )
        self.assertEqual(self._tables(), tables)
        self.assertEqual(
            global_search(self.database, "login-secure.example")["engine"], "fts5"
        )
        # Objectives are part of the canonical index definition after a repair.
        self.assertEqual(global_search(self.database, "investigar")["best"][0]["id"], self.case)

    def test_force_sync_repairs_stale_index_text(self) -> None:
        with contextlib.closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute(
                "UPDATE search_index SET title = 'texto alterado', body = '' WHERE kind = 'entities'"
            )
        self.assertTrue(search_index_status(self.database)["in_sync"])
        report = sync_search_index(self.database, force=True)
        self.assertEqual(
            set(report["repaired"]), {source["kind"] for source in report["sources"]}
        )
        self.assertEqual(
            global_search(self.database, "login-secure.example")["best"][0]["id"],
            self.domain["id"],
        )

    def test_search_repairs_drift_automatically(self) -> None:
        with contextlib.closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("DELETE FROM search_index WHERE kind = 'entities'")
        self.assertFalse(search_index_status(self.database)["in_sync"])
        result = global_search(self.database, "login-secure.example")
        self.assertEqual(result["engine"], "fts5")
        group = next(group for group in result["groups"] if group["key"] == "entities")
        self.assertEqual(group["total"], 2)
        self.assertTrue(search_index_status(self.database)["in_sync"])

    def test_module_gate_short_query_and_limit(self) -> None:
        set_module_state(self.database, "global-search", "disabled")
        with self.assertRaises(ConflictError):
            global_search(self.database, "phishing")
        set_module_state(self.database, "global-search", "enabled")
        short = global_search(self.database, "a")
        self.assertEqual(short["total"], 0)
        self.assertIn("two characters", short["message"])
        self.assertEqual(global_search(self.database, "phishing", limit=99)["limit"], 20)

    def test_fallback_without_fts5_keeps_results(self) -> None:
        with contextlib.closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("DROP TABLE search_index")
        result = global_search(self.database, "phishing")
        self.assertEqual(result["engine"], "like")
        self.assertGreater(result["total"], 0)
        self.assertTrue(all("title_marked" in item
                            for group in result["groups"] for item in group["items"]))


if __name__ == "__main__":
    unittest.main()
