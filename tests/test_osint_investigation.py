"""OSINT Investigation layer: record, runs, unified results, relations,
comparison, exports and complete deletion. Network sources are switched off
in the settings, so nothing leaves the machine."""

import contextlib
import csv
import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from garbage_intel import db, intel
from garbage_intel import osint_investigation as osint
from garbage_intel.errors import ValidationError
from garbage_intel.sniper import engine as sniper

PURPOSE = "auditoria da própria exposição (teste)"


def drain(pool):
    pool.shutdown(wait=True)


class Base(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.database = str(Path(self.temp.name) / "osint.sqlite3")
        db.initialize(self.database)
        with contextlib.closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute(
                "INSERT OR REPLACE INTO application_settings (key, value, updated_at) VALUES ('intel.allow_network', 'false', '2026-01-01')")

    def tearDown(self):
        self.temp.cleanup()

    def rows(self, sql, *args):
        with contextlib.closing(sqlite3.connect(self.database)) as connection, connection:
            return connection.execute(sql, args).fetchall()


class CreateAndRunTests(Base):
    def test_cpf_local_only_ambiguity_and_optional_purpose(self):
        with self.assertRaises(ValidationError):
            osint.create(self.database, target="11987654374", wait=True)
        with self.assertRaises(ValidationError):
            osint.create(self.database, target="pessoa:Fulano", wait=True)
        with self.assertRaises(ValidationError):
            osint.create(self.database, target="example.com", purpose=42, wait=True)
        self.assertEqual(self.rows("SELECT COUNT(*) FROM osint_investigations")[0][0], 0)
        report = osint.create(self.database, target="183.892.067-65", wait=True)
        self.assertEqual(report["purpose"], "não informada")
        self.assertEqual([(row["connector_id"], row["status"]) for row in report["sources"]], [("br-documents", "ok")])
        values = {item["type"]: item["value"] for item in report["results"]}
        self.assertEqual(values["formatted"], "183.892.067-65", "the searched CPF is shown as typed")
        self.assertEqual(values["fiscal-region"], "ES e RJ")
        self.assertNotIn("notice", {"name", "birth", "address"} & set(values))
        self.assertEqual(report["runs"][0]["sniper_search_id"], "", "a CPF never starts a cascade")

    def test_domain_run_records_source_states_and_unified_format(self):
        report = osint.create(self.database, target="example.com", purpose=PURPOSE, tags=["teste", "Teste", "dns"], wait=True)
        self.assertEqual(report["status"], "completed")
        self.assertEqual(report["tags"], ["teste", "dns"])
        self.assertTrue(report["sources"])
        states = {row["status"] for row in report["sources"]}
        self.assertIn("network-disabled", states)
        for row in report["sources"]:
            self.assertIn(row["state"], osint.SOURCE_STATES.values())
        for item in report["results"]:
            self.assertTrue({"subject", "type", "value", "status", "confidence", "sources", "collected_at", "tab"} <= set(item))
            self.assertIn(item["status"], osint.STATUS_LABELS)
            for source in item["sources"]:
                self.assertTrue({"source", "url", "collected_at", "cached"} <= set(source))

    def test_phone_and_name_stay_local(self):
        phone = osint.create(self.database, target="+55 11 3456-7890", purpose=PURPOSE, wait=True)
        self.assertEqual([row["connector_id"] for row in phone["sources"]], ["br-documents"])
        types = {item["type"] for item in phone["results"]}
        self.assertIn("phone-facts", types)
        region = next(item for item in phone["results"] if item["type"] == "phone-region")
        self.assertEqual(region["status"], "estimated")
        name = osint.create(self.database, target="nome:Empresa Exemplo", purpose=PURPOSE, wait=True)
        links = [item for item in name["results"] if item["type"] == "search-link"]
        self.assertTrue(links)
        self.assertTrue(all(item["value"].startswith("https://") for item in links))
        self.assertTrue(any("queridodiario" in item["value"] for item in links))
        self.assertEqual(name["sources"], [])

    def test_module_failure_does_not_stop_the_others(self):
        calls = []
        real = intel.run_query

        def flaky(database, **kwargs):
            calls.append(kwargs["query_type"])
            if kwargs["query_type"] == "email":
                raise ValidationError("fonte quebrada")
            return real(database, **kwargs)

        with patch.object(intel, "run_query", flaky):
            report = osint.create(self.database, target="contato@example.com", purpose=PURPOSE, wait=True)
        self.assertEqual(report["status"], "completed")
        self.assertIn("module-error", {item["type"] for item in report["results"]})

    def test_rerun_without_cache_and_diff(self):
        report = osint.create(self.database, target="example.com", purpose=PURPOSE, wait=True)
        seen = []
        real = sniper.start_search

        def spy(database, **kwargs):
            seen.append(kwargs["options"]["use_cache"])
            return real(database, **kwargs)

        with patch.object(sniper, "start_search", spy):
            again = osint.start_run(self.database, report["id"], wait=True, use_cache=False)
        self.assertEqual(seen, [False])
        self.assertEqual(len(again["runs"]), 2)
        self.assertIsNotNone(again["diff"])
        self.assertEqual(again["diff"]["from_run"], 1)
        self.assertEqual(again["diff"]["to_run"], 2)

    def test_diff_reports_added_changed_removed(self):
        report = osint.create(self.database, target="nome:Empresa Exemplo", purpose=PURPOSE, wait=True)
        osint_id = report["id"]
        with contextlib.closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("UPDATE osint_runs SET snapshot_json = ? WHERE osint_id = ? AND run_number = 1",
                               (json.dumps(["domain:x|registrar|a", "domain:x|ns|n1", "domain:x|mx|m1"]), osint_id))
            connection.execute(
                """INSERT INTO osint_runs (id, osint_id, run_number, sniper_search_id, intel_runs_json, local_json, snapshot_json, status, started_at, finished_at)
                   VALUES ('r2', ?, 2, '', '[]', '[]', ?, 'completed', '2026-12-03T00:00:00Z', '2026-12-03T00:00:01Z')""",
                (osint_id, json.dumps(["domain:x|registrar|b", "domain:x|ns|n1", "domain:x|ns|n2"])))
        diff = osint._diff(self.database, osint_id)
        self.assertEqual(diff["changed"], [{"subject": "domain:x", "type": "registrar", "before": ["a"], "after": ["b"]}])
        self.assertEqual(diff["added"], [{"subject": "domain:x", "type": "ns", "value": "n2"}])
        self.assertEqual(diff["removed"], [{"subject": "domain:x", "type": "mx", "value": "m1"}])


class NormalisationTests(unittest.TestCase):
    def search(self, findings, edges=()):
        return {"id": "s", "findings": findings, "edges": list(edges), "nodes": [], "suppressed": [], "status": "completed"}

    def finding(self, result_type, value, connector="rdap", confidence="confirmed", node=("domain", "example.com"), **extra):
        return {"node_type": node[0], "node_value": node[1], "result_type": result_type, "value": value, "connector_id": connector,
                "source_url": f"https://{connector}.example/x", "collected_at": "2026-12-03T10:00:00Z", "confidence": confidence,
                "cached": 0, "category": "infrastructure", "related_indicators": extra.get("related", [])}

    def test_duplicates_merge_sources_and_mask_cpf(self):
        run = {"local_json": "[]", "started_at": "2026-12-03T09:00:00Z", "target_type": "domain", "target_value": "example.com"}
        results = osint._normalize(run, [], self.search([
            self.finding("dns-a", "192.0.2.1", "dns-doh"),
            self.finding("dns-a", "192.0.2.1", "rdap", confidence="probable"),
            self.finding("organization", "FULANO 123.456.789-09", "brasilapi-cnpj"),
            self.finding("geolocation", "US", "ip-geo", confidence="probable"),
        ]))
        merged = next(item for item in results if item["type"] == "dns-a")
        self.assertEqual({source["connector_id"] for source in merged["sources"]}, {"dns-doh", "rdap"})
        self.assertEqual(merged["status"], "confirmed")
        organization = next(item for item in results if item["type"] == "organization")
        self.assertNotIn("456.789", organization["value"])
        self.assertEqual(next(item for item in results if item["type"] == "geolocation")["status"], "estimated")

    def test_individual_entrepreneur_address_stays_off_the_map(self):
        def item(subject, kind, value, **details):
            return {"id": f"{subject}{kind}{value}", "subject": subject, "type": kind, "value": value, "details": details,
                    "sources": [{"source": "BrasilAPI"}], "collected_at": "2026-12-03"}

        results = [
            item("cnpj:1", "legal-nature", "213-5 - Empresário (Individual)"),
            item("cnpj:1", "coordinates", "-23.5, -46.6"),
            item("cnpj:1", "address", "Rua A, 1"),
            item("cnpj:1", "address", "Rua B, 2"),
            item("cnpj:2", "coordinates", "-22.9, -43.2"),
            item("ipv4:192.0.2.1", "geolocation", "BR", latitude=-14.2, longitude=-51.9, radius_km=1000, accuracy="país"),
        ]
        individual, divergences = osint._company_flags(results)
        self.assertEqual(individual, {"cnpj:1"})
        self.assertEqual(len(divergences), 1)
        self.assertEqual(len(divergences[0]["values"]), 2)
        points, excluded = osint._map_points(results, {}, individual)
        self.assertEqual([point["label"] for point in points if point["kind"] == "endereço comercial"], ["cnpj:2"])
        self.assertEqual(excluded[0]["label"], "cnpj:1")
        network = next(point for point in points if point["kind"] == "infraestrutura")
        self.assertEqual(network["radius_km"], 1000)

    def test_cdn_classification_cites_evidence(self):
        results = [{"id": "a", "subject": "ipv4:192.0.2.1", "type": "as-holder", "value": "CLOUDFLARENET", "sources": []}]
        derived = osint._derived(results, {})
        labels = {item["value"] for item in derived}
        self.assertIn("CDN (Cloudflare)", labels)
        self.assertTrue(all(item["evidence"] for item in derived))


class RelationTests(Base):
    def test_inferred_relation_review_with_history(self):
        report = osint.create(self.database, target="nome:Empresa Exemplo", purpose=PURPOSE, wait=True)
        edge = {"source_type": "domain", "source_value": "example.com", "relation": "cohosted", "target_type": "domain",
                "target_value": "example.net", "connector_id": "reverse-ip", "collected_at": "2026-12-03", "confidence": "possible"}
        key = osint.relation_key(edge)
        relations = osint._relationships(self.database, report["id"], {"findings": [], "edges": [edge]})
        self.assertEqual(relations[0]["kind"], "inferida")
        self.assertEqual(relations[0]["decision"], "pendente")
        osint.review_relation(self.database, report["id"], key, "confirmada", "visto no contrato")
        osint.review_relation(self.database, report["id"], key, "rejeitada", "era outro cliente")
        relations = osint._relationships(self.database, report["id"], {"findings": [], "edges": [edge]})
        self.assertEqual(relations[0]["decision"], "rejeitada")
        self.assertEqual([(h["from_decision"], h["to_decision"]) for h in relations[0]["history"]],
                         [("pendente", "confirmada"), ("confirmada", "rejeitada")])
        graph = osint._graph(relations, "domain:example.com")
        self.assertEqual(graph["edges"], [])
        with self.assertRaises(ValidationError):
            osint.review_relation(self.database, report["id"], key, "talvez")
        documented = dict(edge, relation="dns-a", connector_id="dns-doh")
        self.assertEqual(osint._relationships(self.database, report["id"], {"findings": [], "edges": [documented]})[0]["kind"], "documentada")


class ExportAndDeleteTests(Base):
    def test_csv_neutralises_formulas_and_html_escapes(self):
        self.assertEqual(osint.csv_cell("=HYPERLINK(\"x\")"), "'=HYPERLINK(\"x\")")
        for prefix in ("+", "-", "@", "\t", "\r"):
            self.assertTrue(osint.csv_cell(prefix + "1").startswith("'"))
        self.assertEqual(osint.csv_cell("normal"), "normal")
        report = osint.create(self.database, target="nome:=cmd|' /C calc'!A0", title="<script>alert(1)</script>", purpose=PURPOSE, wait=True)
        _, data = osint.export(self.database, report["id"], "csv")
        rows = list(csv.reader(io.StringIO(data.decode("utf-8-sig"))))
        for row in rows[1:]:
            for cell in row:
                self.assertFalse(cell.startswith(("=", "+", "@", "\t", "\r")), cell)
        _, page = osint.export(self.database, report["id"], "html")
        text = page.decode()
        self.assertNotIn("<script>alert", text)
        self.assertIn("&lt;script&gt;", text)
        _, payload = osint.export(self.database, report["id"], "json")
        self.assertEqual(json.loads(payload)["id"], report["id"])
        with self.assertRaises(ValidationError):
            osint.export(self.database, report["id"], "xlsx")

    def test_delete_removes_everything_and_scrubs_the_log(self):
        report = osint.create(self.database, target="example.com", purpose=PURPOSE, wait=True)
        osint_id = report["id"]
        osint.add_note(self.database, osint_id, "nota")
        osint.attach_file(self.database, osint_id, filename="a.txt", data=b"hello")
        search_ids = [run["sniper_search_id"] for run in report["runs"] if run["sniper_search_id"]]
        self.assertTrue(search_ids)
        node_runs = [row[0] for row in self.rows("SELECT run_id FROM sniper_nodes WHERE search_id = ? AND run_id <> ''", search_ids[0])]
        result = osint.delete(self.database, osint_id)
        self.assertTrue(result["deleted"])
        for table in ("osint_investigations", "osint_runs", "osint_files", "osint_notes", "osint_relation_reviews", "osint_relation_history"):
            column = "id" if table == "osint_investigations" else "osint_id"
            self.assertEqual(self.rows(f"SELECT COUNT(*) FROM {table} WHERE {column} = ?", osint_id)[0][0], 0, table)
        self.assertEqual(self.rows("SELECT COUNT(*) FROM sniper_searches WHERE id = ?", search_ids[0])[0][0], 0)
        if node_runs:
            marks = ",".join("?" for _ in node_runs)
            self.assertEqual(self.rows(f"SELECT COUNT(*) FROM intel_runs WHERE id IN ({marks})", *node_runs)[0][0], 0)
        self.assertEqual(self.rows("SELECT COUNT(*) FROM intel_cache WHERE query_value = 'example.com'")[0][0], 0)
        leftovers = self.rows("SELECT summary FROM activities WHERE summary LIKE '%example.com%'")
        self.assertEqual(leftovers, [])

    def test_file_hashes_and_metadata(self):
        report = osint.create(self.database, target="nome:Empresa Exemplo", purpose=PURPOSE, wait=True)
        item = osint.attach_file(self.database, report["id"], filename="../../etc/passwd", data=b"abc")
        self.assertEqual(item["sha256"], "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        self.assertEqual(item["md5"], "900150983cd24fb0d6963f7d28e17f72")
        self.assertNotIn("/", item["filename"])
        with self.assertRaises(ValidationError):
            osint.attach_file(self.database, report["id"], filename="big", data=b"x" * (osint.MAX_FILE_BYTES + 1))



class SourceCatalogueTests(Base):
    def test_every_module_lists_its_sources(self):
        modules = {item["id"]: item for item in osint.describe(self.database)["modules"]}
        for name in ("telefone", "documento", "links", "arquivos"):
            self.assertTrue(modules[name]["sources"], name)
        self.assertEqual([row["connector_id"] for row in modules["telefone"]["sources"]], ["br-documents"])
        self.assertIn("Querido Diário (diários municipais)", [row["name"] for row in modules["links"]["sources"]])
        names = [row["name"] for row in modules["arquivos"]["sources"]]
        self.assertIn("MalwareBazaar", names)
        self.assertIn("Metadados EXIF de imagens", names)

    def test_file_hash_lookup_sends_only_the_hash_and_is_deleted(self):
        report = osint.create(self.database, target="nome:Empresa Exemplo", wait=True)
        seen = []
        real = intel.run_query

        def spy(database, **kwargs):
            seen.append((kwargs["query_type"], kwargs["value"]))
            return real(database, **kwargs)

        with patch.object(intel, "run_query", spy):
            item = osint.attach_file(self.database, report["id"], filename="a.txt", data=b"abc", lookup=True)
        self.assertEqual(seen, [("sha256", item["sha256"])])
        loaded = osint.get(self.database, report["id"])
        self.assertIn("lookup", loaded["files"][0])
        self.assertNotIn("_garbage_hash_lookup", loaded["files"][0]["metadata"])
        run_id = self.rows("SELECT metadata_json FROM osint_files")[0][0]
        lookup_id = json.loads(run_id)["_garbage_hash_lookup"]
        osint.delete(self.database, report["id"])
        self.assertEqual(self.rows("SELECT COUNT(*) FROM intel_runs WHERE id = ?", lookup_id)[0][0], 0)
        no_lookup = osint.create(self.database, target="nome:Outra", wait=True)
        with patch.object(intel, "run_query", spy):
            seen.clear()
            osint.attach_file(self.database, no_lookup["id"], filename="b.txt", data=b"x")
        self.assertEqual(seen, [], "without the option nothing leaves")


if __name__ == "__main__":
    unittest.main()
