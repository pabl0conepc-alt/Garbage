"""Catalogue G-1020/G-1021: selective cache purge and verifiable deletion report."""

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from garbage_intel import deletion_audit
from garbage_intel.db import _connection, utc_now
from garbage_intel.errors import NotFoundError, ValidationError
from garbage_intel.evidence import add_evidence
from garbage_intel.store import create_investigation, initialize


def digest_rows(rows):
    canonical = json.dumps(
        rows, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class DeletionAuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.database = str(Path(self.tmp.name) / "audit.sqlite3")
        initialize(self.database)
        self.case_a = create_investigation(self.database, "Case A")["id"]
        self.case_b = create_investigation(self.database, "Case B")["id"]
        self.evidence_a = add_evidence(
            self.database, self.case_a, title="Original A",
            original_name="a.txt", data=b"original A bytes",
        )
        self.evidence_b = add_evidence(
            self.database, self.case_b, title="Original B",
            original_name="b.txt", data=b"original B bytes",
        )
        # Case A only.
        self.seed(self.case_a, "dns", "a.example")
        # Shared by both cases: must never be purged from under case B.
        self.seed(self.case_a, "shared", "shared.example")
        self.seed(self.case_b, "shared", "shared.example")
        # One global cache entry with no run and one entry owned by case B.
        self.cache("monitor", "orphan.example")
        self.seed(self.case_b, "private-b", "b.example")
        self.derived("analysis-a", self.case_a)
        self.derived("analysis-b", self.case_b)

    def tearDown(self):
        self.tmp.cleanup()

    def cache(self, connector, value):
        with _connection(self.database) as connection:
            connection.execute(
                """INSERT OR REPLACE INTO intel_cache
                   (connector_id, query_type, query_value, payload_json,
                    fetched_at, expires_at)
                   VALUES (?, 'domain', ?, ?, ?, ?)""",
                (connector, value, json.dumps([{"value": value}]), utc_now(), "2099-01-01T00:00:00Z"),
            )

    def seed(self, case, connector, value):
        """One run/result for a case plus the cache row that run would use."""
        with _connection(self.database) as connection:
            run_id = f"run-{connector}-{case}"
            connection.execute(
                """INSERT INTO intel_runs
                   (id, investigation_id, query_type, query_value, status,
                    connector_count, result_count, started_at)
                   VALUES (?, ?, 'domain', ?, 'ok', 1, 1, ?)""",
                (run_id, case, value, utc_now()),
            )
            connection.execute(
                """INSERT INTO intel_results
                   (id, run_id, connector_id, status, cached, result_type,
                    value, data_json, fetched_at)
                   VALUES (?, ?, ?, 'ok', 0, 'fact', ?, '{}', ?)""",
                (f"result-{connector}-{case}", run_id, connector, value, utc_now()),
            )
        self.cache(connector, value)

    def derived(self, identifier, case):
        with _connection(self.database) as connection:
            connection.execute(
                """INSERT INTO file_analyses
                   (id, investigation_id, file_name, format, media_type,
                    size_bytes, sha256, analysis_json, created_at)
                   VALUES (?, ?, 'sample.txt', 'txt', 'text/plain', 12, ?, '{}', ?)""",
                (identifier, case, "a" * 64, utc_now()),
            )

    def rows(self, sql, params=()):
        with _connection(self.database) as connection:
            return [dict(row) for row in connection.execute(sql, params)]

    def test_report_lists_artefacts_with_pre_removal_hashes(self):
        expected = {
            "intel_cache": digest_rows(self.rows(
                "SELECT * FROM intel_cache WHERE connector_id = 'dns' ORDER BY query_value"
            )),
            "file_analyses": digest_rows(self.rows(
                "SELECT * FROM file_analyses WHERE id = 'analysis-a'"
            )),
            "intel_results": digest_rows(self.rows(
                """SELECT res.* FROM intel_results res
                   JOIN intel_runs r ON r.id = res.run_id
                   WHERE r.investigation_id = ? ORDER BY res.id""",
                (self.case_a,),
            )),
        }
        quantities = {"intel_cache": 1, "file_analyses": 1, "intel_results": 2}
        report = deletion_audit.deletion_report(self.database, self.case_a)
        by_target = {item["target"]: item for item in report["artifacts"]}
        self.assertEqual(set(by_target), set(expected))
        for target, item in by_target.items():
            self.assertEqual(item["content_sha256"], expected[target], target)
            self.assertEqual(item["quantity"], quantities[target])
            self.assertEqual(item["type"], deletion_audit._TARGETS[target][0])
            self.assertEqual(len(item["keys"]), quantities[target])
        self.assertEqual(report["summary"], {"cache": 1, "derived": 1, "result": 2, "total": 4})
        self.assertEqual(report["evidence_preserved"]["count"], 1)
        # Local data is gone; originals, case records and case B are intact.
        self.assertEqual(self.rows("SELECT * FROM intel_cache WHERE connector_id = 'dns'"), [])
        self.assertEqual(self.rows("SELECT * FROM file_analyses WHERE id = 'analysis-a'"), [])
        self.assertEqual(self.rows(
            """SELECT res.* FROM intel_results res
               JOIN intel_runs r ON r.id = res.run_id
               WHERE r.investigation_id = ?""",
            (self.case_a,),
        ), [])
        self.assertEqual(len(self.rows("SELECT * FROM evidence WHERE investigation_id = ?", (self.case_a,))), 1)
        self.assertEqual(len(self.rows("SELECT * FROM investigations WHERE id = ?", (self.case_a,))), 1)
        self.assertEqual(len(self.rows("SELECT * FROM intel_cache WHERE connector_id = 'shared'")), 1)
        self.assertEqual(len(self.rows("SELECT * FROM file_analyses WHERE id = 'analysis-b'")), 1)
        self.assertTrue(deletion_audit.verify_deletion_report(report))
        self.assertTrue(deletion_audit.verify_deletion_report(report, self.database))

    def test_verify_rejects_tampering_and_reintroduced_rows(self):
        report = deletion_audit.deletion_report(self.database, self.case_a)
        self.assertTrue(deletion_audit.verify_deletion_report(report, self.database))
        mutations = []
        bad = copy.deepcopy(report)
        bad["digest"] = "0" * 64
        mutations.append(bad)
        bad = copy.deepcopy(report)
        bad["artifacts"][0]["quantity"] += 1
        mutations.append(bad)
        bad = copy.deepcopy(report)
        bad["artifacts"][1]["proof_hash"] = "1" * 64
        mutations.append(bad)
        bad = copy.deepcopy(report)
        bad["artifacts"][2]["keys"] = [["evidence", "x"]]
        mutations.append(bad)
        bad = copy.deepcopy(report)
        bad["summary"]["total"] += 1
        mutations.append(bad)
        bad = copy.deepcopy(report)
        bad["artifacts"][0]["target"] = "evidence"
        mutations.append(bad)
        bad = copy.deepcopy(report)
        bad["extra"] = "unexpected"
        mutations.append(bad)
        for mutated in mutations:
            self.assertFalse(deletion_audit.verify_deletion_report(mutated))
        self.assertFalse(deletion_audit.verify_deletion_report({"schema": deletion_audit.SCHEMA}))
        # The database check also notices a row brought back after the report.
        self.cache("dns", "a.example")
        self.assertFalse(deletion_audit.verify_deletion_report(report, self.database))
        with _connection(self.database) as connection:
            connection.execute(
                "DELETE FROM intel_cache WHERE connector_id = 'dns' AND query_value = 'a.example'"
            )
        self.assertTrue(deletion_audit.verify_deletion_report(report, self.database))

    def test_purge_is_selective_and_preserves_evidence(self):
        result = deletion_audit.purge_investigation_caches(self.database, self.case_a)
        self.assertEqual(result["removed"], 1)
        self.assertEqual(result["keys"], [["dns", "domain", "a.example"]])
        remaining = self.rows("SELECT connector_id, query_value FROM intel_cache ORDER BY connector_id")
        self.assertEqual(
            {(row["connector_id"], row["query_value"]) for row in remaining},
            {
                ("shared", "shared.example"),
                ("monitor", "orphan.example"),
                ("private-b", "b.example"),
            },
        )
        # Purge never touches evidence, case records or derived analyses.
        self.assertEqual(
            [row["id"] for row in self.rows("SELECT id FROM evidence ORDER BY id")],
            sorted([self.evidence_a["id"], self.evidence_b["id"]]),
        )
        self.assertEqual(len(self.rows("SELECT * FROM investigations")), 2)
        self.assertEqual(len(self.rows("SELECT * FROM file_analyses")), 2)
        self.assertEqual(deletion_audit.purge_investigation_caches(self.database, self.case_a)["removed"], 0)

    def test_large_group_records_every_key_and_detects_reintroduction(self):
        case = self.case_a
        with _connection(self.database) as connection:
            for index in range(deletion_audit.MAX_KEYS + 5):
                value = f"bulk-{index:04d}"
                connection.execute(
                    """INSERT INTO intel_runs
                       (id, investigation_id, query_type, query_value, status,
                        connector_count, result_count, started_at)
                       VALUES (?, ?, 'domain', ?, 'ok', 1, 1, ?)""",
                    (f"bulk-run-{index}", case, value, utc_now()),
                )
                connection.execute(
                    """INSERT INTO intel_results
                       (id, run_id, connector_id, status, cached, result_type,
                        value, data_json, fetched_at)
                       VALUES (?, ?, 'bulk', 'ok', 0, 'fact', ?, '{}', ?)""",
                    (f"bulk-result-{index}", f"bulk-run-{index}", value, utc_now()),
                )
                connection.execute(
                    """INSERT INTO intel_cache
                       (connector_id, query_type, query_value, payload_json,
                        fetched_at, expires_at)
                       VALUES ('bulk', 'domain', ?, '{}', ?, ?)""",
                    (value, utc_now(), "2099-01-01T00:00:00Z"),
                )
        report = deletion_audit.deletion_report(self.database, case)
        cache_records = [
            item for item in report["artifacts"] if item["target"] == "intel_cache"
        ]
        self.assertEqual(len(cache_records), 2)
        total_keys = sum(len(item["keys"]) for item in cache_records)
        self.assertGreater(total_keys, deletion_audit.MAX_KEYS)
        self.assertEqual(total_keys, report["summary"]["cache"])
        for item in cache_records:
            self.assertEqual(item["quantity"], len(item["keys"]))
        self.assertTrue(deletion_audit.verify_deletion_report(report, self.database))
        # A key beyond the old MAX_KEYS truncation is now covered too.
        with _connection(self.database) as connection:
            connection.execute(
                """INSERT INTO intel_cache
                   (connector_id, query_type, query_value, payload_json,
                    fetched_at, expires_at)
                   VALUES ('bulk', 'domain', ?, '{}', ?, ?)""",
                (f"bulk-{deletion_audit.MAX_KEYS + 4:04d}", utc_now(), "2099-01-01T00:00:00Z"),
            )
        self.assertFalse(deletion_audit.verify_deletion_report(report, self.database))
        # A claim with more rows than keys is rejected as well.
        forged = copy.deepcopy(report)
        forged["artifacts"][0]["quantity"] += 1
        self.assertFalse(deletion_audit.verify_deletion_report(forged))

    def test_unknown_case_and_invalid_id_are_rejected(self):
        with self.assertRaises(NotFoundError):
            deletion_audit.purge_investigation_caches(self.database, "missing")
        with self.assertRaises(NotFoundError):
            deletion_audit.deletion_report(self.database, "missing")
        with self.assertRaises(ValidationError):
            deletion_audit.deletion_report(self.database, "")
        with self.assertRaises(ValidationError):
            deletion_audit.purge_investigation_caches(self.database, "x", actor="")


if __name__ == "__main__":
    unittest.main()
