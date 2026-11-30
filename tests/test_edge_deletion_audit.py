"""Edge cases of the verifiable local-data deletion audit (G-1020/1021).

Complements ``test_deletion_audit.py`` with verifier type/format validation,
empty and post-deletion reports, evidence drift, global-run cache sharing,
key truncation and input validation. All fixtures use throwaway databases.
"""

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from garbage_intel import deletion_audit as da
from garbage_intel.db import _connection, utc_now
from garbage_intel.errors import ValidationError
from garbage_intel.evidence import add_evidence
from garbage_intel.store import create_investigation, initialize


def canonical_digest(report):
    unsigned = {key: value for key, value in report.items() if key != "digest"}
    payload = json.dumps(unsigned, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def resign(report):
    """Rebuild the top-level digest after a structural mutation."""
    report = copy.deepcopy(report)
    report["digest"] = canonical_digest(report)
    return report


class VerifierValidationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.database = str(Path(self.temporary.name) / "verify.sqlite3")
        initialize(self.database)
        self.case = create_investigation(self.database, "Case")["id"]
        with _connection(self.database) as connection:
            connection.execute(
                """INSERT INTO intel_runs
                   (id, investigation_id, query_type, query_value, status,
                    connector_count, result_count, started_at)
                   VALUES ('r1', ?, 'domain', 'x.example', 'ok', 1, 1, ?)""",
                (self.case, utc_now()),
            )
            connection.execute(
                """INSERT INTO intel_results
                   (id, run_id, connector_id, status, cached, result_type,
                    value, data_json, fetched_at)
                   VALUES ('s1', 'r1', 'dns', 'ok', 0, 'fact', 'x.example', '{}', ?)""",
                (utc_now(),),
            )
            connection.execute(
                """INSERT INTO intel_cache
                   (connector_id, query_type, query_value, payload_json,
                    fetched_at, expires_at)
                   VALUES ('dns', 'domain', 'x.example', '{}', ?, '2099-01-01T00:00:00Z')""",
                (utc_now(),),
            )
        self.report = da.deletion_report(self.database, self.case)
        self.assertTrue(da.verify_deletion_report(self.report))

    def tearDown(self):
        self.temporary.cleanup()

    def test_top_level_types_and_timestamps_are_checked(self):
        mutations = {
            "artifacts_not_list": lambda r: r.update(artifacts="x"),
            "too_many_artifacts": lambda r: r.update(
                artifacts=[r["artifacts"][0]] * (da.MAX_ARTIFACTS + 1)
            ),
            "summary_not_dict": lambda r: r.update(summary="x"),
            "preserved_not_dict": lambda r: r.update(evidence_preserved="x"),
            "digest_not_text": lambda r: r.update(digest=1),
            "naive_timestamp": lambda r: r.update(generated_at="2026-01-01T00:00:00"),
            "bad_timestamp": lambda r: r.update(generated_at="not-a-time"),
            "blank_case": lambda r: r.update(investigation_id="  "),
            "case_not_text": lambda r: r.update(investigation_id=7),
            "actor_empty": lambda r: r.update(actor=""),
            "wrong_schema": lambda r: r.update(schema="other/1"),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                report = copy.deepcopy(self.report)
                mutate(report)
                if name != "digest_not_text":
                    report = resign(report)
                self.assertFalse(da.verify_deletion_report(report))

    def test_artifact_fields_keys_and_proof_chain_are_checked(self):
        mutations = {
            "extra_field": lambda a: a.update(extra=1),
            "missing_field": lambda a: a.pop("id"),
            "unknown_target": lambda a: a.update(target="evidence"),
            "wrong_type": lambda a: a.update(type="result"),
            "quantity_zero": lambda a: a.update(quantity=0),
            "quantity_bool": lambda a: a.update(quantity=True),
            "invalid_proof": lambda a: a.update(proof_hash="zz"),
            "broken_chain": lambda a: a.update(previous_hash="1" * 64),
            "keys_not_list": lambda a: a.update(keys="abc"),
            "keys_empty": lambda a: a.update(keys=[]),
            "key_wrong_arity": lambda a: a.update(keys=[["dns", "domain"]]),
            "key_empty_part": lambda a: a.update(keys=[["dns", "domain", ""]]),
            "wrong_id": lambda a: a.update(id="not-a-digest"),
            "wrong_proof": lambda a: a.update(proof_hash="0" * 64),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                report = copy.deepcopy(self.report)
                mutate(report["artifacts"][0])
                self.assertFalse(da.verify_deletion_report(resign(report)))

        report = copy.deepcopy(self.report)
        report["summary"]["total"] = 99
        self.assertFalse(da.verify_deletion_report(resign(report)))
        for name, change in (
            ("count_bool", {"count": True}),
            ("count_negative", {"count": -1}),
            ("fingerprint_not_hex", {"sha256": "zz"}),
        ):
            with self.subTest(name=name):
                report = copy.deepcopy(self.report)
                report["evidence_preserved"].update(change)
                self.assertFalse(da.verify_deletion_report(resign(report)))


class DeletionEdgeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.database = str(Path(self.temporary.name) / "deletion.sqlite3")
        initialize(self.database)
        self.case = create_investigation(self.database, "Case")["id"]

    def tearDown(self):
        self.temporary.cleanup()

    def seed(self, case, connector, value, *, run_id=None, result_id=None):
        run_id = run_id or f"run-{connector}-{value}"
        result_id = result_id or f"result-{connector}-{value}"
        with _connection(self.database) as connection:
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
                (result_id, run_id, connector, value, utc_now()),
            )
            connection.execute(
                """INSERT OR REPLACE INTO intel_cache
                   (connector_id, query_type, query_value, payload_json,
                    fetched_at, expires_at)
                   VALUES (?, 'domain', ?, '{}', ?, '2099-01-01T00:00:00Z')""",
                (connector, value, utc_now()),
            )

    def test_empty_report_verifies_even_after_the_case_is_deleted(self):
        report = da.deletion_report(self.database, self.case)
        self.assertEqual(report["artifacts"], [])
        self.assertEqual(report["summary"],
                         {"cache": 0, "derived": 0, "result": 0, "total": 0})
        self.assertEqual(report["evidence_preserved"]["count"], 0)
        self.assertTrue(da.verify_deletion_report(report, self.database))
        with _connection(self.database) as connection:
            connection.execute("DELETE FROM investigations WHERE id = ?", (self.case,))
        # The evidence snapshot only applies while the case still exists.
        self.assertTrue(da.verify_deletion_report(report, self.database))

    def test_evidence_added_after_the_report_invalidates_it(self):
        add_evidence(
            self.database, self.case, title="Original", original_name="a.txt", data=b"a"
        )
        report = da.deletion_report(self.database, self.case)
        self.assertEqual(report["evidence_preserved"]["count"], 1)
        add_evidence(
            self.database, self.case, title="Late", original_name="b.txt", data=b"b"
        )
        self.assertFalse(da.verify_deletion_report(report, self.database))
        self.assertTrue(da.verify_deletion_report(report))  # proof alone still valid

    def test_global_run_sharing_a_cache_key_blocks_the_purge(self):
        self.seed(self.case, "dns", "shared.example")
        self.seed(None, "dns", "shared.example", run_id="global-run", result_id="global-result")
        result = da.purge_investigation_caches(self.database, self.case)
        self.assertEqual(result["removed"], 0)
        with _connection(self.database) as connection:
            self.assertEqual(
                connection.execute("SELECT COUNT(*) FROM intel_cache").fetchone()[0], 1
            )

    def test_key_truncation_keeps_the_report_bounded_and_verifiable(self):
        for index in range(3):
            self.seed(
                self.case, "finder", f"h{index}.example",
                run_id=f"r{index}", result_id=f"s{index}",
            )
        with patch.object(da, "MAX_KEYS", 2):
            report = da.deletion_report(self.database, self.case)
            cache = next(item for item in report["artifacts"] if item["target"] == "intel_cache")
            self.assertEqual(cache["quantity"], 3)
            self.assertEqual(len(cache["keys"]), 2)
            self.assertTrue(da.verify_deletion_report(report, self.database))

    def test_timestamps_actor_and_case_id_are_validated(self):
        for timestamp in ("not-a-time", "2026-01-01T00:00:00"):
            with self.subTest(timestamp=timestamp), self.assertRaises(ValueError):
                da.deletion_report(self.database, self.case, timestamp=timestamp)
        report = da.deletion_report(
            self.database, self.case, timestamp="2026-01-01T01:00:00+01:00"
        )
        self.assertEqual(report["generated_at"], "2026-01-01T00:00:00Z")
        with self.assertRaises(ValidationError):
            da.deletion_report(self.database, self.case, actor="x" * 101)
        with self.assertRaises(ValidationError):
            da.deletion_report(self.database, "x" * 201)


if __name__ == "__main__":
    unittest.main()
