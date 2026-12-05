"""Offline database schema and grants audit (backlog stage 007, Auditoria de banco)."""

from __future__ import annotations

import ast
import json
import tempfile
import unittest
from pathlib import Path

from garbage_intel import db_audit_offline as dba

ROOT = Path(__file__).resolve().parents[1]

PG = {
    "engine": "postgresql",
    "database": "shop",
    "columns": [
        {"table_schema": "public", "table_name": "orders", "column_name": "id", "data_type": "bigint",
         "is_nullable": "NO"},
        {"table_schema": "public", "table_name": "orders", "column_name": "total", "data_type": "numeric",
         "is_nullable": "YES"},
        {"table_schema": "public", "table_name": "accounts", "column_name": "id", "data_type": "bigint",
         "is_nullable": "NO"},
        {"table_schema": "public", "table_name": "accounts", "column_name": "password_hash", "data_type": "text",
         "is_nullable": "NO"},
        {"table_schema": "public", "table_name": "accounts", "column_name": "api_token", "data_type": "text",
         "is_nullable": "YES"},
    ],
    "table_privileges": [
        {"grantee": "app_rw", "table_schema": "public", "table_name": "orders", "privilege_type": "SELECT",
         "is_grantable": "NO"},
        {"grantee": "app_rw", "table_schema": "public", "table_name": "orders", "privilege_type": "INSERT",
         "is_grantable": "NO"},
        {"grantee": "report_ro", "table_schema": "public", "table_name": "accounts",
         "privilege_type": "SELECT", "is_grantable": "YES"},
        {"grantee": "PUBLIC", "table_schema": "public", "table_name": "orders", "privilege_type": "SELECT",
         "is_grantable": "NO"},
    ],
    "roles": [
        {"rolname": "app_rw", "rolsuper": False, "rolcanlogin": True, "rolcreaterole": False,
         "rolcreatedb": False, "rolbypassrls": False},
        {"rolname": "report_ro", "rolsuper": False, "rolcanlogin": True, "rolcreaterole": False,
         "rolcreatedb": False, "rolbypassrls": False},
        {"rolname": "postgres", "rolsuper": True, "rolcanlogin": True, "rolcreaterole": True,
         "rolcreatedb": True, "rolbypassrls": True, "rolpassword": "md5secret", "email": "dba@example.com",
         "comment": "Alice Example"},
    ],
}

SQLITE = {
    "engine": "sqlite",
    "database": "intel.sqlite3",
    "sqlite_master": [
        {"type": "table", "name": "cases", "tbl_name": "cases",
         "sql": "CREATE TABLE cases (id INTEGER PRIMARY KEY, title TEXT NOT NULL)"},
        {"type": "index", "name": "idx_cases_title", "tbl_name": "cases",
         "sql": "CREATE INDEX idx_cases_title ON cases(title)"},
        {"type": "trigger", "name": "trg_cases", "tbl_name": "cases", "sql": "CREATE TRIGGER trg_cases ..."},
    ],
}


def copy(value):
    return json.loads(json.dumps(value))


class ReaderTests(unittest.TestCase):
    def test_postgres_catalog_export(self):
        parsed = dba.parse_db_export(json.dumps(PG))
        self.assertEqual((parsed["engine"], parsed["database"]), ("postgresql", "shop"))
        kinds = {}
        for item in parsed["items"]:
            kinds[item["kind"]] = kinds.get(item["kind"], 0) + 1
        self.assertEqual(kinds, {"table": 2, "grant": 4, "role": 3})
        accounts = next(i for i in parsed["items"] if i["key"] == "table:public.accounts")
        self.assertEqual([c["name"] for c in accounts["columns"]], ["api_token", "id", "password_hash"])
        # A filter, not a row number: the locator survives reordered exports.
        self.assertEqual(accounts["provenance"], "columns(table_schema=public, table_name=accounts)")

    def test_role_secrets_and_person_fields_are_dropped(self):
        text = json.dumps(dba.parse_db_export(PG))
        for marker in ("md5secret", "dba@example.com", "Alice"):
            self.assertNotIn(marker, text)
        postgres = next(i for i in dba.inventory_db(PG) if i["key"] == "role:postgres")
        self.assertEqual(postgres["attributes"]["superuser"], True)
        self.assertEqual(dba.parse_db_export(PG)["totals"]["fields_omitted"], 3)

    def test_sqlite_master(self):
        items = dba.inventory_db(json.dumps(SQLITE).encode())
        self.assertEqual(sorted(i["key"] for i in items),
                         ["index:idx_cases_title", "table:cases", "trigger:trg_cases"])
        table = next(i for i in items if i["kind"] == "table")
        self.assertEqual(len(table["definition_sha256"]), 64)

    def test_malformed(self):
        with self.assertRaisesRegex(dba.DbAuditError, "JSON_INVALID"):
            dba.parse_db_export("{nope")
        with self.assertRaisesRegex(dba.DbAuditError, "UNKNOWN_FORMAT"):
            dba.parse_db_export({"engine": "postgresql"})
        with self.assertRaisesRegex(dba.DbAuditError, "TOO_LARGE"):
            dba.parse_db_export(b" " * (dba.MAX_BYTES + 1))
        with self.assertRaises(TypeError):
            dba.parse_db_export(42)
        with self.assertRaisesRegex(dba.DbAuditError, "JSON_INVALID: nesting"):
            dba.parse_db_export('{"columns": ' + "[" * 200 + "]" * 200 + "}")
        parsed = dba.parse_db_export({"columns": ["x", {"table_name": "t"}], "table_privileges": "no"})
        codes = {i["code"] for i in parsed["issues"]}
        self.assertTrue({"ROW_NOT_OBJECT", "MISSING_FIELD", "TABLE_NOT_LIST"} <= codes)

    def test_text_is_never_a_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pg.json"
            path.write_text(json.dumps(PG), encoding="utf-8")
            with self.assertRaises(dba.DbAuditError):
                dba.parse_db_export(str(path))
            self.assertEqual(dba.parse_db_export(path)["engine"], "postgresql")

    def test_input_not_mutated_and_stable(self):
        before = json.dumps(PG, sort_keys=True)
        first = dba.inventory_db(PG)
        self.assertEqual(json.dumps(PG, sort_keys=True), before)
        shuffled = copy(PG)
        shuffled["columns"].reverse()
        shuffled["table_privileges"].reverse()
        self.assertEqual(dba.inventory_db(shuffled), first)


class VerbTests(unittest.TestCase):
    def test_classify_flags_risky_grants_roles_and_columns(self):
        rows = {r["key"]: r for r in dba.classify_db(PG)}
        public = rows["grant:PUBLIC|public.orders|SELECT"]
        self.assertIn("GRANTED_TO_PUBLIC", public["reason_codes"])
        self.assertIn("WRITE_PRIVILEGE", rows["grant:app_rw|public.orders|INSERT"]["reason_codes"])
        self.assertIn("RE_GRANTABLE", rows["grant:report_ro|public.accounts|SELECT"]["reason_codes"])
        self.assertIn("SUPERUSER", rows["role:postgres"]["reason_codes"])
        self.assertIn("BYPASSES_ROW_SECURITY", rows["role:postgres"]["reason_codes"])
        self.assertEqual(rows["table:public.accounts"]["credential_like_columns"], ["api_token", "password_hash"])
        self.assertEqual(rows["table:public.orders"]["risk"], "none")

    def test_credential_names_match_whole_words(self):
        for name in ("password", "password_hash", "api_token", "apiKey", "client_secret", "pwd", "user_salt",
                     "totp_seed", "private_key"):
            self.assertTrue(dba.credential_like(name), name)
        for name in ("footprint", "compass", "passenger_count", "tokenizer_version", "secretary_id"):
            self.assertFalse(dba.credential_like(name), name)

    def test_validate(self):
        self.assertTrue(dba.validate_db(PG)["valid"])
        bad = copy(PG)
        bad["table_privileges"].append({"grantee": "ghost", "table_schema": "public", "table_name": "missing",
                                        "privilege_type": "FLY", "is_grantable": "NO"})
        codes = {i["code"] for i in dba.validate_db(bad)["issues"]}
        self.assertTrue({"GRANT_UNKNOWN_ROLE", "GRANT_UNKNOWN_OBJECT", "PRIVILEGE_UNKNOWN"} <= codes)
        self.assertFalse(dba.validate_db(bad)["valid"])

    def test_compare_and_detect(self):
        newer = copy(PG)
        newer["columns"].append({"table_schema": "public", "table_name": "orders", "column_name": "note",
                                 "data_type": "text", "is_nullable": "YES"})
        newer["columns"][1]["data_type"] = "double precision"
        newer["table_privileges"] = [p for p in newer["table_privileges"] if p["grantee"] != "PUBLIC"]
        newer["table_privileges"][2]["is_grantable"] = "NO"
        newer["roles"][0]["rolsuper"] = True
        diff = dba.compare_db(PG, newer)
        self.assertEqual(diff["removed"], ["grant:PUBLIC|public.orders|SELECT"])
        changed = {c["key"]: c for c in diff["changed"]}
        self.assertEqual(changed["table:public.orders"]["columns"],
                         {"added": ["note"], "removed": [], "nullable_changed": [],
                          "type_changed": [{"name": "total", "before": "numeric", "after": "double precision"}]})
        self.assertEqual(changed["grant:report_ro|public.accounts|SELECT"]["fields"],
                         {"grantable": [True, False]})
        self.assertEqual(changed["role:app_rw"]["fields"], {"attributes.superuser": [False, True]})
        totals = dba.detect_db_changes(PG, newer)["totals"]
        self.assertEqual(totals, {"removed": 1, "column_added": 1, "column_type_changed": 1, "field_changed": 2})
        self.assertEqual(dba.track_db(PG, PG)["status"], "unchanged")
        self.assertEqual(dba.track_db(PG, newer)["status"], "changed")

    def test_correlate_reaches_credential_columns(self):
        result = dba.correlate_db(PG)
        self.assertEqual(result["by_role"]["report_ro"], {"public.accounts": ["SELECT"]})
        self.assertEqual(result["credential_column_exposure"],
                         [{"grantee": "report_ro", "object": "public.accounts",
                           "columns": ["api_token", "password_hash"]}])
        self.assertTrue(all(link["provenance"] for link in result["links"]))

    def test_integrity(self):
        good = dba.verify_db_integrity(PG)
        self.assertTrue(dba.verify_db_integrity(PG, good["item_digests"])["valid"])
        changed = copy(PG)
        changed["columns"][0]["data_type"] = "integer"
        self.assertIsNotNone(dba.verify_db_integrity(changed, good["item_digests"])["first_mismatch"])
        self.assertFalse(dba.verify_db_integrity(changed, good["head"])["valid"])

    def test_index_explain_export_report(self):
        idx = dba.index_db(PG)
        self.assertEqual(idx["schema"], "db-audit-index/v1")
        self.assertEqual(idx["by_grantee"]["app_rw"], ["grant:app_rw|public.orders|INSERT",
                                                       "grant:app_rw|public.orders|SELECT"])
        self.assertEqual(idx["by_column"]["password_hash"], ["table:public.accounts"])
        statements = dba.explain_db(PG)["statements"]
        self.assertEqual(len(statements), len(dba.inventory_db(PG)))
        for fmt in dba.FORMATS:
            self.assertTrue(dba.export_db(PG, fmt))
        self.assertEqual(len(dba.export_db(PG, "markdown").splitlines()), 2 + 9)
        with self.assertRaisesRegex(dba.DbAuditError, "INVALID_FORMAT"):
            dba.export_db(PG, "sql")
        report = dba.report_db(PG)
        self.assertTrue(set(dba.REPORT_SECTIONS) <= set(report))
        with self.assertRaisesRegex(dba.DbAuditError, "INVALID_SECTION"):
            dba.report_db(PG, ["passwords"])

    def test_item_lists_fail_closed(self):
        with self.assertRaises(TypeError):
            dba.inventory_db([1])
        with self.assertRaisesRegex(dba.DbAuditError, "MISSING_FIELD"):
            dba.inventory_db([{"kind": "table"}])


class ContractTests(unittest.TestCase):
    def test_no_network_subprocess_sqlite_or_eval(self):
        tree = ast.parse((ROOT / "garbage_intel" / "db_audit_offline.py").read_text(encoding="utf-8"))
        imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import)
                    for alias in node.names}
        imported |= {(node.module or "").split(".")[0] for node in ast.walk(tree)
                     if isinstance(node, ast.ImportFrom)}
        self.assertFalse(imported & {"socket", "subprocess", "urllib", "http", "sqlite3", "ssl", "ctypes"})
        calls = {node.func.id for node in ast.walk(tree)
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertFalse(calls & {"eval", "exec", "compile", "__import__"})


class HttpBoundaryTests(unittest.TestCase):
    """POST /api/db-audit/* takes the export in the body and never opens a path."""

    def setUp(self):
        import threading

        from garbage_intel import api
        from garbage_intel.store import initialize

        self.temp = tempfile.TemporaryDirectory()
        database = Path(self.temp.name) / "intel.sqlite3"
        initialize(database)
        self.server = api.create_server(database, port=0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.secret = Path(self.temp.name) / "pg.json"
        self.secret.write_text(json.dumps(PG), encoding="utf-8")

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.temp.cleanup()

    def post(self, path, payload):
        import http.client

        port = self.server.server_port
        connection = http.client.HTTPConnection("127.0.0.1", port)
        connection.request("POST", path, body=json.dumps(payload).encode(),
                           headers={"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"})
        response = connection.getresponse()
        body = json.loads(response.read() or b"null")
        connection.close()
        return response.status, body

    def test_every_verb_answers(self):
        text = json.dumps(PG)
        for verb in ("inventory", "validate", "classify", "correlate", "explain", "index", "integrity",
                     "report", "export"):
            with self.subTest(verb=verb):
                status, body = self.post(f"/api/db-audit/{verb}", {"export": text})
                self.assertEqual(status, 200, body)
                self.assertNotIn("md5secret", json.dumps(body))
        for verb in ("compare", "detect-changes", "track"):
            with self.subTest(verb=verb):
                status, body = self.post(f"/api/db-audit/{verb}", {"left": text, "right": text})
                self.assertEqual(status, 200, body)

    def test_a_filesystem_path_is_never_opened(self):
        status, body = self.post("/api/db-audit/inventory", {"export": str(self.secret)})
        self.assertEqual(status, 400)
        self.assertNotIn("accounts", json.dumps(body))

    def test_bad_fields_are_refused(self):
        text = json.dumps(PG)
        for path, payload in (
            ("/api/db-audit/inventory", {"export": text, "dsn": "postgres://x"}),
            ("/api/db-audit/inventory", {"export": {"columns": []}}),
            ("/api/db-audit/export", {"export": text, "format": "sql"}),
            ("/api/db-audit/report", {"export": text, "sections": ["x"]}),
            ("/api/db-audit/integrity", {"export": text, "declared_digest": 1}),
            ("/api/db-audit/track", {"left": text}),
        ):
            with self.subTest(path=path, payload=payload):
                status, _ = self.post(path, payload)
                self.assertEqual(status, 400)


if __name__ == "__main__":
    unittest.main()
