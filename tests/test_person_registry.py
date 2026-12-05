"""Authorized people registry: passphrase hashing, access control in the API,
required source/purpose/authorization, history, deletion purge, revocation,
retention and isolation from every other module."""

import contextlib
import http.client
import json
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from garbage_intel import api, db
from garbage_intel import person_registry as registry
from garbage_intel.errors import ValidationError

PASS = "senha-longa-de-teste"
RECORD = {
    "name": "Maria Exemplo Zyx", "email": "maria@example.com", "phone": "+55 11 3456-7890", "organization": "Empresa Exemplo",
    "source": "formulário assinado pela titular", "obtained_at": "2026-12-01", "purpose": "contato do fornecedor no contrato 12/2026",
    "authorized": True, "authorization_ref": "termo 42",
}


class Base(unittest.TestCase):
    def setUp(self):
        registry.reset_sessions()
        self.temp = tempfile.TemporaryDirectory()
        self.database = str(Path(self.temp.name) / "registry.sqlite3")
        db.initialize(self.database)

    def tearDown(self):
        registry.reset_sessions()
        self.temp.cleanup()

    def rows(self, sql, *args):
        with contextlib.closing(sqlite3.connect(self.database)) as connection:
            return connection.execute(sql, args).fetchall()

    def token(self):
        return registry.setup(self.database, PASS)["token"]


class AuthTests(Base):
    def test_passphrase_is_hashed_never_stored_in_clear(self):
        self.token()
        stored = self.rows("SELECT secret_hash FROM registry_auth")[0][0]
        self.assertTrue(stored.startswith("scrypt$"))
        self.assertNotIn(PASS, stored)
        with contextlib.closing(sqlite3.connect(self.database)) as connection:
            dump = "\n".join(connection.iterdump())
        self.assertNotIn(PASS, dump)

    def test_wrong_passphrase_locks_after_limit(self):
        self.token()
        for _ in range(registry.MAX_FAILURES):
            with self.assertRaises(registry.RegistryLocked):
                registry.unlock(self.database, "errada-errada")
        with self.assertRaises(registry.RegistryLocked):
            registry.unlock(self.database, PASS)
        self.assertNotEqual(self.rows("SELECT locked_until FROM registry_auth")[0][0], "")

    def test_setup_once_and_minimum_length(self):
        with self.assertRaises(ValidationError):
            registry.setup(self.database, "curta")
        self.token()
        with self.assertRaises(ValidationError):
            registry.setup(self.database, PASS + "x")

    def test_every_operation_needs_a_valid_session(self):
        with self.assertRaises(registry.RegistryLocked):
            registry.list_people(self.database, "")
        token = self.token()
        registry.lock(token)
        with self.assertRaises(registry.RegistryLocked):
            registry.create(self.database, token, dict(RECORD))


class RecordTests(Base):
    def test_requires_source_purpose_and_authorization(self):
        token = self.token()
        for missing in ("source", "purpose", "authorized", "obtained_at"):
            payload = {key: value for key, value in RECORD.items() if key != missing}
            with self.assertRaises(ValidationError, msg=missing):
                registry.create(self.database, token, payload)
        with self.assertRaises(ValidationError):
            registry.create(self.database, token, dict(RECORD, authorized=False))
        with self.assertRaises(ValidationError):
            registry.create(self.database, token, dict(RECORD, cpf="123"))
        self.assertEqual(self.rows("SELECT COUNT(*) FROM registry_people")[0][0], 0)

    def test_field_status_history_and_correction(self):
        token = self.token()
        person = registry.create(self.database, token, dict(RECORD, field_status={"email": "verificado"}))
        self.assertEqual(person["field_status"], {"name": "fornecido", "email": "verificado", "phone": "fornecido", "organization": "fornecido"})
        self.assertNotIn("email", person["unverified_fields"])
        updated = registry.update(self.database, token, person["id"], {"email": "maria.nova@example.com"})
        self.assertEqual(updated["field_status"]["email"], "fornecido")
        change = updated["history"][-1]
        self.assertEqual(change["action"], "corrigido")
        self.assertEqual(change["changes"]["fields"]["email"], {"old": "maria@example.com", "new": "maria.nova@example.com"})

    def test_delete_purges_history_and_leaves_anonymous_tombstone(self):
        token = self.token()
        person = registry.create(self.database, token, dict(RECORD))
        registry.update(self.database, token, person["id"], {"phone": "+55 11 3000-0000"})
        registry.delete(self.database, token, person["id"])
        self.assertEqual(self.rows("SELECT COUNT(*) FROM registry_people")[0][0], 0)
        history = self.rows("SELECT action, changes_json FROM registry_history WHERE person_id = ?", person["id"])
        self.assertEqual([row[0] for row in history], ["excluído"])
        for needle in ("Maria", "maria@example.com", "3456-7890", "3000-0000"):
            self.assertNotIn(needle, history[0][1])

    def test_revocation_erases_personal_fields(self):
        token = self.token()
        person = registry.create(self.database, token, dict(RECORD))
        revoked = registry.revoke(self.database, token, person["id"], "pedido da titular")
        self.assertTrue(revoked["revoked_at"])
        for field in ("name", "email", "phone", "organization"):
            self.assertEqual(revoked[field], "")
        self.assertNotIn("Maria", json.dumps(revoked["history"]))
        with self.assertRaises(ValidationError):
            registry.update(self.database, token, person["id"], {"name": "Outra"})

    def test_retention_purge(self):
        token = self.token()
        expired = registry.create(self.database, token, dict(RECORD, retention_until="2020-01-01"))
        kept = registry.create(self.database, token, dict(RECORD, retention_until="2999-01-01"))
        listed = registry.list_people(self.database, token)
        self.assertEqual([item["id"] for item in listed["items"]], [kept["id"]])
        self.assertEqual(self.rows("SELECT COUNT(*) FROM registry_people WHERE id = ?", expired["id"])[0][0], 0)

    def test_export_for_the_data_subject(self):
        token = self.token()
        person = registry.create(self.database, token, dict(RECORD))
        exported = registry.export_person(self.database, token, person["id"])
        self.assertEqual(exported["record"]["email"], "maria@example.com")
        self.assertTrue(exported["record"]["history"])

    def test_registry_data_never_leaves_its_tables(self):
        token = self.token()
        registry.create(self.database, token, dict(RECORD))
        with contextlib.closing(sqlite3.connect(self.database)) as connection:
            tables = [row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
            for table in tables:
                if table.startswith("registry_"):
                    continue
                try:
                    rows = connection.execute(f'SELECT * FROM "{table}"').fetchall()
                except sqlite3.DatabaseError:
                    continue
                text = json.dumps(rows, default=str)
                for needle in ("Maria Exemplo Zyx", "maria@example.com", "3456-7890"):
                    self.assertNotIn(needle, text, table)


class RegistryApiTests(Base):
    def setUp(self):
        super().setUp()
        self.server = api.create_server(Path(self.database), port=0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        super().tearDown()

    def request(self, method, path, payload=None, token=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port)
        headers = {"Origin": f"http://127.0.0.1:{self.server.server_port}"}
        body = None
        if payload is not None:
            body = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        if token:
            headers["X-Garbage-Registry-Token"] = token
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        raw = response.read()
        connection.close()
        try:
            return response.status, json.loads(raw)
        except ValueError:
            return response.status, raw

    def test_api_refuses_without_token(self):
        some = "11111111-2222-3333-4444-555555555555"
        for method, path, payload in (
            ("GET", "/api/registry/people", None), ("POST", "/api/registry/people", RECORD),
            ("POST", "/api/registry/search", {"query": "maria"}), ("GET", f"/api/registry/people/{some}", None),
            ("PATCH", f"/api/registry/people/{some}", {"name": "x"}), ("DELETE", f"/api/registry/people/{some}", None),
            ("POST", f"/api/registry/people/{some}/revoke", {}), ("GET", f"/api/registry/people/{some}/export", None),
        ):
            status, body = self.request(method, path, payload)
            self.assertEqual(status, 401, (method, path))
            self.assertEqual(body["code"], "REGISTRY_LOCKED")
            status, _ = self.request(method, path, payload, token="forjado")
            self.assertEqual(status, 401, (method, path))

    def test_api_flow_with_token(self):
        status, body = self.request("GET", "/api/registry/status")
        self.assertEqual((status, body["configured"], body["unlocked"]), (200, False, False))
        status, body = self.request("POST", "/api/registry/setup", {"passphrase": PASS})
        self.assertEqual(status, 201)
        token = body["token"]
        status, person = self.request("POST", "/api/registry/people", RECORD, token=token)
        self.assertEqual(status, 201)
        status, found = self.request("POST", "/api/registry/search", {"query": "maria"}, token=token)
        self.assertEqual(found["total"], 1)
        status, exported = self.request("GET", f"/api/registry/people/{person['id']}/export", token=token)
        self.assertEqual(status, 200)
        self.assertEqual(exported["record"]["id"], person["id"])
        status, _ = self.request("POST", "/api/registry/lock", {}, token=token)
        status, _ = self.request("GET", "/api/registry/people", token=token)
        self.assertEqual(status, 401)

    def test_osint_routes(self):
        with patch("garbage_intel.osint_investigation.start_run", return_value=None):
            status, created = self.request("POST", "/api/osint/investigations",
                                           {"target": "nome:Empresa Exemplo", "purpose": "auditoria interna de teste", "async": False})
        self.assertEqual(status, 201)
        status, detected = self.request("POST", "/api/osint/detect", {"value": "123.456.789-09"})
        self.assertEqual((status, detected["type"], detected["scope"]), (200, "cpf", "offline"))
        status, _ = self.request("POST", "/api/osint/detect", {"value": "pessoa:Fulano"})
        self.assertEqual(status, 400)
        status, detected = self.request("POST", "/api/osint/detect", {"value": "example.com"})
        self.assertEqual(detected["type"], "domain")
        status, _ = self.request("POST", f"/api/osint/investigations/{created['id']}/notes", {"body": "ok"})
        self.assertEqual(status, 201)
        status, _ = self.request("PUT", f"/api/osint/investigations/{created['id']}/tags", {"tags": ["a"]})
        self.assertEqual(status, 200)
        status, body = self.request("GET", f"/api/osint/investigations/{created['id']}/export?format=csv")
        self.assertEqual(status, 200)
        status, _ = self.request("POST", "/api/osint/investigations", {"target": "example.com", "purpose": 42})
        self.assertEqual(status, 400)
        status, _ = self.request("DELETE", f"/api/osint/investigations/{created['id']}")
        self.assertEqual(status, 200)
        status, _ = self.request("GET", f"/api/osint/investigations/{created['id']}")
        self.assertEqual(status, 404)


class MigrationBackupTests(unittest.TestCase):
    def test_existing_database_is_backed_up_before_migrating(self):
        with tempfile.TemporaryDirectory() as folder:
            database = Path(folder) / "old.sqlite3"
            db.initialize(database)
            with contextlib.closing(sqlite3.connect(database)) as connection, connection:
                for table in ("registry_history", "registry_people", "registry_auth", "osint_relation_history",
                              "osint_relation_reviews", "osint_notes", "osint_files", "osint_runs", "osint_investigations"):
                    connection.execute(f"DROP TABLE {table}")
                connection.execute("DELETE FROM schema_migrations WHERE description = ?",
                                   ("OSINT Investigation and authorized people registry",))
            self.assertTrue(db.pending_migrations(database))
            db.initialize(database)
            backups = list(Path(folder).glob("old.sqlite3.pre-migration-*.sqlite3"))
            self.assertEqual(len(backups), 1)
            with contextlib.closing(sqlite3.connect(backups[0])) as connection:
                tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
            self.assertNotIn("osint_investigations", tables)
            self.assertFalse(db.pending_migrations(database))
            db.initialize(database)
            self.assertEqual(len(list(Path(folder).glob("old.sqlite3.pre-migration-*.sqlite3"))), 1)


if __name__ == "__main__":
    unittest.main()
