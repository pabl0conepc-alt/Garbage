"""Sandbox controls for local plugins.

All plugins used here are inert text files; no suspicious code is executed.
The child protocol and the broker are exercised with in-process fakes.
"""

import base64
import hashlib
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from garbage_intel import intel, plugin_runner, plugins
from garbage_intel.db import initialize
from garbage_intel.errors import ConflictError, ValidationError
from garbage_intel.intel import run_query
from garbage_intel.net import FetchResult, NetworkError, NetworkPolicyError

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "plugins" / "idn-inspect"
TOKEN = "a" * 32
SAFE_CODE = "def run(ctx):\n    return []\n"


def write_plugin(root, plugin_id, *, manifest=None, files=None):
    """Create an inert plugin folder; nothing here is imported or run."""
    folder = root / plugin_id
    folder.mkdir(exist_ok=True)
    data = {
        "id": plugin_id,
        "name": plugin_id,
        "version": "1.0",
        "description": "inert test plugin",
        "accepts": ["domain"],
    }
    data.update(manifest or {})
    (folder / "plugin.json").write_text(json.dumps(data), encoding="utf-8")
    (folder / "main.py").write_text(SAFE_CODE, encoding="utf-8")
    for name, content in (files or {}).items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return folder


def manifest_for(plugin_id="probe", **permissions):
    data = {"id": plugin_id, "name": "Probe", "version": "1.0", "description": "inert", "accepts": ["domain"]}
    if permissions:
        data["permissions"] = permissions
    return plugins.validate_manifest(data)


def fetch_result(url, body=b"ok"):
    return FetchResult(url, url, 200, {"content-type": "text/plain"}, body,
                       hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [])


class SandboxTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)
        self.database = str(self.base / "sandbox.sqlite3")
        self.root = self.base / "plugins"
        self.root.mkdir()
        patcher = patch.dict(os.environ, {"GARBAGE_PLUGINS_DIR": str(self.root)})
        patcher.start()
        self.addCleanup(patcher.stop)
        initialize(self.database)
        intel.RATE_LIMITER.reset()

    def tearDown(self):
        for plugin_id in list(plugins._LOADED):
            plugins._unload(plugin_id)
        self.temporary.cleanup()

    def item(self, folder):
        return next(item for item in plugins.list_plugins(self.database)["items"] if item["folder"] == folder)


class ManifestTests(SandboxTestCase):
    def test_valid_example_still_passes(self):
        raw = json.loads((EXAMPLE / "plugin.json").read_text(encoding="utf-8"))
        manifest = plugins.validate_manifest(raw)
        self.assertEqual(manifest["id"], "idn-inspect")
        self.assertEqual(manifest["permissions"]["max_requests"], 10)
        self.assertEqual(manifest["permissions"]["network"], [])

    def test_duplicate_keys_are_rejected(self):
        folder = self.root / "dupkeys"
        folder.mkdir()
        (folder / "plugin.json").write_text('{"id": "first", "id": "second"}', encoding="utf-8")
        (folder / "main.py").write_text(SAFE_CODE, encoding="utf-8")
        item = self.item("dupkeys")
        self.assertEqual(item["state"], "invalid")
        self.assertIn("duplicate manifest field", item["error"])

    def test_oversized_and_non_utf8_manifests_are_rejected(self):
        for name, content, expected in (
            ("huge", b"{}" + b" " * 70_000, "KiB"),
            ("binary", b'{"id": "\xff"}', "UTF-8"),
            ("nan", b'{"id": "nan", "permissions": {"timeout_seconds": NaN}}', "JSON constant"),
        ):
            folder = self.root / name
            folder.mkdir()
            (folder / "plugin.json").write_bytes(content)
            item = self.item(name)
            self.assertEqual(item["state"], "invalid")
            self.assertIn(expected, item["error"])

    def test_fields_and_permissions_are_strict(self):
        base = {"id": "strict", "name": "x", "version": "1", "description": "d", "accepts": ["domain"]}
        for change, expected in (
            ({"permissions": {"sniff": True}}, "permissions may only hold"),
            ({"permissions": {"contacts_target": "yes"}}, "contacts_target"),
            ({"permissions": {"network": ["127.0.0.1"]}}, "permissions.network"),
            ({"accepts": ["person"]}, "accepts must list"),
            ({"outputs": [{"result_type": "who", "entity_type": "person"}]}, "non-personal"),
            ({"entry": "../escape.py"}, "entry must be"),
        ):
            with self.subTest(change=change), self.assertRaises(ValidationError) as raised:
                plugins.validate_manifest({**base, **change})
            self.assertIn(expected, str(raised.exception))


class DigestTests(SandboxTestCase):
    def test_digest_covers_every_file(self):
        folder = write_plugin(self.root, "dataful", files={"rules.json": '{"v": 1}'})
        raw = (folder / "plugin.json").read_bytes()
        first = plugins._code_digest(folder, raw)
        (folder / "rules.json").write_text('{"v": 2}', encoding="utf-8")
        second = plugins._code_digest(folder, (folder / "plugin.json").read_bytes())
        self.assertEqual(len(first), 64)
        self.assertNotEqual(first, second)

    @unittest.skipUnless(hasattr(os, "symlink"), "symlinks unavailable")
    def test_symlinks_are_rejected(self):
        folder = write_plugin(self.root, "linked")
        os.symlink(str(self.base / "outside.py"), folder / "alias.py")
        item = self.item("linked")
        self.assertEqual(item["state"], "invalid")
        self.assertIn("symlink", item["error"])

    def test_duplicate_ids_are_rejected(self):
        write_plugin(self.root, "first", manifest={"id": "shared"})
        write_plugin(self.root, "second", manifest={"id": "shared"})
        for folder in ("first", "second"):
            item = self.item(folder)
            self.assertEqual(item["state"], "invalid")
            self.assertIn("duplicate plugin id", item["error"])


class ApprovalTests(SandboxTestCase):
    def test_malformed_digest_is_refused(self):
        write_plugin(self.root, "approvable")
        for value in ("", "abc", "0" * 63, "g" * 64, 123):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                plugins.enable(self.database, "approvable", sha256=value)

    def test_wrong_digest_does_not_approve(self):
        write_plugin(self.root, "approvable")
        with self.assertRaises(ConflictError):
            plugins.enable(self.database, "approvable", sha256="0" * 64)
        self.assertEqual(self.item("approvable")["state"], "disabled")
        self.assertNotIn("plugin-approvable", {item.connector_id for item in intel.connectors()})

    def test_uppercase_digest_is_accepted(self):
        folder = write_plugin(self.root, "approvable")
        digest = plugins._code_digest(folder, (folder / "plugin.json").read_bytes())
        plugins.enable(self.database, "approvable", sha256=digest.upper())
        self.assertEqual(self.item("approvable")["state"], "enabled")

    def test_example_plugin_still_runs(self):
        shutil.copytree(EXAMPLE, self.root / "idn-inspect")
        self.assertEqual(self.item("idn-inspect")["state"], "disabled")
        plugins.enable(self.database, "idn-inspect", sha256=self.item("idn-inspect")["sha256"])
        spoof = "pаypal.com".encode("idna").decode()
        run = run_query(self.database, value=spoof, connector_ids=["plugin-idn-inspect"])
        results = {item["result_type"]: item for item in run["results"]}
        self.assertEqual(run["sources"][0]["status"], "ok")
        self.assertEqual(results["ascii-lookalike"]["value"], "paypal.com")


class BrokerTests(SandboxTestCase):
    def test_no_network_permission(self):
        reply = plugins._broker(manifest_for(), {"id": 1, "url": "https://api.example.org/x"}, 1)
        self.assertIn("no network", reply["error"])

    def test_request_limit_does_not_call_fetch(self):
        with patch.object(plugins, "FETCH", side_effect=AssertionError("must not fetch")) as fetch:
            reply = plugins._broker(manifest_for(max_requests=1, network=["api.example.org"]),
                                    {"id": 1, "url": "https://api.example.org/x"}, 2)
        self.assertIn("request limit", reply["error"])
        fetch.assert_not_called()

    def test_malformed_request_is_refused(self):
        manifest = manifest_for(network=["api.example.org"])
        for request, expected in (
            ({"id": 0, "url": "https://api.example.org/"}, "invalid request id"),
            ({"id": 1, "url": "https://api.example.org/" + "x" * 5000}, "invalid request url"),
        ):
            with self.subTest(expected=expected), patch.object(plugins, "FETCH") as fetch:
                reply = plugins._broker(manifest, request, 1)
            self.assertIn(expected, reply["error"])
            fetch.assert_not_called()

    def test_allowlist_and_sensitive_headers(self):
        manifest = manifest_for(network=["api.example.org"], max_requests=3)
        calls = []

        def fake(url, **options):
            calls.append((url, options))
            return fetch_result(url)

        with patch.object(plugins, "FETCH", fake):
            reply = plugins._broker(manifest, {
                "id": 2,
                "url": "https://api.example.org/lookup",
                "headers": {"Cookie": "secret", "Authorization": "Bearer x", "X-Trace": "ok"},
            }, 1)
        self.assertEqual(reply["id"], 2)
        self.assertEqual(base64.b64decode(reply["body_base64"]), b"ok")
        self.assertEqual(calls[0][1]["allowed_hosts"], ("api.example.org",))
        self.assertEqual(calls[0][1]["headers"], {"X-Trace": "ok"})
        self.assertLessEqual(calls[0][1]["max_bytes"], plugins._fetch_bytes(manifest))

    def test_policy_error_is_returned_to_the_child(self):
        manifest = manifest_for(network=["api.example.org"])
        with patch.object(plugins, "FETCH", side_effect=NetworkPolicyError("host is not allowed: elsewhere.example")):
            reply = plugins._broker(manifest, {"id": 3, "url": "https://elsewhere.example/x"}, 1)
        self.assertIn("not allowed", reply["error"])

    def test_protocol_limits_leave_room_for_one_reply(self):
        manifest = manifest_for(max_output_kb=256, max_requests=10)
        line_limit, total_limit = plugins._protocol_limits(manifest)
        encoded = base64.b64encode(b"x" * plugins._fetch_bytes(manifest))
        self.assertGreater(line_limit, len(encoded))
        self.assertGreater(total_limit, line_limit)


class ProtocolTests(SandboxTestCase):
    def test_session_token_and_request_id_are_required(self):
        good = json.dumps({"op": "fetch", "id": 1, "url": "https://api.example.org/", "token": TOKEN})
        self.assertEqual(plugins._decode_message(good, TOKEN, 1)["op"], "fetch")
        for line, expected in (
            (good.replace(TOKEN, "forged"), "broke the protocol"),
            (good, "broke the protocol"),  # wrong expected id
            ('{"op": "result", "findings": []}', "broke the protocol"),  # no token
            ('{"op": "nope", "token": "' + TOKEN + '"}', "broke the protocol"),
            ('{"op": "result", "findings": [], "token": "' + TOKEN + '", "x": NaN}', "broke the protocol"),
        ):
            with self.subTest(line=line), self.assertRaises(NetworkError) as raised:
                plugins._decode_message(line, TOKEN, 2)
            self.assertIn(expected, str(raised.exception))


class FakeStream:
    def __init__(self, lines=()):
        self.lines = list(lines)
        self.writes = []
        self.closed = False

    def write(self, text):
        self.writes.append(text)

    def flush(self):
        pass

    def __iter__(self):
        return iter(self.lines)

    def close(self):
        self.closed = True


class FakeProcess:
    def __init__(self, lines):
        self.pid = 424242
        self.stdin = FakeStream()
        self.stdout = FakeStream(lines)
        self.stderr = FakeStream()
        self.killed = False
        self.waited = None

    def poll(self):
        return 0 if self.killed else None

    def kill(self):
        self.killed = True

    def wait(self, timeout=None):
        self.waited = timeout
        return 0


class ExecutionTests(SandboxTestCase):
    def run_execute(self, lines, manifest=None):
        manifest = manifest or manifest_for("fake", network=["api.example.org"], max_requests=2, timeout_seconds=2)
        process = FakeProcess(lines)
        with patch.object(plugins.secrets, "token_hex", return_value=TOKEN), \
             patch.object(plugins.subprocess, "Popen", return_value=process) as popen, \
             patch.object(plugins, "_runner_source", return_value="# inert fake runner"), \
             patch.object(plugins.os, "killpg", create=True) as killpg:
            findings = plugins.execute(manifest, self.root, "domain", "example.org")
        return findings, process, popen, killpg

    def test_brokered_result_and_process_group_cleanup(self):
        lines = [
            json.dumps({"op": "fetch", "id": 1, "url": "https://api.example.org/lookup", "token": TOKEN}) + "\n",
            json.dumps({"op": "result", "findings": [{"result_type": "ok", "value": "yes"}], "token": TOKEN}) + "\n",
        ]
        with patch.object(plugins, "FETCH", side_effect=lambda url, **kw: fetch_result(url)):
            findings, process, popen, killpg = self.run_execute(lines)
        self.assertEqual([item.result_type for item in findings], ["ok"])
        self.assertEqual(json.loads(process.stdin.writes[0])["token"], TOKEN)
        self.assertEqual(json.loads(process.stdin.writes[1])["id"], 1)
        self.assertEqual(popen.call_args.kwargs["start_new_session"], os.name == "posix")
        self.assertIn("memory_mb", json.loads(process.stdin.writes[0]))
        if os.name == "posix":
            killpg.assert_called_once()

    def test_forged_result_is_rejected(self):
        lines = [json.dumps({"op": "result", "findings": [], "token": "forged"}) + "\n"]
        with self.assertRaises(NetworkError) as raised:
            self.run_execute(lines)
        self.assertIn("broke the protocol", str(raised.exception))

    def test_duplicate_request_id_is_rejected(self):
        line = json.dumps({"op": "fetch", "id": 1, "url": "https://api.example.org/x", "token": TOKEN}) + "\n"
        with self.assertRaises(NetworkError) as raised:
            self.run_execute([line, line])
        self.assertIn("broke the protocol", str(raised.exception))


class RunnerTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "POSIX resource limits")
    def test_resource_limits_are_computed_without_changing_the_process(self):
        applied = plugin_runner._limits(
            {"timeout": 5, "memory_mb": 128, "file_kb": 512},
            setrlimit=lambda limit, values: None,
        )
        self.assertEqual(applied.get("RLIMIT_AS"), 128 * 1024 * 1024)
        self.assertEqual(applied.get("RLIMIT_CPU"), 7)
        self.assertEqual(applied.get("RLIMIT_FSIZE"), 512 * 1024)
        self.assertEqual(applied.get("RLIMIT_CORE"), 0)

    def test_context_fetch_uses_token_and_counts_requests(self):
        replies = [
            json.dumps({"id": 1, "status": 200, "headers": {}, "final_url": "https://api.example.org/x",
                        "body_base64": base64.b64encode(b"ok").decode()}) + "\n",
            json.dumps({"id": 2, "error": "host is not allowed: elsewhere.example"}) + "\n",
        ]

        class FakeIn:
            def __init__(self, lines):
                self.lines = iter(lines)

            def readline(self, limit=None):
                return next(self.lines, "")

        out = FakeStream()
        context = plugin_runner.Context({"input": {"type": "domain", "value": "example.org"},
                                         "token": TOKEN, "max_requests": 2})
        with patch.object(plugin_runner, "PROTOCOL_IN", FakeIn(replies)), \
             patch.object(plugin_runner, "PROTOCOL_OUT", out):
            response = context.fetch("https://api.example.org/x", {"X-Trace": "v"})
            self.assertEqual(response.text(), "ok")
            sent = json.loads(out.writes[0])
            self.assertEqual((sent["op"], sent["id"], sent["token"]), ("fetch", 1, TOKEN))
            self.assertEqual(sent["headers"], {"X-Trace": "v"})
            with self.assertRaises(RuntimeError) as raised:
                context.fetch("https://elsewhere.example/x")
            self.assertIn("not allowed", str(raised.exception))
            with self.assertRaises(RuntimeError) as raised:
                context.fetch("https://api.example.org/y")
            self.assertIn("request limit", str(raised.exception))

    def test_send_tags_messages_and_refuses_non_json_numbers(self):
        out = FakeStream()
        with patch.object(plugin_runner, "PROTOCOL_OUT", out):
            plugin_runner.send({"op": "result", "findings": []}, TOKEN)
            self.assertEqual(json.loads(out.writes[0])["token"], TOKEN)
            with self.assertRaises(ValueError):
                plugin_runner.send({"op": "result", "findings": [float("nan")]}, TOKEN)

    def test_environment_is_minimal(self):
        environment = plugins._environment()
        self.assertNotIn("PATH", environment)
        self.assertNotIn("HOME", environment)
        self.assertNotIn("GARBAGE_PLUGINS_DIR", environment)
        self.assertEqual(environment["PYTHONDONTWRITEBYTECODE"], "1")


class CleaningTests(unittest.TestCase):
    def test_findings_are_bounded_and_sanitised(self):
        raw = [
            {"result_type": "ok", "value": "x" * 3000, "data": {"big": "z" * 9000},
             "source_url": "javascript:alert(1)"},
            {"result_type": "bad type", "value": "ignored"},
            "not a dict",
            {"result_type": "number", "value": 7},
        ] + [{"result_type": "filler", "value": str(index)} for index in range(250)]
        findings = plugins._clean_findings(manifest_for("clean"), raw)
        # The cap is applied to the raw list, before invalid entries are dropped.
        self.assertEqual(len(findings), plugins.MAX_FINDINGS - 2)
        self.assertEqual(len(findings[0].value), 2000)
        self.assertEqual(findings[0].source_url, "")
        self.assertIn("over 8000", findings[0].data["note"])
        self.assertEqual([item.result_type for item in findings[1:3]], ["number", "filler"])


if __name__ == "__main__":
    unittest.main()
