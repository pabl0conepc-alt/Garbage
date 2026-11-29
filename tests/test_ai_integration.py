"""AI integration hardening: offline guard, masked errors, request limits and
state preserved across a restart.

Every provider call is replaced by a fake: these tests open no socket, resolve
no name and contact no real host, including the "local" provider case.
"""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from garbage_intel import ai_agent, assistant, intel, intel_keys, llm, offline_guard
from garbage_intel.db import initialize
from garbage_intel.entities import create_entity, list_entities
from garbage_intel.net import FetchResult
from garbage_intel.workspace import update_settings

KEY = "sk-or-v1-0123456789abcdef0123456789abcdef"
API_URL = "https://openrouter.ai/api/v1"


def tool_reply(content="", calls=()):
    tool_calls = [
        {"id": f"call-{index}", "type": "function", "function": {"name": name, "arguments": json.dumps(arguments)}}
        for index, (name, arguments) in enumerate(calls)
    ]
    return {"choices": [{"message": {"role": "assistant", "content": content, "tool_calls": tool_calls or None}}]}


class Base(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.database = str(Path(self.directory.name) / "ai-integration.db")
        initialize(self.database)
        guard = offline_guard.get_guard()
        guard.reset()
        self.addCleanup(guard.reset)
        update_settings(self.database, {
            "ai.provider": "openai-compatible", "ai.base_url": API_URL, "ai.model": "example/model-1",
        })
        intel_keys.set_key(self.database, "ai", KEY)

    def response(self, payload, status=200, url=API_URL + "/chat/completions"):
        body = json.dumps(payload).encode("utf-8")
        return FetchResult(url=url, final_url=url, status=status, headers={}, body=body,
                           sha256="", address="", elapsed_ms=1)

    def assistant_ready(self):
        original_start, original_fetch = assistant.START, assistant.FETCH
        assistant.START = lambda work: work()
        self.addCleanup(setattr, assistant, "START", original_start)
        self.addCleanup(setattr, assistant, "FETCH", original_fetch)


class OfflineGuardTests(Base):
    def test_remote_provider_is_refused_before_fetch(self):
        def fetch(*args, **kwargs):
            self.fail("no fetch may happen while offline mode is on")

        with patch.object(llm, "FETCH", fetch), patch.object(llm, "is_local_endpoint", lambda url: False):
            offline_guard.enable()
            with self.assertRaises(llm.LLMError) as caught:
                llm.chat(self.database, "s", [{"role": "user", "content": "x"}])
        self.assertIn("rede desativada", str(caught.exception))
        report = offline_guard.egress_report()
        self.assertEqual(report["blocked_attempts"], 1)
        self.assertEqual(report["by_label"].get(llm.NETWORK_LABEL), 1)

    def test_local_provider_cannot_bypass_the_guard(self):
        update_settings(self.database, {"ai.base_url": "http://127.0.0.1:11434/v1"})
        made = []

        class Connection:
            def __init__(self, *args, **kwargs):
                made.append(args)

        with patch.object(llm.http.client, "HTTPConnection", Connection), \
             patch.object(llm.http.client, "HTTPSConnection", Connection):
            offline_guard.enable()
            with self.assertRaises(llm.LLMError):
                llm.chat(self.database, "s", [{"role": "user", "content": "x"}])
        self.assertEqual(made, [])  # the raw socket path used to fail open
        self.assertEqual(offline_guard.egress_report()["blocked_attempts"], 1)

    def test_no_dns_lookup_while_offline(self):
        update_settings(self.database, {"ai.base_url": "https://model.lan/v1"})

        def resolver(*args, **kwargs):
            self.fail("offline mode must not resolve provider names")

        with patch.object(llm.socket, "getaddrinfo", resolver):
            offline_guard.enable()
            with self.assertRaises(llm.LLMError):
                llm.chat(self.database, "s", [{"role": "user", "content": "x"}])

    def test_model_catalogue_is_guarded(self):
        original_cache = dict(assistant._MODELS_CACHE)
        assistant._MODELS_CACHE.update(at=0.0, items=[])
        self.addCleanup(lambda: assistant._MODELS_CACHE.update(original_cache))

        def fetch(*args, **kwargs):
            self.fail("the model catalogue must not be fetched while offline")

        with patch.object(assistant, "FETCH", fetch):
            offline_guard.enable()
            with self.assertRaises(assistant.AssistantError):
                assistant.list_models()
        self.assertEqual(offline_guard.egress_report()["blocked_attempts"], 1)

    def test_status_reports_offline_mode_without_a_call(self):
        offline_guard.enable()
        self.assertTrue(assistant.status(self.database)["offline"])


class MaskingTests(Base):
    def test_provider_echo_is_masked_at_the_client(self):
        def fetch(url, **options):
            return self.response({"error": {"message": f"bad key {KEY}"}}, status=401)

        with patch.object(llm, "FETCH", fetch), patch.object(llm, "is_local_endpoint", lambda url: False):
            with self.assertRaises(llm.LLMError) as caught:
                llm.chat(self.database, "s", [{"role": "user", "content": "x"}])
        self.assertIn("refused the key", str(caught.exception))
        self.assertNotIn(KEY, str(caught.exception))

    def test_agent_errors_never_carry_the_key(self):
        def broken(*args, **kwargs):
            raise llm.LLMError(f"provider said: bad key {KEY}")

        with patch.object(llm, "chat", broken):
            session = ai_agent.start_session(self.database, {"question": "q"}, wait=True)
            checked = ai_agent.test_connection(self.database)
        self.assertEqual(ai_agent.get_session(self.database, session["id"])["status"], "error")
        self.assertNotIn(KEY, ai_agent.get_session(self.database, session["id"])["error"])
        self.assertFalse(checked["ok"])
        self.assertNotIn(KEY, checked["error"])

    def test_assistant_errors_never_carry_the_key(self):
        self.assistant_ready()
        seen = []

        def fetch(url, **kwargs):
            seen.append(json.loads(kwargs["body"]))
            if len(seen) == 1:
                return self.response({"error": {"message": f"bad key {KEY}"}}, status=401)
            return self.response(tool_reply("Pronto."))

        assistant.FETCH = fetch
        with patch.object(llm, "is_local_endpoint", lambda url: False):
            conversation = assistant.start_conversation(self.database, "oi")
        self.assertEqual(conversation["status"], "error")
        self.assertNotIn(KEY, conversation["error"])
        self.assertNotIn(KEY, json.dumps(assistant.get_conversation(self.database, conversation["id"])))


class RequestLimitTests(Base):
    def test_chat_bounds_messages_context_tokens_and_answer(self):
        seen = []

        def fetch(url, **options):
            seen.append(json.loads(options["body"]))
            return self.response({"choices": [{"message": {"content": "x" * (llm.MAX_OUTPUT_CHARS + 500)}}]})

        messages = [{"role": "user", "content": "a" * 50_000} for _ in range(120)]
        messages.append({"role": "assistant", "content": "y" * 1_000, "tool_calls": [
            {"id": "c-1", "type": "function", "function": {"name": "f", "arguments": "z" * 20_000}}
        ]})
        with patch.object(llm, "FETCH", fetch), patch.object(llm, "is_local_endpoint", lambda url: False):
            answer = llm.chat(self.database, "s" * 30_000, messages, max_tokens=10 ** 9)

        payload = seen[0]
        self.assertEqual(payload["max_tokens"], llm.MAX_TOKENS)
        self.assertLessEqual(len(payload["messages"]), llm.MAX_REQUEST_MESSAGES + 1)
        total = sum(len(str(item.get("content") or "")) for item in payload["messages"])
        self.assertLessEqual(total, llm.MAX_CONTEXT_CHARS)
        self.assertLessEqual(len(payload["messages"][-1]["content"]), llm.MAX_MESSAGE_CHARS)
        self.assertLessEqual(len(payload["messages"][-1]["tool_calls"][0]["function"]["arguments"]),
                             llm.MAX_TOOL_ARGUMENTS_CHARS)
        self.assertEqual(len(answer), llm.MAX_OUTPUT_CHARS)

    def test_chat_with_tools_bounds_tools_and_tokens(self):
        seen = []

        def fetch(url, **options):
            seen.append(json.loads(options["body"]))
            return self.response(tool_reply("ok"))

        tools = [{"type": "function", "function": {"name": f"t{i}", "description": "d", "parameters": {}}}
                 for i in range(llm.MAX_TOOL_CALLS + 40)]
        with patch.object(llm, "FETCH", fetch), patch.object(llm, "is_local_endpoint", lambda url: False):
            result = llm.chat_with_tools(self.database, [{"role": "user", "content": "x"}], tools,
                                         max_tokens=0, fetch=fetch)
        self.assertEqual(result["content"], "ok")
        self.assertEqual(len(seen[0]["tools"]), llm.MAX_TOOL_CALLS)
        self.assertEqual(seen[0]["max_tokens"], 1)


class RestartStateTests(Base):
    def test_pending_confirmation_survives_restart(self):
        self.assistant_ready()
        entity = create_entity(self.database, entity_type="domain", name="example.org", identifier="example.org")
        replies = [
            tool_reply("", [("delete_entity", {"entity_id": entity["id"]})]),
            tool_reply("Pronto."),
        ]
        seen = []

        def fetch(url, **kwargs):
            seen.append(json.loads(kwargs["body"]))
            return self.response(replies.pop(0))

        assistant.FETCH = fetch
        with patch.object(llm, "is_local_endpoint", lambda url: False):
            conversation = assistant.start_conversation(self.database, "apaga example.org")
            self.assertEqual(conversation["status"], "waiting")
            pending_id = conversation["messages"][-1]["id"]

            recovered = assistant.recover(self.database)
            self.assertEqual(recovered["waiting"], 1)
            restored = assistant.get_conversation(self.database, conversation["id"])
            self.assertEqual(restored["status"], "waiting")
            self.assertEqual(len(restored["messages"]), len(conversation["messages"]))
            self.assertEqual(restored["messages"][-1]["action"]["status"], "pending")

            done = assistant.confirm(self.database, conversation["id"], pending_id, True)
        self.assertEqual(done["status"], "idle")
        self.assertEqual(done["messages"][-2]["action"]["status"], "done")
        self.assertEqual(list_entities(self.database)["total"], 0)

    def test_investigator_resumes_from_saved_steps(self):
        update_settings(self.database, {"intel.allow_network": "true"})
        run = {"id": "run-1", "result_count": 1, "results": [
            {"status": "ok", "result_type": "dns-a", "connector_id": "fake", "value": "192.0.2.10"},
        ]}

        def first_chat(database, system, messages, max_tokens=4096):
            if len(messages) == 1:
                return '{"action": "query", "value": "example.com", "reason": "start"}'
            raise llm.LLMError("provider stopped")

        with patch.object(llm, "chat", first_chat), patch.object(intel, "run_query", lambda *a, **k: run):
            session = ai_agent.start_session(self.database, {"question": "q", "max_steps": 3}, wait=True)
        saved = ai_agent.get_session(self.database, session["id"])
        self.assertEqual(saved["status"], "error")
        self.assertEqual(len(saved["steps"]), 1)
        self.assertIn("192.0.2.10", saved["steps"][0]["result_text"])

        # Simulate a process that died before closing the running row.
        ai_agent._save(self.database, session["id"], status="running", error="")
        self.assertEqual(assistant.recover(self.database)["interrupted_sessions"], 1)
        saved = ai_agent.get_session(self.database, session["id"])
        self.assertEqual(saved["status"], ai_agent.INTERRUPTED)
        self.assertEqual(len(saved["steps"]), 1)

        transcripts = []

        def resumed_chat(database, system, messages, max_tokens=4096):
            transcripts.append([dict(item) for item in messages])
            if len(transcripts) == 1:
                return '{"action": "query", "value": "example.com", "reason": "again"}'
            return '{"action": "finish", "report": "done"}'

        with patch.object(llm, "chat", resumed_chat), \
             patch.object(intel, "run_query", lambda *a, **k: self.fail("a saved query must not run twice")):
            resumed = ai_agent.resume_session(self.database, session["id"], wait=True)
        self.assertEqual(resumed["status"], "done")
        self.assertEqual(resumed["report"], "done")
        self.assertEqual([step["status"] for step in resumed["steps"]], ["ok", "skipped"])
        self.assertIn("192.0.2.10", transcripts[0][2]["content"])
        with self.assertRaises(Exception):
            ai_agent.resume_session(self.database, session["id"])


if __name__ == "__main__":
    unittest.main()
