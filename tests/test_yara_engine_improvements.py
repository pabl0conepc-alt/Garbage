"""Hardening of the YARA subset engine: validation, limits and cache.

Uses only synthetic rule sources and bytes; no external samples are executed.
"""

from __future__ import annotations

import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from garbage_intel.errors import ValidationError
from garbage_intel.modules import yara_engine as ye
from garbage_intel.modules import yara_rules
from garbage_intel.store import initialize

SOURCE = 'rule hit { strings: $a = "needle" condition: $a }'


class ValidationTests(unittest.TestCase):
    def assertRejects(self, source, fragment, *, line=None, rule=None, hint=None):
        with self.assertRaises(ye.YaraError) as caught:
            ye.compile_rules(source)
        error = caught.exception
        self.assertIn(fragment, str(error))
        if line is not None:
            self.assertEqual(error.line, line)
        if rule is not None:
            self.assertEqual(error.rule, rule)
        if hint is not None:
            self.assertIn(hint, error.hint)

    def test_bad_source_types_and_empty_source(self):
        self.assertRejects(b"rule a { condition: true }", "must be a string")
        self.assertRejects("   \n", "empty", hint="rule")
        self.assertRejects('rule a { condition: true }\x00', "NUL byte", line=1)

    def test_source_size_limit_is_actionable(self):
        source = "rule a { condition: true }\n//" + "x" * ye.MAX_SOURCE
        self.assertRejects(source, "exceeds", hint="split")

    def test_parser_errors_carry_rule_and_hint(self):
        self.assertRejects(
            'rule alpha\n{\n strings:\n $a = "x"\n condition:\n $b\n}',
            "undefined string $b", line=6, rule="alpha", hint="$b",
        )
        self.assertRejects('rule a { strings: $a = "x" bogus condition: $a }', "unsupported string modifier 'bogus'", rule="a")
        self.assertRejects('rule a { meta: x = 1 x = 2 condition: true }', "duplicate meta key 'x'", rule="a")
        self.assertRejects('rule a { meta: x = maybe condition: true }', "invalid value for meta 'x'", hint="quoted string")
        self.assertRejects("rule " + "a" * 129 + " { condition: true }", "longer than 128")
        self.assertRejects('import "pe"\nrule a { condition: true }', "modules and includes", line=1, hint="subset")
        self.assertRejects('rule a { strings: $a = "x" }', "expected 'condition'", rule="a")

    def test_rendered_error_keeps_line_prefix(self):
        with self.assertRaises(ye.YaraError) as caught:
            ye.compile_rules('rule a { conditions: true }')
        self.assertTrue(str(caught.exception).startswith("line 1: rule 'a': "))


class LimitTests(unittest.TestCase):
    def test_rule_limit_is_checked_before_the_next_body(self):
        source = "\n".join(f"rule r{i} {{ condition: true }}" for i in range(ye.MAX_RULES + 1))
        with self.assertRaises(ye.YaraError) as caught:
            ye.compile_rules(source)
        self.assertIn(str(ye.MAX_RULES), str(caught.exception))
        self.assertIn("split", caught.exception.hint)

    def test_global_string_limit(self):
        source = (
            'rule a { strings: $a = "1" $b = "2" condition: true } '
            'rule b { strings: $c = "3" $d = "4" condition: true }'
        )
        with patch.object(ye, "MAX_STRINGS", 3):
            with self.assertRaises(ye.YaraError) as caught:
                ye.compile_rules(source)
        self.assertIn("more than 3 strings", str(caught.exception))
        self.assertEqual(caught.exception.rule, "b")

    def test_per_rule_string_limit(self):
        source = 'rule a { strings: $a = "1" $b = "2" $c = "3" condition: true }'
        with patch.object(ye, "MAX_STRINGS_PER_RULE", 2):
            with self.assertRaises(ye.YaraError) as caught:
                ye.compile_rules(source)
        self.assertIn("more than 2 strings in one rule", str(caught.exception))

    def test_match_cap_is_reported_not_an_error(self):
        ruleset = ye.compile_rules('rule cap { strings: $a = "a" condition: #a >= 10000 }')
        result = ye.scan(ruleset, b"a" * (ye.MAX_MATCHES_PER_STRING + 5))
        self.assertEqual(len(result["matches"]), 1)
        self.assertEqual(result["capped_strings"], ["cap:$a"])
        self.assertEqual(result["matches"][0]["strings"][0]["count"], ye.MAX_MATCHES_PER_STRING)


class CompilationCacheTests(unittest.TestCase):
    def setUp(self):
        # The workspace cache is process-wide: earlier analyses may have filled
        # it, so start from a known state before asserting its counters.
        yara_rules.clear_compilation_cache()
        self.cache = ye.CompilationCache(max_entries=3)

    def test_cache_is_opt_in_and_hits_are_detached(self):
        self.assertEqual(ye.compile_rules(SOURCE).rules[0].name, "hit")
        self.assertEqual(yara_rules.COMPILATION_CACHE.stats()["entries"], 0)

        first = self.cache.compile(SOURCE)
        self.assertEqual(self.cache.stats()["entries"], 1)
        second = self.cache.compile(SOURCE)
        self.assertIsNot(first, second)
        self.assertIsNot(first.rules[0], second.rules[0])
        self.assertEqual(self.cache.stats()["hits"], 1)

        second.rules[0].meta["changed"] = True
        second.rules[0].tags.append("changed")
        third = self.cache.compile(SOURCE)
        self.assertNotIn("changed", third.rules[0].meta)
        self.assertEqual(third.rules[0].tags, [])

    def test_key_changes_with_source_and_engine_version(self):
        key = ye.source_key(SOURCE)
        self.assertEqual(key, ye.source_key(SOURCE))
        self.assertNotEqual(key, ye.source_key(SOURCE + "\n"))
        with patch.object(ye, "CACHE_FORMAT_VERSION", "test-stamp"):
            self.assertNotEqual(key, ye.source_key(SOURCE))

        self.cache.compile(SOURCE)
        with patch.object(ye, "CACHE_FORMAT_VERSION", "test-stamp"):
            self.cache.compile(SOURCE)
        self.assertEqual(self.cache.stats()["entries"], 2)
        self.assertEqual(self.cache.stats()["hits"], 0)

    def test_lru_eviction_and_clear(self):
        sources = [
            'rule r0 { condition: true }',
            'rule r1 { condition: true }',
            'rule r2 { condition: true }',
            'rule r3 { condition: true }',
        ]
        for source in sources:
            self.cache.compile(source)
        self.assertEqual(self.cache.stats()["entries"], 3)
        self.assertIsNone(self.cache.get(sources[0]))
        self.assertIsNotNone(self.cache.get(sources[2]))
        self.assertEqual(self.cache.clear(), 3)
        self.assertEqual(len(self.cache), 0)

    def test_errors_are_not_cached(self):
        with self.assertRaises(ye.YaraError):
            self.cache.compile('rule bad { strings: $a = "x" condition: $b }')
        self.assertEqual(self.cache.stats()["entries"], 0)
        self.assertEqual(self.cache.stats()["misses"], 1)
        with self.assertRaises(TypeError):
            ye.compile_rules(SOURCE, cache=object())

    def test_concurrent_compiles_share_one_entry(self):
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(self.cache.compile, [SOURCE] * 16))
        self.assertEqual([item.rules[0].name for item in results], ["hit"] * 16)
        self.assertEqual(self.cache.stats()["entries"], 1)


class IsolationTests(unittest.TestCase):
    def test_precompiled_ruleset_is_used_even_when_source_is_invalid(self):
        source = "this is not YARA at all"
        ruleset = ye.compile_rules(SOURCE)
        outcome = ye.run_isolated(
            [("id", "set", source)], b"hay needle hay", timeout=10,
            compiled={"id": (ye.source_key(source), ruleset)},
        )
        self.assertFalse(outcome["timed_out"])
        entry = outcome["rulesets"][0]
        self.assertEqual(entry["error"], "")
        self.assertEqual(entry["matches"][0]["rule"], "hit")

    def test_stale_or_malformed_compiled_entry_falls_back_to_source(self):
        ruleset = ye.compile_rules('rule stale { condition: false }')
        for compiled in (
            {"id": ("wrong-key", ruleset)},
            {"id": "not-a-pair"},
            {},
        ):
            with self.subTest(compiled=compiled):
                outcome = ye.run_isolated(
                    [("id", "set", SOURCE)], b"hay needle hay", timeout=10, compiled=compiled
                )
                self.assertFalse(outcome["timed_out"])
                self.assertEqual(outcome["rulesets"][0]["error"], "")
                self.assertEqual(outcome["rulesets"][0]["matches"][0]["rule"], "hit")

    def test_worker_starts_when_main_module_is_not_importable(self):
        """A harness that feeds code via stdin must still get scan results.

        ``spawn`` re-imports ``__main__`` in the child. A pseudo path such as
        ``<stdin>`` makes that preparation fail, so the worker never sends a
        result and ``run_isolated`` degrades to an empty (zero-match) scan.
        """

        main = sys.modules["__main__"]
        with patch.object(main, "__file__", "<stdin>", create=True), patch.object(
            main, "__spec__", None, create=True
        ):
            outcome = ye.run_isolated(
                [("id", "set", SOURCE)], b"hay needle hay", timeout=10
            )
        self.assertFalse(outcome["timed_out"])
        entry = outcome["rulesets"][0]
        self.assertEqual(entry["error"], "")
        self.assertEqual([match["rule"] for match in entry["matches"]], ["hit"])

    def test_one_bad_ruleset_does_not_hide_the_others(self):
        bad = 'rule broken { strings: $a = "x" condition: $b }'
        good = 'rule ok { strings: $a = "y" condition: $a }'
        outcome = ye.run_isolated([("bad", "bad", bad), ("good", "good", good)], b"y", timeout=10)
        self.assertFalse(outcome["timed_out"])
        broken, okay = outcome["rulesets"]
        self.assertEqual(broken["matches"], [])
        self.assertIn("undefined string $b", broken["error"])
        self.assertEqual(broken["rule"], "broken")
        self.assertTrue(broken["hint"])
        self.assertEqual(okay["matches"][0]["rule"], "ok")

    def test_timeout_is_never_a_clean_result(self):
        source = "rule slow { strings: $a = /[a-z]*[a-z]*[a-z]*[a-z]*X/ condition: $a }"
        started = time.monotonic()
        outcome = ye.run_isolated([("id", "slow", source)], b"a" * 200_000, timeout=0.4)
        self.assertTrue(outcome["timed_out"])
        self.assertEqual(outcome["rulesets"][0]["matches"], [])
        self.assertIn("stopped after", outcome["rulesets"][0]["error"])
        self.assertLess(time.monotonic() - started, 10)


class WorkspaceIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.database = str(Path(self.directory.name) / "yara.sqlite3")
        initialize(self.database)
        yara_rules.clear_compilation_cache()

    def tearDown(self):
        self.directory.cleanup()

    def test_validation_returns_structured_context_and_uses_cache(self):
        bad = 'rule a {\n strings:\n $a = "x"\n condition:\n $b\n}'
        checked = yara_rules.check_source(bad)
        self.assertFalse(checked["valid"])
        self.assertEqual(checked["rule"], "a")
        self.assertEqual(checked["line"], 5)
        self.assertTrue(checked["hint"])
        self.assertEqual(checked["rules"], [])
        with self.assertRaises(ValidationError):
            yara_rules.create_ruleset(self.database, name="Bad", source=bad)

        created = yara_rules.create_ruleset(self.database, name="Good", source=SOURCE)
        self.assertEqual(created["rule_names"], ["hit"])
        self.assertEqual(yara_rules.COMPILATION_CACHE.stats()["entries"], 1)
        before = yara_rules.COMPILATION_CACHE.stats()["misses"]
        self.assertTrue(yara_rules.check_source(SOURCE)["valid"])
        self.assertEqual(yara_rules.COMPILATION_CACHE.stats()["misses"], before)
        self.assertTrue(yara_rules.check_source(SOURCE, cache=None)["valid"])
        self.assertEqual(yara_rules.COMPILATION_CACHE.stats()["misses"], before)

    def test_scan_with_enabled_reuses_cache_and_survives_a_clear(self):
        yara_rules.create_ruleset(self.database, name="Set", source=SOURCE)
        first = yara_rules.scan_with_enabled(self.database, b"hay needle hay")
        self.assertEqual(first["match_count"], 1)
        self.assertEqual(yara_rules.COMPILATION_CACHE.stats()["entries"], 1)

        yara_rules.clear_compilation_cache()
        second = yara_rules.scan_with_enabled(self.database, b"hay needle hay")
        self.assertEqual(second["match_count"], 1)
        self.assertEqual(second["engine"], "garbage-yara-subset")

    def test_test_source_reports_hint_or_result(self):
        tested = yara_rules.test_source(SOURCE, b"hay needle hay")
        self.assertTrue(tested["valid"])
        self.assertEqual(tested["result"]["matches"][0]["rule"], "hit")
        self.assertFalse(tested["result"]["timed_out"])

        bad = yara_rules.test_source('rule a { strings: $a = "x" condition: $b }', b"x")
        self.assertFalse(bad["valid"])
        self.assertEqual(bad["rule"], "a")
        self.assertTrue(bad["hint"])
        self.assertIsNone(bad["result"])


if __name__ == "__main__":
    unittest.main()
