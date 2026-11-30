"""G-1178 / G-1179: composite-key, invalidating parser cache."""

import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from garbage_intel.parser_cache import ParserCache, make_key


class ParserCacheKeyTests(unittest.TestCase):
    def test_key_composes_bytes_version_and_canonical_options(self):
        first = make_key(b"input", parser_version="v1", options={"a": 1, "b": {"x": 2}})
        reordered = make_key(
            b"input", parser_version="v1", options={"b": {"x": 2}, "a": 1}
        )
        self.assertEqual(first, reordered)

        self.assertNotEqual(
            first.identifier, make_key(b"other", parser_version="v1", options={"a": 1, "b": {"x": 2}}).identifier
        )
        self.assertNotEqual(
            first.identifier, make_key(b"input", parser_version="v2", options={"a": 1, "b": {"x": 2}}).identifier
        )
        self.assertNotEqual(
            first.identifier, make_key(b"input", parser_version="v1", options={"a": 2, "b": {"x": 2}}).identifier
        )

    def test_key_components_are_hashes_and_never_raw_input(self):
        key = make_key(b"TOPSECRET-INPUT", parser_version="v1", options={"flag": True})
        payload = json.dumps(asdict(key)).encode("utf-8")
        self.assertNotIn(b"TOPSECRET-INPUT", payload)
        self.assertEqual(len(key.input_sha256), 64)
        self.assertEqual(len(key.options_sha256), 64)
        self.assertEqual(key.identifier, str(key))

    def test_invalid_key_arguments(self):
        with self.assertRaises(ValueError):
            make_key(b"input", parser_version="")
        with self.assertRaises(TypeError):
            make_key("not-bytes", parser_version="v1")

    def test_defaults_and_limit_validation(self):
        with self.assertRaises(ValueError):
            ParserCache(max_entries=0)
        with self.assertRaises(ValueError):
            ParserCache(max_size_bytes=0)


class ParserCacheBehaviourTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.cache = ParserCache(Path(self.directory.name) / "cache", max_entries=64)

    def tearDown(self):
        self.directory.cleanup()

    def test_hit_miss_and_sentinel_for_cached_none(self):
        missing = object()
        self.assertIs(self.cache.get(b"doc", parser_version="v1", default=missing), missing)
        self.cache.put(b"doc", {"result": 42}, parser_version="v1")
        self.assertEqual(
            self.cache.get(b"doc", parser_version="v1"), {"result": 42}
        )
        self.assertIs(self.cache.get(b"other", parser_version="v1", default=missing), missing)

        self.cache.put(b"empty", None, parser_version="v1")
        self.assertIsNone(self.cache.get(b"empty", parser_version="v1"))
        self.assertIs(self.cache.get(b"empty", parser_version="v1", default=missing), None)

    def test_metadata_has_timestamps_and_no_raw_content(self):
        key = self.cache.put(
            b"TOPSECRET-INPUT", {"summary": "ok"}, parser_version="v1"
        )
        metadata = self.cache.metadata(key)
        self.assertIsNotNone(metadata)
        self.assertNotIn("payload", metadata)
        self.assertEqual(metadata["input_sha256"], key.input_sha256)
        self.assertEqual(metadata["options_sha256"], key.options_sha256)
        self.assertEqual(metadata["parser_version"], "v1")
        self.assertEqual(metadata["size_bytes"], len(json.dumps({"summary": "ok"}, separators=(",", ":"), sort_keys=True)))
        for field in ("created_at", "last_access"):
            # "Z" is accepted by fromisoformat only from Python 3.11.
            self.assertIsInstance(datetime.fromisoformat(metadata[field].replace("Z", "+00:00")), datetime)

        entry_bytes = (Path(self.directory.name) / "cache" / f"{key.identifier}.cache").read_bytes()
        self.assertNotIn(b"TOPSECRET-INPUT", entry_bytes)

        before = metadata["last_access"]
        self.cache.get(b"TOPSECRET-INPUT", parser_version="v1")
        refreshed = self.cache.metadata(key)
        self.assertGreater(refreshed["access_seq"], metadata["access_seq"])
        self.assertGreaterEqual(refreshed["last_access"], before)
        self.assertEqual(refreshed["created_at"], metadata["created_at"])

    def test_corrupt_entry_is_treated_as_miss_and_removed(self):
        key = make_key(b"broken", parser_version="v1")
        path = Path(self.directory.name) / "cache" / f"{key.identifier}.cache"
        path.write_text("{not json", encoding="utf-8")
        self.assertIsNone(self.cache.get(b"broken", parser_version="v1"))
        self.assertFalse(path.exists())
        self.assertEqual(len(self.cache), 0)

    def test_clear_removes_all_entries(self):
        self.cache.put(b"a", 1, parser_version="v1")
        self.cache.put(b"b", 2, parser_version="v2")
        self.assertEqual(self.cache.clear(), 2)
        self.assertEqual(len(self.cache), 0)
        self.assertEqual(self.cache.clear(), 0)


class ParserCacheInvalidationTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.cache = ParserCache(Path(self.directory.name) / "cache", max_entries=64)

    def tearDown(self):
        self.directory.cleanup()

    def test_changing_any_factor_misses_without_global_purge(self):
        self.cache.put(b"bytes-1", "v1a", parser_version="1.0", options={"mode": "fast"})
        self.assertEqual(
            self.cache.get(b"bytes-1", parser_version="1.0", options={"mode": "fast"}), "v1a"
        )
        self.assertIsNone(self.cache.get(b"bytes-2", parser_version="1.0", options={"mode": "fast"}))
        self.assertIsNone(self.cache.get(b"bytes-1", parser_version="1.1", options={"mode": "fast"}))
        self.assertIsNone(self.cache.get(b"bytes-1", parser_version="1.0", options={"mode": "safe"}))
        self.assertEqual(
            self.cache.get(b"bytes-1", parser_version="1.0", options={"mode": "fast"}), "v1a"
        )

    def test_invalidate_only_removes_the_exact_variant(self):
        key_a = self.cache.put(b"a", 1, parser_version="v1", options={"x": 1})
        key_b = self.cache.put(b"a", 2, parser_version="v1", options={"x": 2})
        self.assertTrue(
            self.cache.invalidate(b"a", parser_version="v1", options={"x": 1})
        )
        self.assertFalse(
            self.cache.invalidate(b"a", parser_version="v1", options={"x": 1})
        )
        self.assertIsNone(self.cache.get(b"a", parser_version="v1", options={"x": 1}))
        self.assertEqual(self.cache.get(b"a", parser_version="v1", options={"x": 2}), 2)
        self.assertEqual(len(self.cache), 1)

        self.cache.put(b"a", 1, parser_version="v1", options={"x": 1})
        self.assertIsNotNone(self.cache.metadata(key_a))
        self.assertTrue(self.cache.invalidate(key_b))

    def test_reput_replaces_value_for_same_key(self):
        self.cache.put(b"a", "old", parser_version="v1")
        key = self.cache.put(b"a", "new", parser_version="v1")
        self.assertEqual(self.cache.get(b"a", parser_version="v1"), "new")
        self.assertEqual(len(self.cache), 1)
        self.assertEqual(self.cache.metadata(key)["key"], key.identifier)

    def test_invalidate_by_bytes_requires_version(self):
        with self.assertRaises(ValueError):
            self.cache.invalidate(b"a")


class ParserCacheLruTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.directory.cleanup()

    def test_entry_limit_evicts_least_recently_used(self):
        cache = ParserCache(Path(self.directory.name) / "entries", max_entries=2)
        cache.put(b"a", "a", parser_version="v1")
        cache.put(b"b", "b", parser_version="v1")
        cache.get(b"a", parser_version="v1")  # refresh a, b becomes LRU
        cache.put(b"c", "c", parser_version="v1")

        self.assertEqual(cache.stats()["entries"], 2)
        self.assertIsNone(cache.get(b"b", parser_version="v1"))
        self.assertEqual(cache.get(b"a", parser_version="v1"), "a")
        self.assertEqual(cache.get(b"c", parser_version="v1"), "c")

    def test_size_limit_evicts_least_recently_used(self):
        # A string of ten "x" serializes to 12 bytes in the default JSON codec.
        cache = ParserCache(
            Path(self.directory.name) / "bytes", max_entries=10, max_size_bytes=36
        )
        for name in ("a", "b", "c"):
            cache.put(name.encode(), "x" * 10, parser_version="v1")
        self.assertEqual(cache.stats()["total_bytes"], 36)

        cache.get(b"a", parser_version="v1")  # refresh a
        cache.put(b"d", "x" * 10, parser_version="v1")  # evicts b
        self.assertEqual(cache.stats()["entries"], 3)
        self.assertEqual(cache.stats()["total_bytes"], 36)
        self.assertIsNone(cache.get(b"b", parser_version="v1"))
        self.assertEqual(cache.get(b"a", parser_version="v1"), "x" * 10)
        self.assertEqual(cache.get(b"c", parser_version="v1"), "x" * 10)
        self.assertEqual(cache.get(b"d", parser_version="v1"), "x" * 10)

    def test_single_oversized_value_is_rejected_without_writing(self):
        cache = ParserCache(
            Path(self.directory.name) / "oversized", max_size_bytes=4
        )
        with self.assertRaises(ValueError):
            cache.put(b"a", "x" * 10, parser_version="v1")
        self.assertEqual(len(cache), 0)


class ParserCacheConcurrencyTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.directory.cleanup()

    def test_parallel_put_and_get_are_consistent(self):
        cache = ParserCache(Path(self.directory.name) / "threads", max_entries=256)
        payloads = {f"doc-{index}".encode(): {"index": index} for index in range(40)}

        def worker(item):
            data, value = item
            cache.put(data, value, parser_version="v1", options={"thread": True})
            return cache.get(data, parser_version="v1", options={"thread": True})

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(worker, payloads.items()))

        self.assertEqual(results, list(payloads.values()))
        self.assertEqual(len(cache), len(payloads))
        self.assertEqual(cache.stats()["total_bytes"], sum(
            len(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8"))
            for value in payloads.values()
        ))

        def reader(item):
            data, value = item
            return cache.get(data, parser_version="v1", options={"thread": True}) == value

        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertTrue(all(pool.map(reader, payloads.items())))

    def test_parallel_writes_to_same_key_leave_a_valid_entry(self):
        cache = ParserCache(Path(self.directory.name) / "same-key", max_entries=8)
        key = make_key(b"shared", parser_version="v1")

        def writer(index):
            cache.put(b"shared", index, parser_version="v1")
            return index

        with ThreadPoolExecutor(max_workers=8) as pool:
            written = list(pool.map(writer, range(30)))

        value = cache.get(b"shared", parser_version="v1")
        self.assertIn(value, written)
        self.assertIsNotNone(cache.metadata(key))
        self.assertEqual(len(cache), 1)


if __name__ == "__main__":
    unittest.main()
