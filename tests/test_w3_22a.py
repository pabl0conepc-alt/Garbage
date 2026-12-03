"""Area 22 ingestion/normalization pipeline: G-1054 to G-1075.

Only this module is exercised. Every fixture is a small local file in a
temporary directory; no network, database or application API is involved.
"""

import base64
import json
import tempfile
import unittest
from pathlib import Path

from garbage_intel import ingest_pipeline as ip


def _schema(name="feed", version="1.0.0", **properties):
    if not properties:
        properties = {
            "id": {"type": "string", "nullable": False},
            "name": {"type": "string"},
        }
    return ip.SchemaDefinition(
        name,
        version,
        {"type": "object", "required": list(properties), "properties": properties},
    )


def _write_jsonl(path, records):
    path.write_text(
        "".join(json.dumps(record, ensure_ascii=False) + "\n" for record in records),
        encoding="utf-8",
    )
    return path


def _pipeline(root, **extra):
    options = {
        "state_path": root / "state.json",
        "errors_path": root / "errors.json",
        "quarantine_path": root / "quarantine.jsonl",
        "unknown_path": root / "unknown.jsonl",
        "fragments_path": root / "fragments.jsonl",
        "batches_path": root / "batches.jsonl",
    }
    options.update(extra)
    return ip.ImportPipeline(**options)


class Area22IngestionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    # G-1054 / G-1055 ----------------------------------------------------
    def test_g1054_encoding_detection_records_choice(self):
        target = self.root / "bom.jsonl"
        target.write_bytes(b"\xef\xbb\xbf" + b'{"id":"a"}\n')
        info = ip.detect_encoding(target)
        self.assertEqual(info.encoding, "utf-8-sig")
        self.assertEqual(info.source, "bom")
        self.assertEqual(info.bom, "UTF-8 BOM")
        self.assertEqual(
            [line.text for line in ip.iter_decoded_lines(target, info)], ['{"id":"a"}']
        )
        plain = _write_jsonl(self.root / "plain.jsonl", [{"id": "b"}])
        self.assertEqual(ip.detect_encoding(plain).encoding, "utf-8")
        self.assertEqual(ip.detect_encoding(plain).source, "strict-utf8")

    def test_g1054_utf16_without_bom_and_low_confidence_fallback(self):
        for encoding in ("utf-16-be", "utf-16-le"):
            with self.subTest(encoding=encoding):
                target = self.root / encoding
                target.write_bytes('{"id":"a"}\n{"id":"b"}\n'.encode(encoding))
                info = ip.detect_encoding(target)
                self.assertEqual(info.encoding, encoding)
                self.assertEqual(info.confidence, "medium")
                self.assertEqual(
                    [line.text for line in ip.iter_decoded_lines(target, info)],
                    ['{"id":"a"}', '{"id":"b"}'],
                )
        raw = self.root / "legacy.jsonl"
        raw.write_bytes(b'{"id":"\x81"}\n')
        fallback = ip.detect_encoding(raw)
        self.assertEqual(fallback.encoding, "cp1252")
        self.assertEqual(fallback.confidence, "low")

    def test_g1055_original_bytes_preserved_on_replacement(self):
        raw = b'{"id":"x\x81y"}\n'
        target = self.root / "lossy.jsonl"
        target.write_bytes(raw)
        info = ip.detect_encoding(target)
        text, replacements, preserved = ip.decode_bytes(raw, info)
        self.assertEqual(replacements, 1)
        self.assertIn("\ufffd", text)
        self.assertEqual(preserved, raw)
        clean, replacements, preserved = ip.decode_bytes(b'{"id":"ok"}\n', info)
        self.assertEqual(replacements, 0)
        self.assertIsNone(preserved)

        schema = _schema(id={"type": "string"})
        pipeline = _pipeline(self.root)
        report = pipeline.run(target, source_id="lossy", schema=schema)
        self.assertEqual(report.accepted, 1)
        self.assertEqual(len(pipeline.fragments), 1)
        stored = pipeline.fragments.entries()[0]
        self.assertEqual(base64.b64decode(stored["raw_base64"]), raw)
        self.assertEqual(stored["reason"], "decoding_replacements")

    # G-1056 / G-1057 ----------------------------------------------------
    def test_g1056_semantic_schema_catalog(self):
        path = self.root / "schemas.json"
        catalog = ip.SchemaCatalog(path)
        first = _schema("events", "1.2.0")
        catalog.register(first)
        catalog.register(_schema("events", "1.3.0"))
        catalog.register(_schema("events", "2.0.0"))
        self.assertEqual(
            catalog.list(), ["events@1.2.0", "events@1.3.0", "events@2.0.0"]
        )
        self.assertEqual(catalog.resolve("events", "1.2").version, "1.2.0")
        self.assertEqual(catalog.resolve("events", "1").version, "1.3.0")
        self.assertEqual(catalog.resolve("events").version, "2.0.0")
        reloaded = ip.SchemaCatalog(path)
        self.assertEqual(
            reloaded.get("events", "1.3.0").fingerprint,
            catalog.get("events", "1.3.0").fingerprint,
        )
        self.assertEqual(
            reloaded.get("events", "1.2.0").fingerprint, first.fingerprint
        )
        with self.assertRaises(ip.SchemaError):
            catalog.register(
                ip.SchemaDefinition(
                    "events", "1.2.0",
                    {"type": "object", "properties": {"id": {"type": "integer"}}},
                )
            )
        with self.assertRaises(ip.IngestError):
            ip.SchemaDefinition("events", "v1", {"type": "object"})

    def test_g1057_json_schema_subset_validation(self):
        schema = {
            "type": "object",
            "required": ["id", "count"],
            "properties": {
                "id": {"type": "string", "minLength": 2, "pattern": "^[a-z]+$"},
                "count": {"type": "integer", "minimum": 1, "maximum": 5},
                "kind": {"enum": ["a", "b"]},
            },
            "additionalProperties": False,
        }
        self.assertEqual(ip.validate_json_schema({"id": "ab", "count": 2}, schema), [])
        codes = {
            item.code
            for item in ip.validate_json_schema(
                {"id": "A", "count": 9, "kind": "c", "extra": 1}, schema
            )
        }
        self.assertTrue({"pattern", "maximum", "enum", "additionalProperties"} <= codes)
        any_of = {"anyOf": [{"type": "integer"}, {"type": "string"}]}
        self.assertEqual(ip.validate_json_schema("x", any_of), [])
        self.assertEqual(
            ip.validate_json_schema([], any_of)[0].code, "anyOf"
        )
        with self.assertRaises(ip.SchemaError):
            ip.validate_json_schema({}, {"$ref": "#/definitions/x"})

    def test_g1057_preflight_before_import(self):
        target = _write_jsonl(
            self.root / "feed.jsonl", [{"id": "a", "name": "ok"}, {"id": "b"}]
        )
        schema = _schema()
        report = ip.preflight_dataset(target, schema=schema)
        self.assertFalse(report.valid)
        self.assertEqual(report.accepted, 1)
        self.assertEqual(report.rejected, 1)
        self.assertEqual(report.violations[0].code, "required")
        pipeline = _pipeline(self.root)
        with self.assertRaises(ip.SchemaError):
            pipeline.run(target, source_id="strict", schema=schema, preflight=True)
        self.assertIsNone(pipeline.snapshot("strict"))

    # G-1058 / G-1059 / G-1060 ------------------------------------------
    def test_g1058_csv_column_rules_and_nullability(self):
        target = self.root / "people.csv"
        target.write_text(
            "id,name\n1,Ana\n2,\n3,Bob\n", encoding="utf-8"
        )
        schema = ip.SchemaDefinition(
            "people",
            "1.0.0",
            {
                "type": "object",
                "required": ["id", "name"],
                "properties": {
                    "id": {"type": "integer", "minimum": 1},
                    "name": {"type": "string", "nullable": False},
                },
            },
        )
        report = ip.preflight_dataset(target, schema=schema)
        self.assertEqual(report.rejected, 1)
        preview = ip.preview_dataset(target, schema=schema)
        self.assertEqual(preview.sample[1]["violations"][0]["code"], "null")
        pipeline = _pipeline(self.root)
        result = pipeline.run(target, source_id="people", schema=schema)
        self.assertEqual((result.accepted, result.rejected), (2, 1))
        self.assertEqual(result.normalized[0].data, {"id": 1, "name": "Ana"})
        bad = _write_jsonl(self.root / "bad.jsonl", [{"id": "x", "name": "a"}])
        preview_bad = ip.preview_dataset(bad, schema=schema)
        self.assertEqual(preview_bad.sample[0]["violations"][0]["code"], "type")

    def test_g1059_duplicate_headers_require_explicit_mapping(self):
        target = self.root / "dup.csv"
        target.write_text("code,code\nA,B\n", encoding="utf-8")
        schema = _schema("codes", first={"type": "string"}, second={"type": "string"})
        header = ip.read_csv_header(target)
        self.assertEqual(header.headers, ("code", "code"))
        self.assertEqual(header.duplicates, {"code": 2})
        with self.assertRaises(ip.DuplicateHeaderError):
            ip.preview_dataset(target, schema=schema)
        mapping = ip.ColumnMapping(
            "codes", "codes", "1.0.0",
            {"code[0]": "first", "code[1]": "second"},
        )
        resolved = ip.resolve_mapping(header.headers, mapping, schema)
        self.assertEqual(resolved, {0: "first", 1: "second"})
        preview = ip.preview_dataset(target, schema=schema, mapping=mapping)
        self.assertEqual(preview.sample[0]["fields"], {"first": '"A"', "second": '"B"'})
        partial = ip.ColumnMapping("codes", "codes", "1.0.0", {"code[0]": "first"})
        with self.assertRaises(ip.DuplicateHeaderError):
            ip.resolve_mapping(header.headers, partial, schema)

    def test_g1060_saved_mapping_catalog(self):
        path = self.root / "mappings.json"
        store = ip.MappingStore(path)
        mapping = ip.ColumnMapping(
            "external", "feed", "1.0.0", {"external_id": "id", "external_name": "name"}
        )
        store.save(mapping)
        self.assertEqual(store.list(), ["external@1.0.0"])
        reloaded = ip.MappingStore(path)
        self.assertEqual(
            reloaded.get("external", "1.0.0").fingerprint, mapping.fingerprint
        )
        self.assertEqual(reloaded.resolve("external").label, "external@1.0.0")
        with self.assertRaises(ip.MappingError):
            store.save(
                ip.ColumnMapping(
                    "external", "feed", "1.0.0",
                    {"external_id": "id", "other": "name"},
                )
            )
        with self.assertRaises(ip.MappingError):
            ip.ColumnMapping("bad", "feed", "1.0.0", {"a": "id", "b": "id"})

    # G-1061 / G-1062 / G-1063 -----------------------------------------
    def test_g1061_bounded_preview_does_not_write(self):
        target = _write_jsonl(
            self.root / "feed.jsonl", [{"id": str(i), "name": "n"} for i in range(20)]
        )
        before = sorted(path.name for path in self.root.iterdir())
        preview = ip.preview_dataset(target, schema=_schema(), max_records=3)
        after = sorted(path.name for path in self.root.iterdir())
        self.assertEqual(before, after)
        self.assertEqual(len(preview.sample), 3)
        self.assertTrue(preview.truncated)
        self.assertEqual(preview.sample[0]["line"], 1)
        self.assertEqual(preview.sample[0]["fields"]["id"], '"0"')
        self.assertEqual(preview.encoding.encoding, "utf-8")

    def test_g1062_accepted_rejected_ignored_counts(self):
        target = self.root / "counts.jsonl"
        target.write_text(
            '{"id":"a","name":"x"}\n\nnot json\n{"id":"b"}\n', encoding="utf-8"
        )
        report = _pipeline(self.root).run(
            target, source_id="counts", schema=_schema(), max_line_bytes=1024
        )
        self.assertEqual((report.accepted, report.rejected, report.ignored), (1, 2, 1))

    def test_g1063_error_report_per_rejected_line(self):
        target = self.root / "errors.jsonl"
        target.write_text(
            '{"id":"a","name":"x"}\n{"id":"b"}\nbroken\n', encoding="utf-8"
        )
        errors_path = self.root / "errors-report.json"
        pipeline = _pipeline(self.root, errors_path=errors_path)
        report = pipeline.run(target, source_id="err", schema=_schema())
        self.assertEqual(report.rejected, 2)
        entries = [json.loads(line) for line in errors_path.read_text().splitlines()]
        self.assertEqual([item["line"] for item in entries], [2, 3])
        self.assertEqual([item["code"] for item in entries], ["required", "parse"])
        self.assertTrue(all(item["message"] for item in entries))
        with self.assertRaises(ip.IngestError):
            ip.write_error_report(self.root / "bad.json", [{"line": 1}])

    # G-1064 / G-1065 / G-1066 ------------------------------------------
    def test_g1064_resume_from_last_confirmed_batch(self):
        target = _write_jsonl(
            self.root / "feed.jsonl", [{"id": str(i), "name": "n"} for i in range(5)]
        )
        options = {
            "state_path": self.root / "state.json",
            "batches_path": self.root / "batches.jsonl",
        }
        first = ip.ImportPipeline(**options).run(
            target, source_id="resume", schema=_schema(), max_records=2, batch_size=2
        )
        self.assertEqual((first.accepted, first.status, first.batch_count), (2, "interrupted", 1))
        second = ip.ImportPipeline(**options).run(
            target, source_id="resume", schema=_schema(), batch_size=2
        )
        self.assertEqual((second.accepted, second.status, second.batch_count), (3, "completed", 3))
        self.assertEqual(second.resumed_from, first.normalized[-1].fragment["offset"] + first.normalized[-1].fragment["length"])
        batches = [json.loads(line) for line in options["batches_path"].read_text().splitlines()]
        self.assertEqual([item["index"] for item in batches], [0, 1, 2])

    def test_g1065_repeated_import_does_not_duplicate(self):
        target = _write_jsonl(
            self.root / "feed.jsonl", [{"id": str(i), "name": "n"} for i in range(3)]
        )
        state_path = self.root / "state.json"
        ip.ImportPipeline(state_path=state_path).run(target, source_id="idem", schema=_schema())
        again = ip.ImportPipeline(state_path=state_path).run(
            target, source_id="idem", schema=_schema(), resume=False
        )
        self.assertEqual(again.accepted, 0)
        self.assertEqual(again.ignored, 3)
        self.assertEqual(len({item.canonical_hash for item in again.normalized}), 0)

    def test_g1066_stable_batch_id_from_manifest(self):
        target = _write_jsonl(self.root / "feed.jsonl", [{"id": "a", "name": "n"}])
        copy = self.root / "copy.jsonl"
        copy.write_bytes(target.read_bytes())
        pipeline = _pipeline(self.root)
        args = dict(source_id="stable", schema=_schema())
        first = pipeline.manifest(target, **args)
        second = pipeline.manifest(copy, **args)
        self.assertEqual(ip.stable_batch_id(first), ip.stable_batch_id(second))
        changed = pipeline.manifest(
            target, source_id="stable", schema=_schema(version="1.0.1")
        )
        self.assertNotEqual(ip.stable_batch_id(first), ip.stable_batch_id(changed))
        self.assertEqual(pipeline.run(target, **args).batch_id, ip.stable_batch_id(first))
        stateful = ip.ImportPipeline(state_path=self.root / "s2.json")
        stateful.run(target, **args)
        with self.assertRaises(ip.ResumeError):
            stateful.run(target, source_id="stable", schema=_schema(version="1.0.1"))

    # G-1067 / G-1068 / G-1069 / G-1070 --------------------------------
    def test_g1067_field_level_provenance(self):
        target = _write_jsonl(self.root / "feed.jsonl", [{"id": " a ", "name": " X "}])
        pipeline = _pipeline(self.root, parser_version="3.1.4")
        report = pipeline.run(
            target, source_id="prov", schema=_schema(), transform_labels=["trim"]
        )
        record = report.normalized[0]
        for name in ("id", "name"):
            provenance = record.provenance[name]
            self.assertEqual(provenance["schema"], "feed@1.0.0")
            self.assertEqual(provenance["parser"], "3.1.4")
            self.assertEqual(provenance["transform"], "trim@1.0.0")
        self.assertEqual(record.data["id"], "a")

    def test_g1068_raw_fragment_reference(self):
        target = _write_jsonl(self.root / "feed.jsonl", [{"id": "a", "name": "n"}])
        raw = target.read_bytes()
        report = _pipeline(self.root).run(target, source_id="ref", schema=_schema())
        fragment = report.normalized[0].fragment
        self.assertEqual(fragment["offset"], 0)
        self.assertEqual(fragment["length"], len(raw))
        import hashlib


        self.assertEqual(fragment["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(fragment["first_line"], 1)
        self.assertTrue(fragment["ref"].startswith(fragment["sha256"]))
        self.assertNotIn("raw", report.normalized[0].data)

    def test_g1069_unknown_object_store(self):
        target = _write_jsonl(
            self.root / "feed.jsonl", [{"id": "a", "name": "n", "extra": {"x": 1}}]
        )
        pipeline = _pipeline(self.root)
        report = pipeline.run(target, source_id="unknown", schema=_schema())
        self.assertEqual(report.unknown_count, 1)
        entry = pipeline.unknown.entries()[0]
        self.assertEqual(entry["field"], "extra")
        self.assertEqual(entry["value"], {"x": 1})
        self.assertEqual(entry["reason"], "field_not_in_schema")
        self.assertEqual(
            [json.loads(line) for line in (self.root / "unknown.jsonl").read_text().splitlines()],
            [entry],
        )
        self.assertEqual(report.normalized[0].data, {"id": "a", "name": "n"})

    def test_g1070_warning_for_discarded_field(self):
        target = _write_jsonl(
            self.root / "feed.jsonl",
            [{"id": "a", "name": "n", "a": 1, "b": 2}],
        )
        report = _pipeline(self.root).run(target, source_id="warn", schema=_schema())
        warnings = report.warnings
        self.assertEqual(len(warnings), 2)
        self.assertEqual({item["code"] for item in warnings}, {"UNKNOWN_FIELD_DISCARDED"})
        self.assertEqual({item["field"] for item in warnings}, {"a", "b"})
        self.assertTrue(all(item["line"] == 1 for item in warnings))

    # G-1071 / G-1072 / G-1073 -----------------------------------------
    def test_g1071_quarantine_structurally_invalid_records(self):
        target = self.root / "feed.jsonl"
        target.write_text('{"id":"a","name":"ok"}\n{"id":"b"}\n\nnot json\n')
        pipeline = _pipeline(self.root)
        report = pipeline.run(target, source_id="quar", schema=_schema())
        self.assertEqual(report.rejected, 2)
        self.assertEqual(len(pipeline.quarantine), 2)
        entries = pipeline.quarantine.entries()
        self.assertEqual([entry.line for entry in entries], [2, 4])
        self.assertEqual(entries[0].reasons[0]["code"], "required")
        self.assertEqual(entries[1].reasons[0]["code"], "parse")
        self.assertTrue(all(entry.raw_base64 for entry in entries))
        self.assertEqual(entries[0].batch_id, report.batch_id)

    def test_g1072_quarantine_inspection(self):
        target = self.root / "feed.jsonl"
        target.write_text('{"id":"a"}\n{"id":"b"}\n')
        pipeline = _pipeline(self.root)
        pipeline.run(target, source_id="inspect", schema=_schema())
        by_code = pipeline.quarantine.inspect(code="required")
        by_line = pipeline.quarantine.inspect(line=2)
        self.assertEqual(len(by_code), 2)
        self.assertEqual(len(by_line), 1)
        self.assertEqual(by_line[0]["line"], 2)
        stored = ip.inspect_quarantine(self.root / "quarantine.jsonl", code="required")
        self.assertEqual(len(stored), 2)
        self.assertEqual(len(pipeline.quarantine.inspect(limit=1)), 1)

    def test_g1073_reprocess_only_affected_records(self):
        target = self.root / "people.csv"
        target.write_text("id,label,label\n1,Ana,x\n2,,y\n", encoding="utf-8")
        schema = ip.SchemaDefinition(
            "people",
            "1.0.0",
            {
                "type": "object",
                "required": ["id", "name", "tag"],
                "properties": {
                    "id": {"type": "integer"},
                    "name": {"type": "string", "nullable": False},
                    "tag": {"type": "string"},
                },
            },
        )
        old = ip.ColumnMapping(
            "old", "people", "1.0.0",
            {"id": "id", "label[1]": "name", "label[2]": "tag"},
        )
        pipeline = _pipeline(self.root)
        report = pipeline.run(target, source_id="csv", schema=schema, mapping=old)
        self.assertEqual((report.accepted, report.rejected), (1, 1))
        self.assertEqual([entry.line for entry in pipeline.quarantine.entries()], [3])
        new = ip.ColumnMapping(
            "new", "people", "1.0.0",
            {"id": "id", "label[1]": "tag", "label[2]": "name"},
        )
        out = self.root / "quarantine-fixed.jsonl"
        result = ip.reprocess_quarantine(
            self.root / "quarantine.jsonl",
            schema=schema, mapping=new, output_path=out,
        )
        self.assertEqual(result["affected"], [3])
        self.assertEqual(result["accepted"], 1)
        self.assertEqual(result["remaining"], 0)
        self.assertEqual(result["records"][0]["data"], {"id": 2, "name": "y", "tag": None})
        self.assertEqual(out.read_text().strip(), "")

    # G-1074 / G-1075 ---------------------------------------------------
    def test_g1074_versioned_transforms_and_comparison(self):
        registry = ip.TransformRegistry()
        self.assertIn("trim@1.0.0", registry.labels())
        registry.register(ip.Transform("slug", "1.0.0", lambda v: v.lower().replace(" ", "-")))
        registry.register(ip.Transform("slug", "1.1.0", lambda v: v.lower().replace(" ", "_")))
        self.assertEqual(registry.get("slug").version, "1.1.0")
        self.assertEqual(registry.get("slug", "1.0.0").fn("A B"), "a-b")
        result = ip.compare_transforms(
            {"title": " A B "}, registry, ["trim"], ["trim", "slug@1.0.0"]
        )
        self.assertFalse(result["equal"])
        self.assertEqual(result["changed_fields"], ["title"])
        self.assertEqual(result["right"]["title"], "a-b")
        self.assertEqual(
            result, ip.compare_transforms({"title": " A B "}, registry, ["trim"], ["trim", "slug@1.0.0"])
        )
        with self.assertRaises(ip.IngestError):
            registry.apply_chain(["missing"], {"a": "b"})

    def test_g1075_canonical_hash_without_overwriting_raw(self):
        self.assertEqual(ip.canonical_hash({"a": 1, "b": 2}), ip.canonical_hash({"b": 2, "a": 1}))
        with self.assertRaises(ip.IngestError):
            ip.canonical_hash({"a": float("nan")})
        target = _write_jsonl(self.root / "feed.jsonl", [{"id": "a", "name": "n"}])
        original = target.read_bytes()
        report = _pipeline(self.root).run(target, source_id="hash", schema=_schema())
        record = report.normalized[0]
        self.assertEqual(record.canonical_hash, ip.canonical_hash(record.data))
        self.assertNotIn("raw", record.data)
        self.assertIn("ref", record.fragment)
        self.assertEqual(target.read_bytes(), original)

    # Guards -------------------------------------------------------------
    def test_bounded_inputs_and_offline_stdlib_only(self):
        with self.assertRaises(ip.IngestError):
            ip.detect_encoding(self.root / "feed.jsonl", sample_bytes=0)
        with self.assertRaises(ip.IngestError):
            ip.canonical_hash(object())
        source = Path(ip.__file__).read_text(encoding="utf-8")
        for forbidden in ("import socket", "import requests", "urllib.request", "pyarrow"):
            self.assertNotIn(forbidden, source)

    def test_csv_multiline_quoted_field_keeps_raw_reference(self):
        target = self.root / "multi.csv"
        # Bytes, not text: write_text would translate newlines to CRLF on
        # Windows and change the offsets this test measures.
        target.write_bytes(b'id,note\n1,"line one\nline two"\n')
        schema = ip.SchemaDefinition(
            "notes", "1.0.0",
            {"type": "object", "required": ["id", "note"],
             "properties": {"id": {"type": "integer"}, "note": {"type": "string"}}},
        )
        pipeline = _pipeline(self.root)
        report = pipeline.run(target, source_id="multi", schema=schema)
        self.assertEqual(report.accepted, 1)
        record = report.normalized[0]
        self.assertEqual(record.data["note"], "line one\nline two")
        self.assertEqual((record.fragment["first_line"], record.fragment["last_line"]), (2, 3))
        self.assertEqual(record.fragment["length"], len(target.read_bytes()) - len("id,note\n"))


if __name__ == "__main__":
    unittest.main()
