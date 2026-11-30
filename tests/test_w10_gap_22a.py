"""W10 gap closure for catalogue area 22 (G-1051..G-1075).

For every ID this suite checks: (a) implementation present, (b) the public API
docstring cites the ID, (c) a nominal scenario succeeds, (d) the source files
are restored in ``wave-3`` and cover the ID, and (e) the modules stay offline /
stdlib-only with the documented non-goals. The three files lost to the
``-s ours`` merge (module, doc and nominal suite) are guarded here.

Affected tests only::

    python3 -m unittest tests.test_bulk_import tests.test_w3_22a tests.test_w10_gap_22a
"""

from __future__ import annotations

import ast
import base64
import inspect
import json
import pathlib
import re
import tempfile
import unittest

from garbage_intel import bulk_import
from garbage_intel import ingest_pipeline as ip
from tests.test_bulk_import import _parquet_bytes
from tests.test_w3_22a import _pipeline, _schema, _write_jsonl

ROOT = pathlib.Path(__file__).resolve().parent.parent
ALL_IDS = [f"G-{number}" for number in range(1051, 1076)]

# Primary public symbol implementing each idea, used for the nominal checks.
PRIMARY = {
    "G-1051": (bulk_import, "iter_jsonl"),
    "G-1052": (bulk_import, "read_parquet_metadata"),
    "G-1053": (bulk_import, "IncrementalReader"),
    "G-1054": (ip, "detect_encoding"),
    "G-1055": (ip, "decode_bytes"),
    "G-1056": (ip, "SchemaCatalog"),
    "G-1057": (ip, "preflight_dataset"),
    "G-1058": (ip, "map_record"),
    "G-1059": (ip, "read_csv_header"),
    "G-1060": (ip, "MappingStore"),
    "G-1061": (ip, "preview_dataset"),
    "G-1062": (ip, "ImportReport"),
    "G-1063": (ip, "write_error_report"),
    "G-1064": (ip, "ImportPipeline"),
    "G-1065": (ip, "ImportPipeline"),
    "G-1066": (ip, "stable_batch_id"),
    "G-1067": (ip, "NormalizedRecord"),
    "G-1068": (ip, "RawFragment"),
    "G-1069": (ip, "UnknownStore"),
    "G-1070": (ip, "NormalizedRecord"),
    "G-1071": (ip, "Quarantine"),
    "G-1072": (ip, "inspect_quarantine"),
    "G-1073": (ip, "reprocess_quarantine"),
    "G-1074": (ip, "compare_transforms"),
    "G-1075": (ip, "canonical_hash"),
}

# Every public API that must carry an ID tag in its docstring, including the
# methods and data classes that previously only inherited a module-level tag.
TAG_MAP = {
    bulk_import: {
        "iter_jsonl": ("G-1051",),
        "read_parquet_metadata": ("G-1052",),
        "IncrementalReader": ("G-1053",),
        "ReaderState": ("G-1053",),
    },
    ip: {
        "Violation": ("G-1057",),
        "canonical_json": ("G-1075",),
        "canonical_hash": ("G-1075",),
        "stable_batch_id": ("G-1066",),
        "parse_semver": ("G-1056",),
        "validate_schema_document": ("G-1056",),
        "validate_json_schema": ("G-1057",),
        "SchemaDefinition": ("G-1056",),
        "SchemaCatalog": ("G-1056",),
        "EncodingInfo": ("G-1054",),
        "detect_encoding": ("G-1054",),
        "detect_format": ("G-1054",),
        "decode_bytes": ("G-1055",),
        "DecodedLine": ("G-1055",),
        "iter_decoded_lines": ("G-1055",),
        "decoded_line": ("G-1055",),
        "RecordCandidate": ("G-1055",),
        "iter_raw_records": ("G-1055",),
        "CsvHeader": ("G-1059",),
        "read_csv_header": ("G-1059",),
        "positional_key": ("G-1059",),
        "ColumnMapping": ("G-1060",),
        "identity_mapping": ("G-1060",),
        "resolve_mapping": ("G-1059",),
        "MappingResult": ("G-1058",),
        "map_record": ("G-1058",),
        "MappingStore": ("G-1060",),
        "Transform": ("G-1074",),
        "TransformRegistry": ("G-1074",),
        "compare_transforms": ("G-1074",),
        "RawFragment": ("G-1055", "G-1068"),
        "RawFragmentStore": ("G-1055", "G-1068"),
        "UnknownStore": ("G-1069",),
        "Preview": ("G-1061",),
        "preview_dataset": ("G-1061",),
        "PreflightReport": ("G-1057",),
        "preflight_dataset": ("G-1057",),
        "QuarantineEntry": ("G-1071",),
        "Quarantine": ("G-1071",),
        "inspect_quarantine": ("G-1072",),
        "NormalizedRecord": ("G-1067", "G-1070"),
        "reprocess_quarantine": ("G-1073",),
        "ImportReport": ("G-1062", "G-1063"),
        "write_error_report": ("G-1063",),
        "ImportPipeline": ("G-1062", "G-1064", "G-1065"),
    },
}

METHOD_TAGS = {
    (ip, "ImportPipeline", "snapshot"): ("G-1064",),
    (ip, "ImportPipeline", "manifest"): ("G-1066",),
    (ip, "ImportPipeline", "run"): ("G-1062", "G-1064", "G-1065"),
    (ip, "Quarantine", "inspect"): ("G-1072",),
}

# Network / subprocess / third-party artifacts are non-goals. Local filesystem
# imports (os, pathlib) are legitimate: all artifacts are explicit local paths.
FORBIDDEN_IMPORTS = {
    "http", "requests", "socket", "subprocess", "urllib.request", "pyarrow",
}
FORBIDDEN_CALLS = {"exec", "eval", "system", "popen", "urlopen"}


class ContractTests(unittest.TestCase):
    def test_every_public_symbol_cites_its_id(self):
        """(b): no public API in the two area-22 modules loses its tag."""
        for module, mapping in TAG_MAP.items():
            for name, expected in mapping.items():
                with self.subTest(module=module.__name__, symbol=name):
                    symbol = getattr(module, name, None)
                    self.assertTrue(callable(symbol) or inspect.isclass(symbol))
                    doc = inspect.getdoc(symbol) or ""
                    for gap_id in expected:
                        self.assertIn(gap_id, doc, f"{name} must cite {gap_id}")
        for module, cls_name, method, expected in (
            (*key, tags) for key, tags in METHOD_TAGS.items()
        ):
            with self.subTest(symbol=f"{cls_name}.{method}"):
                doc = inspect.getdoc(getattr(getattr(module, cls_name), method)) or ""
                for gap_id in expected:
                    self.assertIn(gap_id, doc, f"{cls_name}.{method} must cite {gap_id}")

    def test_all_25_ids_are_tagged(self):
        """(a)+(b): the union of all docstrings covers every ID in the block."""
        tagged: set[str] = set()
        for module, mapping in TAG_MAP.items():
            for name in mapping:
                tagged.update(re.findall(r"G-10\d\d", inspect.getdoc(getattr(module, name)) or ""))
        for cls_name, method in (("ImportPipeline", "snapshot"), ("ImportPipeline", "manifest"),
                                 ("ImportPipeline", "run"), ("Quarantine", "inspect")):
            tagged.update(re.findall(r"G-10\d\d", inspect.getdoc(getattr(getattr(ip, cls_name), method)) or ""))
        self.assertEqual(set(ALL_IDS) - tagged, set())

    def test_restored_files_exist_and_cover_every_id(self):
        """(d): module, doc and nominal suite survived the wave-3 merges."""
        doc = (ROOT / "docs" / "W3_22A.md").read_text(encoding="utf-8")
        bulk_doc = (ROOT / "docs" / "BULK_IMPORT.md").read_text(encoding="utf-8")
        suite = (ROOT / "tests" / "test_w3_22a.py").read_text(encoding="utf-8")
        self.assertTrue((ROOT / "garbage_intel" / "ingest_pipeline.py").is_file())
        for gap_id in ALL_IDS[:3]:
            with self.subTest(bulk_id=gap_id):
                self.assertIn(gap_id, bulk_doc)
        for gap_id in ALL_IDS[3:]:
            with self.subTest(id=gap_id):
                self.assertIn(gap_id, doc)
                self.assertIn(gap_id, suite)
        self.assertIn("Limites honestos", doc)
        self.assertGreaterEqual(suite.count("def test_"), 26)

    def test_modules_are_offline_stdlib_only(self):
        """(e): no network/subprocess/third-party imports or dynamic calls."""
        for module in (bulk_import, ip):
            tree = ast.parse(pathlib.Path(module.__file__).read_text(encoding="utf-8"))
            imports: set[str] = set()
            calls: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imports.update(alias.name.split(".")[0] for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imports.add(node.module.split(".")[0])
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    calls.add(node.func.id)
            with self.subTest(module=module.__name__):
                self.assertFalse(imports & FORBIDDEN_IMPORTS, imports & FORBIDDEN_IMPORTS)
                self.assertFalse(calls & FORBIDDEN_CALLS, calls & FORBIDDEN_CALLS)


class NominalTests(unittest.TestCase):
    """One successful scenario per ID, on synthetic local files only."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _feed(self):
        return _write_jsonl(self.root / "feed.jsonl", [
            {"id": "a", "name": "Ana"}, {"id": "b", "name": "Bruno"},
        ])

    def test_g1051_jsonl_stream(self):
        target = self._feed()
        self.assertEqual(list(bulk_import.iter_jsonl(target)), [
            {"id": "a", "name": "Ana"}, {"id": "b", "name": "Bruno"},
        ])

    def test_g1052_parquet_footer(self):
        target = self.root / "set.parquet"
        target.write_bytes(_parquet_bytes())
        self.assertEqual(bulk_import.read_parquet_metadata(target)["num_rows"], 42)

    def test_g1053_incremental_reader(self):
        target = self.root / "grow.jsonl"
        target.write_text('{"n":1}\n', encoding="utf-8")
        reader = bulk_import.IncrementalReader(self.root / "state.json")
        self.assertEqual(reader.read_new(target), [{"n": 1}])
        with target.open("a", encoding="utf-8") as handle:
            handle.write('{"n":2}\n')
        self.assertEqual(reader.read_new(target), [{"n": 2}])

    def test_g1054_detected_encoding_is_recorded(self):
        target = self.root / "bom.jsonl"
        target.write_bytes(b"\xef\xbb\xbf" + b'{"id":"a"}\n')
        info = ip.detect_encoding(target)
        self.assertEqual((info.encoding, info.source), ("utf-8-sig", "bom"))

    def test_g1055_replacement_preserves_original_bytes(self):
        info = ip.EncodingInfo("utf-8", "caller", None, "high", 1)
        text, count, raw = ip.decode_bytes(b"\xff", info)
        self.assertIn("\ufffd", text)
        self.assertEqual((count, raw), (1, b"\xff"))

    def test_g1056_versioned_schema_catalog(self):
        store = ip.SchemaCatalog(self.root / "schemas.json")
        store.register(_schema())
        self.assertEqual(store.resolve("feed").label, "feed@1.0.0")

    def test_g1057_preflight_validates_before_import(self):
        checked = ip.preflight_dataset(self._feed(), schema=_schema())
        self.assertTrue(checked.valid)
        self.assertEqual(checked.accepted, 2)

    def test_g1058_csv_column_rules_and_nullability(self):
        schema = ip.SchemaDefinition(
            "feed", "1.0.0",
            {"type": "object", "required": ["id", "name"], "properties": {
                "id": {"type": "integer", "nullable": False},
                "name": {"type": "string"},
            }},
        )
        result = ip.map_record(
            {"id": "7", "name": " Ana "}, None, ip.identity_mapping(schema), schema,
        )
        self.assertEqual(result.data, {"id": 7, "name": " Ana "})
        self.assertEqual(result.violations, [])

    def test_g1059_duplicate_header_needs_positional_key(self):
        target = self.root / "dup.csv"
        target.write_text("id,label,label\n1,a,b\n", encoding="utf-8")
        header = ip.read_csv_header(target)
        self.assertEqual(header.duplicates, {"label": 2})
        schema = _schema(id={"type": "string"}, first={"type": "string"}, second={"type": "string"})
        mapping = ip.ColumnMapping("m", "feed", "1.0.0", {
            "id": "id", "label[1]": "first", "label[2]": "second",
        })
        with self.assertRaises(ip.DuplicateHeaderError):
            ip.resolve_mapping(
                header.headers,
                ip.ColumnMapping("bad", "feed", "1.0.0", {"id": "id", "label": "first"}),
                schema,
            )
        self.assertEqual(ip.resolve_mapping(header.headers, mapping, schema), {0: "id", 1: "first", 2: "second"})

    def test_g1060_saved_mapping(self):
        store = ip.MappingStore(self.root / "mappings.json")
        store.save(ip.identity_mapping(_schema()))
        self.assertEqual(store.resolve("identity").label, "identity@1.0.0")

    def test_g1061_bounded_preview(self):
        preview = ip.preview_dataset(self._feed(), schema=_schema(), max_records=1)
        self.assertEqual(len(preview.sample), 1)
        self.assertTrue(preview.truncated)

    def test_g1062_counts(self):
        target = self.root / "counts.jsonl"
        target.write_text('{"id":"a","name":"x"}\n\nnot json\n', encoding="utf-8")
        report = _pipeline(self.root).run(target, source_id="counts", schema=_schema())
        self.assertEqual((report.accepted, report.rejected, report.ignored), (1, 1, 1))

    def test_g1063_error_report(self):
        target = self.root / "errors.json"
        ip.write_error_report(target, [{"line": 3, "code": "parse", "message": "bad"}])
        self.assertEqual(json.loads(target.read_text())["code"], "parse")

    def test_g1064_resume(self):
        pipeline = _pipeline(self.root)
        first = pipeline.run(
            self._feed(), source_id="feed", schema=_schema(), max_records=1, batch_size=1,
        )
        second = _pipeline(self.root).run(
            self._feed(), source_id="feed", schema=_schema(), batch_size=1,
        )
        self.assertEqual((first.status, second.status), ("interrupted", "completed"))
        self.assertGreater(second.resumed_from, 0)

    def test_g1065_idempotent_repeat(self):
        target = self._feed()
        _pipeline(self.root).run(target, source_id="feed", schema=_schema())
        again = _pipeline(self.root).run(target, source_id="feed", schema=_schema(), resume=False)
        self.assertEqual((again.accepted, again.ignored), (0, 2))

    def test_g1066_stable_batch_id(self):
        target = self._feed()
        pipeline = _pipeline(self.root)
        manifest = pipeline.manifest(target, source_id="feed", schema=_schema())
        report = pipeline.run(target, source_id="feed", schema=_schema())
        self.assertEqual(report.batch_id, ip.stable_batch_id(manifest))

    def test_g1067_field_provenance(self):
        report = _pipeline(self.root).run(
            self._feed(), source_id="feed", schema=_schema(), transform_labels=["trim"],
        )
        provenance = report.normalized[0].provenance["id"]
        self.assertEqual(provenance["schema"], "feed@1.0.0")
        self.assertEqual(provenance["transform"], "trim@1.0.0")

    def test_g1068_raw_fragment_reference(self):
        report = _pipeline(self.root).run(self._feed(), source_id="feed", schema=_schema())
        fragment = report.normalized[0].fragment
        self.assertIn("ref", fragment)
        self.assertEqual(len(fragment["sha256"]), 64)

    def test_g1069_unknown_object_store(self):
        store = ip.UnknownStore(self.root / "unknown.jsonl")
        store.add(line=1, fragment="sha:0:1", field="extra", value="x", reason="field_not_in_schema")
        self.assertEqual(store.entries()[0]["field"], "extra")

    def test_g1070_discarded_field_warning(self):
        target = self.root / "feed.jsonl"
        target.write_text('{"id":"a","name":"n","extra":1}\n', encoding="utf-8")
        report = _pipeline(self.root).run(target, source_id="feed", schema=_schema())
        self.assertEqual(report.normalized[0].warnings[0]["code"], "UNKNOWN_FIELD_DISCARDED")

    def test_g1071_quarantine_queue(self):
        target = self.root / "feed.jsonl"
        target.write_text('{"id":"a"}\n', encoding="utf-8")
        pipeline = _pipeline(self.root)
        pipeline.run(target, source_id="feed", schema=_schema())
        self.assertEqual(len(pipeline.quarantine), 1)

    def test_g1072_quarantine_inspection(self):
        target = self.root / "feed.jsonl"
        target.write_text('{"id":"a"}\n', encoding="utf-8")
        _pipeline(self.root).run(target, source_id="feed", schema=_schema())
        entries = ip.inspect_quarantine(self.root / "quarantine.jsonl", code="required")
        self.assertEqual([entry["line"] for entry in entries], [1])

    def test_g1073_targeted_reprocess(self):
        target = self.root / "dup.csv"
        target.write_text("id,label,label\n1,a,b\n2,,c\n", encoding="utf-8")
        schema = ip.SchemaDefinition(
            "feed", "1.0.0",
            {"type": "object", "required": ["id", "name", "tag"], "properties": {
                "id": {"type": "integer"},
                "name": {"type": "string", "nullable": False},
                "tag": {"type": "string"},
            }},
        )
        mapping = ip.ColumnMapping("m", "feed", "1.0.0", {
            "id": "id", "label[1]": "name", "label[2]": "tag",
        })
        pipeline = _pipeline(self.root)
        pipeline.run(target, source_id="feed", schema=schema, mapping=mapping)
        fixed = ip.ColumnMapping("fixed", "feed", "1.0.0", {
            "id": "id", "label[1]": "tag", "label[2]": "name",
        })
        result = ip.reprocess_quarantine(
            self.root / "quarantine.jsonl", schema=schema, mapping=fixed,
            output_path=self.root / "remaining.jsonl",
        )
        self.assertGreater(result["accepted"], 0)
        self.assertIn("affected", result)

    def test_g1074_versioned_transforms(self):
        comparison = ip.compare_transforms(
            {"name": "  Ana  "}, ip.TransformRegistry(), ["trim"], [],
        )
        self.assertEqual(comparison["changed_fields"], ["name"])
        self.assertFalse(comparison["equal"])

    def test_g1075_canonical_hash(self):
        self.assertEqual(
            ip.canonical_hash({"a": 1, "b": 2}), ip.canonical_hash({"b": 2, "a": 1}),
        )


class RegressionTests(unittest.TestCase):
    def test_g1073_unaffected_entry_with_same_line_survives(self):
        """Reprocessing must not discard an untouched queue entry that shares
        a physical line number with a selected one (different source/batch)."""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            schema = _schema()
            old = ip.ColumnMapping("old", "feed", "1.0.0", {"id": "id", "name": "name"})
            raw = base64.b64encode(b'{"id":"a"}').decode("ascii")

            def entry(batch, fingerprint):
                return ip.QuarantineEntry(
                    batch_id=batch, line=1, offset=0, digest=f"digest-{batch}",
                    encoding="utf-8", format="jsonl", raw_base64=raw,
                    reasons=[{"path": "$.name", "code": "required", "message": "field is required"}],
                    schema_label=schema.label, schema_fingerprint=fingerprint,
                    mapping_label=old.label, mapping_fingerprint=old.fingerprint,
                    value_preview='{"id":"a"}',
                )

            queue = root / "quarantine.jsonl"
            store = ip.Quarantine(queue)
            store.add(entry("selected-batch", "stale-fingerprint"))
            store.add(entry("untouched-batch", schema.fingerprint))

            result = ip.reprocess_quarantine(
                queue, schema=schema, mapping=old, output_path=root / "remaining.jsonl",
            )
            self.assertEqual(result["unaffected"], 1)
            self.assertEqual(result["remaining"], 2)
            survivors = [
                item.batch_id for item in ip.Quarantine(root / "remaining.jsonl").entries()
            ]
            self.assertIn("untouched-batch", survivors)


if __name__ == "__main__":
    unittest.main()
