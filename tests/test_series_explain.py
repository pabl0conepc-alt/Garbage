"""Tests for the unified series explanation flow (ETAPA 003/T007).

The suite checks the shared series contract (Result, ValidationError,
SeriesLimitError, coerce_events, series_id), provenance on every statement,
non-mutation of caller data, rejection of unknown annotation categories, the
absence of causal claims from mere temporal proximity, and determinism.
"""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import unittest

from garbage_intel import series_common, series_explain, temporal_hunt
from garbage_intel.series_common import Result, SeriesLimitError, ValidationError


def _events() -> list[dict]:
    return [
        {
            "event_id": "e1",
            "timestamp": "2026-01-01T00:00:00Z",
            "source": "host-a",
            "timezone": "UTC",
            "kind": "auth",
            "nested": {"labels": ["a"]},
        },
        {
            "event_id": "e2",
            "timestamp": "2026-01-01T00:01:00Z",
            "source": "host-a",
            "timezone": "America/Sao_Paulo",
            "kind": "auth",
            "nested": {"labels": ["b"]},
        },
    ]


def _annotations() -> list[dict]:
    return [
        {
            "event_id": "e1",
            "category": "review",
            "reason": "Declared for manual review.",
            "evidence_ref": "ticket-42",
            "provenance": {"artifact": "operator-note", "field": "review"},
        },
        {
            "event_id": "e2",
            "category": "context",
            "reason": "Declared context for the second observation.",
            "evidence_ref": "ticket-43",
        },
    ]


def _frequency_events() -> list[dict]:
    events = []
    for hour, count in (("00", 3), ("01", 3), ("02", 3), ("03", 9)):
        for index in range(count):
            events.append({
                "event_id": f"{hour}-{index}",
                "timestamp": f"2026-01-01T{hour}:00:00Z",
                "source": "host-b",
                "kind": "job",
            })
    return events


class SeriesExplainTests(unittest.TestCase):
    def test_result_contract_and_provenance(self):
        result = series_explain.explicar(_events(), annotations=_annotations())

        self.assertIsInstance(result, Result)
        self.assertTrue(result.valid)
        payload = result.as_dict()
        for key in ("notes", "reasons", "evidence_refs", "totals", "statements",
                    "series_id", "annotated_events", "issues", "valid"):
            self.assertIn(key, payload)

        self.assertTrue(result.statements)
        for statement in result.statements:
            self.assertTrue(statement["source"], statement)
            self.assertTrue(statement["reason_code"], statement)
            self.assertIn(statement["reason_code"], series_explain.REASON_CODES)
            self.assertEqual(
                statement["source"],
                series_explain.REASON_SOURCES[statement["reason_code"]],
            )
            provenance = statement["provenance"]
            for field in ("artifact", "field", "stable_id"):
                self.assertTrue(provenance[field], statement)
            self.assertIsInstance(statement["evidence_refs"], list)
            lowered = statement["text"].lower()
            for phrase in ("caused by", "led to", "triggered by", "because of"):
                self.assertNotIn(phrase, lowered, statement)

        self.assertTrue(result.reasons)
        for entry in result.reasons:
            self.assertTrue(entry["source"])
            self.assertIn(entry["code"], series_explain.REASON_CODES)

        self.assertTrue(result.notes)
        for note in result.notes:
            self.assertTrue(note.startswith("["), note)
            self.assertIn("]", note)

        self.assertTrue(result.evidence_refs)
        self.assertEqual(result.evidence_refs, sorted(set(result.evidence_refs)))
        for key in ("events", "skipped", "annotations", "timezone_divergences",
                    "frequency_shifts", "statements", "reasons", "evidence_refs",
                    "issues", "truncated"):
            self.assertIn(key, result.totals)
        self.assertEqual(result.totals["events"], 2)
        self.assertEqual(result.totals["annotations"], 2)

    def test_all_three_primitives_are_composed(self):
        events = _frequency_events()
        events[0]["timezone"] = "UTC"
        events[1]["timezone"] = "America/Sao_Paulo"
        result = series_explain.explicar(
            events,
            annotations=[{
                "event_id": "00-0", "category": "review",
                "reason": "Reviewed.", "evidence_ref": "note-1",
            }],
            bucket_seconds=3600,
        )
        by_source = {statement["source"] for statement in result.statements}
        self.assertIn("temporal_hunt.annotate_event", by_source)
        self.assertIn("temporal_hunt.review_timezone_divergence", by_source)
        self.assertIn("temporal_hunt.detect_frequency_shifts", by_source)
        self.assertEqual(1, result.totals["frequency_shifts"])
        self.assertEqual(1, result.totals["annotations"])

    def test_input_unchanged_and_annotated_events_are_copies(self):
        events = _events()
        annotations = _annotations()
        before_events = copy.deepcopy(events)
        before_annotations = copy.deepcopy(annotations)

        result = series_explain.explicar(events, annotations=annotations)

        self.assertEqual(before_events, events)
        self.assertEqual(before_annotations, annotations)
        self.assertEqual(2, len(result.annotated_events))
        for annotated in result.annotated_events:
            self.assertEqual("event_annotation", annotated["analysis"])
            self.assertIsInstance(annotated["event"], dict)
        annotated_event = result.annotated_events[0]["event"]
        annotated_event["nested"]["labels"].append("mutated")
        annotated_event["event_id"] = "changed"
        self.assertEqual(before_events, events)
        self.assertEqual(["a"], events[0]["nested"]["labels"])
        self.assertEqual("e1", events[0]["event_id"])
        self.assertEqual(
            "ticket-42",
            result.annotated_events[0]["annotation"]["evidence_ref"],
        )
        self.assertEqual("review", result.annotated_events[0]["annotation"]["category"])

    def test_unknown_annotation_category_is_rejected(self):
        with self.assertRaises(ValidationError) as caught:
            series_explain.explicar(_events(), annotations=[{
                "event_id": "e1", "category": "magic",
                "reason": "Unsupported.", "evidence_ref": "ref-x",
            }])
        self.assertIn("unknown annotation category", str(caught.exception))

        for category in sorted(temporal_hunt.ANNOTATION_CATEGORIES):
            result = series_explain.explicar(_events(), annotations=[{
                "event_id": "e1", "category": category,
                "reason": "Declared.", "evidence_ref": "ref-x",
            }])
            self.assertTrue(result.valid, category)
            self.assertEqual(1, result.totals["annotations"])

    def test_no_causal_claims_from_proximity(self):
        result = series_explain.explicar(_frequency_events(), bucket_seconds=3600)
        codes = {statement["reason_code"] for statement in result.statements}
        self.assertIn("NO_CAUSAL_INFERENCE", codes)
        self.assertIn("NO_TIMESTAMP_REWRITE", codes)
        self.assertIn("EVIDENCE_OPAQUE", codes)
        for statement in result.statements:
            lowered = statement["text"].lower()
            for phrase in ("caused by", "caused the", "led to", "triggered by",
                           "triggered the", "because of", "responsible for",
                           "as a result of", "proves that"):
                self.assertNotIn(phrase, lowered, statement)
            if statement["reason_code"] == "FREQUENCY_SHIFT_OBSERVED":
                self.assertIn("no attributed cause", lowered)

    def test_timezone_divergence_statement_keeps_declared_values(self):
        result = series_explain.explicar(_events())
        self.assertEqual(1, result.totals["timezone_divergences"])
        statements = [s for s in result.statements
                      if s["reason_code"] == "TIMEZONE_DIVERGENCE_OBSERVED"]
        self.assertEqual(1, len(statements))
        self.assertIn("unchanged", statements[0]["text"])
        self.assertTrue(statements[0]["evidence_refs"])
        self.assertTrue(statements[0]["provenance"]["artifact"].startswith("temporal_hunt."))

        filtered = series_explain.explicar(_events(), source="host-a")
        self.assertEqual(1, filtered.totals["timezone_divergences"])

    def test_missing_event_is_reported_not_guessed(self):
        result = series_explain.explicar(_events(), annotations=[{
            "event_id": "not-present", "category": "review",
            "reason": "Unknown event.", "evidence_ref": "ref-unknown",
        }])
        self.assertFalse(result.valid)
        self.assertEqual(0, result.totals["annotations"])
        self.assertTrue(any("EVENT_NOT_FOUND" in item for item in result.issues))
        self.assertTrue(any(s["reason_code"] == "EVENT_NOT_FOUND"
                            for s in result.statements))

    def test_deterministic_and_json_round_trip(self):
        events = _events()
        annotations = _annotations()
        first = series_explain.explicar(events, annotations=annotations)
        second = series_explain.explicar(
            copy.deepcopy(events), annotations=list(reversed(copy.deepcopy(annotations)))
        )
        left = json.dumps(first.as_dict(), sort_keys=True, ensure_ascii=True)
        right = json.dumps(second.as_dict(), sort_keys=True, ensure_ascii=True)
        self.assertEqual(left, right)

        payload = first.as_dict()
        self.assertEqual(payload, json.loads(json.dumps(payload, sort_keys=True)))
        self.assertEqual(series_common.series_id(events), first.series_id)

    def test_wrappers_and_json_bytes_inputs(self):
        events = _events()
        baseline = series_explain.explicar(events)
        for source in (
            {"events": events},
            json.dumps({"events": events}),
            json.dumps(events).encode("utf-8"),
        ):
            result = series_explain.explicar(source)
            self.assertEqual(baseline.series_id, result.series_id, type(source))
            self.assertTrue(result.valid)

    def test_bounds_and_argument_validation(self):
        bounded = series_explain.explicar(_events(), max_statements=1, max_evidence_refs=1)
        self.assertTrue(bounded.truncated)
        self.assertEqual(1, bounded.totals["statements"])
        self.assertTrue(any("OUTPUT_BOUNDED" in item for item in bounded.issues))

        for kwargs in (
            {"bucket_seconds": 0},
            {"window": 0},
            {"threshold": 0.5},
            {"max_statements": 0},
            {"max_evidence_refs": 0},
        ):
            with self.assertRaises(ValidationError, msg=str(kwargs)):
                series_explain.explicar(_events(), **kwargs)

        annotations = [{
            "event_id": "e1", "category": "review",
            "reason": "x", "evidence_ref": "y",
        }] * (series_explain.MAX_ANNOTATIONS + 1)
        with self.assertRaises(SeriesLimitError):
            series_explain.explicar(_events(), annotations=annotations)

        with self.assertRaises(ValidationError):
            series_explain.explicar(_events(), annotations=[{
                "event_id": "e1", "category": "review",
                "reason": "", "evidence_ref": "y",
            }])

    def test_alias_and_shared_contract(self):
        self.assertIs(series_explain.explicar, series_explain.explain_series)
        self.assertIs(ValidationError, series_common.ValidationError)
        self.assertIs(SeriesLimitError, series_common.SeriesLimitError)
        self.assertTrue(issubclass(series_explain.ExplanationResult, Result))
        self.assertIs(series_explain.coerce_events, series_common.coerce_events)
        self.assertIs(series_explain.series_id, series_common.series_id)


class AdversarialRegressionTests(unittest.TestCase):
    """Bugs found by trying to break the explanation contract."""

    _CAUSAL = (
        "caused by", "caused the", "led to", "triggered by", "triggered the",
        "because of", "responsible for", "as a result of", "proves that",
    )

    def test_caller_text_cannot_emit_causal_claims(self):
        # An event_id is caller-controlled and lands in an EVENT_NOT_FOUND
        # issue detail. It must not turn a statement into an attribution.
        hostile = "attacker caused by magic led to disaster because of luck"
        result = series_explain.explicar(_events(), annotations=[{
            "event_id": hostile, "category": "review",
            "reason": "Declared.", "evidence_ref": "ref-x",
        }])
        emitted = [s["text"].lower() for s in result.statements]
        emitted += [item.lower() for item in result.issues]
        emitted += [item.lower() for item in result.notes]
        for text in emitted:
            for phrase in self._CAUSAL:
                self.assertNotIn(phrase, text, text)
        self.assertTrue(any("declared alongside" in text for text in emitted))

    def test_people_fields_and_non_json_values_are_not_copied(self):
        events = _events()
        events[0].update({
            "user": "alice", "email": "a@example.test", "author": "Bob",
            "tags": {"b", "a", "c"}, "blob": b"abc",
            "provenance": {"author": "Carol", "system": "edr"},
        })
        annotations = [{
            "event_id": "e1", "category": "review", "reason": "ok",
            "evidence_ref": "r1", "provenance": {"labels": {"y", "x"}},
        }]
        result = series_explain.explicar(events, annotations=annotations)
        payload = json.dumps(result.as_dict(), sort_keys=True, ensure_ascii=True)
        for token in ("alice", "a@example.test", "Bob", "Carol", '"user"',
                      '"email"', '"author"'):
            self.assertNotIn(token, payload)
        self.assertIn("edr", payload)  # declared, non-people provenance survives
        # Sets and bytes are normalised so as_dict() is truly JSON-ready.
        self.assertIsInstance(json.loads(payload), dict)
        annotated_event = result.annotated_events[0]["event"]
        self.assertEqual(["a", "b", "c"], annotated_event["tags"])
        self.assertEqual({"__series_common_bytes__": "616263"}, annotated_event["blob"])

    def test_deterministic_under_hash_seed(self):
        script = (
            "import hashlib, json\n"
            "from garbage_intel import series_explain as se\n"
            "events=[{'event_id':'e1','timestamp':'2026-01-01T00:00:00Z',"
            "'source':'h','timezone':'UTC','tags':{'b','a','c','d','e'},"
            "'blob':b'xy'}]\n"
            "r=se.explicar(events, annotations=[{'event_id':'e1',"
            "'category':'review','reason':{'tags':{'d','c','b','a'}},"
            "'evidence_ref':{'labels':{'z','y','x'}},"
            "'provenance':{'labels':{'z','y','x'}}}])\n"
            "payload=json.dumps(r.as_dict(), sort_keys=True, ensure_ascii=True)\n"
            "print(hashlib.sha256(payload.encode()).hexdigest())\n"
        )
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        digests = []
        for seed in ("1", "2"):
            env = dict(os.environ, PYTHONHASHSEED=seed)
            proc = subprocess.run([sys.executable, "-c", script], cwd=root,
                                  env=env, capture_output=True, text=True, check=True)
            digests.append(proc.stdout.strip())
        self.assertEqual(digests[0], digests[1])
        self.assertTrue(digests[0])

    def test_annotation_order_independence_with_equal_sort_keys(self):
        def annotations():
            return [
                {"event_id": "e1", "category": "review", "reason": "ok",
                 "evidence_ref": "r", "provenance": {"artifact": "first"}},
                {"event_id": "e1", "category": "review", "reason": "ok",
                 "evidence_ref": "r", "provenance": {"artifact": "second"}},
            ]

        first = series_explain.explicar(_events(), annotations=annotations())
        second = series_explain.explicar(_events(), annotations=list(reversed(annotations())))
        left = json.dumps(first.as_dict(), sort_keys=True, ensure_ascii=True)
        right = json.dumps(second.as_dict(), sort_keys=True, ensure_ascii=True)
        self.assertEqual(left, right)

    def test_statement_provenance_is_never_empty(self):
        statement = series_explain._statement("NO_CAUSAL_INFERENCE", "text", "", [], {})
        for field in ("artifact", "field", "stable_id"):
            self.assertTrue(statement["provenance"][field], field)

    def test_evidence_only_truncation_registers_its_reason(self):
        result = series_explain.explicar(
            _events(),
            annotations=[{
                "event_id": "e1", "category": "review", "reason": "ok",
                "evidence_ref": [f"ref-{index:04d}" for index in range(600)],
            }],
            max_evidence_refs=500,
        )
        self.assertTrue(result.truncated)
        self.assertTrue(any("OUTPUT_BOUNDED: evidence_refs" in item
                            for item in result.issues), result.issues)
        self.assertTrue(any(entry["code"] == "OUTPUT_BOUNDED"
                            for entry in result.reasons), result.reasons)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
