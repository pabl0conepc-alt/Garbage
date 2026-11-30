"""Cross-module integration and negative matrix for the offline Git domain (T010).

The seven Git capabilities are composed here in one flow over hand-crafted,
in-memory sources: inventory, index/query, compare/detect/correlate, validate,
seal/verify-integrity, classify, explain, export, report and track.  Two views
of the same objects are used deliberately:

* the *storage* view holds zlib-compressed loose object bytes, as Git stores
  them, so the object/ref readers and the inventory can decode them;
* the *decoded* view holds the ``<type> <size>\\0<payload>`` framing itself, so
  its SHA-1 digest matches the declared object id and can be sealed and
  verified by ``git_integrity``.

No git subprocess, repository, network or execution of input is involved.  The
only file writes in this module happen inside ``tempfile.TemporaryDirectory``.
The API-field negative is explicitly skipped while P08 (``/api/git/*`` routes)
is not integrated; the equivalent source-boundary negative is active.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import socket
import struct
import tempfile
import unittest
import urllib.request
import zlib
from pathlib import Path

from garbage_intel import (
    git_compare,
    git_integrity,
    git_inventory,
    git_model,
    git_objects,
    git_refs,
    git_reporting,
)
from garbage_intel.git_model import GitLimitError, ValidationError


_IDX_MAGIC = b"\xfftOc"
_MODULES = (
    git_model,
    git_objects,
    git_refs,
    git_inventory,
    git_compare,
    git_integrity,
    git_reporting,
)


# ---------------------------------------------------------------------------
# hand-crafted fixtures
# ---------------------------------------------------------------------------


def _object(kind: str, body: bytes) -> tuple[str, bytes]:
    """Return ``(oid, plain framing)`` for a SHA-1 Git object."""

    framed = f"{kind} {len(body)}\0".encode("ascii") + body
    return hashlib.sha1(framed).hexdigest(), framed


def _pack_index(oids: list[str]) -> bytes:
    """Build a minimal version-2 pack index with a valid trailing SHA-1."""

    names = sorted(bytes.fromhex(oid) for oid in oids)
    counts = [0] * 256
    for name in names:
        counts[name[0]] += 1
    fanout: list[int] = []
    running = 0
    for value in counts:
        running += value
        fanout.append(running)
    body = _IDX_MAGIC + struct.pack(">I", 2) + struct.pack(">256I", *fanout)
    body += b"".join(names)
    body += b"\x00" * (4 * len(names))  # CRC table (not used by the reader)
    body += b"".join(struct.pack(">I", 12 + index * 20) for index in range(len(names)))
    body += b"\x22" * 20  # pack checksum placeholder
    return body + hashlib.sha1(body).digest()


def _fixture() -> dict:
    """Return one coherent set of storage/decoded sources and their object ids."""

    blob_oid, blob_plain = _object("blob", b"offline integration blob\n")
    tree_oid, tree_plain = _object("tree", b"100644 notes.txt\0" + bytes.fromhex(blob_oid))
    base_oid, base_plain = _object("commit", b"tree " + tree_oid.encode() + b"\n")
    head_oid, head_plain = _object(
        "commit",
        b"tree " + tree_oid.encode() + b"\nparent " + base_oid.encode() + b"\n",
    )
    tag_oid, tag_plain = _object(
        "tag", b"object " + head_oid.encode() + b"\ntype commit\ntag v1\n"
    )
    plain = {
        blob_oid: blob_plain,
        tree_oid: tree_plain,
        base_oid: base_plain,
        head_oid: head_plain,
        tag_oid: tag_plain,
    }
    refs = {
        "HEAD": "ref: refs/heads/main",
        "refs/heads/main": head_oid,
    }
    packed_refs = (
        f"{tag_oid} refs/tags/v1\n^{head_oid}\n{base_oid} refs/heads/base\n"
    )
    packs = {"pack-fixture.idx": _pack_index([blob_oid, tree_oid, head_oid])}
    common = {"root": "fixture/case.git", "refs": refs, "packed_refs": packed_refs}
    decoded = dict(common, objects=dict(plain), packs=dict(packs))
    storage = dict(
        common,
        objects={oid: zlib.compress(raw) for oid, raw in plain.items()},
        packs=dict(packs),
    )
    return {
        "plain": plain,
        "storage": storage,
        "decoded": decoded,
        "blob": blob_oid,
        "tree": tree_oid,
        "base": base_oid,
        "head": head_oid,
        "tag": tag_oid,
    }


def _seal(source: dict) -> dict[str, str]:
    """Declare SHA-1 hashes of the supplied bytes (data only, never code)."""

    return {
        oid: "sha1:" + hashlib.sha1(raw).hexdigest()
        for oid, raw in source["objects"].items()
    }


class _NetworkGuard:
    """Fail immediately on any socket use, restoring the originals on exit."""

    def __enter__(self) -> "_NetworkGuard":
        self._originals = {
            "socket": socket.socket,
            "create_connection": socket.create_connection,
            "getaddrinfo": socket.getaddrinfo,
            "urlopen": urllib.request.urlopen,
        }

        def blocked(*args, **kwargs):
            raise AssertionError("network use is forbidden in Git integration tests")

        socket.socket = blocked  # type: ignore[assignment]
        socket.create_connection = blocked  # type: ignore[assignment]
        socket.getaddrinfo = blocked  # type: ignore[assignment]
        urllib.request.urlopen = blocked  # type: ignore[assignment]
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        socket.socket = self._originals["socket"]  # type: ignore[assignment]
        socket.create_connection = self._originals["create_connection"]  # type: ignore[assignment]
        socket.getaddrinfo = self._originals["getaddrinfo"]  # type: ignore[assignment]
        urllib.request.urlopen = self._originals["urlopen"]  # type: ignore[assignment]
        return False


def _git_api_routes_present() -> bool:
    """True once P08 registers the additive ``/api/git/*`` routes."""

    try:
        from garbage_intel import api
    except Exception:
        return False
    try:
        text = Path(api.__file__).read_text(encoding="utf-8")
    except OSError:
        return False
    return "/api/git/" in text


# ---------------------------------------------------------------------------
# end-to-end composition
# ---------------------------------------------------------------------------


class EndToEndTests(unittest.TestCase):
    def _flow(self) -> None:
        fixture = _fixture()
        storage = fixture["storage"]
        decoded = fixture["decoded"]
        head_oid = fixture["head"]
        base_oid = fixture["base"]
        tag_oid = fixture["tag"]

        # inventariar + the ref/object readers compose on the storage view.
        inventory = git_inventory.inventory_git(storage)
        self.assertTrue(inventory.valid, inventory["issues"])
        self.assertEqual(inventory["totals"]["objects"], 5)
        self.assertEqual(inventory["totals"]["refs"], 4)
        self.assertEqual(inventory["totals"]["packs"], 1)
        self.assertEqual(
            inventory.as_dict(), git_inventory.inventory_git(storage).as_dict()
        )
        refs = git_refs.read_refs(storage)
        self.assertTrue(refs.valid, refs.issues)
        head = next(ref for ref in refs.refs if ref.name == "HEAD")
        self.assertEqual(head.resolved_oid, head_oid)
        self.assertEqual(head.symbolic_target, "refs/heads/main")
        tagged = next(ref for ref in refs.refs if ref.name == "refs/tags/v1")
        self.assertEqual(tagged.peeled_oid, head_oid)
        for oid, raw in storage["objects"].items():
            decoded_object = git_objects.read_loose_object(oid, raw)
            self.assertTrue(decoded_object.valid, decoded_object.issues)
            self.assertTrue(decoded_object.hash_verified)
        pack_index = git_objects.read_pack_index(storage["packs"]["pack-fixture.idx"])
        self.assertTrue(pack_index.valid, pack_index.issues)
        self.assertEqual(pack_index.totals["object_count"], 3)

        # indexar + consultar.
        index_report = git_inventory.index_git(inventory)
        index = index_report["index"]
        self.assertEqual(index["version"], git_inventory.GIT_INDEX_VERSION)
        branch = git_inventory.query_git_index(index, ref="refs/heads/main")
        self.assertIn(f"object:{head_oid}", {row["key"] for row in branch})
        self.assertTrue(
            git_inventory.query_git_index(index, category="commit")
        )
        self.assertEqual(
            git_inventory.query_git_index(index, key="object:" + fixture["blob"])[0]["kind"],
            "object",
        )
        self.assertEqual(
            sorted(
                row["key"]
                for row in git_inventory.query_git_index(
                    index, source="read_pack_index(packs[pack-fixture.idx])"
                )
            ),
            sorted(
                [f"object:{oid}" for oid in (fixture["blob"], fixture["tree"], head_oid)]
                + ["pack:pack-fixture.idx"]
            ),
        )

        # classificar.
        classified = git_inventory.classify_git(inventory)
        self.assertEqual(
            set(classified["counts"]), set(git_inventory.CATEGORIES)
        )
        for category in ("blob", "tree", "commit", "tag", "pack", "ref"):
            self.assertGreater(classified["counts"][category], 0)
        self.assertEqual(
            {row["key"] for row in classified["categories"]},
            {row["key"] for row in inventory["catalog"]},
        )

        # comparar + detectar alterações + correlacionar on the decoded view.
        after = copy.deepcopy(decoded)
        added_oid, added_plain = _object("blob", b"added in the second snapshot")
        after["objects"][added_oid] = added_plain
        after["refs"]["refs/heads/main"] = base_oid
        after["refs"]["refs/heads/new"] = added_oid
        after["packed_refs"] = f"{tag_oid} refs/tags/v1\n^{head_oid}\n"
        after["packs"]["pack-second.idx"] = _pack_index([added_oid])

        comparison = git_compare.compare_git_sources(decoded, after)
        self.assertTrue(comparison.valid, comparison["issues"])
        self.assertEqual(comparison["summary"]["verdict"], "changed")
        self.assertEqual(
            [entry["key"] for entry in comparison["objects"]["added"]], [added_oid]
        )
        self.assertIn(
            "refs/heads/main",
            [entry["key"] for entry in comparison["refs"]["changed"]],
        )
        self.assertIn(
            "refs/heads/base",
            [entry["key"] for entry in comparison["refs"]["removed"]],
        )
        self.assertEqual(
            [entry["key"] for entry in comparison["packs"]["added"]],
            ["pack-second.idx"],
        )

        detection = git_compare.detect_git_changes(decoded, after)
        self.assertTrue(detection.valid, detection["issues"])
        self.assertEqual(detection["verdicts"]["overall"], "changed")
        self.assertTrue(detection["changes"])

        # correlate reads object bodies (not the Git framing) and direct object
        # ids; symbolic HEAD belongs to read_refs.
        correlation_input = dict(decoded)
        correlation_input["objects"] = {
            oid: raw.partition(b"\0")[2] for oid, raw in decoded["objects"].items()
        }
        correlation_input["refs"] = {
            name: target
            for name, target in decoded["refs"].items()
            if name != "HEAD"
        }
        correlation = git_compare.correlate_git_records(correlation_input)
        self.assertTrue(correlation.valid, correlation["issues"])
        kinds = {link["kind"] for link in correlation["links"]}
        self.assertTrue(
            {
                "ref_to_object",
                "ref_to_commit",
                "commit_to_tree",
                "commit_to_parent",
                "tag_to_object",
                "tree_to_entry",
            }
            <= kinds
        )

        # validar + selar/verificar integridade on the decoded view.
        schema = git_integrity.validate_git(decoded)
        self.assertTrue(schema.valid, schema.issues)
        declared = _seal(decoded)
        sealed = git_integrity.verify_git_integrity(decoded, declared)
        self.assertTrue(sealed.valid, sealed.issues)
        self.assertEqual(sealed.totals["objects_verified"], len(declared))
        self.assertEqual(sealed.totals["declared_verified"], len(declared))
        self.assertEqual(sealed.totals["refs_missing"], 0)
        self.assertIsNone(sealed.first_mismatch)
        self.assertIn("Tamper evidence", " ".join(sealed.notes))

        # explicar + exportar + gerar relatório + acompanhar.
        snapshot = dict(decoded)
        snapshot["issues"] = []
        snapshot["totals"] = dict(inventory["totals"])
        snapshot["valid"] = sealed.valid
        snapshot["changes"] = detection["changes"]
        explanation = git_reporting.explain_git(snapshot)
        self.assertGreater(explanation["statement_count"], 0)
        self.assertIn("NO_CAUSAL_INFERENCE", explanation["reason_codes"])
        self.assertIn("PEOPLE_FIELDS_OMITTED", explanation["reason_codes"])
        self.assertNotIn("fixture/case.git", json.dumps(explanation, ensure_ascii=False))

        rows = classified["categories"]
        exported = git_reporting.export_git(rows, format="json")
        self.assertEqual(exported["row_count"], len(rows))
        self.assertEqual(
            exported["content"],
            git_reporting.export_git(rows, format="json")["content"],
        )
        self.assertEqual(
            json.loads(exported["content"])["format_version"],
            git_reporting.FORMAT_VERSION,
        )
        csv = git_reporting.export_git(rows, format="csv")
        self.assertTrue(csv["content"].startswith("category,"))

        report = git_reporting.git_report_sections(
            "summary,methodology,objects,refs,packs,integrity,changes,limitations",
            snapshot=snapshot,
        )
        self.assertEqual(report["order"], list(git_reporting.SECTIONS))
        self.assertEqual(set(report["sections"]), set(git_reporting.SECTIONS))
        self.assertIn("No network access", report["method_statement"])
        self.assertEqual(
            report["sections"]["summary"]["totals"],
            dict(inventory["totals"]),
        )

        tracking = git_reporting.track_git([snapshot, dict(after)], notes=["offline"])
        self.assertEqual(tracking["check_count"], 1)
        self.assertTrue(tracking["changes"])
        self.assertTrue(
            all(item["reason_code"] == "CHANGE_OBSERVED" for item in tracking["changes"])
        )
        self.assertIn("no scheduler", " ".join(tracking["notes"]))

    def test_end_to_end_flow(self) -> None:
        self._flow()

    def test_filesystem_source_is_read_only_and_under_temporary_directory(self) -> None:
        fixture = _fixture()
        with tempfile.TemporaryDirectory() as tmp:
            git_dir = Path(tmp) / "case.git"
            for oid in (fixture["head"], fixture["tag"]):
                loose_dir = git_dir / "objects" / oid[:2]
                loose_dir.mkdir(parents=True)
                (loose_dir / oid[2:]).write_bytes(fixture["storage"]["objects"][oid])
            (git_dir / "refs" / "heads").mkdir(parents=True)
            (git_dir / "refs" / "heads" / "main").write_text(
                fixture["head"] + "\n", encoding="ascii"
            )
            (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="ascii")

            source = git_model.coerce_source(str(git_dir))
            self.assertEqual(source.root, str(git_dir.resolve()))
            inventory = git_inventory.inventory_git(source)
            self.assertTrue(inventory.valid, inventory["issues"])
            refs = git_refs.read_refs(source)
            self.assertTrue(refs.valid, refs.issues)
            self.assertTrue(all(path.is_relative_to(tmp) for path in git_dir.rglob("*")))


# ---------------------------------------------------------------------------
# negative matrix
# ---------------------------------------------------------------------------


class NegativeTests(unittest.TestCase):
    def test_corrupt_object_fails_closed(self) -> None:
        oid, plain = _object("blob", b"original payload")
        tampered = plain[:-1] + b"X"
        source = {"objects": {oid: tampered}, "refs": {}}

        verified = git_integrity.verify_git_integrity(source)
        self.assertFalse(verified.valid)
        self.assertIsNotNone(verified.first_mismatch)
        self.assertEqual(verified.first_mismatch["reason"], "digest_mismatch")
        self.assertEqual(verified.first_mismatch["expected"], oid)
        self.assertEqual(
            verified.first_mismatch["actual"], hashlib.sha1(tampered).hexdigest()
        )
        # Schema validation is a different layer: correct framing still passes.
        self.assertTrue(git_integrity.validate_git(source).valid)

        bad_zlib = zlib.compress(plain)[:-1] + b"\x00"
        read = git_objects.read_loose_object(oid, bad_zlib)
        self.assertFalse(read.valid)
        self.assertTrue(any(code.startswith("ZLIB_ERROR") for code in read.issues))

        inventory = git_inventory.inventory_git(
            {"objects": {oid: bad_zlib}, "refs": {}, "packed_refs": None, "packs": {}}
        )
        self.assertFalse(inventory["valid"])
        self.assertTrue(
            any(item["code"].startswith("ZLIB_ERROR") for item in inventory["issues"])
        )

    def test_cyclic_symbolic_ref_fails_closed(self) -> None:
        source = {
            "objects": {},
            "refs": {
                "HEAD": "ref: refs/heads/a",
                "refs/heads/a": "ref: refs/heads/b",
                "refs/heads/b": "ref: refs/heads/a",
            },
            "packed_refs": None,
            "packs": {},
        }
        result = git_refs.read_refs(source)
        self.assertFalse(result.valid)
        self.assertTrue(
            any("REF_SYMBOLIC_CYCLE" in issue for issue in result.issues),
            result.issues,
        )
        head = next(ref for ref in result.refs if ref.name == "HEAD")
        self.assertIsNone(head.oid)
        # The schema layer does not chase ref chains; it stays valid and
        # integrity verification skips symbolic targets.
        self.assertTrue(git_integrity.validate_git(source).valid)
        self.assertTrue(git_integrity.verify_git_integrity(source).valid)

    def test_oversized_source_fails_closed(self) -> None:
        huge_objects = {
            f"{index:040x}": b"x" for index in range(git_model.MAX_OBJECTS + 1)
        }
        with self.assertRaises(GitLimitError) as caught:
            git_model.coerce_source({"objects": huge_objects, "refs": {}})
        self.assertEqual(caught.exception.kind, "objects")
        self.assertEqual(caught.exception.value, git_model.MAX_OBJECTS + 1)

        with self.assertRaises(GitLimitError):
            git_inventory.inventory_git({"objects": huge_objects, "refs": {}})
        with self.assertRaises(GitLimitError):
            git_compare.compare_git_sources(
                {"objects": huge_objects, "refs": {}}, {"objects": {}, "refs": {}}
            )

        for report in (
            git_integrity.validate_git({"objects": huge_objects, "refs": {}}),
            git_integrity.verify_git_integrity({"objects": huge_objects, "refs": {}}),
        ):
            self.assertFalse(report.valid)
            self.assertTrue(
                any("object_count_exceeded" in issue for issue in report.issues)
            )

        big_pack = b"x" * (git_model.MAX_BYTES + 1)
        with self.assertRaises(GitLimitError) as caught_bytes:
            git_model.coerce_source(
                {"objects": {}, "refs": {}, "packs": {"pack-big.pack": big_pack}}
            )
        self.assertEqual(caught_bytes.exception.kind, "bytes")

    def test_unknown_source_fields_are_rejected(self) -> None:
        with self.assertRaises(ValidationError) as caught:
            git_model.coerce_source(
                {"objects": {}, "refs": {}, "future_api_field": "value"}
            )
        self.assertIn("UNKNOWN_FIELD", str(caught.exception))
        self.assertIn("future_api_field", str(caught.exception))

        with self.assertRaises(ValidationError):
            git_reporting.parse_sections("summary,unknown_api_section")
        with self.assertRaises(ValidationError):
            git_reporting.export_git([{"a": 1}], format="xml")

    @unittest.skipUnless(
        _git_api_routes_present(),
        "P08 /api/git/* routes are not integrated yet; source-boundary "
        "unknown-field rejection is covered by test_unknown_source_fields_are_rejected",
    )
    def test_api_unknown_fields_are_rejected_when_routes_are_integrated(self) -> None:
        """Re-check unknown-field rejection at the HTTP boundary once P08 lands."""

        from garbage_intel import api
        from garbage_intel.errors import ValidationError as AppValidationError

        with self.assertRaises(AppValidationError):
            api._reject_unknown_fields(
                {"source": {}, "future_api_field": "value"}, {"source"}
            )

        # Probe the real route handlers without a server, database or socket:
        # the module guard is followed by unknown-field rejection in every one.
        class Probe:
            def __init__(self):
                self.modules: list[str] = []

            def _module(self, module_id: str) -> None:
                self.modules.append(module_id)

            def _json(self, status, payload) -> None:  # pragma: no cover
                raise AssertionError("a rejected payload must not be served")

        for name in (
            "inventory", "validate", "compare", "integrity", "explain",
            "export", "report", "index", "track",
        ):
            with self.subTest(route=name):
                probe = Probe()
                handler = getattr(api.RequestHandler, f"api_git_{name}")
                with self.assertRaises(AppValidationError):
                    handler(probe, None, {}, {"future_api_field": "value"})
                self.assertTrue(probe.modules)

        self.assertIn("/api/git/", Path(api.__file__).read_text(encoding="utf-8"))

    def test_provenance_fusion_is_not_performed(self) -> None:
        left_oid, left_plain = _object("blob", b"left supplied bytes")
        right_oid, right_plain = _object("blob", b"right supplied bytes")
        left = {
            "root": "fixture/left",
            "objects": {left_oid: left_plain},
            "refs": {"refs/heads/main": left_oid},
            "packed_refs": None,
            "packs": {},
        }
        right = copy.deepcopy(left)
        right["root"] = "fixture/right"
        right["objects"] = {right_oid: right_plain}
        right["refs"] = {"refs/heads/main": right_oid}

        comparison = git_compare.compare_git_sources(left, right)
        self.assertIn(
            "refs/heads/main",
            [entry["key"] for entry in comparison["refs"]["changed"]],
        )
        self.assertTrue(
            all(
                set(entry) <= {"key", "reason", "before", "after"}
                for group in comparison["objects"].values()
                for entry in group
            )
        )

        correlation = git_compare.correlate_git_records(left)
        for link in correlation["links"]:
            self.assertTrue(
                set(link["provenance"]) <= {"source", "key", "field", "storage"}
            )
            for forbidden in ("identity", "person", "author", "email"):
                self.assertNotIn(forbidden, link)

        # Try to fuse two provenance chains into one identity through people
        # fields and a shared identity label in the reporting snapshot.
        fused = {
            "root": "fixture/fused",
            "objects": {
                left_oid: {
                    "type": "blob",
                    "size": len(left_plain),
                    "name": "SAME-IDENTITY",
                    "author": "Alice Example",
                    "email": "alice@example.test",
                    "username": "alice",
                },
                right_oid: {
                    "type": "blob",
                    "size": len(right_plain),
                    "name": "SAME-IDENTITY",
                    "provenance": {"author": "Alice Example", "source": "left"},
                },
            },
            "refs": {"refs/heads/main": left_oid},
            "valid": True,
            "totals": {"objects": 2},
        }
        explanation = git_reporting.explain_git(fused)
        rendered = json.dumps(explanation, ensure_ascii=False)
        for leak in ("Alice Example", "alice@example.test", "SAME-IDENTITY"):
            self.assertNotIn(leak, rendered)
        for word in git_reporting._CAUSAL_WORDS:
            self.assertNotIn(word, rendered.lower())
        self.assertIn("PEOPLE_FIELDS_OMITTED", explanation["reason_codes"])

        exported = git_reporting.export_git(
            list(fused["objects"].values()), format="json"
        )
        self.assertNotIn("Alice", exported["content"])
        self.assertNotIn("SAME-IDENTITY", exported["content"])

        report = git_reporting.git_report_sections("summary,limitations", snapshot=fused)
        self.assertTrue(
            any("no causal relationship" in item.lower() for item in report["sections"]["limitations"]["items"])
        )
        tracking = git_reporting.track_git([fused, dict(fused, refs={"refs/heads/main": right_oid})])
        self.assertTrue(
            any(item["artifact"] == "refs" for item in tracking["changes"])
        )
        self.assertTrue(
            all("identity" not in item for item in tracking["changes"])
        )

    def test_socket_guard_fails_on_any_network_use(self) -> None:
        pattern = re.compile(
            r"^\s*(?:import|from)\s+(?:socket|subprocess|urllib|requests|http\.client)\b",
            re.MULTILINE,
        )
        for module in _MODULES:
            text = Path(module.__file__).read_text(encoding="utf-8")
            with self.subTest(module=module.__name__):
                self.assertIsNone(pattern.search(text))
                for forbidden in ("eval(", "exec(", "os.system(", "Popen("):
                    self.assertNotIn(forbidden, text)

        with _NetworkGuard():
            EndToEndTests("test_end_to_end_flow").test_end_to_end_flow()
            EndToEndTests(
                "test_filesystem_source_is_read_only_and_under_temporary_directory"
            ).test_filesystem_source_is_read_only_and_under_temporary_directory()


if __name__ == "__main__":
    unittest.main()
