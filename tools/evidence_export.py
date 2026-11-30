"""Export one case's evidence into a verifiable, offline BagIt package.

Usage::

    python3 tools/evidence_export.py --case CASE_ID --output BAG_DIR \
        [--database DB] [--manifest sha256|sha512|both] \
        [--mask-sensitive] [--verify]

The source is never modified: SQLite is opened in read-only mode, no custody or
activity row is written, and stored evidence files are only read and copied
byte-for-byte. There is no network code and no ``fetch.txt`` is produced, so no
data can leave the workstation. Records explicitly classified as restricted
(TLP:RED) are never exported; see ``garbage_intel.cti_export.is_restricted``.

Standard library only. The implementation delegates packaging and validation to
``garbage_intel.bagit`` and credential masking to ``garbage_intel.redaction``.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import sqlite3
import sys
import tempfile
from pathlib import Path
from typing import Any, Iterator

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from garbage_intel import __version__, bagit, cti_export, redaction  # noqa: E402
from garbage_intel.db import _column_names, utc_now  # noqa: E402
from garbage_intel.errors import NotFoundError, ValidationError  # noqa: E402
from garbage_intel.evidence import _safe_suffix, _stored_path, storage_directory  # noqa: E402

FORMAT = "garbage-evidence-export"
VERSION = 1
DEFAULT_DATABASE = os.environ.get("GARBAGE_DATABASE", ".garbage/intelligence.sqlite3")
MANIFEST_CHOICES = ("sha256", "sha512", "both")
ALGORITHMS: dict[str, tuple[str, ...]] = {
    "sha256": ("sha256",),
    "sha512": ("sha512",),
    "both": ("sha256", "sha512"),
}
PAYLOAD_MANIFEST = "export.json"
PAYLOAD_DIR = "evidence"
_CHUNK = 1024 * 1024

# Classification labels are schema-dependent. Read the ones that exist so a
# restricted record is recognised without assuming a fixed table definition.
_CLASSIFICATION_COLUMNS = (
    "classification",
    "classificacao",
    "tlp",
    "sensitivity",
    "sensibilidade",
    "handling",
    "collection_basis",
    "metadata",
    "analysis_json",
)
_BASE_EVIDENCE_COLUMNS = (
    "id",
    "investigation_id",
    "title",
    "evidence_type",
    "description",
    "source_reference",
    "original_name",
    "media_type",
    "size_bytes",
    "sha256",
    "acquired_at",
    "recorded_at",
    "integrity_status",
    "stored_name",
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="evidence_export.py",
        description="Export a case's evidence to a verifiable, offline BagIt package.",
    )
    parser.add_argument("--case", required=True, help="investigation id to export")
    parser.add_argument("--output", required=True, type=Path, help="new (or empty) bag directory")
    parser.add_argument(
        "--database",
        default=DEFAULT_DATABASE,
        help="SQLite database path (default: GARBAGE_DATABASE or %(default)s)",
    )
    parser.add_argument(
        "--mask-sensitive",
        action="store_true",
        help="mask credential-shaped values in exported metadata text",
    )
    parser.add_argument(
        "--manifest",
        choices=MANIFEST_CHOICES,
        default="sha256",
        help="checksum manifest(s) to write (default: %(default)s)",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="verify the newly created bag and include the report in the output",
    )
    return parser


@contextlib.contextmanager
def _read_only(database: str | Path) -> Iterator[sqlite3.Connection]:
    """Open the case database in SQLite read-only mode."""
    if str(database) == ":memory:":
        raise ValidationError("evidence export requires a file-backed database")
    path = Path(database)
    if not path.is_file():
        raise NotFoundError(f"database not found: {database}")
    connection = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    try:
        yield connection
    finally:
        connection.close()


def _is_restricted(item: object) -> bool:
    """Fail-closed classification check, including JSON-in-a-column labels.

    Empty labels are absent labels, not a classification: many database rows
    carry empty strings in optional columns. Any other unrecognised non-empty
    value still fails closed as restricted.
    """
    if isinstance(item, dict):
        cleaned = {
            key: value
            for key, value in item.items()
            if value is not None and value != ""
        }
        for key in ("metadata", "analysis_json"):
            value = cleaned.get(key)
            if isinstance(value, str):
                try:
                    decoded = json.loads(value)
                except (TypeError, ValueError):
                    continue
                if cti_export.is_restricted(decoded):
                    return True
        return cti_export.is_restricted(cleaned)
    return cti_export.is_restricted(item)


def _read_case(connection: sqlite3.Connection, case_id: str) -> dict[str, Any]:
    available = set(_column_names(connection, "investigations"))
    fields = [
        name
        for name in ("id", "name", "description", "objective", "status", "created_at", "archived_at")
        + _CLASSIFICATION_COLUMNS
        if name in available
    ]
    row = connection.execute(
        f"SELECT {', '.join(fields)} FROM investigations WHERE id = ?", (case_id,)
    ).fetchone()
    if row is None:
        raise NotFoundError(f"case not found: {case_id}")
    case = dict(row)
    if _is_restricted(case):
        raise ValidationError("case is classified as restricted; export refused")
    return case


def _read_evidence(connection: sqlite3.Connection, case_id: str) -> list[dict[str, Any]]:
    available = set(_column_names(connection, "evidence"))
    fields = [
        name
        for name in _BASE_EVIDENCE_COLUMNS + _CLASSIFICATION_COLUMNS
        if name in available
    ]
    rows = connection.execute(
        f"SELECT {', '.join(fields)} FROM evidence WHERE investigation_id = ? ORDER BY recorded_at, id",
        (case_id,),
    ).fetchall()
    return [dict(row) for row in rows]


def _read_extras(
    connection: sqlite3.Connection, evidence_id: str
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
    """Return custody events, notes, and whether the hash chain is intact."""
    events = [
        dict(row)
        for row in connection.execute(
            """SELECT id, evidence_id, sequence, action, actor, detail, sha256,
                      occurred_at, previous_hash, entry_hash
               FROM evidence_events WHERE evidence_id = ? ORDER BY sequence""",
            (evidence_id,),
        )
    ]
    notes = [
        dict(row)
        for row in connection.execute(
            "SELECT id, body, created_at FROM evidence_notes WHERE evidence_id = ? ORDER BY created_at, id",
            (evidence_id,),
        )
    ]
    from garbage_intel.custody import GENESIS, entry_hash

    previous = GENESIS
    intact = True
    for expected, event in enumerate(events, start=1):
        if (
            event["sequence"] != expected
            or event["previous_hash"] != previous
            or entry_hash(event) != event["entry_hash"]
        ):
            intact = False
            break
        previous = event["entry_hash"]
    return events, notes, intact


def _mask(value: Any) -> Any:
    """Recursively mask credential-shaped text in structured metadata."""
    if isinstance(value, str):
        return redaction.mask_secrets(value)
    if isinstance(value, list):
        return [_mask(item) for item in value]
    if isinstance(value, dict):
        return {key: _mask(item) for key, item in value.items()}
    return value


def _check_output(output: Path, database: str | Path) -> None:
    """Refuse to write into the source tree or to overwrite existing content."""
    resolved = output.resolve()
    storage = storage_directory(database).resolve()
    if resolved == storage or resolved.is_relative_to(storage) or storage.is_relative_to(resolved):
        raise ValidationError("output must be outside the source evidence directory")
    if Path(database).resolve().is_relative_to(resolved):
        raise ValidationError("output must not contain the source database")
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValidationError(f"output must not exist or be empty: {output}")


def _stage_file(database: str | Path, stored_name: str, target: Path) -> str:
    """Copy one stored file byte-for-byte into staging and return its digest."""
    source = _stored_path(database, stored_name)
    if source.is_symlink() or not source.is_file():
        raise ValidationError("stored evidence file is missing or not a regular file")
    target.parent.mkdir(parents=True, exist_ok=True)
    hasher = hashlib.sha256()
    with source.open("rb") as incoming, target.open("xb") as outgoing:
        for chunk in iter(lambda: incoming.read(_CHUNK), b""):
            hasher.update(chunk)
            outgoing.write(chunk)
    return hasher.hexdigest()


def export_case_evidence(
    database: str | Path,
    case_id: str,
    output: str | Path,
    *,
    mask_sensitive: bool = False,
    manifest: str = "sha256",
) -> dict[str, Any]:
    """Write a BagIt package for ``case_id`` and return a JSON-serialisable report.

    The output directory must be absent or empty and outside the source
    evidence directory. ``manifest`` selects SHA-256, SHA-512 or both. With
    ``mask_sensitive``, credential-shaped text in metadata is masked before it
    is written; payload files are always copied byte-for-byte. Restricted
    records are skipped and listed in ``skipped_restricted``.
    """
    if manifest not in ALGORITHMS:
        raise ValidationError(f"unsupported manifest choice: {manifest!r}")
    algorithms = ALGORITHMS[manifest]
    bag_dir = Path(output)
    _check_output(bag_dir, database)

    skipped: list[dict[str, str]] = []
    problems: list[dict[str, str]] = []
    with _read_only(database) as connection:
        case = _read_case(connection, case_id)
        rows = _read_evidence(connection, case_id)

        with tempfile.TemporaryDirectory(prefix="garbage-evidence-export-") as temporary:
            staging = Path(temporary)
            (staging / PAYLOAD_DIR).mkdir()
            evidence_entries: list[dict[str, Any]] = []
            files = 0
            for row in rows:
                evidence_id = str(row.get("id", ""))
                if _is_restricted(row):
                    skipped.append(
                        {
                            "id": evidence_id,
                            "reason": "restricted classification",
                        }
                    )
                    continue

                events, notes, intact = _read_extras(connection, evidence_id)
                kept_events = []
                for event in events:
                    if _is_restricted(event):
                        skipped.append(
                            {"id": evidence_id, "reason": "restricted custody event", "sequence": str(event["sequence"])}
                        )
                        continue
                    kept_events.append(event)
                kept_notes = []
                for note in notes:
                    if _is_restricted(note):
                        skipped.append({"id": evidence_id, "reason": "restricted note"})
                        continue
                    kept_notes.append(note)

                stored_name = row.get("stored_name") or ""
                digest: str | None = None
                if stored_name:
                    suffix = _safe_suffix(str(row.get("original_name") or ""))
                    target = staging / PAYLOAD_DIR / f"{files + 1:04d}{suffix}"
                    try:
                        digest = _stage_file(database, str(stored_name), target)
                    except (OSError, ValidationError) as exc:
                        problems.append(
                            {
                                "id": evidence_id,
                                "reason": f"file could not be copied (metadata only): {exc}",
                            }
                        )
                    else:
                        files += 1

                recorded = str(row.get("sha256") or "")
                matches = digest == recorded if digest is not None else None
                if matches is False:
                    problems.append(
                        {
                            "id": evidence_id,
                            "reason": "payload digest does not match the recorded SHA-256",
                        }
                    )
                entry: dict[str, Any] = {
                    key: value for key, value in row.items() if key != "stored_name"
                }
                entry.update(
                    {
                        "file": (
                            f"{PAYLOAD_DIR}/{target.name}"
                            if digest is not None
                            else None
                        ),
                        "has_file": digest is not None,
                        "actual_sha256": digest,
                        "digest_matches_recorded": matches,
                        "custody_intact": intact,
                        "custody": [
                            dict(event, detail_sha256=hashlib.sha256(str(event["detail"]).encode("utf-8")).hexdigest())
                            for event in kept_events
                        ],
                        "notes": kept_notes,
                    }
                )
                evidence_entries.append(entry)

            manifest_content: dict[str, Any] = {
                "format": FORMAT,
                "version": VERSION,
                "generator": f"GARBAGE {__version__}",
                "exported_at": utc_now(),
                "case": case,
                "options": {
                    "mask_sensitive": bool(mask_sensitive),
                    "manifest_algorithms": list(algorithms),
                },
                "evidence": evidence_entries,
                "skipped_restricted": skipped,
                "problems": problems,
                "counts": {
                    "evidence_total": len(rows),
                    "evidence_exported": len(evidence_entries),
                    "files_exported": files,
                    "restricted_skipped": len(skipped),
                },
            }
            if mask_sensitive:
                manifest_content = _mask(manifest_content)
            (staging / PAYLOAD_MANIFEST).write_text(
                json.dumps(manifest_content, sort_keys=True, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )

            def label(value: object) -> str:
                return redaction.sanitize_log(value)[:2000]

            bag_info = {
                "Case-Id": label(case_id),
                "Case-Name": label(case.get("name", "")),
                "Generator": label(f"GARBAGE {__version__}"),
                "Manifest-Algorithms": ",".join(algorithms),
                "Evidence-Count": str(len(evidence_entries)),
                "Restricted-Skipped": str(len(skipped)),
                "Mask-Sensitive": "true" if mask_sensitive else "false",
            }
            bag = bagit.create_bag(staging, bag_dir, algorithms=algorithms, bag_info=bag_info)

    return {
        "format": FORMAT,
        "version": VERSION,
        "case": {"id": case_id, "name": manifest_content["case"].get("name", "")},
        "output": str(bag_dir),
        "mask_sensitive": bool(mask_sensitive),
        "algorithms": list(algorithms),
        "bag": bag,
        "counts": manifest_content["counts"],
        "skipped_restricted": skipped,
        "problems": problems,
    }


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = export_case_evidence(
            args.database,
            args.case,
            args.output,
            mask_sensitive=args.mask_sensitive,
            manifest=args.manifest,
        )
        if args.verify:
            result["verify"] = bagit.verify_bag(args.output)
    except (ValidationError, NotFoundError, bagit.BagItError, OSError, sqlite3.Error) as exc:
        print(f"evidence_export: {redaction.sanitize_log(exc)}", file=sys.stderr)
        return 2

    print(json.dumps(result, sort_keys=True, ensure_ascii=False, indent=2))
    if args.verify and not result["verify"]["valid"]:
        print("evidence_export: bag verification failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
