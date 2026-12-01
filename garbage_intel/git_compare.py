"""Offline comparison, change detection and structural correlation of Git sources.

This module closes the ``comparar``, ``detectar alterações`` and
``correlacionar`` verbs for the offline Git domain. It reads only the two
sources the analyst supplies (a :class:`~garbage_intel.git_model.GitSource`, a
plain snapshot dict or a filesystem path coerced by ``coerce_source``). It
never opens a socket, never starts a Git subprocess and never executes bytes
from an object.

Everything here is *structural*: object ids, ref names, ref targets and the
``tree``/``parent``/``object`` header fields of commit and tag objects. Author
and committer lines are deliberately not parsed, so no person, e-mail address
or guessed identity can reach the output. Correlation is between objects,
refs and commits only.

Outputs are deterministic, bounded and never mutate their inputs. They are
plain mappings (with a ``Result``-shaped ``valid``/``issues``/``notes``/
``totals`` surface and an ``as_dict()`` method), so they can be handed straight
to a JSON encoder or to the reporting layer.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Iterator, Mapping

try:  # the shared contract is owned by T001; fall back only until it lands
    from .git_model import (  # type: ignore[assignment]
        MAX_BYTES,
        MAX_OBJECTS,
        MAX_REFS,
        GitLimitError,
        ValidationError,
        canonical,
        coerce_source,
        stable_id,
    )
except ImportError:  # pragma: no cover - exercised only before integration
    MAX_OBJECTS = 20_000
    MAX_BYTES = 10_485_760
    MAX_REFS = 5_000

    class ValidationError(ValueError):
        """Fallback for the shared validation error."""

    class GitLimitError(ValueError):
        """Fallback for the shared bound error."""

    def canonical(obj: Any) -> str:
        """Fallback canonical form: sorted keys, compact separators."""

        return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)

    def stable_id(obj: Any) -> str:
        """Fallback stable identity for a canonical value."""

        return "sha256:" + hashlib.sha256(canonical(obj).encode("utf-8")).hexdigest()

    def coerce_source(source: Any) -> Any:
        """Fallback coercion for in-memory sources only.

        Filesystem paths need the real ``git_model.coerce_source``; this
        minimal stand-in never touches the filesystem.
        """

        if isinstance(source, Mapping) or all(
            hasattr(source, name) for name in ("objects", "refs", "packs")
        ):
            return source
        raise TypeError("source must be a GitSource, a mapping or a filesystem path")


__all__ = [
    "MAX_COMPARE_ENTRIES",
    "MAX_CORRELATION_LINKS",
    "GitCompareResult",
    "compare_git_sources",
    "detect_git_changes",
    "correlate_git_records",
]

# Hard ceilings on *reported* entries. The source bounds (MAX_OBJECTS,
# MAX_REFS, MAX_BYTES) come from the shared model; these keep the produced
# payload small even when a valid source is near those bounds.
MAX_COMPARE_ENTRIES = 1_000
MAX_CORRELATION_LINKS = 2_000
MAX_TREE_ENTRIES = 2_000

MAX_FIELD_LENGTH = 160
MAX_DETAIL_LENGTH = 300
MAX_PACKED_REF_LINES = MAX_REFS + 16

_OID_RE = re.compile(r"^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")
# Header *prefixes* are detected loosely so that an invalid oid can be
# reported as an issue instead of silently looking like an unrelated blob.
_COMMIT_HEAD_RE = re.compile(rb"^tree ([^\n]{1,80})\n")
_TAG_HEAD_RE = re.compile(rb"^object ([^\n]{1,80})\n")
_TREE_PREFIX_RE = re.compile(rb"^[0-9]{1,7} [^\x00]{1,255}\x00")

# Issues that mean the supplied data could not be fully understood. Plain
# comparisons (added/removed/changed) are findings, not validity failures.
_INVALID_REASONS = frozenset(
    {
        "OBJECT_KEY_INVALID",
        "REF_KEY_INVALID",
        "PACK_KEY_INVALID",
        "OBJECT_VALUE_INVALID",
        "REF_VALUE_INVALID",
        "PACK_VALUE_INVALID",
        "PACKED_REF_INVALID",
        "PACKED_REFS_TRUNCATED",
        "COMMIT_HEADER_INVALID",
        "COMMIT_OID_INVALID",
        "TAG_HEADER_INVALID",
        "TAG_OID_INVALID",
        "TREE_ENTRY_INVALID",
        "TREE_ENTRY_TRUNCATED",
        "REF_TARGET_MISSING",
        "COMMIT_TREE_MISSING",
        "COMMIT_PARENT_MISSING",
        "TAG_TARGET_MISSING",
        "TREE_ENTRY_MISSING",
        "CORRELATION_TRUNCATED",
    }
)

_NO_IDENTITY_NOTE = (
    "Structural comparison only: no author, committer, e-mail address or person "
    "identity is inferred from the supplied objects."
)
_NO_HISTORY_NOTE = (
    "Only the two supplied snapshots were read; no history was fetched and no "
    "Git command or network request was executed."
)
_NO_CAUSALITY_NOTE = (
    "Links are direct structural edges between objects, refs and commits; no "
    "transitive traversal, motive or causal relationship is inferred."
)


class GitCompareResult(dict):
    """A JSON-ready result with the shared ``Result`` access surface.

    Behavioural parity with ``Result`` (and with the inventory reports) is
    intentional: callers may use either ``result["issues"]`` or
    ``result.issues``, call ``as_dict()``, or convert with ``to_result()``.
    """

    def __getattr__(self, name: str) -> Any:
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name) from None

    @property
    def valid(self) -> bool:
        return bool(self.get("valid", True))

    @property
    def issues(self) -> list[dict[str, str]]:
        return list(self.get("issues", []))

    @property
    def notes(self) -> list[str]:
        return list(self.get("notes", []))

    @property
    def totals(self) -> dict[str, int]:
        return dict(self.get("totals", {}))

    def as_dict(self) -> dict[str, Any]:
        """Return a detached, deterministic, JSON-serialisable copy."""

        return json.loads(json.dumps(self, sort_keys=True, default=str))

    def to_result(self) -> Any:
        """Convert to ``git_model.Result`` while keeping the verb payload."""

        try:
            from .git_model import Result
        except ImportError:  # pragma: no cover - before integration
            return self
        payload = self.as_dict()
        result = Result(
            valid=bool(payload["valid"]),
            issues=list(payload["issues"]),
            notes=list(payload["notes"]),
            totals=dict(payload["totals"]),
        )
        for key, value in payload.items():
            try:
                setattr(result, key, value)
            except (AttributeError, TypeError):
                pass
        return result


def _issue(reason: str, field: str = "", detail: str = "") -> dict[str, str]:
    """Build one stable, reason-coded issue.

    ``code`` matches the inventory reports, ``reason`` is an alias for callers
    that filter on that name, and ``subject``/``message`` mirror its wording.
    """

    subject, message = _text(field), _text(detail, MAX_DETAIL_LENGTH)
    return {
        "code": reason,
        "reason": reason,
        "reason_code": reason,
        "subject": subject,
        "message": message,
        "field": subject,
        "detail": message,
        "severity": "error",
    }


def _text(value: Any, limit: int = MAX_FIELD_LENGTH) -> str:
    """Bound and sanitise text before it enters a report."""

    text = str(value)[:limit]
    return "".join(char if char.isprintable() else " " for char in text)


def _attr(source: Any, name: str, default: Any) -> Any:
    if isinstance(source, Mapping):
        return source.get(name, default)
    return getattr(source, name, default)


def _mapping(value: Any, field: str) -> Mapping:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise TypeError(f"{field} must be a mapping")
    return value


def _fingerprint(value: Any) -> str:
    """Deterministic, non-reversible fingerprint of a supplied value.

    Raw content is never echoed: bytes and strings are reduced to a SHA-256
    digest, and structured values use the shared canonical form (or a sorted
    JSON fallback) before hashing.
    """

    if isinstance(value, (bytes, bytearray, memoryview)):
        return "sha256:" + hashlib.sha256(bytes(value)[:MAX_BYTES]).hexdigest()
    if isinstance(value, str):
        encoded = value[:MAX_BYTES].encode("utf-8", "replace")
        return "text:" + hashlib.sha256(encoded).hexdigest()
    if isinstance(value, (Mapping, list, tuple, set, frozenset)):
        try:
            identity = stable_id(value)
            if isinstance(identity, str) and identity:
                return "stable:" + identity
        except (TypeError, ValueError):
            pass
        try:
            rendered = canonical(value)
            if isinstance(rendered, (bytes, bytearray)):
                rendered = bytes(rendered).decode("utf-8", "replace")
            return "canonical:" + hashlib.sha256(str(rendered).encode("utf-8")).hexdigest()
        except (TypeError, ValueError):
            pass
    return "repr:" + hashlib.sha256(repr(value)[:MAX_BYTES].encode("utf-8", "replace")).hexdigest()


def _valid_keys(mapping: Mapping, label: str, issues: list[dict[str, str]]) -> Iterator[tuple[str, Any]]:
    for key, value in mapping.items():
        if not isinstance(key, str) or not key:
            issues.append(_issue(f"{label}_KEY_INVALID", label, "non-string or empty key skipped"))
            continue
        yield key, value


def _packed_mapping(packed_refs: Any, issues: list[dict[str, str]]) -> dict[str, str]:
    """Normalise packed-refs to ``{name: oid}`` without writing anything."""

    if packed_refs is None:
        return {}
    if isinstance(packed_refs, Mapping):
        result: dict[str, str] = {}
        for key, value in _valid_keys(packed_refs, "PACKED_REF", issues):
            result[key] = value if isinstance(value, str) else _text(value)
        return result
    if isinstance(packed_refs, (bytes, bytearray, str)):
        data = (
            packed_refs
            if isinstance(packed_refs, str)
            else bytes(packed_refs)[:MAX_BYTES].decode("utf-8", "replace")
        )
        result = {}
        lines = data.splitlines()
        if len(lines) > MAX_PACKED_REF_LINES:
            issues.append(
                _issue(
                    "PACKED_REFS_TRUNCATED",
                    "packed-refs",
                    f"only the first {MAX_PACKED_REF_LINES} lines were read",
                )
            )
            lines = lines[:MAX_PACKED_REF_LINES]
        for line in lines:
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("^"):
                continue  # comments and peeled tag lines carry no new ref target
            parts = stripped.split()
            if len(parts) < 2:
                issues.append(_issue("PACKED_REF_INVALID", "packed-refs", "line without an oid and a name"))
                continue
            result[parts[1]] = parts[0]
        return result
    issues.append(_issue("PACKED_REF_INVALID", "packed-refs", "unsupported packed-refs value type"))
    return {}


def _snapshot(source: Any, label: str, issues: list[dict[str, str]]) -> dict[str, Any]:
    """Coerce one source into bounded raw maps plus their fingerprints."""

    coerced = coerce_source(source)
    raw_objects = _mapping(_attr(coerced, "objects", {}), f"{label}.objects")
    raw_refs = _mapping(_attr(coerced, "refs", {}), f"{label}.refs")
    raw_packs = _mapping(_attr(coerced, "packs", {}), f"{label}.packs")
    packed = _packed_mapping(_attr(coerced, "packed_refs", None), issues)

    objects: dict[str, Any] = {}
    objects_fp: dict[str, str] = {}
    for key, value in _valid_keys(raw_objects, "OBJECT", issues):
        if not isinstance(value, (bytes, bytearray, memoryview)):
            issues.append(_issue("OBJECT_VALUE_INVALID", f"{label}.objects.{key}", "object payload is not bytes"))
        objects[key] = value
        objects_fp[key] = _fingerprint(value)

    refs: dict[str, str] = {}
    refs_fp: dict[str, str] = {}
    ref_provenance: dict[str, str] = {}
    for key, value in _valid_keys(packed, "PACKED_REF", issues):
        target = value if isinstance(value, str) else ""
        if not target:
            issues.append(_issue("REF_VALUE_INVALID", f"{label}.packed_refs.{key}", "packed ref target is not text"))
            continue
        refs[key] = target
        refs_fp[key] = _fingerprint(target)
        ref_provenance[key] = "packed-refs"
    for key, value in _valid_keys(raw_refs, "REF", issues):
        if not isinstance(value, str):
            issues.append(_issue("REF_VALUE_INVALID", f"{label}.refs.{key}", "ref target is not text"))
            continue
        refs[key] = value  # a loose ref overrides a packed ref of the same name
        refs_fp[key] = _fingerprint(value)
        ref_provenance[key] = "loose"

    packs: dict[str, Any] = {}
    packs_fp: dict[str, str] = {}
    for key, value in _valid_keys(raw_packs, "PACK", issues):
        if not isinstance(value, (bytes, bytearray, memoryview)):
            issues.append(_issue("PACK_VALUE_INVALID", f"{label}.packs.{key}", "pack payload is not bytes"))
        packs[key] = value
        packs_fp[key] = _fingerprint(value)

    if len(objects) > MAX_OBJECTS:
        raise GitLimitError("objects", len(objects), MAX_OBJECTS)
    if len(refs) > MAX_REFS:
        raise GitLimitError("refs", len(refs), MAX_REFS)

    return {
        "objects": objects,
        "objects_fp": objects_fp,
        "refs": refs,
        "refs_fp": refs_fp,
        "ref_provenance": ref_provenance,
        "packs": packs,
        "packs_fp": packs_fp,
    }


def _check_int(name: str, value: Any, ceiling: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an integer")
    if value < 1 or value > ceiling:
        raise ValueError(f"{name} must be between 1 and {ceiling}")
    return value


def _diff_map(
    before: Mapping[str, str],
    after: Mapping[str, str],
    prefix: str,
    max_entries: int,
    issues: list[dict[str, str]],
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, int]]:
    """Diff two fingerprint maps by stable key, then bound each group."""

    groups: dict[str, list[dict[str, Any]]] = {"added": [], "removed": [], "changed": []}
    counts = {"added": 0, "removed": 0, "changed": 0}
    for key in sorted(set(before) | set(after)):
        old, new = before.get(key), after.get(key)
        if old is None:
            kind, reason = "added", f"{prefix}_ADDED"
        elif new is None:
            kind, reason = "removed", f"{prefix}_REMOVED"
        elif old != new:
            kind, reason = "changed", f"{prefix}_CHANGED"
        else:
            continue
        counts[kind] += 1
        groups[kind].append({"key": key, "reason": reason, "before": old, "after": new})
    for kind, entries in groups.items():
        if len(entries) > max_entries:
            dropped = len(entries) - max_entries
            groups[kind] = entries[:max_entries]
            issues.append(
                _issue("COMPARE_TRUNCATED", prefix.lower(), f"{dropped} {kind} entries omitted")
            )
    return groups, counts


def _finalise(
    payload: dict[str, Any], issues: list[dict[str, str]], notes: list[str]
) -> GitCompareResult:
    payload["issues"] = issues
    payload["notes"] = notes
    payload["valid"] = not any(issue["reason"] in _INVALID_REASONS for issue in issues)
    return GitCompareResult(payload)


def compare_git_sources(
    before: Any, after: Any, *, max_entries: int = MAX_COMPARE_ENTRIES
) -> GitCompareResult:
    """Compare two supplied Git sources or snapshots.

    Objects, refs (loose and packed-refs merged, loose winning) and packs are
    diffed by stable string key and by deterministic fingerprints. The result
    groups entries under ``objects``, ``refs`` and ``packs``, each with
    ``added``, ``removed`` and ``changed`` lists whose items carry ``key``,
    ``reason``, ``before`` and ``after``. Content is never echoed and no
    identity is guessed.

    ``TypeError``/``ValueError`` are raised for invalid argument or option
    types; oversized sources raise ``GitLimitError`` from the shared model.
    """

    limit = _check_int("max_entries", max_entries, MAX_COMPARE_ENTRIES)
    if before is None or after is None:
        raise TypeError("both before and after sources are required")
    issues: list[dict[str, str]] = []
    first = _snapshot(before, "before", issues)
    second = _snapshot(after, "after", issues)

    objects, object_counts = _diff_map(
        first["objects_fp"], second["objects_fp"], "OBJECT", limit, issues
    )
    refs, ref_counts = _diff_map(first["refs_fp"], second["refs_fp"], "REF", limit, issues)
    packs, pack_counts = _diff_map(first["packs_fp"], second["packs_fp"], "PACK", limit, issues)

    changed = any(count for counts in (object_counts, ref_counts, pack_counts) for count in counts.values())
    payload: dict[str, Any] = {
        "objects": objects,
        "refs": refs,
        "packs": packs,
        "summary": {"verdict": "changed" if changed else "unchanged"},
        "totals": {
            "objects_added": object_counts["added"],
            "objects_removed": object_counts["removed"],
            "objects_changed": object_counts["changed"],
            "refs_added": ref_counts["added"],
            "refs_removed": ref_counts["removed"],
            "refs_changed": ref_counts["changed"],
            "packs_added": pack_counts["added"],
            "packs_removed": pack_counts["removed"],
            "packs_changed": pack_counts["changed"],
            "entries_reported": sum(len(group) for group in (objects, refs, packs) for group in group.values()),
        },
    }
    return _finalise(payload, issues, [_NO_IDENTITY_NOTE, _NO_HISTORY_NOTE])


def _verdicts(
    before: Mapping[str, str],
    after: Mapping[str, str],
    category: str,
    prefix: str,
) -> list[dict[str, Any]]:
    """Build one before/after verdict per stable key in either snapshot."""

    verdicts: list[dict[str, Any]] = []
    for key in sorted(set(before) | set(after)):
        old, new = before.get(key), after.get(key)
        if old is None:
            verdict, reason = "added", f"{prefix}_ADDED"
        elif new is None:
            verdict, reason = "removed", f"{prefix}_REMOVED"
        elif old != new:
            verdict, reason = "changed", f"{prefix}_CHANGED"
        else:
            verdict, reason = "unchanged", f"{prefix}_UNCHANGED"
        verdicts.append(
            {
                "category": category,
                "key": key,
                "before": old,
                "after": new,
                "verdict": verdict,
                "reason": reason,
            }
        )
    return verdicts


def _category_verdict(verdicts: list[dict[str, Any]]) -> str:
    return "changed" if any(item["verdict"] != "unchanged" for item in verdicts) else "unchanged"


def detect_git_changes(
    before: Any, after: Any, *, max_entries: int = MAX_COMPARE_ENTRIES
) -> GitCompareResult:
    """Return bounded before/after verdicts for every stable key.

    Unlike :func:`compare_git_sources`, which groups a diff, this function
    emits a flat ``changes`` list: one verdict per object, ref and pack key,
    each with ``before``, ``after``, ``verdict`` and ``reason``. Changed keys
    are reported first so a large unchanged snapshot cannot hide a move.
    Verdict totals are computed from the full data, before the output cap.

    No author, committer, e-mail or person identity is examined or emitted.
    """

    limit = _check_int("max_entries", max_entries, MAX_COMPARE_ENTRIES)
    if before is None or after is None:
        raise TypeError("both before and after sources are required")
    issues: list[dict[str, str]] = []
    first = _snapshot(before, "before", issues)
    second = _snapshot(after, "after", issues)

    groups = {
        "objects": _verdicts(first["objects_fp"], second["objects_fp"], "object", "OBJECT"),
        "refs": _verdicts(first["refs_fp"], second["refs_fp"], "ref", "REF"),
        "packs": _verdicts(first["packs_fp"], second["packs_fp"], "pack", "PACK"),
    }
    verdicts = {
        "objects": _category_verdict(groups["objects"]),
        "refs": _category_verdict(groups["refs"]),
        "packs": _category_verdict(groups["packs"]),
    }
    verdicts["overall"] = (
        "changed" if any(value == "changed" for key, value in verdicts.items()) else "unchanged"
    )

    changed = [item for group in groups.values() for item in group if item["verdict"] != "unchanged"]
    unchanged = [item for group in groups.values() for item in group if item["verdict"] == "unchanged"]
    ordered = changed + unchanged
    reported = ordered[:limit]
    if len(ordered) > limit:
        issues.append(
            _issue("DETECTION_TRUNCATED", "changes", f"{len(ordered) - limit} verdicts omitted")
        )

    counts = {name: 0 for name in ("added", "removed", "changed", "unchanged")}
    for group in groups.values():
        for item in group:
            counts[item["verdict"]] += 1
    payload: dict[str, Any] = {
        "changes": reported,
        "verdicts": verdicts,
        "totals": {
            **counts,
            "verdicts_reported": len(reported),
            "verdicts_truncated": len(ordered) - len(reported),
        },
    }
    return _finalise(payload, issues, [_NO_IDENTITY_NOTE, _NO_HISTORY_NOTE])


def _object_type(body: Any) -> str:
    """Classify an object by its header bytes without executing them."""

    if not isinstance(body, (bytes, bytearray, memoryview)):
        return "unknown"
    data = bytes(body)
    head = data[:1024]
    if _COMMIT_HEAD_RE.match(head):
        return "commit"
    if _TAG_HEAD_RE.match(head):
        return "tag"
    if _TREE_PREFIX_RE.match(data):
        return "tree"
    return "blob"


def _object_oid(body: bytes, pattern: re.Pattern[bytes]) -> str | None:
    match = pattern.match(bytes(body)[:1024])
    if not match:
        return None
    value = match.group(1).decode("ascii", "replace").lower()
    return value if _OID_RE.match(value) else None


def _link(
    source: str,
    key: str,
    target: str,
    kind: str,
    field: str,
    objects: Mapping[str, Any],
    *,
    missing_reason: str,
    present_reason: str,
    storage: str | None = None,
) -> tuple[dict[str, Any], bool]:
    """Build a provenance-carrying edge; return it with a missing flag."""

    provenance: dict[str, str] = {"source": source, "key": _text(key), "field": field}
    if storage:
        provenance["storage"] = storage
    missing = target not in objects
    entry = {
        "from": f"{source}:{_text(key)}",
        "to": f"object:{target}",
        "kind": kind,
        "field": field,
        "provenance": provenance,
        "reason": missing_reason if missing else present_reason,
    }
    return entry, missing


def correlate_git_records(
    source: Any, *, max_links: int = MAX_CORRELATION_LINKS
) -> GitCompareResult:
    """Link objects to refs and commits with per-field provenance.

    Edges produced:

    * ``ref_to_object`` / ``ref_to_commit`` from loose and packed refs, with
      ``storage`` provenance (a loose ref overrides a packed one);
    * ``commit_to_tree`` and ``commit_to_parent`` from commit headers;
    * ``tag_to_object`` from annotated tag headers;
    * ``tree_to_entry`` from tree object entry records.

    Every edge carries ``field`` and a ``provenance`` mapping naming the
    source map, key and field it came from. Commit ``author``/``committer``
    lines are never read, so no person data can appear. Edges are direct only;
    no traversal, identity fusion or causal claim is made.
    """

    limit = _check_int("max_links", max_links, MAX_CORRELATION_LINKS)
    if source is None:
        raise TypeError("a source is required")
    issues: list[dict[str, str]] = []
    snap = _snapshot(source, "source", issues)
    objects: Mapping[str, Any] = snap["objects"]
    refs: Mapping[str, str] = snap["refs"]
    provenance: Mapping[str, str] = snap["ref_provenance"]

    links: list[dict[str, Any]] = []
    missing = 0

    def add(entry: dict[str, Any], dangling: bool) -> None:
        nonlocal missing
        if dangling:
            missing += 1
        links.append(entry)

    def dangling_issue(entry: dict[str, Any]) -> None:
        issues.append(
            _issue(entry["reason"], entry["provenance"]["key"], "target object is not in the supplied source")
        )

    # refs -> objects (and -> commits when the target object is a commit)
    for name in sorted(refs):
        target = refs[name]
        storage = provenance.get(name, "unknown")
        if not _OID_RE.match(target):
            issues.append(_issue("REF_VALUE_INVALID", f"refs.{name}", "ref target is not an object id"))
            continue
        entry, absent = _link(
            "refs", name, target, "ref_to_object", "ref.target", objects,
            missing_reason="REF_TARGET_MISSING", present_reason="REF_TARGET_PRESENT",
            storage=storage,
        )
        add(entry, absent)
        if absent:
            dangling_issue(entry)
        elif _object_type(objects[target]) == "commit":
            commit_entry, _ = _link(
                "refs", name, target, "ref_to_commit", "ref.target.commit", objects,
                missing_reason="REF_TARGET_MISSING", present_reason="REF_TARGET_COMMIT",
                storage=storage,
            )
            add(commit_entry, False)

    # object headers -> trees, parents, tags and tree entries
    oid_length = 32 if any(len(key) == 64 for key in objects if _OID_RE.match(key)) else 20
    for oid in sorted(objects):
        body = objects[oid]
        kind = _object_type(body)
        if kind == "commit":
            data = bytes(body)
            header = data.split(b"\n\n", 1)[0][:MAX_BYTES]
            parents = 0
            for line in header.split(b"\n"):
                if line.startswith(b"tree "):
                    target = _object_oid(line + b"\n", _COMMIT_HEAD_RE)
                    if target is None:
                        issues.append(_issue("COMMIT_OID_INVALID", f"objects.{oid}.tree", "invalid tree oid"))
                        continue
                    entry, absent = _link(
                        "objects", oid, target, "commit_to_tree", "commit.tree", objects,
                        missing_reason="COMMIT_TREE_MISSING", present_reason="COMMIT_TREE_PRESENT",
                    )
                    add(entry, absent)
                    if absent:
                        dangling_issue(entry)
                elif line.startswith(b"parent "):
                    raw = line[7:].decode("ascii", "replace").lower()
                    if not _OID_RE.match(raw):
                        issues.append(_issue("COMMIT_OID_INVALID", f"objects.{oid}.parent", "invalid parent oid"))
                        continue
                    entry, absent = _link(
                        "objects", oid, raw, "commit_to_parent", f"commit.parent[{parents}]", objects,
                        missing_reason="COMMIT_PARENT_MISSING", present_reason="COMMIT_PARENT_PRESENT",
                    )
                    add(entry, absent)
                    if absent:
                        dangling_issue(entry)
                    parents += 1
                # author/committer lines are intentionally skipped: they name people.
            if not _COMMIT_HEAD_RE.match(data[:1024]):
                issues.append(_issue("COMMIT_HEADER_INVALID", f"objects.{oid}", "commit has no tree header"))
        elif kind == "tag":
            target = _object_oid(bytes(body), _TAG_HEAD_RE)
            if target is None:
                issues.append(_issue("TAG_OID_INVALID", f"objects.{oid}", "tag has no valid object header"))
            else:
                entry, absent = _link(
                    "objects", oid, target, "tag_to_object", "tag.object", objects,
                    missing_reason="TAG_TARGET_MISSING", present_reason="TAG_TARGET_PRESENT",
                )
                add(entry, absent)
                if absent:
                    dangling_issue(entry)
        elif kind == "tree":
            data = bytes(body)
            position = 0
            index = 0
            while position < len(data) and index < MAX_TREE_ENTRIES:
                space = data.find(b" ", position)
                if space < 0 or space - position > 8 or not data[position:space] or any(
                    char not in b"01234567" for char in data[position:space]
                ):
                    issues.append(_issue("TREE_ENTRY_INVALID", f"objects.{oid}", "invalid tree entry mode"))
                    break
                nul = data.find(b"\x00", space + 1)
                if nul < 0 or nul - (space + 1) > 255:
                    issues.append(_issue("TREE_ENTRY_INVALID", f"objects.{oid}", "unterminated tree entry name"))
                    break
                raw = data[nul + 1 : nul + 1 + oid_length]
                if len(raw) != oid_length:
                    issues.append(_issue("TREE_ENTRY_TRUNCATED", f"objects.{oid}", "truncated tree entry oid"))
                    break
                target = raw.hex()
                # The entry name is deliberately not copied: a path may be a
                # person's name and correlation must never carry people data.
                entry, absent = _link(
                    "objects", oid, target, "tree_to_entry", f"tree.entry[{index}]", objects,
                    missing_reason="TREE_ENTRY_MISSING", present_reason="TREE_ENTRY_PRESENT",
                )
                add(entry, absent)
                if absent:
                    dangling_issue(entry)
                position = nul + 1 + oid_length
                index += 1

    reported = links[:limit]
    if len(links) > limit:
        issues.append(_issue("CORRELATION_TRUNCATED", "links", f"{len(links) - limit} links omitted"))

    by_kind: dict[str, int] = {}
    by_field: dict[str, int] = {}
    for entry in links:
        by_kind[entry["kind"]] = by_kind.get(entry["kind"], 0) + 1
        field = entry["field"].split("[", 1)[0]
        by_field[field] = by_field.get(field, 0) + 1
    payload: dict[str, Any] = {
        "links": reported,
        "totals": {
            "objects": len(objects),
            "refs": len(refs),
            "packs": len(snap["packs"]),
            "links": len(reported),
            "links_total": len(links),
            "links_truncated": len(links) - len(reported),
            "dangling": missing,
            "links_by_kind": by_kind,
            "links_by_field": by_field,
        },
    }
    return _finalise(payload, issues, [_NO_CAUSALITY_NOTE, _NO_IDENTITY_NOTE])
