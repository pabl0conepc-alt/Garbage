"""Offline, read-only reader for Git references and annotated tags.

This module is the ref half of the ETAPA 002 Git domain.  It consumes a
:class:`garbage_intel.git_model.GitSource` (already coerced from a mapping or
from a filesystem path by ``coerce_source``) and produces one deterministic
inventory of HEAD, loose refs, packed refs and the tags they point at.

The reader never writes to the source, never resolves a path outside the
supplied source, never starts a process and never opens a network connection.
Ref files are treated as untrusted text: malformed values become reason-coded
issues built with :func:`garbage_intel.git_model.issue`, while invalid
container types and inputs beyond the shared bounds raise
``TypeError``/``ValueError``/``GitLimitError``.

Reason codes emitted here are documented in ``docs/GIT_REFS.md``.
"""

from __future__ import annotations

import re
import zlib
from dataclasses import dataclass, field
from typing import Any, Mapping

from .git_model import (
    MAX_BYTES,
    MAX_REFS,
    GitLimitError,
    Result,
    coerce_source,
    issue,
)

HEAD = "HEAD"
PREFIX_HEADS = "refs/heads/"
PREFIX_TAGS = "refs/tags/"
PREFIX_REMOTES = "refs/remotes/"
REF_PREFIXES = (PREFIX_HEADS, PREFIX_TAGS, PREFIX_REMOTES)

# A symbolic ref chain and a chain of annotated tags are both deliberately
# short: a longer chain is reported as an issue, never followed indefinitely.
MAX_SYMBOLIC_HOPS = 8
MAX_TAG_DEPTH = 8
# Only the header of a loose tag object is parsed; the message is ignored.
MAX_TAG_HEADER_LINES = 64
MAX_TAG_HEADER_BYTES = 16384
MAX_DETAIL_CHARS = 240
# First inflation step: enough to read a loose-object header without
# committing to the full output budget (a declared-size pre-check).
_TAG_HEADER_PREFIX = 4096

_HEX40 = re.compile(r"\A[0-9a-fA-F]{40}\Z")
_HEX64 = re.compile(r"\A[0-9a-fA-F]{64}\Z")
_BAD_NAME_CHARS = frozenset(" ~^:?*[\\")

# Most authoritative first.  Loose refs shadow packed refs; HEAD shadows both
# if a source declares the same name twice.
_PROVENANCE_RANK = {"HEAD": 0, "loose": 1, "packed": 2}

# Codes used for structured issues and informational notes.  They follow the
# upper snake case convention enforced by git_model.issue().
CODE_INVALID_NAME = "REF_INVALID_NAME"
CODE_MALFORMED = "REF_MALFORMED"
CODE_DUPLICATE = "REF_DUPLICATE"
CODE_DANGLING = "REF_DANGLING"
CODE_SYMBOLIC_UNRESOLVED = "REF_SYMBOLIC_UNRESOLVED"
CODE_SYMBOLIC_CYCLE = "REF_SYMBOLIC_CYCLE"
CODE_SYMBOLIC_DEPTH = "REF_SYMBOLIC_DEPTH"
CODE_TAG_MALFORMED = "TAG_MALFORMED"
CODE_TAG_CYCLE = "TAG_CYCLE"
CODE_TAG_DEPTH = "TAG_DEPTH"
CODE_TAG_DANGLING = "TAG_DANGLING"
CODE_TAG_INFLATE_LIMIT = "TAG_INFLATE_LIMIT"
NOTE_HEAD_ABSENT = "HEAD_ABSENT"
NOTE_OBJECTS_UNAVAILABLE = "OBJECTS_UNAVAILABLE"
NOTE_TAG_MISMATCH = "TAG_PEEL_MISMATCH"


@dataclass(frozen=True)
class RefValue:
    """The parsed content of one ref file or packed-refs line."""

    kind: str  # "direct", "symbolic" or "malformed"
    oid: str | None = None
    target: str | None = None
    detail: str = ""


@dataclass(frozen=True)
class PackedRef:
    """One ref entry read from packed-refs, with its optional peeled line."""

    name: str
    value: RefValue
    peeled: str | None = None
    line: int = 0


@dataclass(frozen=True)
class RefRecord:
    """One resolved ref in the inventory.

    ``oid`` is the object id the ref file names (the tag object for an
    annotated tag); ``peeled_oid`` is the object an annotated tag finally
    points at and ``resolved_oid`` is whichever of the two is the useful
    target.  ``provenance`` is ``HEAD``, ``loose`` or ``packed``.
    """

    name: str
    oid: str | None
    kind: str
    provenance: str
    target_oid: str | None = None
    peeled_oid: str | None = None
    resolved_oid: str | None = None
    symbolic_target: str | None = None
    chain: tuple[str, ...] = ()
    tag_chain: tuple[str, ...] = ()
    peel_source: str | None = None

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-ready, deterministic representation of this ref."""

        return {
            "name": self.name,
            "oid": self.oid,
            "kind": self.kind,
            "provenance": self.provenance,
            "target_oid": self.target_oid,
            "peeled_oid": self.peeled_oid,
            "resolved_oid": self.resolved_oid,
            "symbolic_target": self.symbolic_target,
            "chain": list(self.chain),
            "tag_chain": list(self.tag_chain),
            "peel_source": self.peel_source,
        }


@dataclass
class RefResult(Result):
    """The shared result plus the typed ref inventory.

    Keeping the records as a dedicated field (rather than in ``notes``) leaves
    ``issues`` and ``notes`` as the reason-coded strings the shared contract
    documents, while ``as_dict()`` still exposes the inventory for JSON
    consumers and the API/CLI layers.
    """

    refs: tuple[RefRecord, ...] = field(default_factory=tuple)

    def as_dict(self) -> dict[str, Any]:
        payload = super().as_dict()
        payload["refs"] = [ref.as_dict() for ref in self.refs]
        return payload


@dataclass(frozen=True)
class _Definition:
    """A raw ref definition together with where it was found."""

    name: str
    value: RefValue
    provenance: str
    peeled: str | None = None
    line: int = 0


def _clean(text: object) -> str:
    """Bound and flatten text before it enters an issue or note."""

    value = str(text)[:MAX_DETAIL_CHARS]
    return "".join(char if char.isprintable() else " " for char in value)


def _issue(code: str, ref: str | None, detail: str, provenance: str = "") -> str:
    subject = _clean(ref or "<packed-refs>")
    source = _clean(provenance) or "-"
    return issue(code, f"{subject} [{source}]: {_clean(detail)}")


def _note(code: str, detail: str, ref: str = "") -> str:
    return issue(code, f"{_clean(ref)}: {_clean(detail)}" if ref else _clean(detail))


def _valid_name(name: object) -> bool:
    """A conservative check-ref-format validation (HEAD and refs/* only)."""

    if not isinstance(name, str) or not name:
        return False
    if name == HEAD:
        return True
    if not name.startswith("refs/") or name.endswith("/") or name.startswith("/"):
        return False
    if any(ord(char) < 0x20 or ord(char) == 0x7F or char in _BAD_NAME_CHARS for char in name):
        return False
    if "//" in name or ".." in name or "@{" in name or name.endswith("."):
        return False
    if name == "@":
        return False
    for part in name.split("/"):
        if not part or part.startswith(".") or part.endswith(".lock"):
            return False
    return True


def _decode(raw: object) -> str:
    """Decode a ref value without ever interpreting its content."""

    if isinstance(raw, bytes):
        return raw.decode("ascii")
    if isinstance(raw, str):
        return raw
    raise TypeError("ref value must be str or bytes")


def _normalise_oid(value: str) -> str | None:
    candidate = value.strip()
    if _HEX40.fullmatch(candidate) or _HEX64.fullmatch(candidate):
        return candidate.lower()
    return None


def _parse_value(raw: object) -> RefValue:
    """Parse one ref value: a full object id or a ``ref: ...`` pointer."""

    try:
        text = _decode(raw).strip()
    except (TypeError, UnicodeDecodeError) as exc:
        return RefValue("malformed", detail=f"undecodable value: {type(exc).__name__}")
    if not text:
        return RefValue("malformed", detail="empty ref value")
    if text.startswith("ref:"):
        target = text[4:].strip()
        if not _valid_name(target):
            return RefValue("malformed", detail="invalid symbolic target")
        return RefValue("symbolic", target=target)
    oid = _normalise_oid(text)
    if oid is not None:
        return RefValue("direct", oid=oid)
    return RefValue("malformed", detail="value is not an object id")


def _parse_packed_refs(data: object) -> tuple[list[PackedRef], list[str]]:
    """Parse a packed-refs file into entries plus reason-coded issues.

    ``data`` may be text, bytes or ``None``.  Comments, blank lines, ``^``
    peeled hints and CRLF endings are accepted; anything else becomes an
    issue without aborting the rest of the file.
    """

    if data is None:
        return [], []
    if isinstance(data, (bytes, bytearray, memoryview)):
        try:
            text = bytes(data).decode("ascii")
        except UnicodeDecodeError:
            return [], [_issue(CODE_MALFORMED, None, "packed-refs is not ASCII", "packed")]
    elif isinstance(data, str):
        text = data
    elif isinstance(data, Mapping):
        # Some callers supply packed refs as a name -> oid mapping instead of
        # the raw file.  Accept it with the same provenance.
        entries: list[PackedRef] = []
        parse_issues: list[str] = []
        for name in sorted(data, key=lambda item: str(item)):
            value = _parse_value(data[name])
            if not _valid_name(name):
                parse_issues.append(
                    _issue(CODE_INVALID_NAME, str(name), "invalid ref name", "packed")
                )
                continue
            entries.append(PackedRef(str(name), value))
        return entries, parse_issues
    else:
        raise TypeError("packed_refs must be str, bytes, a mapping or None")

    entries = []
    parse_issues = []
    previous: PackedRef | None = None
    for number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            previous = None
            continue
        if line.startswith("^"):
            oid = _normalise_oid(line[1:].strip())
            if oid is None:
                parse_issues.append(
                    _issue(CODE_MALFORMED, None, f"bad peel on line {number}", "packed")
                )
            elif previous is None or previous.peeled is not None:
                parse_issues.append(
                    _issue(CODE_MALFORMED, None, f"orphan peel on line {number}", "packed")
                )
            else:
                previous = PackedRef(previous.name, previous.value, oid, previous.line)
                entries[-1] = previous
            continue
        parts = line.split()
        if len(parts) != 2:
            parse_issues.append(
                _issue(CODE_MALFORMED, None, f"expected oid and name on line {number}", "packed")
            )
            previous = None
            continue
        oid_text, name = parts
        if not _valid_name(name):
            parse_issues.append(_issue(CODE_INVALID_NAME, name, "invalid ref name", "packed"))
            previous = None
            continue
        normalised = _normalise_oid(oid_text)
        if normalised is None:
            parse_issues.append(
                _issue(CODE_MALFORMED, name, f"bad object id on line {number}", "packed")
            )
            value = RefValue("malformed", detail="bad object id")
        else:
            value = RefValue("direct", oid=normalised)
        entry = PackedRef(name, value, line=number)
        entries.append(entry)
        # Only a valid ref line may own the following ^ peel line; skipped
        # lines must not leave a stale `previous` pointing at an earlier ref.
        previous = entry if normalised is not None else None
    return entries, parse_issues


class _InflateOverflow(ValueError):
    """A zlib stream would produce more than the shared byte ceiling."""

    def __init__(self, size: int, limit: int) -> None:
        super().__init__(f"inflated size {size} exceeds limit {limit}")
        self.size = size
        self.limit = limit


def _declared_size(header: bytes) -> int | None:
    """Read the declared body size from a loose-object header."""

    parts = header.split(b" ")
    if len(parts) != 2 or not parts[1].isdigit():
        return None
    return int(parts[1])


def _inflate_object(raw: bytes) -> bytes | None:
    """Inflate a zlib stream with a hard ``MAX_BYTES`` output ceiling.

    The first small step exposes the loose-object header, so an oversized
    declared size is rejected before the body is inflated.  ``max_length`` is
    always bounded by the remaining budget, so a decompression bomb can never
    allocate more than ``MAX_BYTES + 1`` bytes.  ``None`` means a corrupt or
    truncated stream; ``_InflateOverflow`` means the ceiling was exceeded.
    """

    decoder = zlib.decompressobj()
    pieces: list[bytes] = []
    total = 0
    pending = raw
    hard_cap = MAX_BYTES
    # A loose object declares its body size; the soft cap catches a mismatch
    # as malformed, while the hard cap catches a genuine decompression bomb.
    soft_cap = hard_cap
    header_checked = False

    while True:
        active_cap = soft_cap
        budget = active_cap - total
        if budget <= 0:
            if active_cap >= hard_cap:
                raise _InflateOverflow(total, hard_cap)
            return None  # declared size disagrees with the stream
        step = (min(budget, _TAG_HEADER_PREFIX) if not header_checked else budget) + 1
        try:
            chunk = decoder.decompress(pending, step)
        except zlib.error:
            return None
        total += len(chunk)
        if total > hard_cap:
            raise _InflateOverflow(total, hard_cap)
        if total > soft_cap:
            return None
        pieces.append(chunk)

        if not header_checked:
            joined = b"".join(pieces)
            split = joined.find(b"\x00")
            if split >= 0:
                declared = _declared_size(joined[:split])
                if declared is not None and declared > hard_cap:
                    raise _InflateOverflow(declared, hard_cap)
                if declared is not None:
                    soft_cap = split + 1 + declared
                    if total > soft_cap:
                        return None
                header_checked = True
            elif total > _TAG_HEADER_PREFIX:
                # A valid loose object always has a header; past this point
                # treat the payload as a headerless body, still under the cap.
                header_checked = True

        if decoder.eof:
            break
        following = decoder.unconsumed_tail
        if not following or following == pending:
            return None
        pending = following

    try:
        rest = decoder.flush()
    except zlib.error:
        return None
    if rest:
        total += len(rest)
        if total > hard_cap:
            raise _InflateOverflow(total, hard_cap)
        if total > soft_cap:
            return None
        pieces.append(rest)
    return b"".join(pieces)


def _object_body(raw: bytes) -> tuple[str, bytes] | None:
    """Return ``(type, body)`` for a loose object, inflating it safely.

    ``git_model`` may hand us the on-disk (zlib) bytes or an already inflated
    object; both are accepted.  Input bytes are only read, never written.
    Oversized declared sizes and oversized inflated streams raise
    :class:`_InflateOverflow` so the caller can emit a stable issue code.
    """

    data = raw
    if data[:2] in (b"\x78\x01", b"\x78\x9c", b"\x78\xda"):
        inflated = _inflate_object(data)
        if inflated is None:
            return None
        data = inflated
    split = data.find(b"\x00")
    if split < 0:
        return "", data
    header = data[:split]
    declared = _declared_size(header)
    if declared is None:
        return None
    if declared > MAX_BYTES:
        raise _InflateOverflow(declared, MAX_BYTES)
    return header.split(b" ", 1)[0].decode("ascii", "replace"), data[split + 1 :]


def _tag_target(body: bytes) -> str | None:
    """Read the ``object`` header of an annotated tag, ignoring its message."""

    head = body[:MAX_TAG_HEADER_BYTES].split(b"\n", MAX_TAG_HEADER_LINES)[:MAX_TAG_HEADER_LINES]
    for line in head:
        if line.startswith(b"object "):
            try:
                return _normalise_oid(line[7:].strip().decode("ascii"))
            except UnicodeDecodeError:
                return None
        if not line.strip():
            break
    return None


def _peel_tag(
    oid: str,
    objects: Mapping[str, bytes],
    name: str,
    issues: list[str],
) -> tuple[str | None, tuple[str, ...]]:
    """Follow annotated tag objects to their final target, read-only.

    Returns ``(final_oid, chain)``.  ``chain`` lists the tag object ids
    traversed after the ref's own object id.  An empty chain means the ref did
    not point at an annotated tag.
    """

    current = oid
    seen = {oid}
    chain: list[str] = []
    # One extra iteration is needed to *inspect* the object after the last
    # allowed hop: exactly MAX_TAG_DEPTH tag objects must peel successfully,
    # and only a further tag object triggers TAG_DEPTH.
    for hop in range(MAX_TAG_DEPTH + 1):
        raw = objects.get(current)
        if raw is None:
            return current, tuple(chain)
        if not isinstance(raw, (bytes, bytearray, memoryview)):
            issues.append(_issue(CODE_TAG_MALFORMED, name, "tag object is not bytes", "object"))
            return None, tuple(chain)
        try:
            parsed = _object_body(bytes(raw))
        except _InflateOverflow as exc:
            issues.append(
                _issue(
                    CODE_TAG_INFLATE_LIMIT,
                    name,
                    f"inflated size {exc.size} exceeds limit {exc.limit}",
                    "object",
                )
            )
            return None, tuple(chain)
        if parsed is None:
            issues.append(_issue(CODE_TAG_MALFORMED, name, "unreadable object header", "object"))
            return None, tuple(chain)
        kind, body = parsed
        if kind != "tag":
            return current, tuple(chain)
        if hop >= MAX_TAG_DEPTH:
            issues.append(_issue(CODE_TAG_DEPTH, name, "tag chain exceeds bound", "object"))
            return None, tuple(chain)
        target = _tag_target(body)
        if target is None:
            issues.append(_issue(CODE_TAG_MALFORMED, name, "tag has no object header", "object"))
            return None, tuple(chain)
        if target in seen:
            issues.append(_issue(CODE_TAG_CYCLE, name, "tag chain repeats an object", "object"))
            return None, tuple(chain)
        seen.add(target)
        chain.append(target)
        current = target
    issues.append(_issue(CODE_TAG_DEPTH, name, "tag chain exceeds bound", "object"))
    return None, tuple(chain)


def refs_of(result: Result) -> tuple[RefRecord, ...]:
    """Return the ref inventory attached to a :func:`read_refs` result.

    ``read_refs`` returns a :class:`RefResult`, a subclass of the shared
    ``Result`` whose ``refs`` field holds the typed records.  Plain results
    produced elsewhere yield an empty tuple.
    """

    attached = getattr(result, "refs", None)
    if attached is None:
        return ()
    return tuple(attached)


def read_refs(source: Any) -> RefResult:
    """Build a deterministic, provenance-tagged inventory of Git refs.

    HEAD, loose refs, packed refs and their annotated tags are all resolved
    from the data already present in ``source``.  Malformed or dangling data is
    reported in ``result.issues``; nothing in ``source`` is modified.
    """

    git_source = coerce_source(source)
    raw_refs = git_source.refs
    if not isinstance(raw_refs, Mapping):
        raise TypeError("refs must be a mapping")
    objects = git_source.objects
    if not isinstance(objects, Mapping):
        raise TypeError("objects must be a mapping")

    issues: list[str] = []
    notes: list[str] = []
    definitions: dict[str, list[_Definition]] = {}

    def add(
        name: str, value: RefValue, provenance: str, peeled: str | None = None, line: int = 0
    ) -> None:
        if not _valid_name(name):
            issues.append(_issue(CODE_INVALID_NAME, name, "invalid ref name", provenance))
            return
        definitions.setdefault(name, []).append(_Definition(name, value, provenance, peeled, line))

    head_raw = raw_refs.get(HEAD)
    if head_raw is None:
        notes.append(_note(NOTE_HEAD_ABSENT, "HEAD was not supplied in refs"))
    else:
        add(HEAD, _parse_value(head_raw), "HEAD")
    if not objects:
        notes.append(
            _note(NOTE_OBJECTS_UNAVAILABLE, "no object inventory; object presence not checked")
        )

    for name in sorted(raw_refs, key=str):
        if name == HEAD:
            continue
        add(str(name), _parse_value(raw_refs[name]), "loose")

    packed_entries, packed_issues = _parse_packed_refs(git_source.packed_refs)
    issues.extend(packed_issues)
    for entry in packed_entries:
        add(entry.name, entry.value, "packed", entry.peeled, entry.line)

    if len(definitions) > MAX_REFS:
        raise GitLimitError("refs", len(definitions), MAX_REFS)
    total_bytes = sum(len(str(value)) for value in raw_refs.values())
    if total_bytes > MAX_BYTES:
        raise GitLimitError("bytes", total_bytes, MAX_BYTES, "ref text")

    for name in sorted(definitions):
        candidates = definitions[name]
        if len(candidates) > 1:
            provenances = sorted({item.provenance for item in candidates})
            issues.append(
                _issue(
                    CODE_DUPLICATE,
                    name,
                    "declared more than once: " + ", ".join(provenances),
                    candidates[0].provenance,
                )
            )
        for candidate in candidates:
            if candidate.value.kind == "malformed":
                issues.append(
                    _issue(CODE_MALFORMED, name, candidate.value.detail, candidate.provenance)
                )

    chosen = {
        name: min(definitions[name], key=lambda item: _PROVENANCE_RANK.get(item.provenance, 9))
        for name in definitions
    }
    records = [
        _resolve_one(name, chosen[name], chosen, objects, issues, notes)
        for name in sorted(chosen)
    ]

    issues = sorted(set(issues))
    notes = sorted(set(notes))
    records.sort(key=lambda item: item.name)

    totals: dict[str, int] = {
        "refs": len(records),
        "head": sum(1 for record in records if record.name == HEAD),
        "heads": sum(1 for record in records if record.name.startswith(PREFIX_HEADS)),
        "tags": sum(1 for record in records if record.name.startswith(PREFIX_TAGS)),
        "remotes": sum(1 for record in records if record.name.startswith(PREFIX_REMOTES)),
        "direct": sum(1 for record in records if record.kind == "direct"),
        "symbolic": sum(1 for record in records if record.kind == "symbolic"),
        "HEAD": sum(1 for record in records if record.provenance == "HEAD"),
        "loose": sum(1 for record in records if record.provenance == "loose"),
        "packed": sum(1 for record in records if record.provenance == "packed"),
        "annotated_tags": sum(1 for record in records if record.tag_chain),
        "dangling": sum(
            1
            for item in issues
            for code in (
                CODE_DANGLING,
                CODE_TAG_DANGLING,
                CODE_SYMBOLIC_UNRESOLVED,
            )
            if item.startswith(code + ":")
        ),
        "duplicates": sum(1 for item in issues if item.startswith(CODE_DUPLICATE + ":")),
        "issues": len(issues),
    }

    return RefResult(
        valid=not issues,
        issues=issues,
        notes=notes,
        totals=totals,
        refs=tuple(records),
    )


def _resolve_one(
    name: str,
    definition: _Definition,
    definitions: Mapping[str, _Definition],
    objects: Mapping[str, bytes],
    issues: list[str],
    notes: list[str],
) -> RefRecord:
    """Resolve one declaration into a record, following symbolic refs."""

    value = definition.value
    symbolic_target: str | None = None
    chain: tuple[str, ...] = ()
    oid: str | None = value.oid if value.kind == "direct" else None
    peeled_hint = definition.peeled
    followed = False

    if value.kind == "symbolic":
        symbolic_target = value.target
        seen = {name}
        path = [name]
        current = value.target or ""
        for _ in range(MAX_SYMBOLIC_HOPS):
            if current in seen:
                issues.append(
                    _issue(CODE_SYMBOLIC_CYCLE, name, f"cycle through {current}", definition.provenance)
                )
                break
            seen.add(current)
            path.append(current)
            target_definition = definitions.get(current)
            if target_definition is None:
                issues.append(
                    _issue(
                        CODE_SYMBOLIC_UNRESOLVED,
                        name,
                        f"missing target {current}",
                        definition.provenance,
                    )
                )
                break
            target_value = target_definition.value
            if target_value.kind == "symbolic":
                current = target_value.target or ""
                continue
            if target_value.kind == "direct":
                oid = target_value.oid
                peeled_hint = target_definition.peeled
                followed = True
                break
            issues.append(
                _issue(
                    CODE_SYMBOLIC_UNRESOLVED,
                    name,
                    f"malformed target {current}",
                    definition.provenance,
                )
            )
            break
        else:
            issues.append(
                _issue(CODE_SYMBOLIC_DEPTH, name, "symbolic chain exceeds bound", definition.provenance)
            )
        chain = tuple(path)

    peeled: str | None = None
    tag_chain: tuple[str, ...] = ()
    peel_source: str | None = None
    if oid is not None and objects and oid in objects:
        final, tag_chain = _peel_tag(oid, objects, name, issues)
        if tag_chain and final is not None and final != oid:
            peeled = final
            peel_source = "object"
            if peeled_hint is not None and peeled_hint != peeled:
                notes.append(
                    _note(NOTE_TAG_MISMATCH, "packed peel differs from tag object", name)
                )
    if oid is not None and peeled is None and peeled_hint is not None:
        # A packed ^ hint is useful even when no object bodies were supplied.
        peeled = peeled_hint
        peel_source = "packed"
    if oid is not None and objects and not followed and oid not in objects:
        # Symbolic records defer object-presence checks to the ref they point
        # at, so HEAD does not duplicate a dangling issue for its target.
        issues.append(_issue(CODE_DANGLING, name, f"object {oid} is absent", definition.provenance))
    if peeled is not None and objects and peeled not in objects:
        issues.append(
            _issue(CODE_TAG_DANGLING, name, f"tag target {peeled} is absent", definition.provenance)
        )

    return RefRecord(
        name=name,
        oid=oid,
        kind=value.kind if value.kind != "malformed" else "invalid",
        provenance=definition.provenance,
        target_oid=oid,
        peeled_oid=peeled,
        resolved_oid=peeled or oid,
        symbolic_target=symbolic_target,
        chain=chain,
        tag_chain=tag_chain,
        peel_source=peel_source,
    )


__all__ = [
    "HEAD",
    "PREFIX_HEADS",
    "PREFIX_REMOTES",
    "PREFIX_TAGS",
    "REF_PREFIXES",
    "MAX_SYMBOLIC_HOPS",
    "MAX_TAG_DEPTH",
    "CODE_DANGLING",
    "CODE_DUPLICATE",
    "CODE_INVALID_NAME",
    "CODE_MALFORMED",
    "CODE_SYMBOLIC_CYCLE",
    "CODE_SYMBOLIC_DEPTH",
    "CODE_SYMBOLIC_UNRESOLVED",
    "CODE_TAG_CYCLE",
    "CODE_TAG_DANGLING",
    "CODE_TAG_DEPTH",
    "CODE_TAG_INFLATE_LIMIT",
    "CODE_TAG_MALFORMED",
    "NOTE_HEAD_ABSENT",
    "NOTE_OBJECTS_UNAVAILABLE",
    "NOTE_TAG_MISMATCH",
    "PackedRef",
    "RefRecord",
    "RefResult",
    "RefValue",
    "read_refs",
    "refs_of",
]
