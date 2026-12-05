"""Offline block/signature tracking for analyst-supplied bytes.

A thin, list-only layer over :mod:`garbage_intel.modules.embedded_scan`: the
signature scan says where known formats start inside a buffer; this module
groups those hits into blocks, correlates two buffers, explains the result and
exports it as deterministic text.

Nothing is carved out, executed or written: the input bytes stay in memory and
every output is a plain Python value. Large inputs and long hit lists are
bounded (``MAX_CARVE_BYTES``, ``MAX_CARVE_HITS``) so a hostile buffer cannot
make a caller allocate or print without limit.

Two further capabilities are covered here: :func:`compare_carved_blocks`
compares two buffers at block and signature level, and
:func:`index_carved_blocks` builds a bounded index by signature and block with
an optional lookup.  Both remain list-only and in-memory.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable
from typing import Any

from .errors import ValidationError
from .modules.embedded_scan import (
    CONTAINER_KINDS,
    EXECUTABLE_KINDS,
    KINDS,
    python_scan,
)

DEFAULT_BLOCK_SIZE = 4096
MAX_CARVE_BYTES = 64 * 1024 * 1024
MAX_CARVE_BLOCK_SIZE = 1024 * 1024
MAX_CARVE_HITS = 4096
MAX_CARVE_LINES = 128
MAX_CARVE_CHANGES = 512
MAX_INDEX_OFFSETS = 256
CARVE_FORMATS = frozenset({"json", "jsonl"})

_SIGNATURE_NAMES = frozenset(name for name, _label in KINDS.values())


def _data(value: Any, label: str = "data") -> bytes:
    """Accept a bytes-like buffer and enforce the shared size cap."""
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise ValidationError(f"{label} must be bytes")
    raw = bytes(value)
    if len(raw) > MAX_CARVE_BYTES:
        raise ValidationError(f"{label} must be at most {MAX_CARVE_BYTES} bytes")
    return raw


def _block_size(value: Any) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not 1 <= value <= MAX_CARVE_BLOCK_SIZE
    ):
        raise ValidationError(
            f"block_size must be an integer between 1 and {MAX_CARVE_BLOCK_SIZE}"
        )
    return value


def _signatures(value: Any) -> tuple[str, ...]:
    """Resolve an optional signature filter into sorted, known short names."""
    if value is None:
        return tuple(sorted(_SIGNATURE_NAMES))
    if isinstance(value, (str, bytes)) or not isinstance(value, Iterable):
        raise ValidationError("signatures must be an iterable of signature names")
    selected: set[str] = set()
    for item in value:
        if not isinstance(item, str) or item not in _SIGNATURE_NAMES:
            raise ValidationError(f"unknown signature name: {item!r}")
        selected.add(item)
    if not selected:
        raise ValidationError("signatures must not be empty")
    return tuple(sorted(selected))


def _scan(
    data: bytes, block_size: int, signatures: tuple[str, ...]
) -> dict[str, Any]:
    """Scan the buffer once and keep bounded, block-tagged signature hits."""
    selected = set(signatures)
    raw_hits, scan_truncated = python_scan(data, max_hits=MAX_CARVE_HITS)
    hits: list[dict[str, Any]] = []
    hit_limit_reached = False
    for offset, kind, _extra in raw_hits:
        name = KINDS.get(kind, ("unknown", ""))[0]
        if name not in selected:
            continue
        if len(hits) >= MAX_CARVE_HITS:
            hit_limit_reached = True
            break
        hits.append(
            {"offset": offset, "signature": name, "block": offset // block_size}
        )
    return {
        "hits": hits,
        "scan_truncated": scan_truncated,
        "hit_limit_reached": hit_limit_reached,
    }


def _track(raw: bytes, size: int, names: tuple[str, ...]) -> dict[str, Any]:
    scan = _scan(raw, size, names)
    hits = scan["hits"]
    counts = Counter(hit["signature"] for hit in hits)
    return {
        "data_size": len(raw),
        "block_size": size,
        "block_count": (len(raw) + size - 1) // size,
        "signatures": list(names),
        "hits": hits,
        "count": len(hits),
        "counts_by_signature": {
            name: counts[name] for name in sorted(counts)
        },
        "blocks_with_hits": sorted({hit["block"] for hit in hits}),
        "truncated": scan["scan_truncated"] or scan["hit_limit_reached"],
    }


def track_carved_blocks(
    data: Any, *, block_size: int = DEFAULT_BLOCK_SIZE, signatures: Any = None
) -> dict[str, Any]:
    """Scan a buffer and list each signature hit with its block.

    ``data`` is analyst-supplied bytes (``bytes``/``bytearray``/``memoryview``),
    at most ``MAX_CARVE_BYTES``. ``block_size`` groups offsets into blocks and
    ``signatures`` optionally keeps only the named formats (short names from
    :data:`garbage_intel.modules.embedded_scan.KINDS`; all when omitted).

    Each hit is ``{"offset", "signature", "block"}``, sorted by offset. The
    result also carries sizes, per-signature counts, the blocks with hits and
    ``truncated`` (the scan or the hit list reached its cap).
    """
    raw = _data(data)
    size = _block_size(block_size)
    names = _signatures(signatures)
    return _track(raw, size, names)


def _hit_keys(result: dict[str, Any]) -> list[tuple[int, str]]:
    return [(hit["offset"], hit["signature"]) for hit in result["hits"]]


def _hit_entries(keys: Iterable[tuple[int, str]]) -> list[dict[str, Any]]:
    return [
        {"offset": offset, "signature": signature}
        for offset, signature in keys
    ]


def correlate_carved_blocks(
    data: Any,
    other: Any,
    *,
    block_size: int = DEFAULT_BLOCK_SIZE,
    signatures: Any = None,
) -> dict[str, Any]:
    """Compare the hits of two buffers by ``(offset, signature)``.

    ``matched`` are the pairs present in both, ``missing`` the pairs only in
    ``data`` and ``extra`` the pairs only in ``other`` (duplicates included).
    ``identical`` is true when neither side has an unmatched pair; the
    ``truncated`` flag warns when either hit list was capped, in which case an
    apparent match only covers the reported hits.
    """
    size = _block_size(block_size)
    names = _signatures(signatures)
    left = _track(_data(data), size, names)
    right = _track(_data(other, "other"), size, names)
    left_keys, right_keys = _hit_keys(left), _hit_keys(right)
    left_counts, right_counts = Counter(left_keys), Counter(right_keys)
    matched = sorted((left_counts & right_counts).elements())
    missing = sorted((left_counts - right_counts).elements())
    extra = sorted((right_counts - left_counts).elements())
    return {
        "block_size": left["block_size"],
        "data_size": left["data_size"],
        "other_size": right["data_size"],
        "matched": _hit_entries(matched),
        "missing": _hit_entries(missing),
        "extra": _hit_entries(extra),
        "counts": {
            "data_hits": len(left_keys),
            "other_hits": len(right_keys),
            "matched": len(matched),
            "missing": len(missing),
            "extra": len(extra),
        },
        "identical": not missing and not extra,
        "truncated": left["truncated"] or right["truncated"],
    }


def _per_block(hits: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group hits by block, keeping only blocks that have at least one hit."""
    grouped: dict[int, list[str]] = {}
    for hit in hits:
        grouped.setdefault(hit["block"], []).append(hit["signature"])
    return [
        {
            "block": index,
            "hits": len(grouped[index]),
            "signatures": sorted(set(grouped[index])),
        }
        for index in sorted(grouped)
    ]


def explain_carving(
    data: Any, *, block_size: int = DEFAULT_BLOCK_SIZE, signatures: Any = None
) -> dict[str, Any]:
    """Explain the hits as a summary, deterministic lines, facts and codes.

    Facts include the most common signature (ties resolved alphabetically),
    first/last offset, blocks with hits, average hits per block and a per-block
    density list. Reason codes are sorted strings such as ``signature_hits``,
    ``multiple_signatures``, ``executable_signatures``,
    ``container_signatures``, ``hits_truncated`` and ``no_signature_hits``.
    """
    tracked = track_carved_blocks(
        data, block_size=block_size, signatures=signatures
    )
    hits = tracked["hits"]
    counts = tracked["counts_by_signature"]
    block_count = tracked["block_count"]
    most_common = None
    if counts:
        most_common = sorted(
            counts.items(), key=lambda item: (-item[1], item[0])
        )[0][0]
    per_block = _per_block(hits)

    reason_codes = set()
    reason_codes.add("signature_hits" if hits else "no_signature_hits")
    if len(counts) > 1:
        reason_codes.add("multiple_signatures")
    if any(name in EXECUTABLE_KINDS for name in counts):
        reason_codes.add("executable_signatures")
    if any(name in CONTAINER_KINDS for name in counts):
        reason_codes.add("container_signatures")
    if tracked["truncated"]:
        reason_codes.add("hits_truncated")

    summary = (
        f"carving: {len(hits)} hit(s) from {len(counts)} signature(s) in "
        f"{len(per_block)} of {block_count} block(s) of {tracked['block_size']} bytes "
        f"({tracked['data_size']} bytes scanned)."
    )
    if tracked["truncated"]:
        summary += f" Hit list truncated at {MAX_CARVE_HITS} hits."

    first: dict[str, int] = {}
    last: dict[str, int] = {}
    blocks: dict[str, set[int]] = {}
    for hit in hits:
        name = hit["signature"]
        first.setdefault(name, hit["offset"])
        last[name] = hit["offset"]
        blocks.setdefault(name, set()).add(hit["block"])

    lines = [summary]
    for name in sorted(counts):
        lines.append(
            f"signature {name}: {counts[name]} hit(s), first={first[name]}, "
            f"last={last[name]}, blocks={len(blocks[name])}"
        )
    for position, entry in enumerate(per_block):
        if len(lines) >= MAX_CARVE_LINES:
            lines.append(f"... {len(per_block) - position} block line(s) omitted")
            break
        lines.append(
            f"block {entry['block']}: {entry['hits']} hit(s) "
            f"({', '.join(entry['signatures'])})"
        )
    if not hits:
        lines.append("no signature hits")
    if len(lines) > MAX_CARVE_LINES:
        omitted = len(lines) - (MAX_CARVE_LINES - 1)
        lines = lines[: MAX_CARVE_LINES - 1] + [f"... {omitted} line(s) omitted"]

    return {
        "summary": summary,
        "lines": lines,
        "facts": {
            "data_size": tracked["data_size"],
            "block_size": tracked["block_size"],
            "block_count": block_count,
            "hit_count": len(hits),
            "unique_signatures": len(counts),
            "most_common_signature": most_common,
            "first_offset": hits[0]["offset"] if hits else None,
            "last_offset": hits[-1]["offset"] if hits else None,
            "blocks_with_hits": len(per_block),
            "hits_per_block": round(len(hits) / block_count, 6)
            if block_count
            else 0.0,
            "per_block": per_block,
            "truncated": tracked["truncated"],
        },
        "reason_codes": sorted(reason_codes),
    }


def _format(fmt: Any) -> str:
    if not isinstance(fmt, str) or fmt not in CARVE_FORMATS:
        raise ValidationError("fmt must be 'json' or 'jsonl'")
    return fmt


def export_carving(
    data: Any,
    *,
    block_size: int = DEFAULT_BLOCK_SIZE,
    signatures: Any = None,
    fmt: str = "json",
) -> str:
    """Export the tracking result as deterministic ``json`` or ``jsonl``.

    ``json`` is the full :func:`track_carved_blocks` result with sorted keys.
    ``jsonl`` writes one hit per line, sorted by offset, newline-terminated
    (an empty string when there are no hits). Any other format raises
    ``ValidationError``.
    """
    chosen = _format(fmt)
    tracked = track_carved_blocks(
        data, block_size=block_size, signatures=signatures
    )
    if chosen == "json":
        return json.dumps(tracked, sort_keys=True, ensure_ascii=True)
    return "".join(
        json.dumps(hit, sort_keys=True, ensure_ascii=True) + "\n"
        for hit in tracked["hits"]
    )


def carving_report(
    data: Any, *, block_size: int = DEFAULT_BLOCK_SIZE, signatures: Any = None
) -> dict[str, Any]:
    """Summarise the hits by signature, by block, with totals and problems.

    ``counts_by_signature`` keeps every selected signature (zero included),
    ``blocks`` lists only blocks with hits (offset, clipped size, hits and
    signatures) and ``problems`` records an empty buffer, an empty hit list or
    a truncated scan. It is a plain data report: nothing is executed or saved.
    """
    tracked = track_carved_blocks(
        data, block_size=block_size, signatures=signatures
    )
    per_block = _per_block(tracked["hits"])
    blocks = [
        {
            "block": entry["block"],
            "offset": entry["block"] * tracked["block_size"],
            "size": min(
                tracked["block_size"],
                tracked["data_size"] - entry["block"] * tracked["block_size"],
            ),
            "hits": entry["hits"],
            "signatures": entry["signatures"],
        }
        for entry in per_block
    ]
    problems = []
    if tracked["data_size"] == 0:
        problems.append("data is empty")
    if not tracked["hits"]:
        problems.append("no embedded signatures found")
    if tracked["truncated"]:
        problems.append(f"hit list truncated at {MAX_CARVE_HITS} hits")
    return {
        "data_size": tracked["data_size"],
        "block_size": tracked["block_size"],
        "block_count": tracked["block_count"],
        "counts_by_signature": {
            name: tracked["counts_by_signature"].get(name, 0)
            for name in tracked["signatures"]
        },
        "blocks": blocks,
        "totals": {
            "hits": tracked["count"],
            "blocks_with_hits": len(blocks),
            "block_count": tracked["block_count"],
            "signatures": len(tracked["counts_by_signature"]),
        },
        "problems": problems,
    }


def _block_signatures(tracked: dict[str, Any]) -> dict[int, list[str]]:
    """Group a tracking result into ``block -> sorted unique signatures``."""
    grouped: dict[int, set[str]] = {}
    for hit in tracked["hits"]:
        grouped.setdefault(hit["block"], set()).add(hit["signature"])
    return {index: sorted(names) for index, names in grouped.items()}


def compare_carved_blocks(
    data: Any,
    other: Any,
    *,
    block_size: int = DEFAULT_BLOCK_SIZE,
    signatures: Any = None,
) -> dict[str, Any]:
    """Compare two buffers block by block and signature by signature.

    ``data`` and ``other`` are analyst-supplied bytes, at most
    ``MAX_CARVE_BYTES``. A block is ``added`` when only ``other`` has hits in
    it, ``removed`` when only ``data`` does and ``changed`` when both have hits
    but the signature set differs. Per-signature counts are compared too
    (``added``/``removed``/``changed`` with the signed ``delta``).

    Lists are capped at ``MAX_CARVE_CHANGES`` and ``truncated`` is true when a
    cap was reached or either scan was truncated; ``identical`` is only true
    when no difference was found at all. Nothing is carved or written.
    """
    size = _block_size(block_size)
    names = _signatures(signatures)
    left = _track(_data(data), size, names)
    right = _track(_data(other, "other"), size, names)
    left_blocks = _block_signatures(left)
    right_blocks = _block_signatures(right)

    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    for index in sorted(set(left_blocks) | set(right_blocks)):
        before = left_blocks.get(index)
        after = right_blocks.get(index)
        if before is None:
            added.append({"block": index, "signatures": after})
        elif after is None:
            removed.append({"block": index, "signatures": before})
        elif before != after:
            changed.append({"block": index, "before": before, "after": after})

    left_counts = left["counts_by_signature"]
    right_counts = right["counts_by_signature"]
    sig_added = sorted(set(right_counts) - set(left_counts))
    sig_removed = sorted(set(left_counts) - set(right_counts))
    sig_changed = [
        {
            "signature": name,
            "before": left_counts[name],
            "after": right_counts[name],
            "delta": right_counts[name] - left_counts[name],
        }
        for name in sorted(set(left_counts) & set(right_counts))
        if left_counts[name] != right_counts[name]
    ]
    capped = (
        len(added) > MAX_CARVE_CHANGES
        or len(removed) > MAX_CARVE_CHANGES
        or len(changed) > MAX_CARVE_CHANGES
        or len(sig_changed) > MAX_CARVE_CHANGES
    )
    return {
        "block_size": size,
        "left": {
            "data_size": left["data_size"],
            "block_count": left["block_count"],
            "hits": left["count"],
        },
        "right": {
            "data_size": right["data_size"],
            "block_count": right["block_count"],
            "hits": right["count"],
        },
        "blocks": {
            "added": added[:MAX_CARVE_CHANGES],
            "removed": removed[:MAX_CARVE_CHANGES],
            "changed": changed[:MAX_CARVE_CHANGES],
        },
        "signatures": {
            "added": sig_added[:MAX_CARVE_CHANGES],
            "removed": sig_removed[:MAX_CARVE_CHANGES],
            "changed": sig_changed[:MAX_CARVE_CHANGES],
        },
        "counts": {
            "left_hits": left["count"],
            "right_hits": right["count"],
            "added_blocks": len(added),
            "removed_blocks": len(removed),
            "changed_blocks": len(changed),
        },
        "identical": not added and not removed and not changed and not sig_added
        and not sig_removed and not sig_changed,
        "truncated": left["truncated"] or right["truncated"] or capped,
    }


def index_carved_blocks(
    data: Any,
    *,
    block_size: int = DEFAULT_BLOCK_SIZE,
    signatures: Any = None,
    signature: str | None = None,
    block: int | None = None,
) -> dict[str, Any]:
    """Build a bounded in-memory index of hits by signature and by block.

    ``by_signature`` keeps, per signature with hits, the hit count, the first
    ``MAX_INDEX_OFFSETS`` offsets and blocks, and its own ``truncated`` flag;
    ``by_block`` lists blocks with hits. ``signature`` and ``block`` are
    optional exact filters whose hits are returned in ``matches``.

    The whole scan is bounded by ``MAX_CARVE_BYTES`` and ``MAX_CARVE_HITS``;
    unknown signature names and negative blocks raise ``ValidationError``.
    The index is a plain dict: nothing is persisted, carved or executed.
    """
    tracked = track_carved_blocks(
        data, block_size=block_size, signatures=signatures
    )
    if signature is not None:
        if not isinstance(signature, str) or signature not in tracked["signatures"]:
            raise ValidationError(f"unknown signature name: {signature!r}")
    if block is not None and (
        isinstance(block, bool) or not isinstance(block, int) or block < 0
    ):
        raise ValidationError("block must be a non-negative integer")

    by_signature: dict[str, dict[str, Any]] = {}
    for name in tracked["counts_by_signature"]:
        offsets = [hit["offset"] for hit in tracked["hits"] if hit["signature"] == name]
        blocks = sorted(
            {hit["block"] for hit in tracked["hits"] if hit["signature"] == name}
        )
        by_signature[name] = {
            "count": len(offsets),
            "offsets": offsets[:MAX_INDEX_OFFSETS],
            "blocks": blocks[:MAX_INDEX_OFFSETS],
            "truncated": len(offsets) > MAX_INDEX_OFFSETS,
        }
    per_block = _per_block(tracked["hits"])
    matches = [
        hit
        for hit in tracked["hits"]
        if (signature is None or hit["signature"] == signature)
        and (block is None or hit["block"] == block)
    ]
    return {
        "data_size": tracked["data_size"],
        "block_size": tracked["block_size"],
        "block_count": tracked["block_count"],
        "signatures": tracked["signatures"],
        "by_signature": by_signature,
        "by_block": per_block[:MAX_CARVE_HITS],
        "query": {"signature": signature, "block": block},
        "matches": matches,
        "count": len(matches),
        "truncated": tracked["truncated"]
        or len(per_block) > MAX_CARVE_HITS
        or any(entry["truncated"] for entry in by_signature.values()),
    }
