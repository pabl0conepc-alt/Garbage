"""Offline inventory of OCI image manifests (catalogue area 10).

Everything works on data the analyst already exported: a manifest (JSON text,
JSON bytes or an already-parsed object) and, optionally, the exported blobs
keyed by digest. Nothing here pulls from a registry or opens a socket.

* ``validate_manifest`` checks the image-manifest shape (``mediaType``,
  ``schemaVersion``, ``config.digest``, ``layers[].digest``) and, when blobs
  are supplied, recomputes SHA-256 over their bytes.
* ``compare_digests`` compares the manifest's digests with an exported list
  of blobs/digests.
* ``layer_report`` lists layers with compressed and uncompressed sizes.
  The compressed size comes from the manifest descriptor or from the exported
  blob; the uncompressed size comes from a common annotation or from the
  ISIZE field in the gzip trailer of an exported blob.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
import zlib
from collections import Counter
from collections.abc import Mapping
from typing import Any

from .errors import ValidationError

# Image manifests (not indexes): these are the ones carrying config + layers.
OCI_MANIFEST_MEDIA_TYPES = frozenset(
    {
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    }
)
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_UNCOMPRESSED_ANNOTATIONS = (
    "org.opencontainers.image.uncompressed-size",
    "uncompressed_size",
    "uncompressedSize",
    "size_uncompressed",
)


def sha256_digest(data: bytes | bytearray | memoryview) -> str:
    """Return the OCI digest (``sha256:<hex>``) of already-exported bytes."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ValidationError("blob data must be bytes")
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def _parse(data: Any, label: str) -> Any:
    """Accept a mapping or JSON text/bytes; reject anything else."""
    if isinstance(data, (bytes, bytearray)):
        try:
            data = bytes(data).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValidationError(f"{label} bytes must be UTF-8 JSON") from exc
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValidationError(f"{label} must be valid JSON") from exc
    if not isinstance(data, (dict, list)):
        raise ValidationError(f"{label} must be a JSON object or array")
    return data


def _descriptor(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValidationError(f"{label} must be an object")
    digest = value.get("digest")
    if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
        raise ValidationError(f"{label}.digest must be sha256:<64 lowercase hex>")
    result: dict[str, Any] = {"digest": digest, "size": None, "media_type": None, "annotations": {}}
    size = value.get("size")
    if size is not None:
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ValidationError(f"{label}.size must be a non-negative integer")
        result["size"] = size
    media_type = value.get("mediaType")
    if media_type is not None:
        if not isinstance(media_type, str) or not media_type:
            raise ValidationError(f"{label}.mediaType must be a non-empty string")
        result["media_type"] = media_type
    annotations = value.get("annotations")
    if annotations is not None:
        if not isinstance(annotations, Mapping):
            raise ValidationError(f"{label}.annotations must be an object")
        result["annotations"] = dict(annotations)
    return result


def _manifest(data: Any) -> dict[str, Any]:
    """Parse and structurally validate a manifest, returning normalised parts."""
    raw = _parse(data, "manifest")
    if not isinstance(raw, Mapping):
        raise ValidationError("manifest must be a JSON object")
    version = raw.get("schemaVersion")
    if isinstance(version, bool) or not isinstance(version, int) or version != 2:
        raise ValidationError("schemaVersion must be 2")
    media_type = raw.get("mediaType")
    if not isinstance(media_type, str) or media_type not in OCI_MANIFEST_MEDIA_TYPES:
        allowed = ", ".join(sorted(OCI_MANIFEST_MEDIA_TYPES))
        raise ValidationError(f"mediaType must be one of: {allowed}")
    config = _descriptor(raw.get("config"), "config")
    layers_raw = raw.get("layers")
    if not isinstance(layers_raw, list):
        raise ValidationError("layers must be a list")
    layers = [_descriptor(item, f"layers[{index}]") for index, item in enumerate(layers_raw)]
    return {"schema_version": version, "media_type": media_type, "config": config, "layers": layers}


def _blobs(blobs: Mapping[str, Any] | None) -> dict[str, str]:
    """Recompute each exported blob's digest; key mismatch is reported later."""
    if blobs is None:
        return {}
    if not isinstance(blobs, Mapping):
        raise ValidationError("blobs must be a mapping of digest to exported bytes")
    computed: dict[str, str] = {}
    for digest, data in blobs.items():
        if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
            raise ValidationError("each blob key must be sha256:<64 lowercase hex>")
        computed[digest] = sha256_digest(data)
    return computed


def _status(digest: str, computed: Mapping[str, str]) -> tuple[str, str | None]:
    if digest not in computed:
        return "not_exported", None
    actual = computed[digest]
    return ("verified" if actual == digest else "mismatch"), actual


def validate_manifest(data: Any, *, blobs: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Validate an OCI image manifest and, if given, verify exported blobs.

    ``blobs`` maps a digest (``sha256:<hex>``) to the bytes already exported
    for that blob. Structural problems raise ``ValidationError``. A blob whose
    bytes do not hash to its declared digest is a finding, reported in
    ``valid``/``problems`` rather than raised, so all problems can be seen at
    once. Digests with no exported bytes are reported as ``not_exported``.
    """
    manifest = _manifest(data)
    computed = _blobs(blobs)
    blob_mismatches = [
        {"digest": digest, "actual": actual}
        for digest, actual in computed.items()
        if actual != digest
    ]

    config = dict(manifest["config"])
    config["status"], config["actual"] = _status(config["digest"], computed)
    layers = []
    for index, layer in enumerate(manifest["layers"]):
        item = dict(layer)
        item["index"] = index
        item["status"], item["actual"] = _status(item["digest"], computed)
        layers.append(item)

    statuses = [config["status"]] + [item["status"] for item in layers]
    problems = [
        f"config digest {config['digest']} does not match exported bytes (got {config['actual']})"
        if config["status"] == "mismatch" else ""
    ]
    for item in layers:
        if item["status"] == "mismatch":
            problems.append(
                f"layers[{item['index']}] digest {item['digest']} does not match exported bytes "
                f"(got {item['actual']})"
            )
    referenced = {config["digest"]} | {item["digest"] for item in layers}
    for mismatch in blob_mismatches:
        if mismatch["digest"] not in referenced:
            problems.append(
                f"exported blob {mismatch['digest']} hashes to {mismatch['actual']}"
            )
    problems = [problem for problem in problems if problem]

    return {
        "valid": not problems,
        "schema_version": manifest["schema_version"],
        "media_type": manifest["media_type"],
        "config": config,
        "layers": layers,
        "counts": {
            "verified": statuses.count("verified"),
            "mismatch": statuses.count("mismatch"),
            "not_exported": statuses.count("not_exported"),
            "blobs_supplied": len(computed),
        },
        "blob_mismatches": blob_mismatches,
        "problems": problems,
    }


def _blob_digest(value: Any, label: str) -> str:
    if isinstance(value, Mapping):
        value = value.get("digest")
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        raise ValidationError(f"{label} must be a sha256:<64 lowercase hex> digest")
    return value


def _inventory(data: Any) -> dict[str, Any]:
    """Normalise the exported inventory into config + layer digests.

    Accepted shapes: ``{"config": digest, "layers": [digest, ...]}``,
    ``{"blobs": [digest or {"digest": digest}, ...]}``, or the bare list form.
    """
    raw = _parse(data, "inventory")
    if isinstance(raw, Mapping):
        if "blobs" in raw:
            entries = raw["blobs"]
            if not isinstance(entries, list):
                raise ValidationError("inventory.blobs must be a list")
            return {
                "config": None,
                "layers": [_blob_digest(item, f"inventory.blobs[{i}]") for i, item in enumerate(entries)],
                "flat": True,
            }
        config = raw.get("config")
        if config is not None:
            config = _blob_digest(config, "inventory.config")
        layers = raw.get("layers") or []
        if not isinstance(layers, list):
            raise ValidationError("inventory.layers must be a list")
        return {
            "config": config,
            "layers": [_blob_digest(item, f"inventory.layers[{i}]") for i, item in enumerate(layers)],
            "flat": False,
        }
    return {
        "config": None,
        "layers": [_blob_digest(item, f"inventory[{i}]") for i, item in enumerate(raw)],
        "flat": True,
    }


def compare_digests(manifest: Any, inventory: Any) -> dict[str, Any]:
    """Compare a manifest's config/layer digests with an exported inventory.

    ``match`` is true only when the config digest agrees and the two layer
    lists contain exactly the same digests (duplicates included). Extra
    inventory blobs are reported separately: an export may be shared by more
    than one manifest.
    """
    parsed = _manifest(manifest)
    inv = _inventory(inventory)
    manifest_config = parsed["config"]["digest"]
    manifest_layers = [layer["digest"] for layer in parsed["layers"]]
    inventory_layers = list(inv["layers"])

    if inv["flat"]:
        config_status = "match" if manifest_config in inventory_layers else "missing"
        inventory_config = manifest_config if config_status == "match" else None
        if config_status == "match":
            # The config blob shares the flat list with the layers.
            inventory_layers.remove(manifest_config)
    else:
        inventory_config = inv["config"]
        if inventory_config is None:
            config_status = "missing"
        elif inventory_config == manifest_config:
            config_status = "match"
        else:
            config_status = "mismatch"

    wanted, offered = Counter(manifest_layers), Counter(inventory_layers)
    matched = list((wanted & offered).elements())
    missing = list((wanted - offered).elements())
    extra = list((offered - wanted).elements())

    problems = []
    if config_status != "match":
        problems.append(
            f"config digest {manifest_config} is {config_status} in the inventory"
        )
    if missing:
        problems.append(f"{len(missing)} layer digest(s) missing from the inventory")
    if extra:
        problems.append(f"{len(extra)} inventory layer digest(s) not in the manifest")

    return {
        "match": config_status == "match" and not missing and not extra,
        "config": {
            "manifest": manifest_config,
            "inventory": inventory_config,
            "status": config_status,
        },
        "layers": {
            "manifest": manifest_layers,
            "inventory": inventory_layers,
            "matched": matched,
            "missing": missing,
            "extra": extra,
        },
        "counts": {
            "manifest_layers": len(manifest_layers),
            "inventory_layers": len(inventory_layers),
            "matched": len(matched),
            "missing": len(missing),
            "extra": len(extra),
        },
        "problems": problems,
    }


def _uncompressed_annotation(annotations: Mapping[str, Any], label: str) -> int | None:
    for key in _UNCOMPRESSED_ANNOTATIONS:
        if key not in annotations:
            continue
        value = annotations[key]
        if isinstance(value, bool):
            raise ValidationError(f"{label}.annotations.{key} must be a non-negative integer")
        if isinstance(value, int):
            if value < 0:
                raise ValidationError(f"{label}.annotations.{key} must be a non-negative integer")
            return value
        if isinstance(value, str) and value.isdigit():
            return int(value)
        raise ValidationError(f"{label}.annotations.{key} must be a non-negative integer")
    return None


def _gzip_size(blob: bytes) -> int | None:
    """ISIZE (little-endian) of a *complete* single gzip member, mod 2**32.

    The last four bytes of a truncated or corrupt blob are compressed data,
    not a trailer.  Verify the member first (with a bounded output buffer) so
    a bogus ISIZE is never reported as an uncompressed layer size.
    """
    if len(blob) < 18 or blob[:2] != b"\x1f\x8b":
        return None
    try:
        inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
        pending = blob
        while pending and not inflater.eof:
            inflater.decompress(pending, 64 * 1024)
            pending = inflater.unconsumed_tail
    except zlib.error:
        return None
    if not inflater.eof or inflater.unused_data:
        return None
    return struct.unpack("<I", blob[-4:])[0]


def layer_report(
    manifest: Any, *, blobs: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    """List layers with compressed and uncompressed sizes.

    ``size_compressed`` prefers the exported blob's real length and falls back
    to the descriptor's ``size``. ``size_uncompressed`` prefers a declared
    annotation and falls back to the gzip trailer of an exported blob. Totals
    add up the known values; ``uncompressed_known`` says how many layers had
    a known uncompressed size.
    """
    parsed = _manifest(manifest)
    computed = _blobs(blobs)
    exported: dict[str, bytes] = {
        digest: bytes(value) for digest, value in (blobs or {}).items()
    }
    problems = [
        f"exported blob {digest} hashes to {actual}"
        for digest, actual in computed.items()
        if actual != digest
    ]

    layers = []
    for index, layer in enumerate(parsed["layers"]):
        blob = exported.get(layer["digest"])
        compressed = len(blob) if blob is not None else layer["size"]
        compressed_from = "export" if blob is not None else ("manifest" if compressed is not None else None)
        if blob is not None and layer["size"] is not None and len(blob) != layer["size"]:
            problems.append(
                f"layers[{index}] declares size {layer['size']} but the exported blob has {len(blob)} bytes"
            )
        uncompressed = _uncompressed_annotation(
            layer["annotations"], f"layers[{index}]"
        )
        uncompressed_from = "annotation" if uncompressed is not None else None
        if uncompressed is None and blob is not None and "gzip" in (layer["media_type"] or ""):
            uncompressed = _gzip_size(blob)
            if uncompressed is not None:
                uncompressed_from = "gzip-trailer"
        layers.append(
            {
                "index": index,
                "digest": layer["digest"],
                "media_type": layer["media_type"],
                "size_compressed": compressed,
                "size_uncompressed": uncompressed,
                "size": compressed,
                "compressed_from": compressed_from,
                "uncompressed_from": uncompressed_from,
            }
        )

    known_compressed = [item["size_compressed"] for item in layers if item["size_compressed"] is not None]
    known_uncompressed = [item["size_uncompressed"] for item in layers if item["size_uncompressed"] is not None]
    return {
        "count": len(layers),
        "schema_version": parsed["schema_version"],
        "media_type": parsed["media_type"],
        "config": {
            "digest": parsed["config"]["digest"],
            "size": parsed["config"]["size"],
        },
        "layers": layers,
        "total_size_compressed": sum(known_compressed),
        "total_size_uncompressed": sum(known_uncompressed),
        "compressed_known": len(known_compressed),
        "uncompressed_known": len(known_uncompressed),
        "problems": problems,
    }


def explain_manifest(
    manifest: Any,
    *,
    blobs: Mapping[str, Any] | None = None,
    inventory: Any | None = None,
) -> dict[str, Any]:
    """Explain an OCI image manifest and its layers as deterministic lines.

    Reuses :func:`validate_manifest` for digest status, :func:`layer_report`
    for sizes (only when exported blobs are supplied) and
    :func:`compare_digests` when an inventory is supplied. The result has
    ``summary``, ``lines``, per-layer entries, ``facts``, ``reason_codes`` and
    ``problems``. Nothing is fetched, executed or written; a structurally
    invalid manifest raises ``ValidationError``.
    """
    parsed = _manifest(manifest)
    report = validate_manifest(manifest, blobs=blobs)
    sizes = layer_report(manifest, blobs=blobs) if blobs is not None else None
    comparison = compare_digests(manifest, inventory) if inventory is not None else None

    status_text = {
        "verified": "verified",
        "mismatch": "mismatch (got {actual})",
        "not_exported": "not exported",
    }
    codes = {
        "verified": "layer_digest_verified",
        "mismatch": "layer_digest_mismatch",
        "not_exported": "layer_not_exported",
    }
    layers = []
    for index, item in enumerate(report["layers"]):
        size = sizes["layers"][index] if sizes is not None else None
        layers.append(
            {
                "index": index,
                "digest": item["digest"],
                "media_type": item["media_type"],
                "status": item["status"],
                "size_compressed": size["size_compressed"] if size is not None else None,
                "size_uncompressed": size["size_uncompressed"] if size is not None else None,
                "code": codes[item["status"]],
            }
        )

    counts = report["counts"]
    problems = list(report["problems"])
    if comparison is not None:
        problems.extend(comparison["problems"])

    reason_codes = set()
    if counts["mismatch"] == 0 and counts["verified"] > 0:
        reason_codes.add("all_digests_verified")
    if counts["mismatch"] > 0:
        reason_codes.add("digest_mismatch")
    if counts["not_exported"] > 0:
        reason_codes.add("blobs_not_exported")
    if blobs is None:
        reason_codes.add("no_blobs_supplied")
    if comparison is not None:
        reason_codes.add("inventory_match" if comparison["match"] else "inventory_mismatch")

    summary = (
        f"OCI image manifest v{parsed['schema_version']} with {len(layers)} layer(s): "
        f"{counts['verified']} verified, {counts['mismatch']} mismatch, "
        f"{counts['not_exported']} not exported."
    )
    if comparison is not None:
        summary += " Inventory: match." if comparison["match"] else " Inventory: mismatch."

    lines = [
        f"manifest: mediaType={report['media_type']}, config={report['config']['digest']}",
    ]
    config = report["config"]
    config_text = status_text[config["status"]].format(actual=config["actual"])
    lines.append(f"config {config['digest']}: {config_text}")
    for item in layers:
        text = status_text[item["status"]].format(actual=None)
        compressed = item["size_compressed"] if item["size_compressed"] is not None else "unknown"
        uncompressed = item["size_uncompressed"] if item["size_uncompressed"] is not None else "unknown"
        lines.append(
            f"layers[{item['index']}] {item['digest']} mediaType={item['media_type'] or 'unknown'}: "
            f"{text}; compressed={compressed} bytes; uncompressed={uncompressed} bytes"
        )
    if comparison is not None:
        if comparison["match"]:
            lines.append("inventory: match")
        else:
            lines.append(
                "inventory: mismatch "
                f"(config={comparison['config']['status']}, "
                f"missing={len(comparison['layers']['missing'])}, "
                f"extra={len(comparison['layers']['extra'])})"
            )
    lines.extend(f"problem: {problem}" for problem in problems)

    return {
        "summary": summary,
        "lines": lines,
        "layers": layers,
        "facts": {
            "schema_version": parsed["schema_version"],
            "media_type": report["media_type"],
            "config_digest": report["config"]["digest"],
            "layer_count": len(layers),
            "verified": counts["verified"],
            "mismatch": counts["mismatch"],
            "not_exported": counts["not_exported"],
            "total_size_compressed": sizes["total_size_compressed"] if sizes is not None else 0,
            "total_size_uncompressed": sizes["total_size_uncompressed"] if sizes is not None else 0,
            "inventory_match": comparison["match"] if comparison is not None else None,
        },
        "reason_codes": sorted(reason_codes),
        "problems": problems,
    }
