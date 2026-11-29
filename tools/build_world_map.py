"""Build the offline world outline (web/world.json) from local GeoJSON.

Usage: python tools/build_world_map.py LAND.geojson BORDERS.geojson OUTPUT.json

The inputs are Natural Earth 1:110m land and land-boundary lines (v5.1.2,
public domain), stored locally by the operator. This tool reads files only:
no download, no tile server, no geocoding. Output is deterministic for a
given pair of input files and is accompanied by a SHA-256 manifest.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

SOURCE = (
    "Natural Earth 1:110m land and land boundary lines, v5.1.2 (public domain), "
    "naturalearthdata.com"
)
PROJECTION = "equirectangular; x = longitude + 180, y = 90 - latitude"
WIDTH, HEIGHT = 360, 180
MANIFEST_VERSION = 1
GEOMETRY_KINDS = frozenset(("Polygon", "MultiPolygon", "LineString", "MultiLineString"))


class BuildError(Exception):
    """Invalid input or failed write, reported without a traceback."""


def _reject_constant(value: str) -> None:
    # json.load accepts NaN/Infinity by default; they would poison the SVG path.
    raise BuildError(f"non-finite JSON number is not allowed ({value})")


def load_source(path: Path) -> tuple[dict[str, Any], bytes]:
    """Read a GeoJSON FeatureCollection and return it with its original bytes."""
    if not path.is_file():
        raise BuildError(f"missing source: {path}")
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise BuildError(f"cannot read source {path}: {exc}") from exc
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise BuildError(f"source is not UTF-8: {path}") from exc
    try:
        document = json.loads(text, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise BuildError(
            f"invalid JSON in {path}: line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc
    except BuildError as exc:
        raise BuildError(f"invalid JSON in {path}: {exc}") from exc
    if not isinstance(document, dict) or not isinstance(document.get("features"), list):
        raise BuildError(f"source is not a GeoJSON FeatureCollection: {path}")
    return document, raw


def _number(value: Any, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise BuildError(f"{label}: expected a finite numeric coordinate")
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise BuildError(f"{label}: expected a finite numeric coordinate") from exc
    if not math.isfinite(number):
        raise BuildError(f"{label}: expected a finite numeric coordinate")
    return number


def _position(value: Any, label: str) -> tuple[float, float]:
    if not isinstance(value, (list, tuple)) or len(value) < 2:
        raise BuildError(f"{label}: position must be [longitude, latitude, ...]")
    lon, lat = _number(value[0], label), _number(value[1], label)
    if not -180 <= lon <= 180 or not -90 <= lat <= 90:
        raise BuildError(f"{label}: coordinate out of range ({lon}, {lat})")
    return lon, lat


def _line(value: Any, label: str) -> list[tuple[float, float]]:
    if not isinstance(value, list):
        raise BuildError(f"{label}: expected a list of positions")
    points = [_position(item, label) for item in value]
    if len(points) < 2:
        raise BuildError(f"{label}: a line needs at least two positions")
    return points


def _groups(kind: str, coordinates: Any, label: str) -> list[list[list[tuple[float, float]]]]:
    """Return [group[line[position]]] for one supported GeoJSON geometry."""
    if kind == "Polygon":
        if not isinstance(coordinates, list) or not coordinates:
            raise BuildError(f"{label}: Polygon needs a non-empty list of rings")
        return [[_line(ring, f"{label} ring {i}") for i, ring in enumerate(coordinates)]]
    if kind == "MultiPolygon":
        if not isinstance(coordinates, list) or not coordinates:
            raise BuildError(f"{label}: MultiPolygon needs a non-empty list of polygons")
        groups = []
        for i, polygon in enumerate(coordinates):
            if not isinstance(polygon, list) or not polygon:
                raise BuildError(f"{label} polygon {i}: needs a non-empty list of rings")
            groups.append(
                [_line(ring, f"{label} polygon {i} ring {j}") for j, ring in enumerate(polygon)]
            )
        return groups
    if kind == "LineString":
        return [[_line(coordinates, label)]]
    if kind == "MultiLineString":
        if not isinstance(coordinates, list) or not coordinates:
            raise BuildError(f"{label}: MultiLineString needs a non-empty list of lines")
        return [[_line(line, f"{label} line {i}")] for i, line in enumerate(coordinates)]
    raise BuildError(f"{label}: unsupported geometry type {kind!r}")


def _rounded(value: float) -> float:
    result = round(value, 2)
    return 0.0 if result == 0 else result  # never emit "-0"


def _ring(points: list[tuple[float, float]], closed: bool) -> str:
    parts = []
    for index, (lon, lat) in enumerate(points):
        x, y = _rounded(lon + WIDTH / 2), _rounded(HEIGHT / 2 - lat)
        parts.append(("M" if index == 0 else "L") + f"{x:g} {y:g}")
    if closed:
        parts.append("Z")
    return "".join(parts)


def paths(document: dict[str, Any], closed: bool, label: str) -> tuple[str, dict[str, int]]:
    """Project every supported geometry of a FeatureCollection in input order."""
    parts: list[str] = []
    features = skipped = path_count = 0
    for index, feature in enumerate(document["features"]):
        if not isinstance(feature, dict):
            raise BuildError(f"{label}: feature {index} is not an object")
        geometry = feature.get("geometry")
        if geometry is None:
            skipped += 1  # Natural Earth uses null geometries for some records.
            continue
        if not isinstance(geometry, dict):
            raise BuildError(f"{label}: feature {index} has an invalid geometry")
        kind = geometry.get("type")
        if kind not in GEOMETRY_KINDS:
            skipped += 1  # Points, geometry collections, etc. are not outlines.
            continue
        groups = _groups(kind, geometry.get("coordinates"), f"{label} feature {index}")
        for group in groups:
            for line in group:
                parts.append(_ring(line, closed))
                path_count += 1
        features += 1
    stats = {"features": features, "paths": path_count, "skipped": skipped}
    return "".join(parts), stats


def serialize(data: dict[str, Any]) -> bytes:
    """Canonical UTF-8 JSON: sorted keys, compact separators, trailing newline."""
    text = json.dumps(
        data, ensure_ascii=True, separators=(",", ":"), sort_keys=True, allow_nan=False
    )
    return (text + "\n").encode("utf-8")


def build_manifest(
    output: Path,
    payload: bytes,
    sources: dict[str, tuple[Path, bytes]],
    stats: dict[str, tuple[str, dict[str, int]]],
) -> bytes:
    """Describe the build without timestamps or machine-specific paths."""
    manifest = {
        "algorithm": "sha256",
        "version": MANIFEST_VERSION,
        "output": {
            "bytes": len(payload),
            "name": output.name,
            "sha256": hashlib.sha256(payload).hexdigest(),
        },
        "sources": [
            {
                "bytes": len(raw),
                "name": Path(path).name,
                "role": role,
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
            for role, (path, raw) in sources.items()
        ],
        "geometry": {
            role: {**values, "characters": len(data)}
            for role, (data, values) in stats.items()
        },
    }
    return serialize(manifest)


def _atomic_write(path: Path, payload: bytes) -> None:
    """Stage the bytes next to the destination, then replace it in one step."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    except OSError as exc:
        raise BuildError(f"cannot prepare output {path}: {exc}") from exc
    staged = Path(temporary)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
        os.replace(staged, path)
    except OSError as exc:
        staged.unlink(missing_ok=True)
        raise BuildError(f"cannot write {path}: {exc}") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("land", type=Path, help="Natural Earth land GeoJSON (local file)")
    parser.add_argument("borders", type=Path, help="Natural Earth land-boundary GeoJSON (local file)")
    parser.add_argument("output", type=Path, help="destination JSON (e.g. web/world.json)")
    parser.add_argument(
        "--manifest",
        type=Path,
        help="manifest path (default: OUTPUT.manifest.json)",
    )
    parser.add_argument(
        "--no-manifest",
        action="store_true",
        help="do not write a hash manifest",
    )
    args = parser.parse_args(argv)
    if args.no_manifest and args.manifest is not None:
        parser.error("--manifest and --no-manifest are mutually exclusive")

    output = args.output
    manifest_path = None if args.no_manifest else (
        args.manifest or Path(f"{output}.manifest.json")
    )
    try:
        if output.resolve() in {args.land.resolve(), args.borders.resolve()}:
            raise BuildError("output must not overwrite a source file")
        if manifest_path is not None and manifest_path.resolve() in {
            output.resolve(),
            args.land.resolve(),
            args.borders.resolve(),
        }:
            raise BuildError("manifest must not overwrite the output or a source file")

        land_doc, land_raw = load_source(args.land)
        borders_doc, borders_raw = load_source(args.borders)
        land_paths, land_stats = paths(land_doc, True, "land")
        borders_paths, borders_stats = paths(borders_doc, False, "borders")

        data = {
            "source": SOURCE,
            "projection": PROJECTION,
            "width": WIDTH,
            "height": HEIGHT,
            "land": land_paths,
            "borders": borders_paths,
        }
        payload = serialize(data)
        stats = {"land": (land_paths, land_stats), "borders": (borders_paths, borders_stats)}
        sources = {"land": (args.land, land_raw), "borders": (args.borders, borders_raw)}
        manifest_payload = build_manifest(output, payload, sources, stats)

        _atomic_write(output, payload)
        if manifest_path is not None:
            _atomic_write(manifest_path, manifest_payload)
    except BuildError as exc:
        print(f"build_world_map: {exc}", file=sys.stderr)
        return 2

    print(
        f"built {output}: land={land_stats['features']} borders={borders_stats['features']} "
        f"paths={land_stats['paths'] + borders_stats['paths']}"
    )
    if manifest_path is not None:
        print(f"manifest: {manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
