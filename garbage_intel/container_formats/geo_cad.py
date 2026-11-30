"""Read-only validation of GeoPackages, shapefile sets and CAD metadata.

GeoPackage and shapefile helpers inspect on-disk sources without writing to
them; CAD recognition reads only public headers, layer names and versions.
Proprietary binary CAD structures are detected, never decoded.
"""

from __future__ import annotations

import re
import sqlite3
import struct
from pathlib import Path
from typing import Any

from ..errors import ValidationError
from ._common import MAX_ITEMS, as_bytes, as_path, clean, limit, note, result

MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_SAMPLE = 200
_GPKG_APP_ID = 0x47504B47
_EPSG = re.compile(r"AUTHORITY\s*\[?\s*[\"']\s*EPSG\s*[\"']\s*,\s*[\"'](\d+)", re.IGNORECASE)
_DWG_VERSIONS = {
    "AC1012": "AutoCAD R13", "AC1014": "AutoCAD R14", "AC1015": "AutoCAD 2000",
    "AC1018": "AutoCAD 2004", "AC1021": "AutoCAD 2007", "AC1024": "AutoCAD 2010",
    "AC1027": "AutoCAD 2013", "AC1032": "AutoCAD 2018",
}


def _read(local: Path, payload: dict[str, Any], label: str) -> bytes | None:
    if local.is_symlink() or not local.is_file():
        return None
    try:
        if local.stat().st_size > MAX_FILE_BYTES:
            limit(payload, f"{label} is larger than {MAX_FILE_BYTES} bytes and was skipped")
            return None
        return local.read_bytes()
    except OSError as error:
        note(payload, f"cannot read {label}: {error}")
        return None


def _ident(identifier: str) -> str:
    return '"' + identifier.replace('"', '""') + '"'


# ---------------------------------------------------------------------------
# G-0397: GeoPackage


def analyse_geopackage(path: str | Path) -> dict[str, Any]:
    """Validate a GeoPackage and the integrity of its declared spatial tables."""
    payload = result("gpkg", "G-0397")
    database = as_path(path, label="GeoPackage path")
    if database.is_symlink() or not database.is_file():
        raise ValidationError("GeoPackage path must be a regular file")
    payload["path"] = str(database)
    try:
        uri = database.resolve().as_uri() + "?mode=ro&immutable=1"
        connection = sqlite3.connect(uri, uri=True)
    except sqlite3.Error as error:
        raise ValidationError(f"cannot open GeoPackage read-only: {error}") from error
    try:
        connection.execute("PRAGMA query_only=ON")
        connection.execute("PRAGMA temp_store=MEMORY")
        application_id = connection.execute("PRAGMA application_id").fetchone()[0]
        payload["application_id"] = application_id
        if application_id != _GPKG_APP_ID:
            note(payload, "application_id is not the GeoPackage 0x47504B47 value")
        user_version = connection.execute("PRAGMA user_version").fetchone()[0]
        payload["user_version"] = user_version
        check = [row[0] for row in connection.execute("PRAGMA quick_check(10)")]
        payload["integrity"] = check
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        payload["tables"] = sorted(tables)[:MAX_ITEMS]
        required = {"gpkg_spatial_ref_sys", "gpkg_contents"}
        missing = sorted(required - tables)
        if missing:
            note(payload, f"missing core tables: {', '.join(missing)}")
        issues: list[str] = []
        if "gpkg_spatial_ref_sys" in tables:
            srs_ids = {row[0] for row in connection.execute("SELECT srs_id FROM gpkg_spatial_ref_sys")}
            payload["spatial_ref_sys_count"] = len(srs_ids)
            for required_id in (-1, 0, 4326):
                if required_id not in srs_ids:
                    issues.append(f"gpkg_spatial_ref_sys lacks required srs_id {required_id}")
        contents: list[dict[str, Any]] = []
        geometry_tables: list[dict[str, Any]] = []
        if "gpkg_contents" in tables:
            for name, data_type, srs_id in connection.execute(
                "SELECT table_name, data_type, srs_id FROM gpkg_contents LIMIT ?", (MAX_SAMPLE,)
            ):
                contents.append({
                    "table_name": clean(name, 200),
                    "data_type": clean(data_type, 80),
                    "srs_id": srs_id,
                })
                if name not in tables:
                    issues.append(f"gpkg_contents refers to missing table {name}")
        payload["contents"] = contents
        if "gpkg_geometry_columns" in tables:
            for name, column, geometry, srs_id, z, m in connection.execute(
                "SELECT table_name, column_name, geometry_type_name, srs_id, z, m "
                "FROM gpkg_geometry_columns LIMIT ?", (MAX_SAMPLE,)
            ):
                entry = {
                    "table_name": clean(name, 200),
                    "geometry_column": clean(column, 200),
                    "geometry_type": clean(geometry, 120),
                    "srs_id": srs_id,
                    "has_z": bool(z),
                    "has_m": bool(m),
                    "sample_geometry_header": "",
                }
                if name not in tables:
                    issues.append(f"gpkg_geometry_columns refers to missing table {name}")
                else:
                    columns = {row[1] for row in connection.execute(f"PRAGMA table_info({_ident(name)})")}
                    if column not in columns:
                        issues.append(f"{name} does not declare geometry column {column}")
                    else:
                        try:
                            row = connection.execute(
                                f"SELECT {_ident(column)} FROM {_ident(name)} "
                                f"WHERE {_ident(column)} IS NOT NULL LIMIT 1"
                            ).fetchone()
                            if row and isinstance(row[0], (bytes, bytearray, memoryview)):
                                header = bytes(row[0][:2])
                                entry["sample_geometry_header"] = header.hex()
                                if header != b"GP":
                                    issues.append(f"{name}.{column} lacks the GP geometry blob magic")
                        except sqlite3.Error as error:
                            issues.append(f"cannot sample {name}.{column}: {error}")
                geometry_tables.append(entry)
        payload["geometry_tables"] = geometry_tables
        if {"gpkg_tile_matrix_set", "gpkg_tile_matrix"} <= tables:
            levels: dict[str, list[int]] = {}
            for name, level in connection.execute(
                "SELECT table_name, matrix_level FROM gpkg_tile_matrix ORDER BY table_name, matrix_level LIMIT ?",
                (MAX_SAMPLE,),
            ):
                levels.setdefault(clean(name, 200), []).append(level)
            payload["tile_matrix_levels"] = {
                name: values for name, values in sorted(levels.items())
            }
            for name, values in levels.items():
                if values != list(range(min(values), max(values) + 1)):
                    issues.append(f"{name} tile matrix levels are not contiguous")
    except sqlite3.Error as error:
        note(payload, f"SQLite error while validating: {error}")
    finally:
        connection.close()
    payload["issues"] = issues[:MAX_ITEMS]
    payload["counts"] = {
        "tables": len(payload.get("tables", [])),
        "contents": len(payload.get("contents", [])),
        "geometry_tables": len(payload.get("geometry_tables", [])),
        "issues": len(issues),
    }
    limit(payload, "quick_check is bounded to at most 10 findings; full index verification is not performed")
    limit(payload, "The database is opened with mode=ro, immutable=1 and query_only=ON")
    return payload


# ---------------------------------------------------------------------------
# G-0398: shapefile sets


def _shp_records(raw: bytes, payload: dict[str, Any]) -> dict[str, Any]:
    header = {
        "file_code": struct.unpack_from(">i", raw, 0)[0],
        "declared_words": struct.unpack_from(">i", raw, 24)[0],
        "version": struct.unpack_from("<i", raw, 28)[0],
        "shape_type": struct.unpack_from("<i", raw, 32)[0],
    }
    issues: list[str] = []
    if header["file_code"] != 9994:
        issues.append("SHP file code is not 9994")
    if header["version"] != 1000:
        issues.append("SHP version is not 1000")
    declared = header["declared_words"] * 2
    if declared != len(raw):
        issues.append(f"SHP declared length {declared} differs from file size {len(raw)}")
    records: list[dict[str, Any]] = []
    position = 100
    expected_number = 1
    shape_types: set[int] = set()
    while position + 8 <= len(raw) and len(records) < MAX_SAMPLE:
        number = struct.unpack_from(">i", raw, position)[0]
        words = struct.unpack_from(">i", raw, position + 4)[0]
        offset = position
        if words <= 0 or position + 8 + words * 2 > len(raw):
            issues.append(f"record {number} has an invalid content length")
            break
        if number != expected_number:
            issues.append(f"record numbers are not sequential at {number}")
        content = raw[position + 8 : position + 8 + words * 2]
        if len(content) >= 4:
            shape_types.add(struct.unpack_from("<i", content, 0)[0])
        records.append({"number": number, "offset_words": offset // 2, "length_words": words})
        expected_number += 1
        position += 8 + words * 2
    if position != len(raw) and position < len(raw):
        issues.append("SHP has trailing bytes after the last complete record")
    return {
        "header": header,
        "records": records,
        "actual_records": None if position == 100 else expected_number - 1,
        "shape_types": sorted(shape_types),
        "issues": issues,
    }


def _shx_records(raw: bytes, shp: dict[str, Any]) -> dict[str, Any]:
    issues: list[str] = []
    declared = struct.unpack_from(">i", raw, 24)[0] * 2 if len(raw) >= 100 else 0
    if declared != len(raw):
        issues.append(f"SHX declared length {declared} differs from file size {len(raw)}")
    expected_offsets = [item["offset_words"] for item in shp["records"]]
    expected_lengths = [item["length_words"] for item in shp["records"]]
    records = []
    position = 100
    while position + 8 <= len(raw) and len(records) < MAX_SAMPLE:
        offset = struct.unpack_from(">i", raw, position)[0]
        length = struct.unpack_from(">i", raw, position + 4)[0]
        records.append({"offset_words": offset, "length_words": length})
        position += 8
    if len(records) != len(expected_offsets):
        issues.append(f"SHX has {len(records)} records for {len(expected_offsets)} SHP records")
    for index, item in enumerate(records):
        if index >= len(expected_offsets):
            break
        if item["offset_words"] != expected_offsets[index]:
            issues.append(f"SHX record {index + 1} offset does not match SHP")
        if item["length_words"] != expected_lengths[index]:
            issues.append(f"SHX record {index + 1} length does not match SHP")
    return {"records": records, "issues": issues}


def _dbf_fields(raw: bytes, payload: dict[str, Any]) -> dict[str, Any]:
    issues: list[str] = []
    if len(raw) < 32:
        return {"fields": [], "issues": ["DBF header is truncated"]}
    version = raw[0]
    count = struct.unpack_from("<I", raw, 4)[0]
    header_length = struct.unpack_from("<H", raw, 8)[0]
    record_length = struct.unpack_from("<H", raw, 10)[0]
    if header_length > len(raw) or header_length < 33:
        issues.append("DBF header length is invalid")
        return {"fields": [], "issues": issues}
    fields: list[dict[str, Any]] = []
    position = 32
    while position + 32 <= header_length and raw[position] != 0x0D:
        descriptor = raw[position : position + 32]
        name = descriptor[:11].split(b"\0", 1)[0].decode("latin-1", "replace")
        fields.append({
            "name": clean(name, 100),
            "type": chr(descriptor[11]) if 32 <= descriptor[11] < 127 else "?",
            "length": descriptor[16],
            "decimals": descriptor[17],
        })
        position += 32
    expected = header_length + count * record_length
    if expected > len(raw):
        issues.append(f"DBF declares {count} records but the file is shorter")
    deleted = 0
    if record_length > 0:
        for index in range(min(count, MAX_SAMPLE)):
            start = header_length + index * record_length
            if start < len(raw) and raw[start] == 0x2A:
                deleted += 1
    return {
        "version": f"0x{version:02X}",
        "record_count": count,
        "header_length": header_length,
        "record_length": record_length,
        "fields": fields[:MAX_ITEMS],
        "deleted_in_sample": deleted,
        "issues": issues,
    }


def analyse_shapefiles(path: str | Path) -> dict[str, Any]:
    """Check SHP/SHX/DBF/PRJ consistency without modifying any component."""
    payload = result("shapefile", "G-0398")
    candidate = as_path(path, label="shapefile path")
    if candidate.is_symlink():
        raise ValidationError("shapefile path must not be a symbolic link")
    if not candidate.exists():
        raise ValidationError("shapefile path must exist")
    base = candidate.parent / candidate.stem if candidate.suffix.lower() in (".shp", ".shx", ".dbf", ".prj") else candidate
    payload["base"] = str(base)
    files = {ext: _read(base.with_suffix(ext), payload, ext) for ext in (".shp", ".shx", ".dbf", ".prj")}
    payload["files"] = {ext: len(raw) if raw is not None else None for ext, raw in files.items()}
    issues: list[str] = []
    if files[".shp"] is None:
        note(payload, "No .shp component was found")
        return payload
    shp = _shp_records(files[".shp"], payload)
    payload["shp"] = shp
    issues.extend(shp["issues"])
    if files[".shx"] is not None:
        shx = _shx_records(files[".shx"], shp)
        payload["shx"] = shx
        issues.extend(shx["issues"])
    else:
        note(payload, "No .shx index component was found")
    if files[".dbf"] is not None:
        dbf = _dbf_fields(files[".dbf"], payload)
        payload["dbf"] = dbf
        issues.extend(dbf["issues"])
        if shp["actual_records"] is not None and dbf["record_count"] != shp["actual_records"]:
            issues.append(f"DBF has {dbf['record_count']} records for {shp['actual_records']} shapes")
    else:
        note(payload, "No .dbf attribute component was found")
    if files[".prj"] is not None:
        text = files[".prj"][:MAX_FILE_BYTES].decode("utf-8", "replace")
        crs = next((word for word in ("PROJCRS", "PROJCS", "GEOGCRS", "GEOGCS", "LOCAL_CS") if word in text), "")
        units = re.findall(r"UNIT\s*\[[\"'][^\"']{1,80}[\"']", text, re.IGNORECASE)
        payload["prj"] = {
            "crs_kind": crs,
            "epsg_codes": sorted(set(_EPSG.findall(text)))[:50],
            "unit": clean(units[0], 200) if units else "",
            "bytes": len(files[".prj"]),
        }
        if not crs:
            issues.append("PRJ does not declare a recognisable CRS root")
    else:
        note(payload, "No .prj projection component was found")
    payload["issues"] = issues[:MAX_ITEMS]
    payload["counts"] = {"issues": len(issues), "components": sum(1 for value in files.values() if value is not None)}
    limit(payload, "Record sampling is capped at 200 entries; CRS text is read, never transformed")
    return payload


# ---------------------------------------------------------------------------
# G-0399: CAD recognition


def analyse_cad(data: bytes, *, name: str = "") -> dict[str, Any]:
    """Extract public CAD version, layer and schema metadata without decoding."""
    payload = result("cad", "G-0399")
    raw = as_bytes(data, label="CAD")
    payload["source_bytes"] = len(raw)
    payload["file_hint"] = clean(name, 200)
    marker = raw[:6].decode("ascii", "replace")
    if marker in _DWG_VERSIONS:
        payload["cad_format"] = "dwg"
        payload["version"] = marker
        payload["release"] = _DWG_VERSIONS[marker]
        payload["needs_specialised_parser"] = True
        note(payload, "DWG binary entities are not decoded by this standard-library module")
        return payload
    text = raw[:MAX_FILE_BYTES].decode("latin-1", "replace")
    if re.search(r"(?m)^\s*0\s*\r?\n\s*SECTION\s*\r?\n", text):
        payload["cad_format"] = "dxf"
        pairs = iter(text.splitlines())
        group: list[tuple[str, str]] = []
        for line in pairs:
            value = next(pairs, "")
            group.append((line.strip(), value.strip()))
        version = next((value for code, value in group if code == "9" and value.casefold() == "$acadver"), "")
        version_value = ""
        if version:
            index = next((pos for pos, (code, value) in enumerate(group) if code == "9" and value.casefold() == "$acadver"), -1)
            if 0 <= index + 1 < len(group):
                version_value = group[index + 1][1]
        payload["version"] = clean(version_value, 100)
        layers: set[str] = set()
        entities: dict[str, int] = {}
        section = ""
        expect_layer = False
        for index, (code, value) in enumerate(group):
            if code == "0" and value.upper() == "SECTION":
                if index + 1 < len(group) and group[index + 1][0] == "2":
                    section = group[index + 1][1].upper()
            elif code == "0" and value.upper() == "ENDSEC":
                section = ""
            elif section == "TABLES" and code == "0" and value.upper() == "LAYER":
                expect_layer = True
            elif section == "TABLES" and expect_layer and code == "2":
                layers.add(clean(value, 100))
                expect_layer = False
            elif section == "ENTITIES" and code == "0":
                kind = clean(value, 100)
                if kind and kind != "ENDSEC":
                    entities[kind] = entities.get(kind, 0) + 1
        payload["layers"] = sorted(layers)[:MAX_ITEMS]
        payload["entity_counts"] = dict(sorted(entities.items())[:MAX_ITEMS])
        payload["counts"] = {"layers": len(layers), "entities": sum(entities.values())}
        limit(payload, "DXF layer and entity names are read as text; no entity is rendered or executed")
        return payload
    if raw[:14].startswith(b"ISO-10303-21;"):
        payload["cad_format"] = "step"
        schema = re.search(r"FILE_SCHEMA\s*\(\s*\(([^)]{1,500})\)", text, re.IGNORECASE)
        payload["schema"] = clean(schema.group(1).strip().strip("'\""), 400) if schema else ""
        payload["description_count"] = len(re.findall(r"FILE_DESCRIPTION", text, re.IGNORECASE))
        note(payload, "STEP entity geometry is not decoded; only exchange-file headers are reported")
        return payload
    if b"S*" in raw[:200] and b"GLOBAL" in raw[:400]:
        payload["cad_format"] = "iges"
        payload["start_line"] = clean(text.splitlines()[0][:80] if text.splitlines() else "", 100)
        note(payload, "IGES directory and parameter entries are not decoded")
        return payload
    payload["cad_format"] = "unknown"
    note(payload, "No recognised DWG, DXF, STEP or IGES signature was found")
    return payload
