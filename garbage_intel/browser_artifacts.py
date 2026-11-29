"""Read-only, schema-checked reading of browser artifacts.

This module reads *copies* of Chromium ``History`` and Firefox ``places.sqlite``
databases supplied by the owner of the data. Every connection uses SQLite URIs
with ``mode=ro`` and ``immutable=1`` plus ``PRAGMA query_only``: the source
database is never written, and no journal or WAL file is created beside it.
Because ``immutable=1`` deliberately ignores rollback/WAL sidecars, checkpoint
the copy before reading it.

Only technical navigation records are returned (URLs, titles, visit times,
download destinations and states). There is no identity resolution, profiling
or credential extraction here: the caller supplies the database explicitly and
is responsible for the authority to read it.

All public readers return a list of plain dictionaries with the same keys
(:data:`RECORD_FIELDS`) and an explicit ``source`` (``chromium`` or ``firefox``)
so records from different browsers can be compared without guessing origin.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .errors import ValidationError

CHROMIUM_SOURCE = "chromium"
FIREFOX_SOURCE = "firefox"

# Chromium counts microseconds since 1601-01-01 UTC; Firefox places counts
# microseconds since the Unix epoch.
CHROMIUM_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)

RECORD_FIELDS = (
    "source",
    "artifact",
    "id",
    "url_id",
    "visit_id",
    "url",
    "title",
    "time",
    "visit_count",
    "typed_count",
    "transition",
    "visit_type",
    "referrer",
    "target_path",
    "state",
    "start_time",
    "end_time",
    "received_bytes",
    "total_bytes",
    "duration_us",
    "session_id",
    "hidden",
)

_CHROMIUM_TRANSITIONS = {
    0: "link",
    1: "typed",
    2: "auto_bookmark",
    3: "auto_subframe",
    4: "manual_subframe",
    5: "generated",
    6: "auto_toplevel",
    7: "form_submit",
    8: "reload",
    9: "keyword",
    10: "keyword_generated",
}

_FIREFOX_VISIT_TYPES = {
    1: "link",
    2: "typed",
    3: "bookmark",
    4: "embed",
    5: "redirect",
    6: "download",
    7: "framed_link",
    8: "reload",
}

_CHROMIUM_DOWNLOAD_STATES = {
    0: "in_progress",
    1: "complete",
    2: "interrupted",
    3: "cancelled",
}

_FIREFOX_DOWNLOAD_STATES = {
    -1: "not_started",
    0: "downloading",
    1: "finished",
    2: "failed",
    3: "cancelled",
    4: "paused",
    5: "queued",
    6: "blocked",
    7: "scanning",
    9: "dirty",
}


def _identifier(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _connect_read_only(path: str | Path) -> sqlite3.Connection:
    database = Path(path)
    if not database.is_file():
        raise ValidationError("browser database must be an existing regular file")
    uri = f"{database.absolute().as_uri()}?mode=ro&immutable=1"
    connection = sqlite3.connect(uri, uri=True)
    try:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA query_only = ON")
        return connection
    except BaseException:
        connection.close()
        raise


def _table_map(connection: sqlite3.Connection) -> dict[str, str]:
    """Map casefolded table names to the names stored in sqlite_master."""
    rows = connection.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table'"
    ).fetchall()
    return {str(row[0]).casefold(): str(row[0]) for row in rows}


def _columns(connection: sqlite3.Connection, table: str) -> set[str]:
    rows = connection.execute(
        f"PRAGMA table_info({_identifier(table)})"
    ).fetchall()
    return {str(row[1]).casefold() for row in rows}


def _select(
    connection: sqlite3.Connection,
    table: str,
    columns: Iterable[str],
    *,
    order_by: str = "",
    limit: int | None = None,
) -> list[dict[str, Any]]:
    names = list(dict.fromkeys(columns))
    if not names:
        return []
    selected = ", ".join(f"{_identifier(name)} AS {_identifier(name)}" for name in names)
    sql = f"SELECT {selected} FROM {_identifier(table)}"
    if order_by:
        sql += f" ORDER BY {order_by}"
    if limit is not None:
        sql += " LIMIT ?"
    params: tuple[Any, ...] = (limit,) if limit is not None else ()
    return [dict(row) for row in connection.execute(sql, params).fetchall()]


def _check_limit(limit: int | None) -> int | None:
    if limit is None:
        return None
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValidationError("limit must be a positive integer or None")
    return limit


def validate_schema(path: str | Path, expected_tables: Iterable[str]) -> dict[str, Any]:
    """Check that a copied database contains the expected tables.

    Raises :class:`ValidationError` if ``expected_tables`` is malformed or if
    any table is missing. On success returns a report with the expected,
    present and complete table lists. Comparisons are case-insensitive.
    """
    if isinstance(expected_tables, (str, bytes)) or not isinstance(
        expected_tables, Iterable
    ):
        raise ValidationError("expected_tables must be an iterable of table names")
    wanted: dict[str, str] = {}
    for item in expected_tables:
        if not isinstance(item, str) or not item.strip():
            raise ValidationError("expected table names must be non-empty strings")
        wanted.setdefault(item.strip().casefold(), item.strip())
    with closing(_connect_read_only(path)) as connection:
        tables = _table_map(connection)
    present = sorted(key for key in wanted if key in tables)
    missing = sorted(key for key in wanted if key not in tables)
    if missing:
        raise ValidationError(
            "missing expected table(s): "
            + ", ".join(wanted[key] for key in missing)
        )
    return {
        "valid": True,
        "expected": sorted(wanted.values(), key=str.casefold),
        "present": [wanted[key] for key in present],
        "missing": [],
        "tables": sorted(tables.values(), key=str.casefold),
    }


def _record(**values: Any) -> dict[str, Any]:
    record = dict.fromkeys(RECORD_FIELDS)
    for key, value in values.items():
        if key in record:
            record[key] = value
    return record


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def _int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return int(value)
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _iso(value: Any, *, unit: str, epoch: datetime) -> str:
    number = _int(value)
    if number is None or number <= 0:
        return ""
    try:
        if unit == "us":
            moment = epoch + timedelta(microseconds=number)
        else:
            moment = epoch + timedelta(seconds=number)
    except (OverflowError, ValueError):
        return ""
    return moment.isoformat().replace("+00:00", "Z")


def _file_name(value: Any) -> str:
    path = _text(value)
    if not path:
        return ""
    return path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]


def _state(value: Any, mapping: dict[int, str]) -> str:
    code = _int(value)
    if code is None:
        return ""
    return mapping.get(code, f"unknown:{code}")


def _transition(value: Any) -> str:
    code = _int(value)
    if code is None:
        return ""
    return _CHROMIUM_TRANSITIONS.get(code & 0x0F, "unknown")


def _visit_type(value: Any) -> str:
    code = _int(value)
    if code is None:
        return ""
    return _FIREFOX_VISIT_TYPES.get(code, "unknown")


def chromium_history(path: str | Path, *, limit: int | None = None) -> list[dict[str, Any]]:
    """Normalize Chromium ``urls``/``visits`` rows, newest visit first.

    Requires the ``urls`` table. When ``visits`` is present and populated, one
    record is emitted per visit (with the URL joined in); otherwise the
    aggregated ``urls`` rows are used.
    """
    limit = _check_limit(limit)
    with closing(_connect_read_only(path)) as connection:
        tables = _table_map(connection)
        if "urls" not in tables:
            raise ValidationError(
                "not a Chromium History database: missing table 'urls'"
            )
        urls_table = tables["urls"]
        url_columns = _columns(connection, urls_table)
        url_fields = [
            name
            for name in ("id", "url", "title", "visit_count", "typed_count", "last_visit_time", "hidden")
            if name in url_columns
        ]
        if "url" not in url_columns:
            raise ValidationError("Chromium urls table is missing the 'url' column")

        records: list[dict[str, Any]] = []
        visits_table = tables.get("visits")
        if visits_table:
            visit_columns = _columns(connection, visits_table)
            if {"id", "url"}.issubset(visit_columns) and "id" in url_columns:
                visit_fields = [
                    name
                    for name in ("id", "url", "visit_time", "transition", "visit_duration")
                    if name in visit_columns
                ]
                selected = [f"v.{_identifier(name)} AS {_identifier(name)}" for name in visit_fields]
                selected += [
                    f"u.{_identifier(name)} AS u_{name}"
                    for name in url_fields
                ]
                sql = (
                    f"SELECT {', '.join(selected)} FROM {_identifier(visits_table)} AS v "
                    f"LEFT JOIN {_identifier(urls_table)} AS u "
                    f"ON u.{_identifier('id')} = v.{_identifier('url')}"
                )
                if "visit_time" in visit_columns:
                    sql += f" ORDER BY v.{_identifier('visit_time')} DESC"
                if limit is not None:
                    sql += " LIMIT ?"
                params: tuple[Any, ...] = (limit,) if limit is not None else ()
                rows = [dict(row) for row in connection.execute(sql, params).fetchall()]
                for row in rows:
                    visited_at = _iso(
                        row.get("visit_time"), unit="us", epoch=CHROMIUM_EPOCH
                    )
                    records.append(
                        _record(
                            source=CHROMIUM_SOURCE,
                            artifact="history",
                            id=_int(row.get("id")),
                            url_id=_int(row.get("url")),
                            visit_id=_int(row.get("id")),
                            url=_text(row.get("u_url")),
                            title=_text(row.get("u_title")),
                            time=visited_at,
                            start_time=visited_at,
                            visit_count=_int(row.get("u_visit_count")),
                            typed_count=_int(row.get("u_typed_count")),
                            transition=_transition(row.get("transition")),
                            duration_us=_int(row.get("visit_duration")),
                            hidden=_int(row.get("u_hidden")),
                        )
                    )
                if records:
                    return records

        rows = _select(
            connection,
            urls_table,
            url_fields,
            order_by=f"{_identifier('last_visit_time')} DESC"
            if "last_visit_time" in url_columns
            else "",
            limit=limit,
        )
        for row in rows:
            visited_at = _iso(
                row.get("last_visit_time"), unit="us", epoch=CHROMIUM_EPOCH
            )
            records.append(
                _record(
                    source=CHROMIUM_SOURCE,
                    artifact="history",
                    id=_int(row.get("id")),
                    url_id=_int(row.get("id")),
                    url=_text(row.get("url")),
                    title=_text(row.get("title")),
                    time=visited_at,
                    start_time=visited_at,
                    visit_count=_int(row.get("visit_count")),
                    typed_count=_int(row.get("typed_count")),
                    hidden=_int(row.get("hidden")),
                )
            )
        return records


def firefox_places(path: str | Path, *, limit: int | None = None) -> list[dict[str, Any]]:
    """Normalize Firefox ``moz_places``/``moz_historyvisits`` rows.

    Requires ``moz_places``. When ``moz_historyvisits`` is present and populated,
    one record is emitted per visit; otherwise the aggregated place rows are
    used. Firefox places timestamps are microseconds since the Unix epoch.
    """
    limit = _check_limit(limit)
    with closing(_connect_read_only(path)) as connection:
        tables = _table_map(connection)
        if "moz_places" not in tables:
            raise ValidationError(
                "not a Firefox places database: missing table 'moz_places'"
            )
        places_table = tables["moz_places"]
        place_columns = _columns(connection, places_table)
        place_fields = [
            name
            for name in ("id", "url", "title", "visit_count", "typed", "last_visit_date", "hidden")
            if name in place_columns
        ]
        if "url" not in place_columns:
            raise ValidationError("moz_places is missing the 'url' column")

        records: list[dict[str, Any]] = []
        visits_table = tables.get("moz_historyvisits")
        if visits_table:
            visit_columns = _columns(connection, visits_table)
            if {"id", "place_id"}.issubset(visit_columns) and "id" in place_columns:
                visit_fields = [
                    name
                    for name in ("id", "place_id", "visit_date", "visit_type", "session")
                    if name in visit_columns
                ]
                selected = [f"v.{_identifier(name)} AS {_identifier(name)}" for name in visit_fields]
                selected += [
                    f"p.{_identifier(name)} AS p_{name}"
                    for name in place_fields
                ]
                sql = (
                    f"SELECT {', '.join(selected)} FROM {_identifier(visits_table)} AS v "
                    f"LEFT JOIN {_identifier(places_table)} AS p "
                    f"ON p.{_identifier('id')} = v.{_identifier('place_id')}"
                )
                if "visit_date" in visit_columns:
                    sql += f" ORDER BY v.{_identifier('visit_date')} DESC"
                if limit is not None:
                    sql += " LIMIT ?"
                params: tuple[Any, ...] = (limit,) if limit is not None else ()
                rows = [dict(row) for row in connection.execute(sql, params).fetchall()]
                for row in rows:
                    visited_at = _iso(
                        row.get("visit_date"), unit="us", epoch=UNIX_EPOCH
                    )
                    typed = _int(row.get("p_typed"))
                    records.append(
                        _record(
                            source=FIREFOX_SOURCE,
                            artifact="history",
                            id=_int(row.get("id")),
                            url_id=_int(row.get("place_id")),
                            visit_id=_int(row.get("id")),
                            url=_text(row.get("p_url")),
                            title=_text(row.get("p_title")),
                            time=visited_at,
                            start_time=visited_at,
                            visit_count=_int(row.get("p_visit_count")),
                            typed_count=typed,
                            visit_type=_visit_type(row.get("visit_type")),
                            # moz_historyvisits.session is a session identifier,
                            # not a duration; publishing it as microseconds
                            # would fabricate forensic data.
                            session_id=_int(row.get("session")),
                            hidden=_int(row.get("p_hidden")),
                        )
                    )
                if records:
                    return records

        rows = _select(
            connection,
            places_table,
            place_fields,
            order_by=f"{_identifier('last_visit_date')} DESC"
            if "last_visit_date" in place_columns
            else "",
            limit=limit,
        )
        for row in rows:
            visited_at = _iso(
                row.get("last_visit_date"), unit="us", epoch=UNIX_EPOCH
            )
            records.append(
                _record(
                    source=FIREFOX_SOURCE,
                    artifact="history",
                    id=_int(row.get("id")),
                    url_id=_int(row.get("id")),
                    url=_text(row.get("url")),
                    title=_text(row.get("title")),
                    time=visited_at,
                    start_time=visited_at,
                    visit_count=_int(row.get("visit_count")),
                    typed_count=_int(row.get("typed")),
                    hidden=_int(row.get("hidden")),
                )
            )
        return records


def browser_downloads(path: str | Path, *, limit: int | None = None) -> list[dict[str, Any]]:
    """Normalize downloads from either browser, keeping the explicit ``source``.

    Detects Chromium's ``downloads`` table or Firefox's ``moz_downloads``.
    Firefox's legacy microsecond timestamps and newer second timestamps are
    both accepted, as are both download state encodings.
    """
    limit = _check_limit(limit)
    with closing(_connect_read_only(path)) as connection:
        tables = _table_map(connection)
        chromium = "downloads" in tables
        firefox = "moz_downloads" in tables
        if chromium and firefox:
            raise ValidationError(
                "ambiguous database: both Chromium and Firefox download tables exist"
            )
        if not chromium and not firefox:
            raise ValidationError(
                "no browser download table found; available tables: "
                + ", ".join(sorted(tables.values(), key=str.casefold))
            )

        if chromium:
            table = tables["downloads"]
            columns = _columns(connection, table)
            fields = [
                name
                for name in (
                    "id", "target_path", "tab_url", "tab_referrer_url", "site_url",
                    "start_time", "end_time", "received_bytes", "total_bytes", "state",
                )
                if name in columns
            ]
            if "target_path" not in columns:
                raise ValidationError("Chromium downloads is missing 'target_path'")
            rows = _select(
                connection,
                table,
                fields,
                order_by=f"{_identifier('start_time')} DESC"
                if "start_time" in columns
                else "",
                limit=limit,
            )
            result = []
            for row in rows:
                target = _text(row.get("target_path"))
                started = _iso(row.get("start_time"), unit="us", epoch=CHROMIUM_EPOCH)
                result.append(
                    _record(
                        source=CHROMIUM_SOURCE,
                        artifact="downloads",
                        id=_int(row.get("id")),
                        url=_text(row.get("tab_url") or row.get("site_url")),
                        title=_file_name(target),
                        time=started,
                        referrer=_text(row.get("tab_referrer_url")),
                        target_path=target,
                        state=_state(row.get("state"), _CHROMIUM_DOWNLOAD_STATES),
                        start_time=started,
                        end_time=_iso(row.get("end_time"), unit="us", epoch=CHROMIUM_EPOCH),
                        received_bytes=_int(row.get("received_bytes")),
                        total_bytes=_int(row.get("total_bytes")),
                    )
                )
            return result

        table = tables["moz_downloads"]
        columns = _columns(connection, table)
        modern = "tm_begin_seconds" in columns or "tm_end_seconds" in columns
        time_fields = (
            ["tm_begin_seconds", "tm_end_seconds"]
            if modern
            else ["start_time", "end_time"]
        )
        fields = [
            name
            for name in (
                "id", "source", "target", "curr_bytes", "max_bytes", "state", "mime_type",
                *time_fields,
            )
            if name in columns
        ]
        if "target" not in columns:
            raise ValidationError("moz_downloads is missing 'target'")
        rows = _select(
            connection,
            table,
            fields,
            order_by=f"{_identifier(time_fields[0])} DESC"
            if time_fields[0] in columns
            else "",
            limit=limit,
        )
        result = []
        for row in rows:
            target = _text(row.get("target"))
            unit = "s" if modern else "us"
            started = _iso(row.get(time_fields[0]), unit=unit, epoch=UNIX_EPOCH)
            result.append(
                _record(
                    source=FIREFOX_SOURCE,
                    artifact="downloads",
                    id=_int(row.get("id")),
                    url=_text(row.get("source")),
                    title=_file_name(target),
                    time=started,
                    target_path=target,
                    state=_state(row.get("state"), _FIREFOX_DOWNLOAD_STATES),
                    start_time=started,
                    end_time=_iso(row.get(time_fields[1]), unit=unit, epoch=UNIX_EPOCH),
                    received_bytes=_int(row.get("curr_bytes")),
                    total_bytes=_int(row.get("max_bytes")),
                )
            )
        return result
