"""Structural validation of supplied iCalendar and vCard records.

Nothing is enriched, resolved over a network or correlated between records.
Personal values (names, addresses, telephone numbers, notes) are *not*
reported: only field names, counts and structural validity are emitted.
"""

from __future__ import annotations

import re
from collections import Counter
from datetime import datetime, timedelta
from typing import Any

from ._common import MAX_ITEMS, as_text, clean, limit, note, result

_DATE = re.compile(r"^\d{8}$")
_DATETIME = re.compile(r"^(\d{8})T(\d{6})(Z?)$")
_DURATION = re.compile(r"^([+-])?P(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$")
_TZID = re.compile(r"^[A-Za-z][A-Za-z0-9+._-]*(?:/[A-Za-z0-9+._-]+)+$")
_FREQ = frozenset({"SECONDLY", "MINUTELY", "HOURLY", "DAILY", "WEEKLY", "MONTHLY", "YEARLY"})
_ICAL_DATES = ("DTSTART", "DTEND", "DUE", "RECURRENCE-ID", "EXDATE", "RDATE", "CREATED", "DTSTAMP", "LAST-MODIFIED")
_VCARD_SINGULAR = frozenset({"FN", "N", "BDAY", "DEATHDATE", "ANNIVERSARY", "ORG", "BIRTHPLACE", "DEATHPLACE"})
_VCARD_PERSONAL = frozenset({
    "FN", "N", "TEL", "EMAIL", "ADR", "BDAY", "DEATHDATE", "ANNIVERSARY", "NOTE",
    "PHOTO", "UID", "GEO", "KEY", "X-ABLABEL", "X-APPLE", "IMPP", "RELATED",
})


def _unfold(text: str) -> list[str]:
    lines: list[str] = []
    for raw in text.splitlines():
        stripped = raw.rstrip("\r")
        if stripped[:1] in (" ", "\t") and lines:
            lines[-1] += stripped[1:]
        elif stripped:
            lines.append(stripped)
    return lines[:MAX_ITEMS * 4]


def _content_line(line: str) -> tuple[str, dict[str, list[str]], str]:
    key, separator, value = line.partition(":")
    parts = key.split(";")
    name = parts[0].strip().upper()
    params: dict[str, list[str]] = {}
    for item in parts[1:]:
        param, _, content = item.partition("=")
        params.setdefault(param.strip().upper(), []).append(content.strip().strip('"'))
    return name, params, value.strip() if separator else ""


def _issues(payload: dict[str, Any], component: str, code: str, message: str) -> None:
    entries = payload.setdefault("issues", [])
    if len(entries) < MAX_ITEMS:
        entries.append({"component": component, "code": code, "message": message})


def _moment(value: str, params: dict[str, list[str]], component: str, prop: str, payload: dict[str, Any]) -> tuple[str, datetime | None]:
    text = value.strip()
    value_type = next(iter(params.get("VALUE", [])), "").upper()
    tzid = next(iter(params.get("TZID", [])), "")
    kind = ""
    try:
        if _DATE.fullmatch(text):
            moment = datetime.strptime(text, "%Y%m%d")
            kind = "date"
            if value_type == "DATE-TIME":
                _issues(payload, component, "value-type-mismatch", f"{prop} has VALUE=DATE-TIME but a DATE value")
        else:
            match = _DATETIME.fullmatch(text)
            if not match:
                _issues(payload, component, "invalid-date", f"{prop} is not an iCalendar DATE or DATE-TIME")
                return "", None
            moment = datetime.strptime(match.group(1) + "T" + match.group(2), "%Y%m%dT%H%M%S")
            kind = "utc" if match.group(3) else "local"
            if value_type == "DATE":
                _issues(payload, component, "value-type-mismatch", f"{prop} has VALUE=DATE but a DATE-TIME value")
            if not match.group(3) and tzid:
                kind = "tzid"
    except ValueError:
        _issues(payload, component, "invalid-date", f"{prop} contains an impossible calendar date")
        return "", None
    if tzid and not _TZID.match(tzid):
        _issues(payload, component, "invalid-tzid", f"{prop} declares an unusual TZID parameter")
    return kind, moment if kind == "date" else moment


def _duration(value: str, component: str, payload: dict[str, Any]) -> timedelta | None:
    match = _DURATION.match(value.strip().upper())
    if not match or not any(match.group(index) for index in range(2, 7)):
        _issues(payload, component, "invalid-duration", "DURATION is not a supported ISO 8601 duration")
        return None
    sign = -1 if match.group(1) == "-" else 1
    weeks, days, hours, minutes, seconds = (int(match.group(index) or 0) for index in range(2, 7))
    return sign * timedelta(weeks=weeks, days=days, hours=hours, minutes=minutes, seconds=seconds)


# ---------------------------------------------------------------------------
# G-0390: iCalendar


def analyse_ical(data: bytes) -> dict[str, Any]:
    """Validate supplied iCalendar temporal properties and declared time zones."""
    payload = result("ical", "G-0390")
    payload["issues"] = []
    text, decode_notes = as_text(data, label="iCalendar")
    for message in decode_notes:
        note(payload, message)
    if "BEGIN:VCALENDAR" not in text.upper():
        note(payload, "No VCALENDAR component was found")
    counts: Counter[str] = Counter()
    component_types: Counter[str] = Counter()
    stack: list[str] = []
    timezones: list[dict[str, str]] = []
    properties: list[dict[str, str]] = []
    pending: dict[str, dict[str, Any]] = {}
    seen_tzids: set[str] = set()
    for line in _unfold(text):
        name, params, value = _content_line(line)
        counts[name] += 1
        if name == "BEGIN":
            component_types[value.upper()] += 1
            stack.append(value.upper())
            if value.upper() == "VTIMEZONE":
                pending["tz"] = {"tzid": "", "offsets": []}
            elif value.upper() in ("VEVENT", "VTODO", "VJOURNAL", "VFREEBUSY"):
                pending[value.upper()] = {"start": None, "start_kind": "", "end": None, "name": value.upper()}
            continue
        if name == "END":
            component = value.upper()
            state = pending.get(component)
            if state and "start" in state:
                if state["end"] is not None and state["start"] is not None and state["end"] < state["start"]:
                    _issues(payload, component, "inverted-interval", "end/due precedes start")
            if component == "VTIMEZONE" and "tz" in pending:
                tz = pending.pop("tz")
                if not tz["tzid"]:
                    _issues(payload, component, "missing-tzid", "VTIMEZONE does not declare TZID")
                elif tz["tzid"] in seen_tzids:
                    _issues(payload, component, "duplicate-tzid", "TZID is declared more than once")
                else:
                    seen_tzids.add(tz["tzid"])
                timezones.append({"tzid": tz["tzid"], "offsets": tz["offsets"][:20]})
            pending.pop(component, None)
            if stack and stack[-1] == component:
                stack.pop()
            elif component not in stack:
                _issues(payload, component, "unbalanced-component", "END has no matching BEGIN")
            continue
        component = stack[-1] if stack else ""
        if name in _ICAL_DATES and component in ("VEVENT", "VTODO", "VJOURNAL", "VFREEBUSY"):
            kind, moment = _moment(value, params, component, name, payload)
            if len(properties) < MAX_ITEMS:
                properties.append({"component": component, "property": name, "kind": kind})
            if name in ("DTSTART", "DUE", "DTEND") and moment is not None:
                state = pending.setdefault(component, {"start": None, "start_kind": "", "end": None, "name": component})
                if name == "DTSTART":
                    state["start"], state["start_kind"] = moment, kind
                elif name == "DUE" and component == "VTODO":
                    state["end"] = moment
                elif name == "DTEND" and component == "VEVENT":
                    state["end"] = moment
        elif name == "DURATION" and component in pending:
            duration = _duration(value, component, payload)
            if duration is not None and duration.total_seconds() <= 0:
                _issues(payload, component, "nonpositive-duration", "DURATION is zero or negative")
        elif name == "RRULE":
            if not any(part.upper().startswith("FREQ=") for part in value.split(";")):
                _issues(payload, component, "rrule-without-freq", "RRULE does not declare FREQ")
            for part in value.split(";")[:40]:
                key, _, item = part.partition("=")
                key, item = key.upper(), item.upper()
                if key == "FREQ" and item not in _FREQ:
                    _issues(payload, component, "invalid-freq", "RRULE FREQ is not a valid value")
                elif key in ("COUNT", "INTERVAL") and (not item.isdigit() or int(item) <= 0):
                    _issues(payload, component, "invalid-rule-number", f"RRULE {key} must be a positive integer")
                elif key == "UNTIL" and not (_DATE.fullmatch(item) or _DATETIME.fullmatch(item)):
                    _issues(payload, component, "invalid-until", "RRULE UNTIL is not an iCalendar date")
        elif component == "VTIMEZONE" and name in ("STANDARD", "DAYLIGHT"):
            state = pending.setdefault("tz", {"tzid": "", "offsets": []})
            if len(state["offsets"]) < 20:
                state["offsets"].append(name)
        elif component == "VTIMEZONE" and name == "TZID":
            pending.setdefault("tz", {"tzid": "", "offsets": []})["tzid"] = clean(value, 200)
        elif component == "VTIMEZONE" and name in ("TZOFFSETFROM", "TZOFFSETTO"):
            if not re.fullmatch(r"[+-]\d{4}", value.strip()):
                _issues(payload, component, "invalid-offset", f"{name} is not a ±HHMM offset")
    if stack:
        _issues(payload, stack[-1], "unclosed-component", "component was not closed with END")
    payload["component_counts"] = dict(sorted(counts.items()))
    payload["component_types"] = dict(sorted(component_types.items()))
    payload["timezones"] = timezones[:MAX_ITEMS]
    payload["temporal_properties"] = properties[:MAX_ITEMS]
    payload["counts"] = {
        "components": sum(count for name, count in counts.items() if name == "BEGIN"),
        "timezones": len(timezones),
        "issues": len(payload["issues"]),
    }
    limit(payload, "Time zone identifiers are checked against VTIMEZONE declarations, not a system tz database")
    limit(payload, "Personal fields such as SUMMARY, DESCRIPTION and ATTENDEE are counted but never emitted")
    return payload


# ---------------------------------------------------------------------------
# G-0391: vCard


def analyse_vcard(data: bytes) -> dict[str, Any]:
    """Describe supplied vCard records structurally, without contact lookup."""
    payload = result("vcard", "G-0391")
    text, decode_notes = as_text(data, label="vCard")
    for message in decode_notes:
        note(payload, message)
    lines = _unfold(text)
    cards: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in lines:
        name, params, value = _content_line(line)
        if name == "BEGIN" and value.upper() == "VCARD":
            current = {"fields": Counter(), "issues": [], "version": ""}
            continue
        if name == "END" and value.upper() == "VCARD":
            if current is None:
                _issues(payload, "VCARD", "unbalanced-card", "END:VCARD has no matching BEGIN")
            else:
                fields = current["fields"]
                issues = current["issues"]
                if not current["version"]:
                    issues.append("VERSION is missing")
                elif current["version"] not in ("2.1", "3.0", "4.0"):
                    issues.append(f"unsupported vCard VERSION {current['version']}")
                if current["version"] in ("3.0", "4.0") and not fields.get("FN"):
                    issues.append("FN is required by vCard 3.0 and 4.0")
                for field in _VCARD_SINGULAR:
                    if fields.get(field, 0) > 1:
                        issues.append(f"{field} appears more than once")
                cards.append({
                    "version": current["version"],
                    "field_counts": dict(sorted(fields.items())),
                    "field_count": sum(fields.values()),
                    "personal_values_emitted": False,
                    "issues": issues[:MAX_ITEMS],
                })
            current = None
            continue
        if current is None:
            continue
        if name == "VERSION":
            current["version"] = clean(value, 20)
            continue
        current["fields"][name] += 1
        issues = current["issues"]
        if name in ("TEL", "EMAIL") and len(issues) < MAX_ITEMS:
            if name == "EMAIL" and "@" not in value and not value.casefold().startswith(("mailto:", "http")):
                issues.append("EMAIL value is neither an address nor a URI")
            if name == "TEL" and not re.search(r"[+0-9]", value) and not value.casefold().startswith("tel:"):
                issues.append("TEL value has no dialable digits")
        if name in ("N", "ADR") and len(issues) < MAX_ITEMS:
            expected = 5 if name == "N" else 7
            parts = value.split(";")
            if len(parts) != expected and "VALUE=uri" not in str(params).upper():
                issues.append(f"{name} does not have {expected} components")
        if name in ("PHOTO", "LOGO") and params.get("VALUE", [""])[0].upper() == "URI":
            if not value.casefold().startswith(("http:", "https:", "data:", "cid:")):
                issues.append(f"{name} declares VALUE=URI but the value is not a URI")
    if current is not None:
        note(payload, "Final VCARD was not closed with END:VCARD")
    payload["cards"] = cards[:MAX_ITEMS]
    payload["counts"] = {"cards": len(cards), "issues": sum(len(item["issues"]) for item in cards)}
    if not cards:
        note(payload, "No complete VCARD record was found")
    limit(payload, "Records are read as supplied: no contact lookup, enrichment or cross-record correlation")
    limit(payload, "Personal field values are never emitted, only their names and counts")
    note(payload, "The personal-fields list is deliberately broad; unknown X- fields are counted by name only")
    return payload
