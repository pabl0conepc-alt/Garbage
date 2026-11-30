"""Offline hunting workbench covering G-0935 through G-0950.

This module is deliberately inert: query text is stored as plain text and is
never evaluated. The only execution path is an operator-supplied callable
passed to :func:`replay_on_fixture` or :func:`measure_query_cost`. Nothing here
opens a network connection, starts a process, touches a database or imports the
public API. Everything is standard library and works on local data only.

No function in this module attributes activity to a person. Aggregates use the
declared local time zone and technical sources only; exported results contain
counts, not raw payloads, and identifier fields can be hidden by policy.
"""

from __future__ import annotations

import difflib
import hashlib
import ipaddress
import json
import re
import secrets
import time
import tracemalloc
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from .validation import json_payload

try:  # zoneinfo is stdlib on all supported versions; keep the import local.
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover - defensive only
    ZoneInfo = None  # type: ignore[assignment]

VERSION = 1
WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
HOURS = tuple(range(24))

MAX_NAME = 200
MAX_TEXT = 20000
MAX_STATEMENT = 8000
MAX_RESULT_BYTES = 1024 * 1024
MAX_RECORDS = 10000
MAX_ROWS = 5000
MAX_TAGS = 16

_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_OFFSET_RE = re.compile(r"^([+-])(\d{1,2}):?([0-5]\d)$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")

DEFAULT_HIDDEN_FIELDS = (
    "user", "username", "account", "login", "uid", "sid", "guid", "uuid",
    "hostname", "host", "computer", "ip", "ipaddress", "srcip", "dstip",
    "mac", "email", "person", "owner", "operator", "displayname",
)

Executor = Callable[[Any, Any], Any]
CostExecutor = Callable[["CostProbe"], Any]
Matcher = Callable[[Mapping[str, Any]], bool]


class WorkbenchError(ValueError):
    """Invalid input to the offline hunting workbench."""


def _text(value: Any, label: str, *, limit: int = MAX_TEXT, required: bool = False) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{label} must be a string")
    result = value.strip()
    if required and not result:
        raise WorkbenchError(f"{label} is required")
    if len(result) > limit:
        raise WorkbenchError(f"{label} exceeds {limit} characters")
    return result


def _hex64(value: Any, label: str) -> str:
    text = _text(value, label, limit=64, required=True).lower()
    if len(text) != 64 or any(char not in "0123456789abcdef" for char in text):
        raise WorkbenchError(f"{label} must be 64 hexadecimal characters")
    return text


def _digest(value: Any) -> str:
    encoded = json.dumps(
        value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    )
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _fold_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def _tags(value: Any, *, required: bool = False) -> tuple[str, ...]:
    if isinstance(value, str):
        values: Sequence[Any] = (value,)
    elif isinstance(value, (list, tuple, frozenset, set)):
        values = tuple(value)
    else:
        raise TypeError("tags must be a string or a sequence of strings")
    if required and not values:
        raise WorkbenchError("at least one tag is required")
    if len(values) > MAX_TAGS:
        raise WorkbenchError(f"at most {MAX_TAGS} tags are allowed")
    result: list[str] = []
    for item in values:
        tag = _text(item, "tag", limit=32, required=True)
        if not _TAG_RE.fullmatch(tag):
            raise WorkbenchError(f"invalid technical tag: {tag!r}")
        if tag not in result:
            result.append(tag)
    return tuple(sorted(result))


def resolve_timezone(name: str) -> Any:
    """Resolve a declared zone (UTC, numeric offset or IANA name) offline."""
    text = _text(name, "timezone", limit=64, required=True)
    if text.upper() in ("Z", "UTC", "GMT"):
        return timezone.utc
    match = _OFFSET_RE.fullmatch(text)
    if match:
        hours, minutes = int(match.group(2)), int(match.group(3))
        if hours > 14 or (hours == 14 and minutes):
            raise WorkbenchError(f"invalid UTC offset: {text}")
        delta = timedelta(hours=hours, minutes=minutes)
        return timezone(-delta if match.group(1) == "-" else delta)
    if ZoneInfo is not None:
        try:
            return ZoneInfo(text)
        except Exception as exc:
            raise WorkbenchError(f"unknown declared timezone: {text}") from exc
    raise WorkbenchError(f"unknown declared timezone: {text}")


def _parse_timestamp(value: str) -> datetime:
    text = _text(value, "timestamp", limit=64, required=True)
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise WorkbenchError(f"invalid ISO-8601 timestamp: {value!r}") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise WorkbenchError("timestamp must carry an explicit UTC offset")
    return parsed


# --- G-0935 / G-0936: declared-local-time heatmap and equivalent days --------


@dataclass(frozen=True)
class WorkbenchEvent:
    """One technical event with an explicit timestamp and a declared zone."""

    event_id: str
    timestamp: str
    timezone: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "event_id", _text(self.event_id, "event_id", limit=MAX_NAME, required=True))
        object.__setattr__(self, "timestamp", _text(self.timestamp, "timestamp", limit=64, required=True))
        object.__setattr__(self, "timezone", _text(self.timezone, "timezone", limit=64, required=True))
        _parse_timestamp(self.timestamp)
        resolve_timezone(self.timezone)

    def local_datetime(self) -> datetime:
        return _parse_timestamp(self.timestamp).astimezone(resolve_timezone(self.timezone))


@dataclass(frozen=True)
class HeatCell:
    weekday: str
    hour: int
    count: int
    timezones: tuple[str, ...]


@dataclass(frozen=True)
class Heatmap:
    cells: tuple[HeatCell, ...]
    total: int
    declared_timezones: tuple[str, ...]
    note: str = "Counts by weekday/hour in the declared local timezone; no attribution to people."

    def as_grid(self) -> list[list[int]]:
        """Full 7x24 grid (Mon..Sun, 00..23), including empty cells."""
        grid = [[0 for _ in HOURS] for _ in WEEKDAYS]
        for cell in self.cells:
            grid[WEEKDAYS.index(cell.weekday)][cell.hour] = cell.count
        return grid

    def to_dict(self) -> dict[str, Any]:
        return {
            "cells": [asdict(cell) for cell in self.cells],
            "total": self.total,
            "declared_timezones": list(self.declared_timezones),
            "note": self.note,
        }


def _coerce_events(events: Iterable[Any]) -> list[WorkbenchEvent]:
    if isinstance(events, (str, bytes, Mapping)):
        raise TypeError("events must be an iterable of WorkbenchEvent or dict")
    result: list[WorkbenchEvent] = []
    for item in events:
        if isinstance(item, WorkbenchEvent):
            result.append(item)
        elif isinstance(item, Mapping):
            result.append(
                WorkbenchEvent(
                    event_id=item.get("event_id", item.get("id")),
                    timestamp=item.get("timestamp"),
                    timezone=item.get("timezone", "UTC"),
                )
            )
        else:
            raise TypeError("events must be WorkbenchEvent instances or mappings")
        if len(result) > MAX_RECORDS:
            raise WorkbenchError(f"too many events (limit {MAX_RECORDS})")
    return result


def build_heatmap(events: Iterable[Any]) -> Heatmap:
    """G-0935: aggregate events by weekday and hour of the declared local time."""
    counts: Counter[tuple[str, int]] = Counter()
    zones: dict[tuple[str, int], set[str]] = {}
    declared: set[str] = set()
    for event in _coerce_events(events):
        local = event.local_datetime()
        key = (WEEKDAYS[local.weekday()], local.hour)
        counts[key] += 1
        zones.setdefault(key, set()).add(event.timezone)
        declared.add(event.timezone)
    cells = tuple(
        HeatCell(weekday, hour, counts[(weekday, hour)], tuple(sorted(zones.get((weekday, hour), ()))))
        for weekday in WEEKDAYS
        for hour in HOURS
        if counts.get((weekday, hour), 0)
    )
    return Heatmap(cells=cells, total=sum(counts.values()), declared_timezones=tuple(sorted(declared)))


@dataclass(frozen=True)
class DayComparison:
    weekday: str
    hour: int
    reference_count: int
    candidate_count: int
    delta: int
    ratio: float | None


@dataclass(frozen=True)
class DayComparisonReport:
    rows: tuple[DayComparison, ...]
    reference_total: int
    candidate_total: int
    note: str = "Counts for equivalent weekday/hour slices only; no routine or person is inferred."

    def to_dict(self) -> dict[str, Any]:
        return {
            "rows": [asdict(row) for row in self.rows],
            "reference_total": self.reference_total,
            "candidate_total": self.candidate_total,
            "note": self.note,
        }


def compare_equivalent_days(reference: Iterable[Any], candidate: Iterable[Any]) -> DayComparisonReport:
    """G-0936: compare the same weekday/hour slices across two local sets."""
    left = build_heatmap(reference)
    right = build_heatmap(candidate)
    indexed = {(cell.weekday, cell.hour): cell.count for cell in left.cells}
    other = {(cell.weekday, cell.hour): cell.count for cell in right.cells}
    rows = []
    for weekday in WEEKDAYS:
        for hour in HOURS:
            before = indexed.get((weekday, hour), 0)
            after = other.get((weekday, hour), 0)
            if not before and not after:
                continue
            rows.append(
                DayComparison(
                    weekday=weekday,
                    hour=hour,
                    reference_count=before,
                    candidate_count=after,
                    delta=after - before,
                    ratio=round(after / before, 4) if before else None,
                )
            )
    return DayComparisonReport(tuple(rows), left.total, right.total)


# --- G-0937 / G-0949: identifier-aware export and aggregate-only export ------


@dataclass(frozen=True)
class ExportPolicy:
    """Fields to mask or drop from any hunting export."""

    hidden_fields: frozenset[str] = field(
        default_factory=lambda: frozenset(DEFAULT_HIDDEN_FIELDS)
    )
    replacement: str = "[hidden]"
    drop: bool = False

    def __post_init__(self) -> None:
        if isinstance(self.hidden_fields, (str, bytes)) or not isinstance(self.hidden_fields, (set, frozenset, list, tuple)):
            raise TypeError("hidden_fields must be a collection of field names")
        folded = frozenset(
            _fold_key(_text(item, "hidden field", limit=MAX_NAME, required=True))
            for item in self.hidden_fields
        )
        if not folded:
            raise WorkbenchError("hidden_fields cannot be empty")
        replacement = _text(self.replacement, "replacement", limit=64, required=True)
        if _CONTROL_RE.search(replacement):
            raise WorkbenchError("replacement cannot contain control characters")
        object.__setattr__(self, "hidden_fields", folded)
        object.__setattr__(self, "replacement", replacement)
        object.__setattr__(self, "drop", bool(self.drop))


def _sanitize(value: Any, policy: ExportPolicy, counter: list[int]) -> Any:
    if isinstance(value, Mapping):
        clean: dict[str, Any] = {}
        for key, item in value.items():
            name = _text(key, "field name", limit=MAX_NAME, required=True)
            if _fold_key(name) in policy.hidden_fields:
                counter[0] += 1
                if policy.drop:
                    continue
                clean[name] = policy.replacement
            else:
                clean[name] = _sanitize(item, policy, counter)
        return clean
    if isinstance(value, (list, tuple)):
        return [_sanitize(item, policy, counter) for item in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise WorkbenchError("export records must contain only JSON-like values")


def apply_export_policy(record: Mapping[str, Any], policy: ExportPolicy) -> tuple[dict[str, Any], int]:
    """G-0937: return a copy with identifier fields masked or dropped."""
    if not isinstance(record, Mapping):
        raise TypeError("record must be a mapping")
    if not isinstance(policy, ExportPolicy):
        raise TypeError("policy must be an ExportPolicy")
    counter = [0]
    clean = _sanitize(record, policy, counter)
    return clean, counter[0]


def export_hunt_records(
    records: Iterable[Mapping[str, Any]],
    policy: ExportPolicy | None = None,
    *,
    title: str = "",
    note: str = "",
) -> dict[str, Any]:
    """Export records after applying the identifier-hiding policy."""
    policy = policy or ExportPolicy()
    hidden = 0
    cleaned: list[dict[str, Any]] = []
    for record in records:
        item, count = apply_export_policy(record, policy)
        cleaned.append(item)
        hidden += count
        if len(cleaned) > MAX_RECORDS:
            raise WorkbenchError(f"too many records (limit {MAX_RECORDS})")
    result = {
        "version": VERSION,
        "title": _text(title, "title", limit=MAX_NAME),
        "records": cleaned,
        "hidden_fields": sorted(policy.hidden_fields),
        "hidden_values": hidden,
        "note": _text(note, "note"),
        "raw_payload_filtered": True,
    }
    # The documented 1 MiB cap applies to every serialized result, not only to
    # parser/replay output. MAX_RESULT_BYTES also bounds *exports*: without this
    # check a large non-identifier field produced an unreadable 2+ MiB export.
    size = len(
        json.dumps(result, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    )
    if size > MAX_RESULT_BYTES:
        raise WorkbenchError(f"export exceeds {MAX_RESULT_BYTES} bytes")
    return result


@dataclass(frozen=True)
class AggregateRow:
    values: tuple[str, ...]
    count: int


@dataclass(frozen=True)
class AggregateExport:
    group_by: tuple[str, ...]
    rows: tuple[AggregateRow, ...]
    total_records: int
    hidden_values: int
    note: str = "Aggregated counts only; individual records and raw payloads are not exported."

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": VERSION,
            "group_by": list(self.group_by),
            "rows": [{"values": list(row.values), "count": row.count} for row in self.rows],
            "total_records": self.total_records,
            "hidden_values": self.hidden_values,
            "raw_payload_included": False,
            "note": self.note,
        }


def _cell(value: Any, label: str) -> str:
    if value is None:
        return ""
    if isinstance(value, (str, int, float, bool)):
        text = str(value)
    else:
        text = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
    return _text(text, label, limit=120)


def aggregate_export(
    records: Iterable[Mapping[str, Any]],
    group_by: Sequence[str],
    *,
    policy: ExportPolicy | None = None,
    min_count: int = 1,
) -> AggregateExport:
    """G-0949: export only grouped counts, never the underlying payload."""
    policy = policy or ExportPolicy()
    if isinstance(group_by, (str, bytes)):
        raise TypeError("group_by must be a sequence of field names")
    keys = tuple(
        _text(name, "group_by field", limit=MAX_NAME, required=True) for name in group_by
    )
    if not keys or len(keys) > MAX_TAGS or len({_fold_key(key) for key in keys}) != len(keys):
        raise WorkbenchError("group_by needs 1..16 distinct field names")
    if isinstance(min_count, bool) or not isinstance(min_count, int) or min_count < 1:
        raise WorkbenchError("min_count must be a positive integer")
    counts: Counter[tuple[str, ...]] = Counter()
    hidden = 0
    total = 0
    for record in records:
        clean, count = apply_export_policy(record, policy)
        hidden += count
        counts[tuple(_cell(clean.get(key), key) for key in keys)] += 1
        total += 1
        if total > MAX_RECORDS:
            raise WorkbenchError(f"too many records (limit {MAX_RECORDS})")
    rows = tuple(
        AggregateRow(values=key, count=count)
        for key, count in sorted(counts.items())
        if count >= min_count
    )
    if len(rows) > MAX_ROWS:
        raise WorkbenchError(f"too many aggregate rows (limit {MAX_ROWS})")
    return AggregateExport(keys, rows, total, hidden)


# --- G-0938..G-0942: inert hunting templates and technical baselines --------


@dataclass(frozen=True)
class HuntTemplate:
    template_id: str
    title: str
    category: str
    objective: str
    sources: tuple[str, ...]
    coverage: str
    query: str
    signals: tuple[str, ...]
    tags: tuple[str, ...]
    limitations: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _template(
    template_id: str,
    title: str,
    category: str,
    objective: str,
    sources: Sequence[str],
    coverage: str,
    query: str,
    signals: Sequence[str],
    tags: Sequence[str],
    limitations: str,
) -> HuntTemplate:
    return HuntTemplate(
        template_id=_text(template_id, "template_id", limit=MAX_NAME, required=True),
        title=_text(title, "title", limit=MAX_NAME, required=True),
        category=_text(category, "category", limit=MAX_NAME, required=True),
        objective=_text(objective, "objective", required=True),
        sources=_tags(sources, required=True),
        coverage=_text(coverage, "coverage", required=True),
        query=_text(query, "query", limit=MAX_STATEMENT, required=True),
        signals=_tags(signals, required=True),
        tags=_tags(tags, required=True),
        limitations=_text(limitations, "limitations", required=True),
    )


TEMPLATES: tuple[HuntTemplate, ...] = (
    _template(
        "TPL-PERSIST-001",
        "Persistência em sistemas próprios",
        "persistence",
        "Localizar criação ou alteração de mecanismos de persistência em hosts gerenciados.",
        ("windows_sysmon", "linux_auditd", "macos_unified"),
        "Cobertura declarada: eventos de criação/alteração em chaves de inicialização, unidades systemd, launchd e tarefas agendadas.",
        "source in (windows_sysmon, linux_auditd, macos_unified) AND (event_id in (1,12,13,14,4698,4702) OR path matches /(Run|RunOnce|systemd|launchd|cron)/)",
        ("autostart", "scheduled_task", "startup_path"),
        ("windows", "linux", "macos", "persistence"),
        "Apenas presença de evento técnico; sem conclusão sobre autoria ou intenção.",
    ),
    _template(
        "TPL-SVC-DRV-002",
        "Mudanças incomuns de serviços e drivers",
        "service_driver",
        "Localizar instalação, alteração ou carga de serviços e drivers fora da lista técnica conhecida.",
        ("windows_system", "linux_systemd", "kernel_audit"),
        "Cobertura declarada: eventos de instalação/configuração de serviços e carga de módulos no kernel.",
        "source in (windows_system, linux_systemd, kernel_audit) AND (event_id in (4697,4699,7045,7046) OR action in (service_install, module_load))",
        ("service_install", "driver_load", "config_change"),
        ("windows", "linux", "services", "drivers"),
        "A baseline técnica deve ser fornecida pelo operador; o template não decide o que é legítimo.",
    ),
    _template(
        "TPL-FIREWALL-003",
        "Alterações inesperadas de firewall",
        "firewall",
        "Localizar mudanças em regras e perfis de firewall em sistemas e appliances próprios.",
        ("windows_security", "linux_firewall", "firewall_logs"),
        "Cobertura declarada: criação, remoção e ativação/desativação de regras e perfis de firewall.",
        "source in (windows_security, linux_firewall, firewall_logs) AND event_id in (4946,4947,4948,4949,4950,4951,4956,4957) AND change in (add,remove,enable,disable)",
        ("rule_add", "rule_remove", "profile_change"),
        ("windows", "linux", "network", "firewall"),
        "Mudanças planejadas precisam ser separadas pelo operador; o texto da consulta é inerte.",
    ),
    _template(
        "TPL-SCRIPT-004",
        "Execução de scripts registrada",
        "script_exec",
        "Localizar execuções de scripts registradas por telemetria local de linha de comando.",
        ("windows_sysmon", "linux_auditd", "shell_history"),
        "Cobertura declarada: eventos de processo com interpretador de script ou arquivo .ps1/.sh/.py na linha de comando.",
        "source in (windows_sysmon, linux_auditd, shell_history) AND event_type = process_exec AND command matches /(\\.ps1|\\.sh|\\.py|powershell\\.exe|python[0-9.]*)/",
        ("script_path", "interpreter", "command_line"),
        ("windows", "linux", "execution", "scripts"),
        "A linha de comando pode conter dados sensíveis; aplique ExportPolicy antes de compartilhar.",
    ),
    _template(
        "TPL-NET-005",
        "Fluxos fora da baseline técnica",
        "network_baseline",
        "Localizar fluxos de rede cujo destino ou porta não pertence à baseline técnica declarada.",
        ("netflow", "proxy_logs", "dns_logs"),
        "Cobertura declarada: fluxos com endereço e porta de destino observados nos coletores locais.",
        "source in (netflow, proxy_logs, dns_logs) AND (dst_prefix not in baseline.allowed_networks OR dst_port not in baseline.allowed_ports)",
        ("dst_prefix", "dst_port", "flow_direction"),
        ("network", "proxy", "dns", "baseline"),
        "A baseline é uma decisão técnica do operador; desvios não identificam pessoas.",
    ),
)


def list_templates(category: str = "") -> tuple[HuntTemplate, ...]:
    """List inert hunting templates, optionally filtered by category."""
    wanted = _text(category, "category", limit=MAX_NAME).lower()
    return tuple(
        item for item in TEMPLATES if not wanted or item.category == wanted
    )


def get_template(template_id: str) -> HuntTemplate:
    template_id = _text(template_id, "template_id", limit=MAX_NAME, required=True)
    for item in TEMPLATES:
        if item.template_id == template_id:
            return item
    raise WorkbenchError(f"unknown template: {template_id}")


@dataclass(frozen=True)
class NetworkBaseline:
    """Technical network baseline: allowed destination CIDRs and/or ports."""

    label: str
    allowed_networks: tuple[str, ...] = ()
    allowed_ports: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "label", _text(self.label, "label", limit=MAX_NAME, required=True))
        networks: list[str] = []
        for item in self.allowed_networks:
            try:
                networks.append(str(ipaddress.ip_network(item, strict=False)))
            except (ValueError, TypeError) as exc:
                raise WorkbenchError(f"invalid baseline network: {item!r}") from exc
        ports: list[int] = []
        for item in self.allowed_ports:
            if isinstance(item, bool) or not isinstance(item, int) or not 1 <= item <= 65535:
                raise WorkbenchError(f"invalid baseline port: {item!r}")
            if item not in ports:
                ports.append(item)
        if not networks and not ports:
            raise WorkbenchError("baseline needs at least one network or port")
        object.__setattr__(self, "allowed_networks", tuple(sorted(set(networks))))
        object.__setattr__(self, "allowed_ports", tuple(sorted(ports)))

    def deviations(self, flow: Mapping[str, Any]) -> tuple[str, ...]:
        """Return technical reasons why one flow leaves this baseline."""
        if not isinstance(flow, Mapping):
            raise TypeError("flow must be a mapping")
        reasons: list[str] = []
        address = flow.get("dst_ip", flow.get("destination_ip"))
        if address not in (None, ""):
            try:
                parsed = ipaddress.ip_address(str(address))
            except ValueError:
                reasons.append("invalid destination address")
            else:
                if self.allowed_networks and not any(
                    parsed in ipaddress.ip_network(network) for network in self.allowed_networks
                ):
                    reasons.append("destination outside baseline networks")
        port = flow.get("dst_port", flow.get("destination_port"))
        if port not in (None, ""):
            try:
                number = int(port)
            except (TypeError, ValueError):
                reasons.append("invalid destination port")
            else:
                if self.allowed_ports and number not in self.allowed_ports:
                    reasons.append("destination port outside baseline")
        return tuple(reasons)


# --- G-0943: absence hunting requires sources and coverage -------------------


@dataclass(frozen=True)
class AbsenceRequest:
    hunt_id: str
    sources: tuple[str, ...]
    coverage: str
    statement: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "hunt_id", _text(self.hunt_id, "hunt_id", limit=MAX_NAME, required=True))
        object.__setattr__(self, "sources", _tags(self.sources, required=True))
        object.__setattr__(self, "coverage", _text(self.coverage, "coverage", required=True))
        object.__setattr__(self, "statement", _text(self.statement, "statement", limit=MAX_STATEMENT, required=True))


@dataclass(frozen=True)
class AbsenceResult:
    hunt_id: str
    sources: tuple[str, ...]
    coverage: str
    records_examined: int
    matches: int
    absent: bool
    note: str = "Absence is limited to the declared sources and coverage; it is not a global claim."


def _absence_request(value: Any) -> AbsenceRequest:
    if isinstance(value, AbsenceRequest):
        return value
    if not isinstance(value, Mapping):
        raise TypeError("request must be an AbsenceRequest or a mapping")
    missing = [key for key in ("sources", "coverage", "statement") if not value.get(key)]
    if missing:
        raise WorkbenchError(
            "absence hunting requires explicit sources and coverage before execution; missing "
            + ", ".join(missing)
        )
    return AbsenceRequest(
        hunt_id=value.get("hunt_id") or secrets.token_hex(6),
        sources=value.get("sources"),
        coverage=value.get("coverage"),
        statement=value.get("statement"),
    )


def run_absence_hunt(
    request: Any, records: Iterable[Mapping[str, Any]], matcher: Matcher
) -> AbsenceResult:
    """G-0943: only run an absence query after sources/coverage are selected."""
    checked = _absence_request(request)
    if not callable(matcher):
        raise TypeError("matcher must be a callable supplied by the operator")
    matches = 0
    examined = 0
    for record in records:
        if not isinstance(record, Mapping):
            raise TypeError("records must be mappings")
        examined += 1
        if examined > MAX_RECORDS:
            raise WorkbenchError(f"too many records (limit {MAX_RECORDS})")
        if record.get("source") in checked.sources and matcher(record):
            matches += 1
    return AbsenceResult(
        hunt_id=checked.hunt_id,
        sources=checked.sources,
        coverage=checked.coverage,
        records_examined=examined,
        matches=matches,
        absent=matches == 0,
    )


# --- G-0944: Markdown notebook ----------------------------------------------


def _code_block(text: str) -> str:
    fence = "```"
    while fence in text:
        fence += "`"
    return f"{fence}\n{text}\n{fence}"


def render_markdown_notebook(
    title: str,
    statement: str,
    result: Any,
    limitations: Any,
    conclusion: str,
    *,
    metadata: Mapping[str, Any] | None = None,
) -> str:
    """G-0944: a Markdown notebook with query, result, limits and conclusion."""
    heading = _text(title, "title", limit=MAX_NAME, required=True).replace("\n", " ")
    query = _text(statement, "statement", limit=MAX_STATEMENT, required=True)
    closing = _text(conclusion, "conclusion", required=True)
    if isinstance(result, str):
        result_text = result
    else:
        result_text = json.dumps(result, sort_keys=True, ensure_ascii=False, indent=2, default=str)
    if isinstance(limitations, str):
        items = [_text(limitations, "limitation", required=True)]
    elif isinstance(limitations, (list, tuple)):
        items = [_text(item, "limitation", required=True) for item in limitations]
    else:
        raise TypeError("limitations must be a string or a sequence of strings")
    lines = [
        f"# {heading}",
        "",
        "> Relatório técnico e local; nenhuma atribuição a pessoas.",
        "",
        "## Consulta",
        "",
        _code_block(query),
        "",
        "## Resultado",
        "",
        _code_block(result_text),
        "",
        "## Limitações",
        "",
    ]
    lines.extend(f"- {item}" for item in items)
    if metadata:
        lines.extend(["", "## Metadados", ""])
        for key, value in sorted(metadata.items()):
            name = _text(key, "metadata key", limit=MAX_NAME, required=True).replace("\n", " ")
            text = _text(str(value), "metadata value", limit=MAX_TEXT).replace("\n", " ")
            lines.append(f"- {name}: {text}")
    lines.extend(["", "## Conclusão", "", closing, ""])
    return "\n".join(lines)


# --- G-0945 / G-0946: query versions and deterministic fixture replay --------


@dataclass(frozen=True)
class QueryVersion:
    query_id: str
    version: int
    statement: str
    digest: str
    note: str = ""
    created_at: str = ""
    fixture_digest: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "query_id", _text(self.query_id, "query_id", limit=MAX_NAME, required=True))
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 1:
            raise WorkbenchError("version must be a positive integer")
        object.__setattr__(self, "statement", _text(self.statement, "statement", limit=MAX_STATEMENT, required=True))
        object.__setattr__(self, "digest", _hex64(self.digest, "digest"))
        object.__setattr__(self, "note", _text(self.note, "note"))
        object.__setattr__(self, "created_at", _text(self.created_at, "created_at", limit=MAX_NAME))
        object.__setattr__(
            self, "fixture_digest",
            _hex64(self.fixture_digest, "fixture_digest") if self.fixture_digest else "",
        )


def make_query_version(
    query_id: str,
    statement: str,
    version: int,
    note: str = "",
    created_at: str = "",
    fixture_digest: str = "",
) -> QueryVersion:
    clean = _text(statement, "statement", limit=MAX_STATEMENT, required=True)
    return QueryVersion(query_id, version, clean, _digest(clean), note, created_at, fixture_digest)


@dataclass
class VersionedQuery:
    """One logical query with an append-only change history."""

    query_id: str
    versions: list[QueryVersion] = field(default_factory=list)

    def __post_init__(self) -> None:
        object.__setattr__(self, "query_id", _text(self.query_id, "query_id", limit=MAX_NAME, required=True))
        if not isinstance(self.versions, list) or any(
            not isinstance(item, QueryVersion) for item in self.versions
        ):
            raise WorkbenchError("versions must be a list of QueryVersion")
        for index, item in enumerate(self.versions, 1):
            if item.query_id != self.query_id or item.version != index:
                raise WorkbenchError("version history must be contiguous and match the query id")

    def to_json(self) -> str:
        payload = asdict(self)
        payload["version"] = VERSION
        return json_payload(payload)

    @classmethod
    def from_json(cls, raw: str | bytes) -> "VersionedQuery":
        if isinstance(raw, bytes):
            try:
                raw = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise WorkbenchError("query history is not UTF-8") from exc
        if not isinstance(raw, str):
            raise TypeError("query history must be a string")
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise WorkbenchError("invalid query history JSON") from exc
        if not isinstance(payload, dict) or payload.get("version") != VERSION:
            raise WorkbenchError("unsupported query history version")
        raw_versions = payload.get("versions")
        if not isinstance(raw_versions, list):
            raise WorkbenchError("query history versions must be a list")
        # W10-GAP-19C: an empty history is a legitimate just-created store.
        versions: list[QueryVersion] = []
        for index, item in enumerate(raw_versions, 1):
            if not isinstance(item, dict):
                raise WorkbenchError(f"version[{index}] must be an object")
            if item.get("version") != index:
                raise WorkbenchError("version history must be contiguous")
            try:
                version = QueryVersion(**item)
            except (TypeError, ValueError) as exc:
                raise WorkbenchError(f"invalid version[{index}]: {exc}") from exc
            if version.digest != _digest(version.statement):
                raise WorkbenchError(f"version[{index}] digest does not match its statement")
            versions.append(version)
        try:
            return cls(payload.get("query_id"), versions)
        except (TypeError, ValueError) as exc:
            raise WorkbenchError(f"invalid query history: {exc}") from exc


def new_versioned_query(query_id: str) -> VersionedQuery:
    return VersionedQuery(query_id)


def add_query_version(
    store: VersionedQuery,
    statement: str,
    note: str = "",
    *,
    created_at: str = "",
    fixture_digest: str = "",
) -> QueryVersion:
    """G-0945: append one immutable version; earlier versions stay readable.

    ``fixture_digest`` pins the bytes this version is expected to replay on.
    When omitted, the first replay adopts the digest it actually saw and writes
    it back into the stored version, so later replays keep the same expectation.
    """
    if not isinstance(store, VersionedQuery):
        raise TypeError("store must be a VersionedQuery")
    version = make_query_version(
        store.query_id, statement, len(store.versions) + 1, note, created_at, fixture_digest
    )
    store.versions.append(version)
    return version


def query_history(store: VersionedQuery) -> tuple[QueryVersion, ...]:
    if not isinstance(store, VersionedQuery):
        raise TypeError("store must be a VersionedQuery")
    return tuple(store.versions)


def _version_at(store: VersionedQuery, query_id: str, version: Any) -> QueryVersion:
    if not isinstance(store, VersionedQuery):
        raise TypeError("store must be a VersionedQuery")
    query_id = _text(query_id, "query_id", limit=MAX_NAME, required=True)
    if store.query_id != query_id:
        raise WorkbenchError(f"query not found: {query_id}")
    if isinstance(version, bool) or not isinstance(version, int) or not 1 <= version <= len(store.versions):
        raise WorkbenchError(f"unknown version: {version!r}")
    return store.versions[version - 1]


def diff_query_versions(store: VersionedQuery, left: int, right: int) -> str:
    """Unified diff of two stored statements; no query is executed."""
    before = _version_at(store, store.query_id, left)
    after = _version_at(store, store.query_id, right)
    return "".join(
        difflib.unified_diff(
            before.statement.splitlines(keepends=True),
            after.statement.splitlines(keepends=True),
            fromfile=f"{store.query_id}@v{left}",
            tofile=f"{store.query_id}@v{right}",
        )
    )


@dataclass(frozen=True)
class Fixture:
    """A local file used as a deterministic replay input."""

    fixture_id: str
    path: str
    sha256: str
    size: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "fixture_id", _text(self.fixture_id, "fixture_id", limit=MAX_NAME, required=True))
        object.__setattr__(self, "path", _text(self.path, "path", limit=MAX_NAME, required=True))
        object.__setattr__(self, "sha256", _hex64(self.sha256, "sha256"))
        if isinstance(self.size, bool) or not isinstance(self.size, int) or self.size < 0:
            raise WorkbenchError("size must be a non-negative integer")


def hash_fixture(path: str | Path, fixture_id: str | None = None) -> Fixture:
    """Hash one local fixture by streaming; no bytes are retained here."""
    value = str(path)
    sha = hashlib.sha256()
    size = 0
    with open(value, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            sha.update(chunk)
            size += len(chunk)
    return Fixture(fixture_id=fixture_id or Path(value).name, path=value, sha256=sha.hexdigest(), size=size)


@dataclass(frozen=True)
class FixtureReplay:
    replay_id: str
    query_id: str
    version: int
    fixture_id: str
    fixture_digest: str
    expected_digest: str
    same_bytes: bool
    ok: bool
    matched_expected: bool
    result: Any = None
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def replay_on_fixture(
    store: VersionedQuery,
    query_id: str,
    version: int,
    fixture: Fixture,
    executor: Executor,
    *,
    expected_digest: str | None = None,
    expected_result: Any = None,
) -> FixtureReplay:
    """G-0946: replay an inert query against a byte-pinned local fixture.

    The id is derived from the statement and fixture digests, so two runs with
    the same bytes produce the same record without consulting a clock. The
    executor is not called when the fixture differs from the recorded digest.
    """
    recorded = _version_at(store, query_id, version)
    if not isinstance(fixture, Fixture):
        raise TypeError("fixture must be a Fixture")
    if not callable(executor):
        raise TypeError("executor must be a callable supplied by the operator")
    expected = (
        _hex64(expected_digest, "expected_digest")
        if expected_digest is not None
        else (recorded.fixture_digest or fixture.sha256)
    )
    if expected_digest is None and not recorded.fixture_digest:
        # The version object is immutable, but the store is not: pin the bytes
        # actually seen on the first replay so a later, different fixture can
        # never be accepted by recalculating the expectation from itself.
        pinned = QueryVersion(
            recorded.query_id,
            recorded.version,
            recorded.statement,
            recorded.digest,
            recorded.note,
            recorded.created_at,
            fixture.sha256,
        )
        store.versions[recorded.version - 1] = pinned
        recorded = pinned
    replay_id = hashlib.sha256(
        f"{recorded.digest}|{fixture.sha256}|{recorded.version}".encode("utf-8")
    ).hexdigest()[:24]
    same_bytes = fixture.sha256 == expected
    if not same_bytes:
        return FixtureReplay(
            replay_id, recorded.query_id, recorded.version, fixture.fixture_id,
            fixture.sha256, expected, False, False, False,
            error="fixture digest differs from recorded digest; executor was not called",
        )
    try:
        raw = executor(recorded, fixture)
        encoded = json.dumps(raw, sort_keys=True, ensure_ascii=False, allow_nan=False)
        if len(encoded.encode("utf-8")) > MAX_RESULT_BYTES:
            raise WorkbenchError(f"replay result exceeds {MAX_RESULT_BYTES} bytes")
        result = json.loads(encoded)
    except Exception as exc:
        return FixtureReplay(
            replay_id, recorded.query_id, recorded.version, fixture.fixture_id,
            fixture.sha256, expected, True, False, False,
            error=f"{type(exc).__name__}: {exc}"[:500],
        )
    matched = True
    if expected_result is not None:
        matched = _digest(result) == _digest(expected_result)
    return FixtureReplay(
        replay_id, recorded.query_id, recorded.version, fixture.fixture_id,
        fixture.sha256, expected, True, True, matched, result=result,
    )


# --- G-0947: compare results from two parser versions -----------------------


@dataclass(frozen=True)
class ParserResult:
    parser_name: str
    version: str
    query_id: str
    rows: tuple[dict[str, Any], ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "parser_name", _text(self.parser_name, "parser_name", limit=MAX_NAME, required=True))
        object.__setattr__(self, "version", _text(self.version, "version", limit=MAX_NAME, required=True))
        object.__setattr__(self, "query_id", _text(self.query_id, "query_id", limit=MAX_NAME))
        if isinstance(self.rows, (str, bytes, Mapping)):
            raise TypeError("rows must be a sequence of mappings")
        rows = tuple(self.rows)
        if len(rows) > MAX_ROWS:
            raise WorkbenchError(f"too many rows (limit {MAX_ROWS})")
        for row in rows:
            if not isinstance(row, Mapping):
                raise TypeError("rows must contain mappings")
            if "event_key" in row and not isinstance(row["event_key"], str):
                raise WorkbenchError("event_key must be a string")
        object.__setattr__(self, "rows", rows)

    def keyed(self) -> dict[str, dict[str, Any]]:
        result: dict[str, dict[str, Any]] = {}
        for row in self.rows:
            key = row.get("event_key") or _digest(row)
            if key in result:
                raise WorkbenchError(f"duplicate result key: {key}")
            result[key] = dict(row)
        return result


@dataclass(frozen=True)
class ParserChange:
    event_key: str
    change: str
    fields: tuple[str, ...]
    before: Mapping[str, Any] | None = None
    after: Mapping[str, Any] | None = None


@dataclass(frozen=True)
class ParserComparison:
    parser_name: str
    before_version: str
    after_version: str
    query_id: str
    before_count: int
    after_count: int
    changes: tuple[ParserChange, ...]
    note: str = "Output differences only; no claim about parser correctness, people or intent."

    def to_dict(self) -> dict[str, Any]:
        return {
            "parser_name": self.parser_name,
            "before_version": self.before_version,
            "after_version": self.after_version,
            "query_id": self.query_id,
            "before_count": self.before_count,
            "after_count": self.after_count,
            "changes": [
                {
                    "event_key": item.event_key,
                    "change": item.change,
                    "fields": list(item.fields),
                    "before": item.before,
                    "after": item.after,
                }
                for item in self.changes
            ],
            "note": self.note,
        }


def compare_parser_results(before: ParserResult, after: ParserResult) -> ParserComparison:
    """G-0947: diff two local result sets from the same parser and query."""
    if not isinstance(before, ParserResult) or not isinstance(after, ParserResult):
        raise TypeError("both arguments must be ParserResult")
    if before.parser_name != after.parser_name or before.query_id != after.query_id:
        raise WorkbenchError("cannot compare different parsers or queries")
    left, right = before.keyed(), after.keyed()
    changes: list[ParserChange] = []
    for key in sorted(set(left) | set(right)):
        if key not in right:
            changes.append(ParserChange(key, "removed", tuple(sorted(left[key])), before=left[key]))
        elif key not in left:
            changes.append(ParserChange(key, "added", tuple(sorted(right[key])), after=right[key]))
        else:
            fields = tuple(
                sorted(name for name in set(left[key]) | set(right[key]) if left[key].get(name) != right[key].get(name))
            )
            if fields:
                changes.append(ParserChange(key, "changed", fields, before=left[key], after=right[key]))
    return ParserComparison(
        before.parser_name, before.version, after.version, before.query_id,
        len(left), len(right), tuple(changes),
    )


# --- G-0948: bounded query cost ---------------------------------------------


class CostProbe:
    """Given to the operator's callable to count lines it actually read."""

    def __init__(self) -> None:
        self.lines_read = 0

    def count_line(self, count: int = 1) -> None:
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise WorkbenchError("count must be a non-negative integer")
        self.lines_read += count


@dataclass(frozen=True)
class QueryCost:
    lines_read: int
    elapsed_ms: float
    approx_memory_bytes: int
    note: str = "Elapsed time and memory are approximations measured around the operator callable."

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def measure_query_cost(
    executor: CostExecutor,
    *,
    clock: Callable[[], float] = time.perf_counter,
    trace_memory: bool = True,
) -> tuple[Any, QueryCost]:
    """G-0948: measure lines reported by the callable, time and peak memory."""
    if not callable(executor):
        raise TypeError("executor must be a callable supplied by the operator")
    if not callable(clock):
        raise TypeError("clock must be callable")
    probe = CostProbe()
    started_here = bool(trace_memory) and not tracemalloc.is_tracing()
    baseline_peak = tracemalloc.get_traced_memory()[1] if tracemalloc.is_tracing() else 0
    if started_here:
        tracemalloc.start()
        baseline_peak = tracemalloc.get_traced_memory()[1]
    start = clock()
    try:
        result = executor(probe)
    finally:
        elapsed = (clock() - start) * 1000
        peak = tracemalloc.get_traced_memory()[1] if tracemalloc.is_tracing() else 0
        if started_here:
            tracemalloc.stop()
    cost = QueryCost(
        lines_read=probe.lines_read,
        elapsed_ms=round(max(0.0, elapsed), 3),
        approx_memory_bytes=max(0, peak - baseline_peak),
    )
    return result, cost


def format_query_cost(cost: QueryCost) -> str:
    if not isinstance(cost, QueryCost):
        raise TypeError("cost must be a QueryCost")
    return (
        f"lines={cost.lines_read}, time={cost.elapsed_ms:.3f} ms, "
        f"memory~={cost.approx_memory_bytes / 1024:.1f} KiB"
    )


# --- G-0950: saved hunting index --------------------------------------------


@dataclass(frozen=True)
class HuntIndexEntry:
    entry_id: str
    title: str
    tags: tuple[str, ...]
    query_id: str = ""
    note: str = ""
    created_at: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "entry_id", _text(self.entry_id, "entry_id", limit=MAX_NAME, required=True))
        object.__setattr__(self, "title", _text(self.title, "title", limit=MAX_NAME, required=True))
        object.__setattr__(self, "tags", _tags(self.tags, required=True))
        object.__setattr__(self, "query_id", _text(self.query_id, "query_id", limit=MAX_NAME))
        object.__setattr__(self, "note", _text(self.note, "note"))
        object.__setattr__(self, "created_at", _text(self.created_at, "created_at", limit=MAX_NAME))
IndexEntry = HuntIndexEntry  # W8-FIX-01: compat alias for the pre-disambiguation name


@dataclass
class HuntIndex:
    entries: list[HuntIndexEntry] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not isinstance(self.entries, list) or any(
            not isinstance(item, HuntIndexEntry) for item in self.entries
        ):
            raise WorkbenchError("entries must be a list of HuntIndexEntry")

    def to_json(self) -> str:
        payload = asdict(self)
        payload["version"] = VERSION
        return json_payload(payload)

    @classmethod
    def from_json(cls, raw: str | bytes) -> "HuntIndex":
        if isinstance(raw, bytes):
            try:
                raw = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise WorkbenchError("hunt index is not UTF-8") from exc
        if not isinstance(raw, str):
            raise TypeError("hunt index must be a string")
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise WorkbenchError("invalid hunt index JSON") from exc
        if not isinstance(payload, dict) or payload.get("version") != VERSION:
            raise WorkbenchError("unsupported hunt index version")
        raw_entries = payload.get("entries")
        if not isinstance(raw_entries, list):
            raise WorkbenchError("hunt index entries must be a list")
        # W10-GAP-19C: an empty index is a legitimate persisted state.
        entries: list[HuntIndexEntry] = []
        for index, item in enumerate(raw_entries):
            if not isinstance(item, dict):
                raise WorkbenchError(f"entry[{index}] must be an object")
            try:
                entries.append(HuntIndexEntry(**item))
            except (TypeError, ValueError) as exc:
                raise WorkbenchError(f"invalid entry[{index}]: {exc}") from exc
        try:
            return cls(entries)
        except (TypeError, ValueError) as exc:
            raise WorkbenchError(f"invalid hunt index: {exc}") from exc


def add_index_entry(
    index: HuntIndex,
    title: str,
    tags: Sequence[str],
    *,
    entry_id: str | None = None,
    query_id: str = "",
    note: str = "",
    created_at: str = "",
) -> HuntIndexEntry:
    """G-0950: save a hunt with a title and technical environment tags."""
    if not isinstance(index, HuntIndex):
        raise TypeError("index must be a HuntIndex")
    entry = HuntIndexEntry(entry_id or secrets.token_hex(6), title, tags, query_id, note, created_at)
    index.entries.append(entry)
    return entry


def search_index(
    index: HuntIndex, *, tag: str | None = None, text: str | None = None
) -> tuple[HuntIndexEntry, ...]:
    if not isinstance(index, HuntIndex):
        raise TypeError("index must be a HuntIndex")
    wanted = _tags(tag)[0] if tag is not None else None
    needle = _text(text, "text", limit=MAX_NAME).casefold() if text is not None else ""
    result = []
    for entry in index.entries:
        if wanted is not None and wanted not in entry.tags:
            continue
        if needle and needle not in entry.title.casefold() and needle not in entry.note.casefold():
            continue
        result.append(entry)
    return tuple(sorted(result, key=lambda item: (item.title, item.entry_id)))


def index_from_templates() -> HuntIndex:
    """Pre-populate the index with the inert templates and their tags."""
    index = HuntIndex()
    for item in TEMPLATES:
        add_index_entry(
            index, item.title, item.tags,
            entry_id=f"idx-{item.template_id.lower()}",
            query_id=item.template_id,
            note=item.coverage,
        )
    return index


HuntEvent = WorkbenchEvent  # compat alias for the pre-disambiguation name

__all__ = [
    "VERSION", "WEEKDAYS", "HOURS", "DEFAULT_HIDDEN_FIELDS", "WorkbenchError",
    "WorkbenchEvent", "HuntEvent", "HeatCell", "Heatmap", "build_heatmap",
    "DayComparison", "DayComparisonReport", "compare_equivalent_days",
    "ExportPolicy", "apply_export_policy", "export_hunt_records",
    "AggregateRow", "AggregateExport", "aggregate_export",
    "HuntTemplate", "TEMPLATES", "list_templates", "get_template", "NetworkBaseline",
    "AbsenceRequest", "AbsenceResult", "run_absence_hunt",
    "render_markdown_notebook",
    "QueryVersion", "make_query_version", "VersionedQuery", "new_versioned_query",
    "add_query_version", "query_history", "diff_query_versions",
    "Fixture", "hash_fixture", "FixtureReplay", "replay_on_fixture",
    "ParserResult", "ParserChange", "ParserComparison", "compare_parser_results",
    "CostProbe", "QueryCost", "measure_query_cost", "format_query_cost",
    "HuntIndexEntry", "IndexEntry", "HuntIndex", "add_index_entry", "search_index", "index_from_templates",
]
