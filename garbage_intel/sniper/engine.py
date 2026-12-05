"""Sniper search engine: cascade over the shared multi-source runtime.

One search starts from one indicator and a stated purpose. Each indicator is
fanned out through :func:`garbage_intel.intel.run_query` (pool, cache, rate
limits, retries, time limits and source status are that runtime's); Sniper
adds what sits on top:

* the cascade: findings point to new indicators, which are queried in turn
  while they are relevant, inside the scope and within the depth, query and
  per-level budgets;
* normalised findings with provenance, deduplicated by content hash;
* confidence per finding (source tier, corroboration, contradiction);
* the information policy (suppressions recorded with their reason);
* an audit record (who, when, what, why), retention and deletion on demand.
"""

from __future__ import annotations

import getpass
import hashlib
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Any

from ..db import _connection, new_id, record_activity, require_module, setting_int, utc_now
from ..errors import NotFoundError, ValidationError
from .. import intel
from . import catalog
from .extract import NEVER_EXPANDED, Lead, Scope, domain_of, leads_from, registrable, relevance
from .policy import classify_value, is_role_address, mask_email, redact_data

MODULE = "sniper"
# A single noisy source cannot grow a search without bound. Truncation is
# always recorded as an event (see _process).
MAX_RESULTS_PER_NODE = 500
DEFAULTS: dict[str, Any] = {
    "cascade": True,
    "max_depth": 3,
    "max_queries": 100,
    "max_indicators": 50,
    "scope_lock": True,
    "dedup_check": True,
    "min_relevance": 0.5,
    # False asks every source again instead of answering from its cache.
    "use_cache": True,
}
LIMITS = {"max_depth": (0, 5), "max_queries": (1, 1000), "max_indicators": (1, 500)}
CONFIDENCE_ORDER = ("unverified", "possible", "probable", "confirmed")
CONTRADICTION_TYPES = frozenset({"asn", "registrar", "country"})
# Result types different sources use for the same attribute.
RESULT_ALIASES = {"origin-asn": "asn"}
_POLL_SECONDS = 0.3
_BACKGROUND = ThreadPoolExecutor(max_workers=2, thread_name_prefix="sniper")
_CANCEL: dict[str, threading.Event] = {}
_CANCEL_LOCK = threading.Lock()

# ---------------------------------------------------------------------------
# Options


def _options(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValidationError("options must be an object")
    options = dict(DEFAULTS)
    for key in ("cascade", "scope_lock", "dedup_check", "use_cache"):
        if key in payload:
            if not isinstance(payload[key], bool):
                raise ValidationError(f"{key} must be a boolean")
            options[key] = payload[key]
    for key, (low, high) in LIMITS.items():
        if key in payload:
            value = payload[key]
            if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
                raise ValidationError(f"{key} must be an integer from {low} to {high}")
            options[key] = value
    if "min_relevance" in payload:
        value = payload["min_relevance"]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 1:
            raise ValidationError("min_relevance must be a number from 0 to 1")
        options["min_relevance"] = float(value)
    if not options["cascade"]:
        options["max_depth"] = 0
    categories = payload.get("categories")
    if categories not in (None, []):
        if not isinstance(categories, list) or not all(item in catalog.CATEGORIES for item in categories):
            raise ValidationError(f"categories must be a list of: {', '.join(catalog.CATEGORIES)}")
    options["categories"] = list(dict.fromkeys(categories or []))
    connector_ids = payload.get("connectors")
    known = {item.connector_id for item in intel.connectors()}
    if connector_ids not in (None, []):
        if not isinstance(connector_ids, list) or not all(isinstance(item, str) for item in connector_ids):
            raise ValidationError("connectors must be a list of connector ids")
        unknown = set(connector_ids) - known
        if unknown:
            raise ValidationError(f"unknown connectors: {', '.join(sorted(unknown))}")
    options["connectors"] = list(dict.fromkeys(connector_ids or []))
    return options


def _connectors_for(indicator_type: str, options: dict[str, Any]) -> list[str]:
    available = catalog.connectors_for(indicator_type, options["categories"] or None)
    if options["connectors"]:
        # An explicit source list wins over categories, still filtered by type.
        accepting = {item.connector_id for item in intel.connectors() if indicator_type in item.accepts}
        return [item for item in options["connectors"] if item in accepting]
    return available


# ---------------------------------------------------------------------------
# Start


# Roots answered offline only: the connector registry refuses any network
# connector that accepts these types.
LOCAL_ONLY_ROOTS = frozenset({"cpf", "phone"})
DEFAULT_PURPOSE = "não informada"


def start_search(
    database: str,
    *,
    value: object,
    purpose: object = None,
    query_type: object = None,
    legal_basis: object = "",
    requested_by: object = None,
    investigation_id: object = None,
    options: dict[str, Any] | None = None,
    wait: bool = False,
) -> dict[str, Any]:
    detected = intel.detect_artifact(value)
    if query_type not in (None, "") and query_type != detected["type"]:
        if query_type not in intel.ARTIFACT_TYPES:
            raise ValidationError(f"type must be one of: {', '.join(intel.ARTIFACT_TYPES)}")
        raise ValidationError(f"value was detected as {detected['type']}, not {query_type}")
    # Sniper searches indicators, never people. A CPF or a phone number may
    # be the root, but only the offline document check answers for it (no
    # network connector accepts either type) and it is never expanded.
    # Other personal identifiers and platform accounts cannot be a root;
    # only an institutional mailbox is allowed.
    if detected["type"] in NEVER_EXPANDED and detected["type"] not in LOCAL_ONLY_ROOTS and not (
        detected["type"] == "email" and is_role_address(detected["value"])
    ):
        raise ValidationError(
            f"Sniper does not search people: {detected['type']} cannot be a search root; "
            "use an organisation, a domain or another technical indicator"
        )
    if purpose in (None, ""):
        purpose = DEFAULT_PURPOSE
    if not isinstance(purpose, str):
        raise ValidationError("purpose must be a string")
    if not purpose.strip():
        purpose = DEFAULT_PURPOSE
    if not isinstance(legal_basis, str):
        raise ValidationError("legal_basis must be a string")
    who = requested_by if isinstance(requested_by, str) and requested_by.strip() else _operator()
    case_id = investigation_id if isinstance(investigation_id, str) and investigation_id else None
    settings = _options(options or {})
    search_id = new_id()
    now = utc_now()
    with _connection(database) as connection:
        require_module(connection, MODULE)
        require_module(connection, "intel-orchestrator")
        if case_id and connection.execute("SELECT 1 FROM investigations WHERE id = ?", (case_id,)).fetchone() is None:
            raise NotFoundError(f"investigation not found: {case_id}")
        days = setting_int(connection, "sniper.retention_days", 90, 1, 3650)
        retention = (datetime.now(timezone.utc) + timedelta(days=days)).isoformat().replace("+00:00", "Z")
        connection.execute(
            """INSERT INTO sniper_searches
               (id, investigation_id, root_type, root_value, purpose, legal_basis, requested_by,
                options_json, status, created_at, retention_until)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'running', ?, ?)""",
            (search_id, case_id, detected["type"], detected["value"], purpose.strip()[:2000], legal_basis.strip()[:500],
             who.strip()[:120], json.dumps(settings, sort_keys=True), now, retention),
        )
        _node(connection, search_id, detected["type"], detected["value"], 0, "", "", 1.0, "indicador inicial", "queued")
        record_activity(
            connection,
            action="sniper-search",
            target_type="sniper_search",
            target_id=search_id,
            investigation_id=case_id,
            actor=who.strip()[:120],
            summary=(f"Sniper search by {who.strip()[:60]}: {detected['type']} {detected['value'][:100]} "
                     f"— purpose: {purpose.strip()[:160]} — legal basis: {legal_basis.strip()[:80]}"),
        )
    _event(database, search_id, "info", f"pesquisa iniciada: {detected['type']} {detected['value']}")
    cancel = threading.Event()
    with _CANCEL_LOCK:
        _CANCEL[search_id] = cancel
    job = lambda: _run(database, search_id, detected["type"], detected["value"], case_id, settings, cancel)  # noqa: E731
    if wait:
        job()
    else:
        _BACKGROUND.submit(job)
    return get_search(database, search_id)


def _operator() -> str:
    try:
        return getpass.getuser()
    except (OSError, KeyError):
        return "local-operator"


# ---------------------------------------------------------------------------
# Persistence helpers


def _node(connection: Any, search_id: str, kind: str, value: str, depth: int, parent: str, relation: str,
          score: float, reason: str, status: str) -> bool:
    cursor = connection.execute(
        """INSERT OR IGNORE INTO sniper_nodes
           (search_id, indicator_type, value, depth, parent_value, relation, relevance, reason, status, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (search_id, kind, value, depth, parent, relation, score, reason, status, utc_now()),
    )
    return cursor.rowcount > 0


def _set_node(database: str, search_id: str, kind: str, value: str, **fields: Any) -> None:
    columns = ", ".join(f"{key} = ?" for key in fields)
    with _connection(database) as connection:
        connection.execute(
            f"UPDATE sniper_nodes SET {columns} WHERE search_id = ? AND indicator_type = ? AND value = ?",
            (*fields.values(), search_id, kind, value),
        )


def _event(database: str, search_id: str, level: str, message: str, connector_id: str = "", elapsed_ms: int = 0) -> None:
    with _connection(database) as connection:
        connection.execute(
            """INSERT INTO sniper_events (search_id, at, level, message, connector_id, elapsed_ms)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (search_id, utc_now(), level, message[:1000], connector_id, elapsed_ms),
        )


def _bump(database: str, search_id: str, **increments: int) -> None:
    columns = ", ".join(f"{key} = {key} + ?" for key in increments)
    with _connection(database) as connection:
        connection.execute(f"UPDATE sniper_searches SET {columns} WHERE id = ?", (*increments.values(), search_id))


def _audit(connection: Any, *, action: str, search_id: str, summary: str,
           investigation_id: str | None = None, actor: str = "analyst") -> None:
    """One consistent activity row per lifecycle decision (who, when, what)."""
    record_activity(connection, action=action, target_type="sniper_search", target_id=search_id,
                    investigation_id=investigation_id, summary=summary[:500], actor=actor[:120])


def _published(data: dict[str, Any]) -> str:
    for key in ("published", "published_at", "date", "signed", "time", "created", "first_seen", "last_seen"):
        value = data.get(key)
        if isinstance(value, str) and len(value) >= 8:
            return value[:40]
    return ""


def _content_hash(node_type: str, node_value: str, connector_id: str, result_type: str, value: str, data: dict[str, Any]) -> str:
    # Case and surrounding whitespace are presentation, not a new fact: two
    # sources reporting "Example.COM." and "example.com" are one finding.
    canonical = str(value or "").strip().casefold().rstrip(".")
    body = json.dumps([node_type, node_value, connector_id, result_type, canonical, data], sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def _suppression_id(search_id: str, connector_id: str, result_type: str, reason: str, hint: str) -> str:
    """Stable id: the same omission is recorded once per search, not per hit."""
    body = json.dumps([search_id, connector_id, result_type, reason, hint], ensure_ascii=False)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# The cascade


def _run(database: str, search_id: str, root_type: str, root_value: str, case_id: str | None,
         options: dict[str, Any], cancel: threading.Event) -> None:
    root_domain = domain_of(root_type, root_value)
    scope = Scope(options["scope_lock"], {registrable(root_domain)} if root_domain else set())
    root_domains = set(scope.domains)
    queries = 0
    in_scope = {(root_type, root_value): True}
    depth_of = {(root_type, root_value): 0}
    level = [(root_type, root_value)]
    error = ""
    try:
        for depth in range(options["max_depth"] + 1):
            if not level or cancel.is_set():
                break
            plans: list[tuple[str, str, list[str]]] = []
            for kind, value in level:
                connector_ids = _connectors_for(kind, options)
                remaining = options["max_queries"] - queries
                if remaining <= 0:
                    _set_node(database, search_id, kind, value, status="budget-exhausted",
                              reason="orçamento de consultas esgotado (max_queries)")
                    continue
                if len(connector_ids) > remaining:
                    _event(database, search_id, "warning",
                           f"{kind} {value}: {len(connector_ids) - remaining} fontes cortadas pelo orçamento de consultas")
                    connector_ids = connector_ids[:remaining]
                if not connector_ids:
                    _set_node(database, search_id, kind, value, status="no-sources", reason="nenhuma fonte selecionada aceita este tipo")
                    continue
                queries += len(connector_ids)
                plans.append((kind, value, connector_ids))
            _bump(database, search_id, planned_queries=sum(len(plan[2]) for plan in plans))
            discovered: dict[tuple[str, str], dict[str, Any]] = {}
            for kind, value, connector_ids in plans:
                if cancel.is_set():
                    _set_node(database, search_id, kind, value, status="cancelled")
                    continue
                run = _query(database, search_id, kind, value, connector_ids, case_id, cancel,
                             use_cache=options.get("use_cache", True))
                if run is None:
                    continue
                for lead, source in _process(database, search_id, kind, value, run, root_value):
                    entry = discovered.setdefault((lead.indicator_type, lead.value), {"lead": lead, "parents": [], "sources": set()})
                    entry["parents"].append((kind, value))
                    entry["sources"].add(source)
            if depth == options["max_depth"] or cancel.is_set():
                _record_unexpanded(database, search_id, discovered, depth + 1, "profundidade máxima atingida" if not cancel.is_set() else "pesquisa cancelada")
                break
            level = _next_level(database, search_id, discovered, depth + 1, options, scope, root_domains, in_scope, depth_of)
    except Exception as exc:  # noqa: BLE001 - recorded on the search, never raised into a worker
        error = f"{type(exc).__name__}: {exc}"[:500]
        _event(database, search_id, "error", f"falha inesperada: {error}")
    finally:
        try:
            _settle_confidence(database, search_id)
        except Exception as exc:  # noqa: BLE001 - the search must still be closed
            error = error or f"confidence pass failed: {type(exc).__name__}: {exc}"[:500]
        _finish(database, search_id, case_id, cancelled=cancel.is_set(), error=error)
        with _CANCEL_LOCK:
            _CANCEL.pop(search_id, None)


def _query(database: str, search_id: str, kind: str, value: str, connector_ids: list[str], case_id: str | None,
           cancel: threading.Event, *, use_cache: bool = True) -> dict[str, Any] | None:
    _set_node(database, search_id, kind, value, status="running", connector_count=len(connector_ids))
    try:
        started = intel.run_query(database, value=intel.query_form(kind, value), query_type=kind,
                                  connector_ids=connector_ids, investigation_id=case_id, wait=False,
                                  use_cache=use_cache,
                                  # _process deduplicates by content hash and
                                  # records every discarded answer in events.
                                  dedup=False)
    except (ValidationError, NotFoundError) as exc:
        _set_node(database, search_id, kind, value, status="error", reason=str(exc)[:300])
        _event(database, search_id, "error", f"{kind} {value}: {exc}")
        return None
    run_id = started["id"]
    _set_node(database, search_id, kind, value, run_id=run_id)
    status = started["status"]
    while status == "running":
        if cancel.is_set():
            intel.cancel_run(database, run_id)
            break
        time.sleep(_POLL_SECONDS)
        with _connection(database) as connection:
            row = connection.execute("SELECT status FROM intel_runs WHERE id = ?", (run_id,)).fetchone()
        if row is None:
            _set_node(database, search_id, kind, value, status="error", reason="a consulta multifonte foi apagada durante a pesquisa")
            return None
        status = row["status"]
    run = intel.get_run(database, run_id)
    sources = run.get("sources") or []
    _bump(database, search_id, query_count=sum(1 for item in sources if item["status"] != "pending"))
    for item in sources:
        level = "error" if item["status"] in {"error", "timeout"} else "info"
        detail = f" — {item['error']}" if item.get("error") else ""
        cached = " (cache)" if item.get("cached") else ""
        _event(database, search_id, level, f"{kind} {value}: {item['connector_id']} {item['status']}{cached}{detail}",
               item["connector_id"], int(item.get("elapsed_ms") or 0))
    _set_node(database, search_id, kind, value, status="cancelled" if run["status"] == "cancelled" else "queried")
    return run


def _process(database: str, search_id: str, kind: str, value: str, run: dict[str, Any], root_value: str) -> list[tuple[Lead, str]]:
    names = {item.connector_id: item.name for item in intel.connectors()}
    leads: list[tuple[Lead, str]] = []
    stored = duplicates = suppressed_count = 0
    results = run.get("results") or []
    truncated = max(0, len(results) - MAX_RESULTS_PER_NODE)
    if truncated:
        results = results[:MAX_RESULTS_PER_NODE]
    with _connection(database) as connection:
        for result in results:
            if result["status"] != "ok" or not (result.get("value") or result.get("result_type")):
                continue
            connector_id = result["connector_id"]
            result_type = result["result_type"]
            raw_value = str(result.get("value") or "")
            keep, reason = classify_value(raw_value, root_value, result_type)
            if not keep:
                hint = mask_email(raw_value) if "@" in raw_value else f"{raw_value[:2]}***"
                cursor = connection.execute(
                    """INSERT OR IGNORE INTO sniper_suppressed (id, search_id, connector_id, result_type, reason, value_hint, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (_suppression_id(search_id, connector_id, result_type, reason, hint),
                     search_id, connector_id, result_type, reason, hint, utc_now()),
                )
                suppressed_count += cursor.rowcount > 0
                continue
            data, redactions = redact_data(result.get("data") or {}, root_value)
            for why in redactions:
                cursor = connection.execute(
                    """INSERT OR IGNORE INTO sniper_suppressed (id, search_id, connector_id, result_type, reason, value_hint, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (_suppression_id(search_id, connector_id, result_type, why, "(dados brutos)"),
                     search_id, connector_id, result_type, why, "(dados brutos)", utc_now()),
                )
                suppressed_count += cursor.rowcount > 0
            found = leads_from(result_type, raw_value, data)
            confidence = catalog.base_confidence(connector_id, result_type, data)
            digest = _content_hash(kind, value, connector_id, result_type, raw_value, data)
            source_type = catalog.source_type(connector_id)
            cursor = connection.execute(
                """INSERT OR IGNORE INTO sniper_findings
                   (id, search_id, node_type, node_value, connector_id, source_name, source_url, category,
                    result_type, value, raw_json, content_hash, collected_at, published_at, source_type, method,
                    confidence, confidence_reason, verified, related_json, response_sha256, cached)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    new_id(), search_id, kind, value, connector_id, names.get(connector_id, connector_id),
                    result.get("source_url") or "", catalog.category_of(connector_id), result_type, raw_value[:5000],
                    json.dumps(data, sort_keys=True, ensure_ascii=False)[:60000], digest, result.get("fetched_at") or utc_now(),
                    _published(data), source_type,
                    f"{source_type}: {names.get(connector_id, connector_id)} / {result_type}" + (" (do cache)" if result.get("cached") else ""),
                    confidence, _reason(confidence, connector_id), 1 if confidence == "confirmed" else 0,
                    json.dumps([f"{lead.indicator_type}:{lead.value}" for lead in found]), result.get("response_sha256") or "",
                    1 if result.get("cached") else 0,
                ),
            )
            if cursor.rowcount == 0:
                duplicates += 1
                continue
            stored += 1
            for lead in found:
                if (lead.indicator_type, lead.value) == (kind, value):
                    continue
                connection.execute(
                    """INSERT OR IGNORE INTO sniper_edges
                       (search_id, source_type, source_value, target_type, target_value, relation, connector_id, confidence, collected_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (search_id, kind, value, lead.indicator_type, lead.value, lead.relation, connector_id, confidence, utc_now()),
                )
                leads.append((lead, connector_id))
        connection.execute("UPDATE sniper_searches SET finding_count = finding_count + ? WHERE id = ?", (stored, search_id))
    if duplicates:
        _event(database, search_id, "info", f"{kind} {value}: {duplicates} resultados duplicados descartados (mesmo conteúdo, indicador e fonte)")
    if suppressed_count:
        _event(database, search_id, "info", f"{kind} {value}: {suppressed_count} omissões de dados pessoais registradas (política de informações)")
    if truncated:
        _event(database, search_id, "warning",
               f"{kind} {value}: {truncated} resultados cortados pelo limite por indicador ({MAX_RESULTS_PER_NODE})")
    return leads


def _reason(confidence: str, connector_id: str) -> str:
    return {
        "confirmed": "fonte primária para este dado (registro, DNS, CT log, catálogo oficial ou a própria blockchain)",
        "probable": "resposta direta de uma fonte estabelecida, sem corroboração independente",
        "possible": "pista: correspondência por nome, heurística, buscador ou observação passiva que envelhece",
        "unverified": "aviso ou dado que a própria fonte marca como não verificado",
    }.get(confidence, "") + f" ({connector_id})"


def _record_unexpanded(database: str, search_id: str, discovered: dict[tuple[str, str], dict[str, Any]], depth: int, reason: str) -> None:
    with _connection(database) as connection:
        for (kind, value), entry in discovered.items():
            parent = entry["parents"][0]
            _node(connection, search_id, kind, value, depth, f"{parent[0]}:{parent[1]}", entry["lead"].relation,
                  entry["lead"].relevance, reason, "not-expanded")


def _next_level(database: str, search_id: str, discovered: dict[tuple[str, str], dict[str, Any]], depth: int,
                options: dict[str, Any], scope: Scope, root_domains: set[str], in_scope: dict[tuple[str, str], bool],
                depth_of: dict[tuple[str, str], int]) -> list[tuple[str, str]]:
    # Official websites found on the root record widen the scope first.
    for (kind, value), entry in discovered.items():
        for parent in entry["parents"]:
            scope.adopt_official_domain(entry["lead"].relation, kind, value, depth_of.get(parent, 99))
    candidates: list[tuple[float, str, str, str, str, str, bool]] = []
    with _connection(database) as connection:
        known = {(row["indicator_type"], row["value"]) for row in connection.execute(
            "SELECT indicator_type, value FROM sniper_nodes WHERE search_id = ?", (search_id,))}
        for (kind, value), entry in discovered.items():
            lead: Lead = entry["lead"]
            parent = entry["parents"][0]
            parent_label = f"{parent[0]}:{parent[1]}"
            score = relevance(lead, root_domains | scope.domains, depth, len(entry["sources"]))
            admitted, why = scope.admits(kind, value, parent[0], in_scope.get(parent, False), depth_of.get(parent, 0))
            if kind in NEVER_EXPANDED:
                # Checked before dedup so a personal value is always recorded
                # with its reason, even if it appeared on an earlier level.
                _node(connection, search_id, kind, value, depth, parent_label, lead.relation, score, why, "personal-not-expanded")
                continue
            if options["dedup_check"] and (kind, value) in known:
                continue
            if not admitted:
                _node(connection, search_id, kind, value, depth, parent_label, lead.relation, score, why, "out-of-scope")
                continue
            if score < options["min_relevance"]:
                _node(connection, search_id, kind, value, depth, parent_label, lead.relation, score,
                      f"relevância {score:.2f} abaixo do mínimo {options['min_relevance']:.2f}", "low-relevance")
                continue
            candidates.append((score, kind, value, parent_label, lead.relation, lead.reason, lead.relevance))
        # Ties are broken by how direct the link is (an A record beats a CT name).
        candidates.sort(key=lambda item: (-item[0], -item[6], item[1], item[2]))
        chosen = candidates[: options["max_indicators"]]
        for score, kind, value, parent_label, relation, reason, _ in candidates[options["max_indicators"]:]:
            _node(connection, search_id, kind, value, depth, parent_label, relation, score,
                  "limite de indicadores por nível (max_indicators)", "limit")
        for score, kind, value, parent_label, relation, reason, _ in chosen:
            _node(connection, search_id, kind, value, depth, parent_label, relation, score, reason, "queued")
            in_scope[(kind, value)] = True
            depth_of[(kind, value)] = depth
        connection.execute(
            "UPDATE sniper_searches SET indicator_count = (SELECT COUNT(*) FROM sniper_nodes WHERE search_id = ?) WHERE id = ?",
            (search_id, search_id),
        )
    if chosen:
        _event(database, search_id, "info", f"nível {depth}: {len(chosen)} novos indicadores para pesquisar")
    return [(kind, value) for _, kind, value, *_ in chosen]


def _answer_key(result_type: str, value: str) -> str:
    """Value used to compare answers; presentation differences are ignored."""
    key = " ".join(str(value or "").split()).casefold()
    if result_type == "asn" and key.startswith("as"):
        key = key[2:]
    if result_type in {"asn", "domain"}:
        key = key.rstrip(".")
    return key


def _settle_confidence(database: str, search_id: str) -> None:
    """Corroboration raises confidence; disjoint answers mark a contradiction.

    Rebuilt from the stored raw data on every call, so it is safe to rerun on a
    search recovered after a crash: reasons are never appended twice.
    """
    warnings: list[str] = []
    with _connection(database) as connection:
        already_warned = {row["message"] for row in connection.execute(
            "SELECT message FROM sniper_events WHERE search_id = ? AND level = 'warning'", (search_id,))}
        rows = connection.execute(
            "SELECT id, node_type, node_value, connector_id, result_type, value, raw_json FROM sniper_findings WHERE search_id = ?",
            (search_id,),
        ).fetchall()
        fresh: dict[str, str] = {}
        for row in rows:
            try:
                data = json.loads(row["raw_json"] or "{}")
            except (TypeError, ValueError):
                data = {}
            base = catalog.base_confidence(row["connector_id"], row["result_type"], data)
            fresh[row["id"]] = base
            connection.execute(
                "UPDATE sniper_findings SET confidence = ?, verified = ?, confidence_reason = ? WHERE id = ?",
                (base, 1 if base == "confirmed" else 0, _reason(base, row["connector_id"]), row["id"]),
            )
        groups: dict[tuple[str, str, str, str], list[Any]] = {}
        for row in rows:
            attribute = RESULT_ALIASES.get(row["result_type"], row["result_type"])
            groups.setdefault((row["node_type"], row["node_value"], attribute, row["value"].strip().casefold()), []).append(row)
        for items in groups.values():
            sources = sorted({row["connector_id"] for row in items})
            if len(sources) < 2:
                continue
            for row in items:
                index = CONFIDENCE_ORDER.index(fresh[row["id"]]) if fresh[row["id"]] in CONFIDENCE_ORDER else 0
                upgraded = CONFIDENCE_ORDER[min(len(CONFIDENCE_ORDER) - 1, index + 1)]
                connection.execute(
                    """UPDATE sniper_findings SET confidence = ?, verified = ?, confidence_reason = confidence_reason || ?
                       WHERE id = ?""",
                    (upgraded, 1 if upgraded == "confirmed" else 0, f"; corroborado por {len(sources)} fontes: {', '.join(sources)}", row["id"]),
                )
                fresh[row["id"]] = upgraded
        by_attribute: dict[tuple[str, str, str], dict[str, dict[str, str]]] = {}
        for row in rows:
            attribute = RESULT_ALIASES.get(row["result_type"], row["result_type"])
            if attribute in CONTRADICTION_TYPES:
                answers = by_attribute.setdefault((row["node_type"], row["node_value"], attribute), {})
                per_source = answers.setdefault(row["connector_id"], {})
                per_source.setdefault(_answer_key(attribute, row["value"]), row["value"].strip())
        for (node_type, node_value, attribute), answers in by_attribute.items():
            if len(answers) < 2:
                continue
            sets = [set(values) for values in answers.values()]
            if any(sets[0] & other for other in sets[1:]):
                continue
            summary = "; ".join(f"{source}: {', '.join(sorted(values.values()))}" for source, values in sorted(answers.items()))
            result_types = [attribute, *(alias for alias, target in RESULT_ALIASES.items() if target == attribute)]
            marks = ", ".join("?" for _ in result_types)
            connection.execute(
                f"""UPDATE sniper_findings SET confidence = 'contradictory', verified = 0,
                       confidence_reason = ? WHERE search_id = ? AND node_type = ? AND node_value = ? AND result_type IN ({marks})""",
                (f"fontes divergem — {summary}", search_id, node_type, node_value, *result_types),
            )
            warnings.append(f"contradição em {attribute} de {node_value}: {summary}")
    for message in warnings:
        if message not in already_warned:
            _event(database, search_id, "warning", message)


def _finish(database: str, search_id: str, case_id: str | None, *, cancelled: bool, error: str) -> None:
    status = "cancelled" if cancelled else ("failed" if error else "completed")
    with _connection(database) as connection:
        connection.execute(
            """UPDATE sniper_searches SET status = ?, error = ?, finished_at = ?,
                   indicator_count = (SELECT COUNT(*) FROM sniper_nodes WHERE search_id = ?),
                   finding_count = (SELECT COUNT(*) FROM sniper_findings WHERE search_id = ?)
               WHERE id = ?""",
            (status, error, utc_now(), search_id, search_id, search_id),
        )
        connection.execute(
            "UPDATE sniper_nodes SET status = 'cancelled' WHERE search_id = ? AND status IN ('queued', 'running')",
            (search_id,),
        )
        counts = connection.execute(
            "SELECT query_count, indicator_count, finding_count FROM sniper_searches WHERE id = ?", (search_id,)).fetchone()
        _audit(connection, action="sniper-search", search_id=search_id, investigation_id=case_id,
               summary=(f"Sniper search {status}: {counts['query_count']} queries, "
                        f"{counts['indicator_count']} indicators, {counts['finding_count']} findings"))
    _event(database, search_id, "error" if error else "info", f"pesquisa {status}")


# ---------------------------------------------------------------------------
# Reading, cancelling, deleting


def get_search(database: str, search_id: str, *, include_raw: bool = False) -> dict[str, Any]:
    with _connection(database) as connection:
        row = connection.execute("SELECT * FROM sniper_searches WHERE id = ?", (search_id,)).fetchone()
        expired = row is not None and row["status"] != "running" and row["retention_until"] < utc_now()
    if expired:
        delete_search(database, search_id, reason="retention period ended")
        row = None
    with _connection(database) as connection:
        if row is None:
            raise NotFoundError(f"sniper search not found: {search_id}")
        search = dict(row)
        search["options"] = json.loads(search.pop("options_json") or "{}")
        nodes = [dict(item) for item in connection.execute(
            "SELECT * FROM sniper_nodes WHERE search_id = ? ORDER BY depth, relevance DESC, value", (search_id,))]
        findings = []
        for item in connection.execute(
            "SELECT * FROM sniper_findings WHERE search_id = ? ORDER BY category, node_value, connector_id, result_type", (search_id,)
        ):
            finding = dict(item)
            finding["related_indicators"] = json.loads(finding.pop("related_json") or "[]")
            raw = finding.pop("raw_json")
            finding["raw_data"] = json.loads(raw or "{}") if include_raw else None
            finding["verified"] = bool(finding["verified"])
            finding["cached"] = bool(finding["cached"])
            findings.append(finding)
        edges = [dict(item) for item in connection.execute("SELECT * FROM sniper_edges WHERE search_id = ?", (search_id,))]
        suppressed = [dict(item) for item in connection.execute(
            "SELECT connector_id, result_type, reason, value_hint, created_at FROM sniper_suppressed WHERE search_id = ? ORDER BY created_at",
            (search_id,))]
        events = [dict(item) for item in connection.execute(
            "SELECT at, level, message, connector_id, elapsed_ms FROM sniper_events WHERE search_id = ? ORDER BY id", (search_id,))]
    sources: dict[str, dict[str, Any]] = {}
    for event in events:
        if event["connector_id"]:
            entry = sources.setdefault(event["connector_id"], {"connector_id": event["connector_id"], "calls": 0, "errors": 0, "elapsed_ms": 0, "last": ""})
            entry["calls"] += 1
            entry["elapsed_ms"] += event["elapsed_ms"]
            entry["errors"] += 1 if event["level"] == "error" else 0
            entry["last"] = event["message"]
    search.update(
        nodes=nodes,
        findings=findings,
        edges=edges,
        suppressed=suppressed,
        events=events,
        sources=sorted(sources.values(), key=lambda item: item["connector_id"]),
        progress={
            "queries_done": search["query_count"],
            "queries_planned": search["planned_queries"],
            "max_queries": search["options"].get("max_queries"),
            "indicators": len(nodes),
            "queried": sum(1 for node in nodes if node["status"] == "queried"),
            "queued": sum(1 for node in nodes if node["status"] in {"queued", "running"}),
        },
        confidence_counts={level: sum(1 for item in findings if item["confidence"] == level)
                           for level in ("confirmed", "probable", "possible", "unverified", "contradictory")},
    )
    return search


def list_searches(database: str, *, limit: int = 50) -> dict[str, Any]:
    purge_expired(database)
    with _connection(database) as connection:
        require_module(connection, MODULE)
        rows = [dict(row) for row in connection.execute(
            """SELECT id, investigation_id, root_type, root_value, purpose, requested_by, status, query_count,
                      indicator_count, finding_count, created_at, finished_at, retention_until
               FROM sniper_searches ORDER BY created_at DESC LIMIT ?""",
            (max(1, min(limit, 200)),),
        )]
    return {"items": rows, "total": len(rows)}


def cancel_search(database: str, search_id: str) -> dict[str, Any]:
    with _connection(database) as connection:
        row = connection.execute("SELECT status, investigation_id FROM sniper_searches WHERE id = ?", (search_id,)).fetchone()
    if row is None:
        raise NotFoundError(f"sniper search not found: {search_id}")
    if row["status"] == "running":
        who = _operator()
        with _connection(database) as connection:
            _audit(connection, action="sniper-cancel", search_id=search_id,
                   investigation_id=row["investigation_id"], actor=who,
                   summary=f"Sniper search cancellation requested by {who}")
        with _CANCEL_LOCK:
            event = _CANCEL.get(search_id)
        if event is not None:
            event.set()
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                with _CANCEL_LOCK:
                    if search_id not in _CANCEL:
                        break
                time.sleep(0.05)
        else:
            _finish(database, search_id, None, cancelled=True, error="")
    return get_search(database, search_id)


def _run_ids(connection: Any, search_id: str) -> list[str]:
    return [row["run_id"] for row in connection.execute(
        "SELECT run_id FROM sniper_nodes WHERE search_id = ? AND run_id <> ''", (search_id,))]


def delete_search(database: str, search_id: str, *, reason: str = "deleted on request") -> dict[str, Any]:
    """Delete a search, its findings and the multi-source runs it made (LGPD)."""
    with _connection(database) as connection:
        row = connection.execute("SELECT status, investigation_id FROM sniper_searches WHERE id = ?", (search_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"sniper search not found: {search_id}")
        if row["status"] == "running":
            raise ValidationError("cancel the search before deleting it")
        runs = _run_ids(connection, search_id)
        for run_id in runs:
            connection.execute("DELETE FROM intel_runs WHERE id = ?", (run_id,))
        # The source answers cached for these indicators hold the same data.
        cached = 0
        for node in connection.execute(
            "SELECT indicator_type, value FROM sniper_nodes WHERE search_id = ? AND run_id <> ''", (search_id,)
        ).fetchall():
            cached += connection.execute(
                "DELETE FROM intel_cache WHERE query_type = ? AND query_value = ?", (node["indicator_type"], node["value"])
            ).rowcount
        connection.execute("DELETE FROM sniper_searches WHERE id = ?", (search_id,))
        record_activity(connection, action="delete", target_type="sniper_search", target_id=search_id,
                        investigation_id=row["investigation_id"],
                        summary=f"Sniper search deleted ({reason[:120]}); {len(runs)} runs and {cached} cached answers removed")
    return {"id": search_id, "deleted": True, "runs_deleted": len(runs), "cache_deleted": cached}


def purge_expired(database: str) -> int:
    """Delete searches whose retention period ended."""
    with _connection(database) as connection:
        expired = [row["id"] for row in connection.execute(
            "SELECT id FROM sniper_searches WHERE retention_until < ? AND status <> 'running'", (utc_now(),))]
    for search_id in expired:
        delete_search(database, search_id, reason="retention period ended")
    with _connection(database) as connection:
        # Expired source answers are never read again; do not keep them.
        connection.execute("DELETE FROM intel_cache WHERE expires_at <= ?", (utc_now(),))
    return len(expired)


def recover_interrupted(database: str) -> int:
    """Recover searches left 'running' by a crash, preserving finished work.

    Searches with a live worker in this process are left alone. For stale ones,
    pending nodes and open multi-source runs are closed, partial findings are
    re-settled and the decision is recorded in the activity log and the event
    timeline. Idempotent: a second call finds nothing to recover.
    """
    with _connection(database) as connection:
        with _CANCEL_LOCK:
            live = set(_CANCEL)
        rows = connection.execute(
            """SELECT id, root_type, root_value, investigation_id, requested_by
               FROM sniper_searches WHERE status = 'running'""",
        ).fetchall()
        stale = [row for row in rows if row["id"] not in live]
        run_ids: dict[str, list[str]] = {}
        messages: dict[str, str] = {}
        for row in stale:
            search_id = row["id"]
            pending = connection.execute(
                "SELECT COUNT(*) FROM sniper_nodes WHERE search_id = ? AND status IN ('queued', 'running')",
                (search_id,)).fetchone()[0]
            open_runs = _run_ids(connection, search_id)
            run_ids[search_id] = open_runs
            message = (f"pesquisa interrompida: {pending} indicadores pendentes e {len(open_runs)} execuções abertas "
                       "foram fechadas; resultados já coletados foram preservados")
            messages[search_id] = message
            connection.execute(
                """UPDATE sniper_searches SET status = 'interrupted', error = ?, finished_at = ?,
                       indicator_count = (SELECT COUNT(*) FROM sniper_nodes WHERE search_id = ?),
                       finding_count = (SELECT COUNT(*) FROM sniper_findings WHERE search_id = ?)
                   WHERE id = ?""",
                (message, utc_now(), search_id, search_id, search_id),
            )
            connection.execute(
                """UPDATE sniper_nodes SET status = 'cancelled', reason = ?
                   WHERE search_id = ? AND status IN ('queued', 'running')""",
                ("pesquisa interrompida: nó não processado", search_id),
            )
            _audit(connection, action="sniper-recover", search_id=search_id,
                   investigation_id=row["investigation_id"], actor=row["requested_by"] or "system",
                   summary=(f"Sniper search recovered: {row['root_type']} {row['root_value'][:80]} — {message}"))
    for search_id in messages:
        for run_id in run_ids[search_id]:
            try:
                intel.cancel_run(database, run_id)
            except (NotFoundError, ValidationError):
                pass  # the runtime had already closed this run
        _settle_confidence(database, search_id)
        _event(database, search_id, "warning", messages[search_id])
    return len(stale)


# ---------------------------------------------------------------------------
# Garbage Core: entities and relationships in a case

_ENTITY = {"domain": "domain", "ipv4": "ipv4", "ipv6": "ipv6", "url": "url", "md5": "hash", "sha1": "hash",
           "sha256": "hash", "organization": "organization", "asn": "other", "cve": "ioc", "cidr": "other",
           "btc-address": "other", "eth-address": "other", "cnpj": "organization"}
_RELATION = {"resolves-to": "hosted-on", "alias-of": "references", "mail-handled-by": "uses", "name-server": "uses",
             "subdomain": "belongs-to", "certificate-name": "associated-with", "reverse-name": "associated-with",
             "co-hosted": "associated-with", "announced-by": "belongs-to", "exposes": "related-to",
             "official-website": "owns", "registered-to": "belongs-to", "created-by": "derived-from",
             "serves": "communicates-with", "announces": "owns", "mentions": "references", "has-lei": "related-to"}


def promote_to_case(database: str, search_id: str, investigation_id: object) -> dict[str, Any]:
    """Queried, in-scope indicators become case entities linked by the found relations."""
    from ..entities import create_relationship
    from ..graph_add import _ensure, _link_case, _related

    if not isinstance(investigation_id, str) or not investigation_id:
        raise ValidationError("investigation_id is required")
    with _connection(database) as connection:
        if connection.execute("SELECT 1 FROM investigations WHERE id = ?", (investigation_id,)).fetchone() is None:
            raise NotFoundError(f"investigation not found: {investigation_id}")
    search = get_search(database, search_id)
    ids: dict[tuple[str, str], str] = {}
    created = links = 0
    for node in search["nodes"]:
        if node["status"] != "queried" or node["indicator_type"] not in _ENTITY:
            continue
        entity_type = _ENTITY[node["indicator_type"]]
        label = node["value"] if entity_type != "other" else f"{node['indicator_type']}: {node['value']}"
        entity_id, is_new = _ensure(database, entity_type=entity_type, name=label, identifier=node["value"],
                                    description=f"Sniper: {node['reason']}"[:500])
        _link_case(database, investigation_id, entity_id)
        ids[(node["indicator_type"], node["value"])] = entity_id
        created += 1 if is_new else 0
    for edge in search["edges"]:
        source = ids.get((edge["source_type"], edge["source_value"]))
        target = ids.get((edge["target_type"], edge["target_value"]))
        if not source or not target or source == target or _related(database, source, target):
            continue
        create_relationship(database, source_entity_id=source, target_entity_id=target,
                            relationship_type=_RELATION.get(edge["relation"], "related-to"),
                            description=f"Sniper ({edge['connector_id']}, confiança {edge['confidence']}): {edge['relation']}",
                            investigation_id=investigation_id)
        links += 1
    with _connection(database) as connection:
        record_activity(connection, action="sniper-promote", target_type="sniper_search", target_id=search_id,
                        investigation_id=investigation_id, summary=f"Sniper search added to case: {len(ids)} entities, {links} relationships")
    return {"entities": len(ids), "created": created, "relationships": links}


# ---------------------------------------------------------------------------
# Catalogue for the interface


def describe(database: str) -> dict[str, Any]:
    listing = intel.list_connectors(database)
    items = []
    for item in listing["items"]:
        item = dict(item)
        item["category"] = catalog.category_of(item["connector_id"])
        item["source_type"] = catalog.source_type(item["connector_id"])
        items.append(item)
    return {
        "categories": catalog.CATEGORIES,
        "type_categories": catalog.TYPE_CATEGORIES,
        "types": list(intel.ARTIFACT_TYPES),
        "defaults": DEFAULTS,
        "limits": LIMITS,
        "network_allowed": listing["network_allowed"],
        "connectors": items,
    }
