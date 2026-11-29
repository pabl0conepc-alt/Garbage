"""Two-way exchange with the analyst's own MISP and OpenCTI.

Each platform is one server: its address lives in the settings table and
its API key with the other API keys (never returned). An internal server may
be on a private address or a non-standard port when the analyst says so;
requests still go only to that host, and cloud metadata (link-local)
addresses stay refused.

* **Send a case**: MISP gets the case's MISP event (created, or updated when
  it already exists); OpenCTI gets each observable and a report that holds
  them, with a stable STIX id so sending again updates the same report.
* **Look up**: in the multi-source search, a value is searched in each
  configured platform (events or observables that contain it).
"""

from __future__ import annotations

import json
import uuid
from typing import Any, Callable
from urllib.parse import urlsplit

from . import net
from .cti_export import GARBAGE_NAMESPACE, build_misp
from .db import _connection, record_activity, setting_value, utc_now
from .errors import NotFoundError, ValidationError
from .intel import Connector, ConnectorContext, Finding, register_connector
from .intel_keys import get_secret, set_key, delete_key
from .net import FetchResult, NetworkError, NetworkPolicyError
from .offline_guard import assert_network_allowed as _assert_network_allowed
from .offline_guard import egress_log as _egress_log
from .redaction import mask_secrets
from .store import get_investigation

FETCH: Callable[..., FetchResult] = net.fetch
KINDS = {"misp": "MISP", "opencti": "OpenCTI"}
LOOKUP_TYPES = ("domain", "ipv4", "ipv6", "url", "email", "md5", "sha1", "sha256", "cve")
OPENCTI_TYPES = {
    "domain": ("Domain-Name", "DomainName"),
    "ip-dst": ("IPv4-Addr", "IPv4Addr"),
    "url": ("Url", "Url"),
    "email": ("Email-Addr", "EmailAddr"),
}
HASH_TYPES = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}

# The capability label the offline guard uses for this module. It is one of
# the permanent labels in offline_guard.CAPABILITIES, so a refused push or
# lookup is attributed to "Envio para MISP/OpenCTI" in the egress report.
OFFLINE_LABEL = "misp_opencti"
# Both platforms answer a page at a time. Bound the pages and the number of
# findings so a paged (or misbehaving) server cannot exhaust local memory.
MISP_PAGE_SIZE = 100
OPENCTI_PAGE_SIZE = 50
MAX_PAGES = 10
MAX_MISP_EVENTS = 50
MAX_OPENCTI_FINDINGS = 100
MAX_ERROR_CHARS = 300
MAX_OUTBOUND_BYTES = 16 * 1024 * 1024


def _kind(kind: str) -> str:
    if kind not in KINDS:
        raise NotFoundError(f"unknown platform: {kind}")
    return kind


# ---------------------------------------------------------------------------
# Payload validation and error shaping (no I/O here)


def _json_payload(payload: Any) -> bytes:
    """Encode a request body, refusing values that are not bounded JSON."""
    try:
        raw = json.dumps(payload, allow_nan=False, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise ValidationError(f"payload is not valid JSON: {exc}") from exc
    if len(raw) > MAX_OUTBOUND_BYTES:
        raise ValidationError("payload exceeds the size limit")
    return raw


def _validate_misp_event(event: Any) -> dict[str, Any]:
    """Check the MISP event before it is sent; never send a malformed event."""
    wrapper = event.get("Event") if isinstance(event, dict) else None
    if not isinstance(wrapper, dict):
        raise ValidationError("invalid MISP event: missing Event")
    if not str(wrapper.get("uuid") or "").strip():
        raise ValidationError("invalid MISP event: missing uuid")
    attributes = wrapper.get("Attribute")
    if not isinstance(attributes, list):
        raise ValidationError("invalid MISP event: Attribute must be a list")
    for attribute in attributes:
        if not isinstance(attribute, dict):
            raise ValidationError("invalid MISP event: attribute must be an object")
        if not str(attribute.get("type") or "").strip() or not str(attribute.get("value") or "").strip():
            raise ValidationError("invalid MISP event: attribute needs a type and a value")
    return event


def _validate_graphql_variables(variables: Any) -> dict[str, Any]:
    """Check the variables of a GraphQL operation before sending it."""
    if not isinstance(variables, dict):
        raise ValidationError("invalid GraphQL variables: expected an object")
    return variables


def _validate_observable_variables(variables: Any) -> dict[str, Any]:
    """An observable mutation must carry the STIX type OpenCTI expects."""
    _validate_graphql_variables(variables)
    if not isinstance(variables.get("type"), str) or not variables["type"].strip():
        raise ValidationError("invalid OpenCTI observable: missing type")
    return variables


def _validate_report_input(report_input: Any) -> dict[str, Any]:
    """The report must be named, identified by STIX id and carry an object list."""
    if not isinstance(report_input, dict):
        raise ValidationError("invalid OpenCTI report: expected an object")
    if not str(report_input.get("name") or "").strip():
        raise ValidationError("invalid OpenCTI report: missing name")
    if not str(report_input.get("stix_id") or "").startswith("report--"):
        raise ValidationError("invalid OpenCTI report: missing stix_id")
    if not isinstance(report_input.get("objects"), list):
        raise ValidationError("invalid OpenCTI report: objects must be a list")
    return report_input


def _parse_json(body: bytes) -> Any:
    """Decode a response body; malformed or empty bodies become ``None``."""
    if not body:
        return None
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


def _safe_error(data: Any, key: str) -> str:
    """Extract a short, credential-free message from a remote response."""
    message: Any = ""
    if isinstance(data, dict):
        for field in ("message", "error", "errors", "detail"):
            candidate = data.get(field)
            if not candidate:
                continue
            if isinstance(candidate, (list, tuple)):
                candidate = candidate[0] if candidate else ""
            if isinstance(candidate, dict):
                candidate = candidate.get("message") or candidate.get("error") or ""
            if candidate:
                message = candidate
                break
    elif isinstance(data, str):
        message = data
    return mask_secrets(message, key)[:MAX_ERROR_CHARS]


def _remote_error(database: str, kind: str, status_code: int, data: Any) -> NetworkError:
    """Build one consistent, masked HTTP error for either platform."""
    message = _safe_error(data, get_secret(database, kind))
    suffix = f": {message}" if message else ""
    return NetworkError(f"{KINDS[kind]} answered HTTP {status_code}{suffix}")


def _graphql_error(database: str, errors: Any) -> str:
    """Read the first GraphQL error without trusting its shape or echoing keys."""
    message: Any = ""
    if isinstance(errors, (list, tuple)) and errors:
        first = errors[0]
        message = (first.get("message") or first.get("error") or "") if isinstance(first, dict) else first
    elif isinstance(errors, dict):
        message = errors.get("message") or errors.get("error") or ""
    elif isinstance(errors, str):
        message = errors
    return mask_secrets(message or "error", get_secret(database, "opencti"))[:MAX_ERROR_CHARS]


def _network_guard(kind: str, url: str, purpose: str) -> None:
    """Apply offline mode and report this egress before any request is made.

    ``net.fetch`` has its own hook, but a caller that replaces ``FETCH`` (a
    test double, for instance) must not silently bypass the local policy.
    """
    host = (urlsplit(url).hostname or "").lower()
    _assert_network_allowed(OFFLINE_LABEL)
    _egress_log(OFFLINE_LABEL, host, f"{KINDS[kind]} {purpose}")


def _config(database: str, kind: str) -> dict[str, Any]:
    with _connection(database) as connection:
        url = setting_value(connection, f"{kind}.url", "")
        private = setting_value(connection, f"{kind}.private", "false") == "true"
        last = setting_value(connection, f"{kind}.last_check", "")
    return {"url": url, "private": private, "last_check": last}


def _save_setting(connection: Any, key: str, value: str) -> None:
    connection.execute(
        """INSERT INTO application_settings (key, value, updated_at) VALUES (?, ?, ?)
           ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at""",
        (key, value, utc_now()),
    )


def status(database: str) -> dict[str, Any]:
    items = {}
    for kind, name in KINDS.items():
        config = _config(database, kind)
        key = get_secret(database, kind)
        items[kind] = {
            "kind": kind,
            "name": name,
            "url": config["url"],
            "private": config["private"],
            "configured": bool(config["url"] and key),
            "key_hint": f"…{key[-4:]}" if len(key) >= 8 else "",
            "last_check": config["last_check"],
        }
    return {"items": items}


def configure(database: str, kind: str, *, url: object, private: object = False, key: object = None) -> dict[str, Any]:
    kind = _kind(kind)
    if not isinstance(url, str) or not url.strip():
        raise ValidationError("url is required")
    url = url.strip().rstrip("/")
    allow_private = private is True
    try:
        net.validate_url(url + "/", allowed_hosts=[(urlsplit(url).hostname or "").lower()], allow_http=allow_private, allow_private=allow_private)
    except net.NetworkPolicyError as exc:
        raise ValidationError(f"{KINDS[kind]} address refused: {exc}") from exc
    if urlsplit(url).query or urlsplit(url).fragment:
        raise ValidationError("url must not carry a query or fragment")
    if key not in (None, ""):
        set_key(database, kind, key)
    with _connection(database) as connection:
        _save_setting(connection, f"{kind}.url", url)
        _save_setting(connection, f"{kind}.private", "true" if allow_private else "false")
        record_activity(connection, action="settings", target_type="cti-platform", target_id=kind, summary=f"{KINDS[kind]} server set: {url}")
    return status(database)["items"][kind]


def remove(database: str, kind: str) -> dict[str, Any]:
    kind = _kind(kind)
    delete_key(database, kind)
    with _connection(database) as connection:
        connection.execute("DELETE FROM application_settings WHERE key IN (?, ?, ?)", (f"{kind}.url", f"{kind}.private", f"{kind}.last_check"))
    return {"kind": kind, "deleted": True}


# ---------------------------------------------------------------------------
# Transport


def _request(database: str, kind: str, path: str, *, payload: Any = None, method: str = "GET") -> tuple[int, Any]:
    config = _config(database, kind)
    key = get_secret(database, kind)
    if not config["url"] or not key:
        raise ValidationError(f"configure {KINDS[kind]} (address and API key) first")
    # Validate before doing anything that could reach the network.
    body = _json_payload(payload) if payload is not None else None
    _network_guard(kind, config["url"], method)
    host = (urlsplit(config["url"]).hostname or "").lower()
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    headers.update({"Authorization": key} if kind == "misp" else {"Authorization": f"Bearer {key}"})
    try:
        result = FETCH(
            config["url"] + path,
            method=method,
            headers=headers,
            body=body,
            allowed_hosts=(host,),
            allow_http=config["private"],
            allow_private=config["private"],
            max_bytes=16 * 1024 * 1024,
            timeout=60.0,
        )
    except NetworkError as exc:
        raise NetworkError(mask_secrets(exc, key)) from exc
    except NetworkPolicyError as exc:
        raise ValidationError(f"{KINDS[kind]} address refused: {mask_secrets(exc, key)}") from exc
    data = _parse_json(result.body)
    if result.status in (401, 403) and not (kind == "misp" and _misp_exists(data)):
        raise NetworkError(f"{KINDS[kind]} refused the API key (HTTP {result.status})")
    return result.status, data


def _graphql(database: str, query: str, variables: dict[str, Any]) -> dict[str, Any]:
    _validate_graphql_variables(variables)
    status_code, data = _request(database, "opencti", "/graphql", payload={"query": query, "variables": variables}, method="POST")
    if status_code >= 400 or not isinstance(data, dict):
        raise _remote_error(database, "opencti", status_code, data)
    if data.get("errors"):
        raise NetworkError(f"OpenCTI: {_graphql_error(database, data['errors'])}")
    payload = data.get("data")
    return payload if isinstance(payload, dict) else {}


def _misp_exists(data: Any) -> bool:
    text = json.dumps(data or {}).lower()
    return "already exists" in text or "event already" in text


def check(database: str, kind: str) -> dict[str, Any]:
    kind = _kind(kind)
    if kind == "misp":
        status_code, data = _request(database, kind, "/servers/getVersion")
        if status_code >= 400 or not isinstance(data, dict):
            raise _remote_error(database, kind, status_code, data)
        version = str(data.get("version", ""))
    else:
        about = _graphql(database, "query { about { version } }", {}).get("about")
        version = str(about.get("version", "") if isinstance(about, dict) else "")
    with _connection(database) as connection:
        _save_setting(connection, f"{kind}.last_check", utc_now())
    return {"kind": kind, "ok": True, "version": version[:40]}


# ---------------------------------------------------------------------------
# Sending a case


def _push_record(database: str, kind: str, investigation_id: str, remote_id: str, count: int, link: str) -> None:
    with _connection(database) as connection:
        connection.execute(
            """INSERT INTO cti_pushes (platform, investigation_id, remote_id, link, object_count, pushed_at)
               VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT(platform, investigation_id) DO UPDATE SET remote_id = excluded.remote_id, link = excluded.link,
                   object_count = excluded.object_count, pushed_at = excluded.pushed_at""",
            (kind, investigation_id, remote_id, link, count, utc_now()),
        )
        record_activity(
            connection, action="export", target_type="cti-platform", target_id=kind, investigation_id=investigation_id,
            summary=f"Case sent to {KINDS[kind]}: {count} object(s)",
        )


def pushes(database: str, investigation_id: str) -> dict[str, Any]:
    get_investigation(database, investigation_id)
    with _connection(database) as connection:
        rows = [dict(row) for row in connection.execute("SELECT * FROM cti_pushes WHERE investigation_id = ? ORDER BY platform", (investigation_id,))]
    return {"items": rows}


def _push_misp(database: str, investigation_id: str, tlp: str) -> dict[str, Any]:
    event = _validate_misp_event(build_misp(database, investigation_id, tlp=tlp))
    event_uuid = event["Event"]["uuid"]
    status_code, data = _request(database, "misp", "/events/add", payload=event, method="POST")
    if status_code >= 400 and _misp_exists(data):
        status_code, data = _request(database, "misp", f"/events/edit/{event_uuid}", payload=event, method="POST")
    if status_code >= 400 or not isinstance(data, dict):
        raise _remote_error(database, "misp", status_code, data)
    response_event = data.get("Event")
    remote = (response_event.get("id") if isinstance(response_event, dict) else None) or event_uuid
    link = f"{_config(database, 'misp')['url']}/events/view/{remote}"
    count = len(event["Event"]["Attribute"])
    _push_record(database, "misp", investigation_id, str(remote), count, link)
    return {"kind": "misp", "remote_id": str(remote), "link": link, "objects": count}


_OBSERVABLE = """mutation Add($type: String!, $description: String, $DomainName: DomainNameAddInput, $IPv4Addr: IPv4AddrAddInput,
  $IPv6Addr: IPv6AddrAddInput, $Url: UrlAddInput, $EmailAddr: EmailAddrAddInput, $StixFile: StixFileAddInput) {
  stixCyberObservableAdd(type: $type, x_opencti_description: $description, DomainName: $DomainName, IPv4Addr: $IPv4Addr,
    IPv6Addr: $IPv6Addr, Url: $Url, EmailAddr: $EmailAddr, StixFile: $StixFile) { id }
}"""
_REPORT = """mutation Report($input: ReportAddInput!) { reportAdd(input: $input) { id } }"""


def _push_opencti(database: str, investigation_id: str, tlp: str) -> dict[str, Any]:
    event = build_misp(database, investigation_id, tlp=tlp)["Event"]
    case = get_investigation(database, investigation_id)
    ids: list[str] = []
    for attribute in event["Attribute"]:
        kind, value = attribute["type"], attribute["value"]
        variables: dict[str, Any] = {"description": attribute.get("comment", "")[:250]}
        if kind in HASH_TYPES:
            variables.update(type="StixFile", StixFile={"hashes": [{"algorithm": HASH_TYPES[kind], "hash": value}]})
        elif kind in OPENCTI_TYPES:
            stix_type, field = OPENCTI_TYPES[kind]
            if kind == "ip-dst" and ":" in value:
                stix_type, field = "IPv6-Addr", "IPv6Addr"
            variables.update(type=stix_type, **{field: {"value": value}})
        else:
            continue
        added = _graphql(database, _OBSERVABLE, _validate_observable_variables(variables)).get("stixCyberObservableAdd") or {}
        if isinstance(added, dict) and added.get("id"):
            ids.append(str(added["id"]))
    # The case's creation time keeps the report's identity stable across sends.
    published = case.get("created_at") or utc_now()
    report_input = _validate_report_input({
        "stix_id": f"report--{uuid.uuid5(GARBAGE_NAMESPACE, f'opencti-report:{investigation_id}')}",
        "name": case["name"],
        "description": (case.get("objective") or case.get("description") or "Caso enviado pelo GARBAGE.")[:4000],
        "published": published,
        "report_types": ["threat-report"],
        "objects": ids,
    })
    report = _graphql(database, _REPORT, {"input": report_input}).get("reportAdd") or {}
    remote = str(report.get("id") or "") if isinstance(report, dict) else ""
    if not remote:
        raise NetworkError("OpenCTI did not return the report")
    link = f"{_config(database, 'opencti')['url']}/dashboard/analyses/reports/{remote}"
    _push_record(database, "opencti", investigation_id, remote, len(ids), link)
    return {"kind": "opencti", "remote_id": remote, "link": link, "objects": len(ids)}


def push_case(database: str, kind: str, investigation_id: str, *, tlp: object = "amber") -> dict[str, Any]:
    kind = _kind(kind)
    get_investigation(database, investigation_id)
    if not isinstance(tlp, str):
        raise ValidationError("tlp must be text")
    return _push_misp(database, investigation_id, tlp) if kind == "misp" else _push_opencti(database, investigation_id, tlp)


# ---------------------------------------------------------------------------
# Lookups in the multi-source search


def _as_list(value: Any) -> list[Any]:
    """Return a list only when the remote response actually gave us one."""
    return value if isinstance(value, list) else []


def _misp_attribute_page(data: Any) -> list[dict[str, Any]]:
    """Extract one page of attributes without trusting the response shape."""
    if not isinstance(data, dict) or not isinstance(data.get("response"), dict):
        return []
    return [item for item in _as_list(data["response"].get("Attribute")) if isinstance(item, dict)]


def _misp_lookup(context: ConnectorContext) -> list[Finding]:
    attributes: list[dict[str, Any]] = []
    # MISP's restSearch is paged: ask for every bounded page until a short one.
    for page in range(1, MAX_PAGES + 1):
        status_code, data = _request(context.database, "misp", "/attributes/restSearch", payload={
            "returnFormat": "json", "value": context.query_value, "limit": MISP_PAGE_SIZE,
            "page": page, "includeEventTags": True,
        }, method="POST")
        if status_code >= 400:
            raise _remote_error(context.database, "misp", status_code, data)
        batch = _misp_attribute_page(data)
        attributes.extend(batch)
        if len(batch) < MISP_PAGE_SIZE:
            break
    base = _config(context.database, "misp")["url"]
    events: dict[str, dict[str, Any]] = {}
    for attribute in attributes:
        event = attribute.get("Event")
        event = event if isinstance(event, dict) else {}
        event_id = str(attribute.get("event_id") or event.get("id") or "")
        if not event_id:
            continue
        item = events.setdefault(event_id, {
            "info": str(event.get("info") or f"evento {event_id}")[:300],
            "date": str(event.get("date") or "")[:10],
            "threat_level": str(event.get("threat_level_id") or ""),
            "link": f"{base}/events/view/{event_id}",
            "attribute_types": set(),
            "to_ids": False,
            "tags": set(),
        })
        item["attribute_types"].add(str(attribute.get("type") or ""))
        item["to_ids"] = item["to_ids"] or bool(attribute.get("to_ids"))
        for tag in _as_list(attribute.get("Tag")) + _as_list(event.get("Tag")):
            if isinstance(tag, dict) and tag.get("name"):
                item["tags"].add(str(tag["name"])[:80])
    return [
        Finding("misp-event", item["info"], {**item, "attribute_types": sorted(item["attribute_types"]), "tags": sorted(item["tags"])[:15], "event_id": event_id})
        for event_id, item in events.items()
    ][:MAX_MISP_EVENTS]


_LOOKUP = """query Lookup($search: String, $first: Int, $after: String) {
  stixCyberObservables(search: $search, first: $first, after: $after) {
    pageInfo { hasNextPage endCursor }
    edges { node {
      id entity_type observable_value created_at x_opencti_score
      objectLabel { value }
      indicators(first: 5) { edges { node { name valid_from x_opencti_score } } }
      reports(first: 5) { edges { node { id name published } } }
    } }
  }
}"""


def _edge_nodes(connection: Any) -> list[dict[str, Any]]:
    """Nodes of a GraphQL connection, ignoring malformed edges."""
    if not isinstance(connection, dict):
        return []
    return [
        edge["node"] for edge in _as_list(connection.get("edges"))
        if isinstance(edge, dict) and isinstance(edge.get("node"), dict)
    ]


def _opencti_findings(context: ConnectorContext, connection: Any, base: str) -> list[Finding]:
    findings: list[Finding] = []
    for node in _edge_nodes(connection):
        value = str(node.get("observable_value") or "")
        if value.lower() != context.query_value.lower():
            continue
        indicators = _edge_nodes(node.get("indicators"))
        reports = _edge_nodes(node.get("reports"))
        labels = [
            label.get("value") for label in _as_list(node.get("objectLabel"))
            if isinstance(label, dict) and label.get("value")
        ][:15]
        findings.append(Finding("opencti-observable", f"{node.get('entity_type', '')} {value}"[:300], {
            "score": node.get("x_opencti_score"),
            "labels": labels,
            "created": str(node.get("created_at") or "")[:10],
            "indicators": [str(item.get("name") or "")[:200] for item in indicators],
            "link": f"{base}/dashboard/observations/observables/{node.get('id', '')}",
        }))
        for report in reports:
            findings.append(Finding("opencti-report", str(report.get("name") or "")[:300], {
                "published": str(report.get("published") or "")[:10],
                "link": f"{base}/dashboard/analyses/reports/{report.get('id', '')}",
            }))
    return findings


def _opencti_lookup(context: ConnectorContext) -> list[Finding]:
    base = _config(context.database, "opencti")["url"]
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    after: str | None = None
    # OpenCTI uses cursor pagination; a missing pageInfo means a single page.
    for _ in range(MAX_PAGES):
        data = _graphql(context.database, _LOOKUP, {
            "search": context.query_value, "first": OPENCTI_PAGE_SIZE, "after": after,
        })
        connection = data.get("stixCyberObservables")
        for finding in _opencti_findings(context, connection, base):
            key = (finding.result_type, finding.data.get("link", ""))
            if key in seen:
                continue
            seen.add(key)
            findings.append(finding)
            if len(findings) >= MAX_OPENCTI_FINDINGS:
                return findings
        page_info = connection.get("pageInfo") if isinstance(connection, dict) else None
        if not isinstance(page_info, dict) or not page_info.get("hasNextPage"):
            break
        cursor = page_info.get("endCursor")
        if not isinstance(cursor, str) or not cursor or cursor == after:
            break
        after = cursor
    return findings


for _connector in (
    Connector("misp", "MISP", "Events of your own MISP that contain the value (attribute search).",
              LOOKUP_TYPES, _misp_lookup, network=True, requires_key=True, key_id="misp", rate_per_minute=60, ttl_seconds=900),
    Connector("opencti", "OpenCTI", "Observables of your own OpenCTI with the value: score, labels, indicators and reports.",
              LOOKUP_TYPES[:-1], _opencti_lookup, network=True, requires_key=True, key_id="opencti", rate_per_minute=60, ttl_seconds=900),
):
    register_connector(_connector)
