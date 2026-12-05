"""Offline audit of database schema and grants from catalog exports.

The analyst runs read-only catalog queries on a database they are authorised
to audit and pastes the result as one JSON object (``docs/DB_AUDIT.md`` lists
the queries):

* ``columns``: rows of ``information_schema.columns`` (PostgreSQL, MySQL,
  SQL Server) with ``table_schema``, ``table_name``, ``column_name``,
  ``data_type``, ``is_nullable``;
* ``table_privileges``: rows of ``information_schema.table_privileges`` with
  ``grantee``, ``table_schema``, ``table_name``, ``privilege_type``,
  ``is_grantable``;
* ``roles``: rows of PostgreSQL ``pg_roles`` (``rolname``, ``rolsuper``,
  ``rolcanlogin``, ``rolcreaterole``, ``rolcreatedb``, ``rolbypassrls``);
* ``sqlite_master``: rows of ``SELECT type, name, tbl_name, sql FROM
  sqlite_master``.

Nothing here connects to a database, opens a SQLite file or executes SQL.
Column *names* are read, never column data. Role rows keep only the five
privilege attributes: password hashes, comments, e-mail addresses and any
other field are dropped and only counted. Role names are kept because a
grant audit is about them; they are database principals, not people records.

The twelve backlog verbs accept either an export or the item list returned
by :func:`inventory_db`.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Iterable

from .offline_common import (
    FORMATS,
    OfflineError,
    clean_text,
    export_table,
    load_json,
    stable_id,
    verify_digests,
)

MAX_BYTES = 10 * 1024 * 1024
MAX_ROWS = 500_000

REASON_CODES = (
    "JSON_INVALID", "TOO_LARGE", "UNKNOWN_FORMAT", "ROW_LIMIT", "TABLE_NOT_LIST",
    "ROW_NOT_OBJECT", "MISSING_FIELD", "DUPLICATE_KEY", "GRANT_UNKNOWN_ROLE",
    "GRANT_UNKNOWN_OBJECT", "PRIVILEGE_UNKNOWN", "GRANTED_TO_PUBLIC", "WRITE_PRIVILEGE",
    "RE_GRANTABLE", "SUPERUSER", "BYPASSES_ROW_SECURITY", "CAN_CREATE_ROLE", "CAN_CREATE_DB",
    "CREDENTIAL_LIKE_COLUMNS", "DIGEST_MISMATCH", "INVALID_FORMAT", "INVALID_SECTION",
)

PRIVILEGES = frozenset({
    "SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER",
    "ALL", "ALL PRIVILEGES", "USAGE", "EXECUTE", "CREATE", "ALTER", "DROP", "INDEX",
    "SHOW VIEW", "CREATE VIEW", "MAINTAIN",
})
WRITE_PRIVILEGES = frozenset({"INSERT", "UPDATE", "DELETE", "TRUNCATE", "ALL", "ALL PRIVILEGES",
                              "ALTER", "DROP"})
PUBLIC_GRANTEES = frozenset({"public", "PUBLIC"})

# pg_roles column -> attribute name kept on the role item.
ROLE_ATTRIBUTES = {
    "rolsuper": "superuser",
    "rolcanlogin": "login",
    "rolcreaterole": "createrole",
    "rolcreatedb": "createdb",
    "rolbypassrls": "bypassrls",
}

_CREDENTIAL_WORDS = frozenset({
    "password", "passwd", "pass", "pwd", "secret", "secrets", "token", "tokens", "salt", "otp", "totp",
    "hotp", "credential", "credentials", "apikey", "privatekey", "passphrase", "pin",
})
_SQLITE_KINDS = ("table", "view", "index", "trigger")


class DbAuditError(OfflineError):
    """Invalid argument or unacceptable database catalog export."""


def _issue(code: str, where: str, detail: str = "") -> dict:
    return {"code": code, "where": where, "detail": clean_text(detail, 300)}


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("yes", "true", "t", "1", "y")


def _rows(data: dict, name: str, issues: list, counter: list) -> list[tuple[int, dict]]:
    rows = data.get(name)
    if rows is None:
        return []
    if not isinstance(rows, list):
        issues.append(_issue("TABLE_NOT_LIST", name))
        return []
    out = []
    for index, row in enumerate(rows):
        counter[0] += 1
        if counter[0] > MAX_ROWS:
            raise DbAuditError("ROW_LIMIT")
        if not isinstance(row, dict):
            issues.append(_issue("ROW_NOT_OBJECT", f"{name}[{index}]"))
            continue
        out.append((index, row))
    return out


def _text(row: dict, *names: str) -> str:
    for name in names:
        value = row.get(name)
        if value not in (None, ""):
            return clean_text(value, 256)
    return ""


def credential_like(column: str) -> bool:
    """Whether a column *name* suggests stored credentials (data is never read)."""
    # Whole words only: "password_hash" and "apiKey" match, "footprint" and
    # "passenger_count" do not.
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", column or "")
    words = [w for w in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if w]
    pairs = {a + b for a, b in zip(words, words[1:])}
    return bool(_CREDENTIAL_WORDS & (set(words) | pairs))


def parse_db_export(source: Any) -> dict:
    """Read one catalog export into table, grant, role and SQLite object items."""
    data = load_json(source, MAX_BYTES, DbAuditError)
    if not isinstance(data, dict):
        raise DbAuditError("UNKNOWN_FORMAT: expected one JSON object")
    if not any(name in data for name in ("columns", "table_privileges", "roles", "sqlite_master")):
        raise DbAuditError("UNKNOWN_FORMAT: expected columns, table_privileges, roles or sqlite_master")
    issues: list[dict] = []
    counter = [0]
    omitted = 0
    items: dict[str, dict] = {}

    def add(item: dict, where: str) -> None:
        if item["key"] in items:
            issues.append(_issue("DUPLICATE_KEY", where, item["key"]))
            return
        items[item["key"]] = item

    tables: dict[str, dict] = {}
    for index, row in _rows(data, "columns", issues, counter):
        schema = _text(row, "table_schema", "TABLE_SCHEMA")
        table = _text(row, "table_name", "TABLE_NAME")
        column = _text(row, "column_name", "COLUMN_NAME")
        if not table or not column:
            issues.append(_issue("MISSING_FIELD", f"columns[{index}]", "table_name and column_name are required"))
            continue
        name = f"{schema}.{table}" if schema else table
        entry = tables.setdefault(name, {
            "kind": "table", "key": "table:" + name, "name": name, "columns": {},
            "provenance": f"columns(table_schema={schema}, table_name={table})",
        })
        entry["columns"].setdefault(column, {
            "name": column,
            "type": _text(row, "data_type", "DATA_TYPE", "column_type"),
            "nullable": _truthy(row.get("is_nullable", row.get("IS_NULLABLE", "YES"))),
        })
    for entry in tables.values():
        entry["columns"] = [entry["columns"][c] for c in sorted(entry["columns"])]
        add(entry, entry["provenance"])

    for index, row in _rows(data, "table_privileges", issues, counter):
        grantee = _text(row, "grantee", "GRANTEE")
        schema = _text(row, "table_schema", "TABLE_SCHEMA")
        table = _text(row, "table_name", "TABLE_NAME")
        privilege = _text(row, "privilege_type", "PRIVILEGE_TYPE").upper()
        if not grantee or not table or not privilege:
            issues.append(_issue("MISSING_FIELD", f"table_privileges[{index}]",
                                 "grantee, table_name and privilege_type are required"))
            continue
        obj = f"{schema}.{table}" if schema else table
        add({"kind": "grant", "key": f"grant:{grantee}|{obj}|{privilege}", "grantee": grantee,
             "object": obj, "privilege": privilege,
             "grantable": _truthy(row.get("is_grantable", row.get("IS_GRANTABLE", "NO"))),
             "provenance": (f"table_privileges(grantee={grantee}, table_schema={schema}, "
                            f"table_name={table}, privilege_type={privilege})")},
            f"table_privileges[{index}]")

    for index, row in _rows(data, "roles", issues, counter):
        name = _text(row, "rolname", "name")
        if not name:
            issues.append(_issue("MISSING_FIELD", f"roles[{index}]", "rolname is required"))
            continue
        omitted += sum(1 for key in row if key not in ROLE_ATTRIBUTES and key not in ("rolname", "name"))
        add({"kind": "role", "key": "role:" + name, "name": name,
             "attributes": {attr: _truthy(row.get(column, False)) for column, attr in ROLE_ATTRIBUTES.items()},
             "provenance": f"roles(rolname={name})"}, f"roles[{index}]")

    for index, row in _rows(data, "sqlite_master", issues, counter):
        kind = _text(row, "type").lower()
        name = _text(row, "name")
        if kind not in _SQLITE_KINDS or not name:
            issues.append(_issue("MISSING_FIELD", f"sqlite_master[{index}]", "type and name are required"))
            continue
        sql = str(row.get("sql") or "")
        add({"kind": kind, "key": f"{kind}:{name}", "name": name, "table": _text(row, "tbl_name"),
             "definition_sha256": hashlib.sha256(sql.encode("utf-8")).hexdigest(),
             "provenance": f"sqlite_master(type={kind}, name={name})"}, f"sqlite_master[{index}]")

    ordered = [items[key] for key in sorted(items)]
    return {
        "engine": _text(data, "engine") or ("sqlite" if "sqlite_master" in data else "unknown"),
        "database": _text(data, "database"),
        "items": ordered,
        "issues": issues,
        "notes": ["offline reader", "catalog export only", "no database contacted", "column data never read"],
        "totals": {"items": len(ordered), "rows": counter[0], "fields_omitted": omitted},
    }


def _items(source: Any) -> list[dict]:
    if isinstance(source, list):
        if not all(isinstance(item, dict) for item in source):
            raise TypeError("items must be objects")
        for item in source:
            if not item.get("kind") or not item.get("key"):
                raise DbAuditError("MISSING_FIELD: item without kind or key")
        return sorted(source, key=lambda item: str(item["key"]))
    return parse_db_export(source)["items"]


def inventory_db(source: Any) -> list[dict]:
    """Tables, grants, roles and SQLite objects, one item each, sorted by key."""
    return _items(source)


def validate_db(source: Any) -> dict:
    """Cross-checks between grants, tables and roles, with stable reason codes."""
    if isinstance(source, list):
        items, issues = _items(source), []
    else:
        parsed = parse_db_export(source)
        items, issues = parsed["items"], list(parsed["issues"])
    objects = {i["name"] for i in items if i["kind"] in ("table", "view")}
    roles = {i["name"] for i in items if i["kind"] == "role"}
    for item in items:
        if item["kind"] != "grant":
            continue
        if roles and item["grantee"] not in roles and item["grantee"] not in PUBLIC_GRANTEES:
            issues.append(_issue("GRANT_UNKNOWN_ROLE", item["key"], item["grantee"]))
        if objects and item["object"] not in objects:
            issues.append(_issue("GRANT_UNKNOWN_OBJECT", item["key"], item["object"]))
        if item["privilege"] not in PRIVILEGES:
            issues.append(_issue("PRIVILEGE_UNKNOWN", item["key"], item["privilege"]))
    blocking = {"GRANT_UNKNOWN_ROLE", "GRANT_UNKNOWN_OBJECT", "PRIVILEGE_UNKNOWN", "DUPLICATE_KEY",
                "ROW_NOT_OBJECT", "TABLE_NOT_LIST", "MISSING_FIELD"}
    return {"valid": not any(i["code"] in blocking for i in issues), "issues": issues,
            "totals": {"items": len(items), "issues": len(issues)},
            "notes": ["checks need the related sections: role checks only run when roles are exported"]}


def _classify(item: dict) -> tuple[list[str], str, dict]:
    reasons: list[str] = []
    extra: dict[str, Any] = {}
    if item["kind"] == "grant":
        public = item["grantee"] in PUBLIC_GRANTEES
        write = item["privilege"] in WRITE_PRIVILEGES
        if public:
            reasons.append("GRANTED_TO_PUBLIC")
        if write:
            reasons.append("WRITE_PRIVILEGE")
        if item.get("grantable"):
            reasons.append("RE_GRANTABLE")
        risk = "high" if public and write else "medium" if reasons else "none"
    elif item["kind"] == "role":
        attrs = item.get("attributes", {})
        for attr, code in (("superuser", "SUPERUSER"), ("bypassrls", "BYPASSES_ROW_SECURITY"),
                           ("createrole", "CAN_CREATE_ROLE"), ("createdb", "CAN_CREATE_DB")):
            if attrs.get(attr):
                reasons.append(code)
        high = bool({"SUPERUSER", "BYPASSES_ROW_SECURITY"} & set(reasons))
        risk = "high" if high else "medium" if reasons else "none"
    elif item["kind"] in ("table", "view"):
        columns = sorted(c["name"] for c in item.get("columns", []) if credential_like(c["name"]))
        extra["credential_like_columns"] = columns
        if columns:
            reasons.append("CREDENTIAL_LIKE_COLUMNS")
        risk = "medium" if columns else "none"
    else:
        risk = "none"
    return reasons, risk, extra


def classify_db(source: Any) -> list[dict]:
    """Risk class per item: public or write grants, powerful roles, credential-like columns."""
    out = []
    for item in _items(source):
        reasons, risk, extra = _classify(item)
        out.append({"key": item["key"], "kind": item["kind"], "risk": risk, "reason_codes": reasons, **extra})
    return out


def _item_diff(old: dict, new: dict) -> dict:
    diff: dict[str, Any] = {"fields": {}}
    for field in ("grantable", "definition_sha256", "table", "privilege", "grantee", "object"):
        if old.get(field) != new.get(field):
            diff["fields"][field] = [old.get(field), new.get(field)]
    for attr in sorted(set(old.get("attributes", {})) | set(new.get("attributes", {}))):
        before, after = old.get("attributes", {}).get(attr), new.get("attributes", {}).get(attr)
        if before != after:
            diff["fields"]["attributes." + attr] = [before, after]
    if "columns" in old or "columns" in new:
        a = {c["name"]: c for c in old.get("columns", [])}
        b = {c["name"]: c for c in new.get("columns", [])}
        both = sorted(set(a) & set(b))
        diff["columns"] = {
            "added": sorted(set(b) - set(a)),
            "removed": sorted(set(a) - set(b)),
            "nullable_changed": [{"name": n, "before": a[n].get("nullable"), "after": b[n].get("nullable")}
                                 for n in both if a[n].get("nullable") != b[n].get("nullable")],
            "type_changed": [{"name": n, "before": a[n].get("type"), "after": b[n].get("type")}
                             for n in both if a[n].get("type") != b[n].get("type")],
        }
    return diff


def compare_db(left: Any, right: Any) -> dict:
    """Items added, removed and changed between two exports, by key."""
    a = {i["key"]: i for i in _items(left)}
    b = {i["key"]: i for i in _items(right)}
    changed = []
    for key in sorted(set(a) & set(b)):
        diff = _item_diff(a[key], b[key])
        if diff["fields"] or any(diff.get("columns", {}).values()):
            changed.append({"key": key, "kind": b[key]["kind"], **diff})
    return {
        "added": sorted(set(b) - set(a)),
        "removed": sorted(set(a) - set(b)),
        "changed": changed,
        "totals": {"added": len(set(b) - set(a)), "removed": len(set(a) - set(b)), "changed": len(changed)},
        "notes": ["items matched by object, grantee and privilege names", "no data compared"],
    }


def detect_db_changes(left: Any, right: Any) -> dict:
    """One verdict per change: items, fields and columns."""
    diff = compare_db(left, right)
    verdicts = [{"key": k, "verdict": "added"} for k in diff["added"]]
    verdicts += [{"key": k, "verdict": "removed"} for k in diff["removed"]]
    for item in diff["changed"]:
        for field, (before, after) in item["fields"].items():
            verdicts.append({"key": item["key"], "verdict": "field_changed", "field": field,
                             "before": before, "after": after})
        columns = item.get("columns", {})
        for name in columns.get("added", []):
            verdicts.append({"key": item["key"], "verdict": "column_added", "column": name})
        for name in columns.get("removed", []):
            verdicts.append({"key": item["key"], "verdict": "column_removed", "column": name})
        for kind in ("type_changed", "nullable_changed"):
            for change in columns.get(kind, []):
                verdicts.append({"key": item["key"], "verdict": "column_" + kind, **change})
    totals: dict[str, int] = {}
    for verdict in verdicts:
        totals[verdict["verdict"]] = totals.get(verdict["verdict"], 0) + 1
    return {"verdicts": verdicts, "totals": totals, "notes": ["no causal inference"]}


def correlate_db(source: Any) -> dict:
    """Who can do what on which object, and who can read credential-like columns."""
    items = _items(source)
    tables = {i["name"]: i for i in items if i["kind"] in ("table", "view")}
    by_role: dict[str, dict[str, set[str]]] = {}
    by_object: dict[str, dict[str, set[str]]] = {}
    links = []
    for item in items:
        if item["kind"] != "grant":
            continue
        by_role.setdefault(item["grantee"], {}).setdefault(item["object"], set()).add(item["privilege"])
        by_object.setdefault(item["object"], {}).setdefault(item["grantee"], set()).add(item["privilege"])
        links.append({"from": "role:" + item["grantee"], "to": item["object"], "field": item["privilege"],
                      "provenance": item["provenance"]})
    exposure = []
    for grantee in sorted(by_role):
        for obj in sorted(by_role[grantee]):
            privileges = by_role[grantee][obj]
            columns = sorted(c["name"] for c in tables.get(obj, {}).get("columns", []) if credential_like(c["name"]))
            if columns and privileges & {"SELECT", "ALL", "ALL PRIVILEGES"}:
                exposure.append({"grantee": grantee, "object": obj, "columns": columns})

    def done(table: dict[str, dict[str, set[str]]]) -> dict:
        return {k: {o: sorted(p) for o, p in sorted(v.items())} for k, v in sorted(table.items())}

    return {"by_role": done(by_role), "by_object": done(by_object), "links": links,
            "credential_column_exposure": exposure,
            "notes": ["table-level grants only; column grants and role membership are not resolved",
                      "names of columns, never their data"]}


def verify_db_integrity(source: Any, declared_digest: Any = None) -> dict:
    """SHA-256 tamper evidence over the canonical item list."""
    return verify_digests(inventory_db(source), declared_digest)


def index_db(source: Any) -> dict:
    """Lookup tables by kind, grantee, object and column name."""
    items = _items(source)
    by_kind: dict[str, list[str]] = {}
    by_grantee: dict[str, list[str]] = {}
    by_object: dict[str, list[str]] = {}
    by_column: dict[str, list[str]] = {}
    for item in items:
        by_kind.setdefault(item["kind"], []).append(item["key"])
        if item["kind"] == "grant":
            by_grantee.setdefault(item["grantee"], []).append(item["key"])
            by_object.setdefault(item["object"], []).append(item["key"])
        for column in item.get("columns", []):
            by_column.setdefault(column["name"], []).append(item["key"])

    def done(table: dict[str, list[str]]) -> dict[str, list[str]]:
        return {k: sorted(v) for k, v in sorted(table.items())}

    return {"schema": "db-audit-index/v1", "by_kind": done(by_kind), "by_grantee": done(by_grantee),
            "by_object": done(by_object), "by_column": done(by_column), "digest": stable_id(items),
            "totals": {"items": len(items)}}


def _describe(item: dict) -> str:
    if item["kind"] == "grant":
        suffix = " with grant option" if item.get("grantable") else ""
        return f"{item['grantee']} holds {item['privilege']} on {item['object']}{suffix}."
    if item["kind"] == "role":
        on = sorted(k for k, v in item.get("attributes", {}).items() if v)
        return f"Role {item['name']} has attributes: {', '.join(on) if on else 'none'}."
    if "columns" in item:
        return f"Table {item['name']} declares {len(item['columns'])} columns."
    return f"SQLite {item['kind']} {item['name']} on {item.get('table') or 'no table'}."


def explain_db(source: Any) -> dict:
    """One descriptive statement per item, tied to the catalog rows it came from."""
    statements = []
    for item in _items(source):
        reasons, risk, _ = _classify(item)
        statements.append({"subject": item["key"], "statement": _describe(item), "risk": risk,
                           "reasons": reasons, "evidence_refs": [item.get("provenance", "")],
                           "notes": ["NO_CAUSAL_INFERENCE"]})
    return {"statements": statements, "notes": ["descriptive statements only"]}


EXPORT_COLUMNS = ("key", "kind", "name", "detail", "risk")


def export_db(source: Any, fmt: str = "json") -> str:
    """Items as JSON/JSON Lines (full) or CSV/Markdown/HTML (one summary row each)."""
    if fmt not in FORMATS:
        raise DbAuditError(f"INVALID_FORMAT: {fmt}")
    items = inventory_db(source)
    if fmt in ("json", "jsonl"):
        return export_table(items, EXPORT_COLUMNS, fmt)
    rows = []
    for item in items:
        _, risk, _ = _classify(item)
        rows.append({"key": item["key"], "kind": item["kind"],
                     "name": item.get("name") or item.get("object", ""),
                     "detail": _describe(item), "risk": risk})
    return export_table(rows, EXPORT_COLUMNS, fmt)


REPORT_SECTIONS = ("inventory", "validate", "classify", "correlate", "explain", "integrity")


def report_db(source: Any, sections: Iterable[str] | None = None) -> dict:
    """Chosen sections plus the method used to produce them."""
    selected = list(sections) if sections is not None else list(REPORT_SECTIONS)
    for section in selected:
        if section not in REPORT_SECTIONS:
            raise DbAuditError(f"INVALID_SECTION: {section}")
    items = inventory_db(source)
    builders = {
        "inventory": lambda: items,
        "validate": lambda: validate_db(source),
        "classify": lambda: classify_db(items),
        "correlate": lambda: correlate_db(items),
        "explain": lambda: explain_db(items),
        "integrity": lambda: verify_db_integrity(items),
    }
    out: dict[str, Any] = {section: builders[section]() for section in selected}
    out["method"] = ("offline reading of an analyst-supplied catalog export; no database contacted; "
                     "column names only, never column data")
    out["notes"] = ["NO_CAUSAL_INFERENCE"]
    return out


def track_db(previous: Any, current: Any) -> dict:
    """Status of the current export against the previous one."""
    diff = compare_db(previous, current)
    changed = bool(diff["added"] or diff["removed"] or diff["changed"])
    return {"status": "changed" if changed else "unchanged", **diff,
            "notes": diff["notes"] + ["compares supplied snapshots only", "no scheduler"]}
