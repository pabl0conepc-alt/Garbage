"""Ciclo de vida de conteúdo de detecção (área 18, G-0876 a G-0900).

Módulo novo, autônomo e offline: todas as entradas são fornecidas pelo
operador (dicts, JSON, texto YARA/Sigma simplificado ou arquivos locais
explícitos). Nenhuma rede é acessada, nenhum repositório é clonado, nenhuma
regra é instalada, implantada ou copiada entre ambientes, e nenhuma amostra é
detonada. Nenhuma API pública existente é alterada.

As funções abaixo produzem relatórios descritivos. Quando uma conclusão não
pode ser extraída dos dados fornecidos, o campo correspondente é marcado como
``pending``/``unverifiable`` em vez de ser inferido. A avaliação YARA (G-0881)
usa apenas o motor local em ``garbage_intel.modules.yara_engine`` sobre cópias
limitadas de bytes fornecidos; se o motor não estiver disponível, o relatório
indica ``evaluated=False``.
"""

from __future__ import annotations

import base64
import binascii
import copy
import difflib
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "detection-lifecycle-1"
SUPPORTED_SIGMA_VERSIONS = ("2.0",)
LEGACY_SIGMA_PREFIX = "0."
KNOWN_SIGMA_VERSIONS = ("0.19", "0.20", "0.21", "2.0")

MAX_ITEMS = 5000
MAX_TEXT = 256 * 1024
MAX_SAMPLE_BYTES = 1024 * 1024
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_EXAMPLES = 20

SUPPRESSION_COMPARE_FIELDS = (
    "scope",
    "expires_at",
    "justification",
    "owner",
)
FORK_EDITABLE_FIELDS = frozenset(
    {
        "title",
        "description",
        "detection",
        "tags",
        "level",
        "status",
        "falsepositives",
        "references",
    }
)
FORK_IMMUTABLE_FIELDS = frozenset(
    {"id", "spec_version", "author", "license", "source", "upstream"}
)

DEFAULT_FIELD_MAP: dict[str, dict[str, str]] = {
    "zeek": {
        "id.orig_h": "source.ip",
        "id.orig_p": "source.port",
        "id.resp_h": "destination.ip",
        "id.resp_p": "destination.port",
        "proto": "network.transport",
        "ts": "event.start",
        "service": "network.protocol",
        "http.host": "url.domain",
        "http.uri": "url.path",
        "ssl.server_name": "tls.client.server_name",
    },
    "suricata": {
        "src_ip": "source.ip",
        "src_port": "source.port",
        "dest_ip": "destination.ip",
        "dest_port": "destination.port",
        "proto": "network.transport",
        "timestamp": "event.start",
        "http.hostname": "url.domain",
        "http.url": "url.path",
        "tls.sni": "tls.client.server_name",
        "alert.signature_id": "rule.id",
        "alert.rev": "rule.revision",
        "alert.signature": "rule.name",
    },
}

SYNTHETIC_TEMPLATES: dict[tuple[str, str], dict[str, Any]] = {
    ("windows", "process_creation"): {
        "EventID": 4688,
        "Image": "C:\\Windows\\System32\\cmd.exe",
        "CommandLine": "whoami /all",
        "User": "EXAMPLE\\synthetic-user",
        "LogonId": "0x3e7",
    },
    ("windows", "security"): {
        "EventID": 4624,
        "TargetUserName": "synthetic-user",
        "IpAddress": "198.51.100.10",
        "LogonType": 10,
    },
    ("linux", "auth"): {
        "program": "sshd",
        "message": (
            "Accepted publickey for synthetic-user from 198.51.100.10 "
            "port 54321 ssh2: ED25519 SHA256:example"
        ),
    },
    ("macos", "process"): {
        "process": "osascript",
        "args": "-e 'return 1'",
        "user": "synthetic-user",
    },
    ("zeek", "conn"): {
        "ts": "2024-01-01T00:00:00Z",
        "id.orig_h": "198.51.100.10",
        "id.orig_p": 54321,
        "id.resp_h": "203.0.113.20",
        "id.resp_p": 443,
        "proto": "tcp",
        "service": "ssl",
    },
    ("suricata", "alert"): {
        "timestamp": "2024-01-01T00:00:00Z",
        "src_ip": "198.51.100.10",
        "src_port": 54321,
        "dest_ip": "203.0.113.20",
        "dest_port": 443,
        "proto": "tcp",
        "alert": {
            "signature_id": 9900001,
            "rev": 1,
            "signature": "SYNTHETIC EXAMPLE signature",
        },
    },
}

LIMITATIONS = {
    "no_network": "Nenhuma fonte remota é consultada; dados ausentes não são buscados.",
    "declarative": "Relações e decisões são declarações do operador, não verificações automáticas.",
    "no_auto_apply": "Nenhuma regra, exceção, supressão ou pacote é aplicado automaticamente.",
    "synthetic": "Logs sintéticos usam apenas valores fictícios (RFC 5737/example.invalid).",
    "no_detonation": "Nenhuma amostra é executada, descompactada para execução ou detonada.",
}

_YARA_RULE = re.compile(
    r"(?m)^\s*(?:(?:private|global)\s+)*rule\s+([A-Za-z_]\w*)\s*"
    r"(?::\s*([^\{\n]+?))?\s*\{"
)
_META_LINE = re.compile(r"^\s*([A-Za-z_]\w*)\s*=\s*(.+?)\s*$")
_STRING_LINE = re.compile(r"^\s*\$([A-Za-z_]\w*|\__anonymous\w*)\s*=")
_SHA256 = re.compile(r"^[0-9a-f]{64}$", re.I)
_HEX = re.compile(r"^[0-9a-fA-F\s]+$")
_CONDITION_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|[()]")

__all__ = [
    "DetectionLifecycleError",
    "compare_suppressions",
    "build_content_package",
    "release_notes",
    "verify_package",
    "import_yara_rules",
    "validate_yara_rules",
    "sigma_coverage_report",
    "map_controls",
    "parser_catalog",
    "detect_field_renames",
    "normalize_fields",
    "map_sensor_fields",
    "import_ids_alerts",
    "compare_sensor_alerts",
    "capture_context",
    "ruleset_drift",
    "update_checklist",
    "record_rationale",
    "fork_rule",
    "attribution_report",
    "normalize_rule_ast",
    "compare_rule_asts",
    "find_duplicate_rules",
    "synthetic_log_examples",
    "sigma_compatibility",
    "export_package",
]


class DetectionLifecycleError(ValueError):
    """Entrada inválida, caminho inseguro limite excedido."""


# ---------------------------------------------------------------------------
# Auxiliares
# ---------------------------------------------------------------------------


def _text(value: Any) -> str:
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, os.PathLike):
        return str(value)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    if isinstance(value, bool):
        return "true" if value else "false"
    return ""


def _dict(value: Any, field: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise DetectionLifecycleError(f"{field} deve ser um mapeamento")
    return value


def _list(value: Any, field: str) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise DetectionLifecycleError(f"{field} deve ser uma lista")
    if len(value) > MAX_ITEMS:
        raise DetectionLifecycleError(f"{field} excede o limite de {MAX_ITEMS} itens")
    return list(value)


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return [str(value)]
    if isinstance(value, (list, tuple, set)):
        result: list[str] = []
        for item in value:
            result.extend(_strings(item))
        return result
    return []


def _canonical(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str
    )


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _cap_text(value: Any, field: str = "text") -> str:
    text = _text(value)
    if len(text) > MAX_TEXT:
        raise DetectionLifecycleError(f"{field} excede {MAX_TEXT} caracteres")
    return text


def _normalize_rule(item: dict[str, Any], index: int) -> dict[str, Any]:
    rule = copy.deepcopy(item)
    rule_id = _text(rule.get("id"))
    if not rule_id:
        rule_id = _text(rule.get("title")) or f"rule-{index + 1}"
    rule["id"] = rule_id
    rule["title"] = _text(rule.get("title")) or rule_id
    return rule


def _iter_rules(value: Any, field: str = "rules") -> list[dict[str, Any]]:
    if value is None:
        return []
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, TypeError) as exc:
            raise DetectionLifecycleError(f"{field}: JSON inválido: {exc}") from exc
    if isinstance(value, dict):
        if field in value:
            value = value[field]
        elif all(isinstance(item, dict) for item in value.values()):
            value = [dict({"id": key}, **item) for key, item in value.items()]
        else:
            value = [value]
    items = _list(value, field)
    return [_normalize_rule(_dict(item, f"{field}[{i}]"), i) for i, item in enumerate(items)]


def _rule_fingerprint(rule: dict[str, Any]) -> str:
    return _digest(rule)


def _resolve_path(path: Any, base_dir: Any) -> Path:
    base = Path(_cap_text(base_dir, "base_dir")).resolve()
    raw = _cap_text(path, "path")
    if not raw or Path(raw).is_absolute():
        raise DetectionLifecycleError("caminho relativo obrigatório dentro de base_dir")
    candidate = (base / raw).resolve()
    if candidate != base and base not in candidate.parents:
        raise DetectionLifecycleError("caminho fora de base_dir")
    return candidate


def _decode_sample(sample: dict[str, Any]) -> bytes:
    data = sample.get("data")
    if isinstance(data, bytes):
        raw = data
    elif isinstance(data, str):
        encoding = _text(sample.get("encoding")).lower()
        if encoding == "utf-8" or (not encoding and not _HEX.fullmatch(data)):
            raw = data.encode("utf-8")
        elif encoding == "hex" or (not encoding and len(data) % 2 == 0):
            try:
                raw = bytes.fromhex("".join(data.split()))
            except ValueError as exc:
                raise DetectionLifecycleError(f"hex inválido: {exc}") from exc
        elif encoding == "base64":
            try:
                raw = base64.b64decode(data, validate=True)
            except (ValueError, binascii.Error) as exc:
                raise DetectionLifecycleError(f"base64 inválido: {exc}") from exc
        else:
            raise DetectionLifecycleError(f"encoding não suportado: {encoding}")
    else:
        raise DetectionLifecycleError("sample.data deve ser bytes ou texto")
    if len(raw) > MAX_SAMPLE_BYTES:
        raise DetectionLifecycleError(f"amostra excede {MAX_SAMPLE_BYTES} bytes")
    return raw


def _mask_yara_noncode(text: str) -> str:
    """Apaga comentários e literais para contar chaves apenas no código."""
    out = list(text)
    index = 0
    size = len(text)
    while index < size:
        if text.startswith("//", index):
            end = text.find("\n", index)
            end = size if end < 0 else end
            for pos in range(index, end):
                out[pos] = " "
            index = end
            continue
        if text.startswith("/*", index):
            end = text.find("*/", index + 2)
            end = size if end < 0 else end + 2
            for pos in range(index, end):
                if out[pos] != "\n":
                    out[pos] = " "
            index = end
            continue
        if text[index] in "\"'":
            quote = text[index]
            index += 1
            while index < size:
                if text[index] == "\\":
                    out[index] = " "
                    if index + 1 < size:
                        out[index + 1] = " "
                    index += 2
                    continue
                if text[index] == quote:
                    out[index] = " "
                    index += 1
                    break
                if text[index] != "\n":
                    out[index] = " "
                index += 1
            continue
        index += 1
    return "".join(out)


def _meta_value(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1].strip()
    return value


# ---------------------------------------------------------------------------
# G-0876 a G-0879: pacotes, supressões e release notes
# ---------------------------------------------------------------------------


def compare_suppressions(environments: Any, *, fields: Any = None) -> dict[str, Any]:
    """G-0876: compara supressões entre ambientes sem copiar exceções.

    ``environments`` é ``{nome: [supressões]}``. Cada supressão pode conter
    ``id``, ``rule_id``, ``scope``, ``expires_at``, ``justification`` e
    ``owner``. A chave de comparação é ``(rule_id, scope)``. Nenhuma diferença
    é corrigida: o relatório apenas sugere revisão humana.
    """
    source = _dict(environments, "environments")
    compared = list(_strings(fields)) or list(SUPPRESSION_COMPARE_FIELDS)
    names = sorted(_text(key) for key in source)
    if not names:
        raise DetectionLifecycleError("environments está vazio")
    entries: dict[str, dict[str, Any]] = {}
    duplicates: list[dict[str, Any]] = []
    for name in names:
        seen: set[str] = set()
        for index, raw in enumerate(_list(source[name], f"environments[{name}]")):
            item = _dict(raw, f"environments[{name}][{index}]")
            rule_id = _text(item.get("rule_id")) or _text(item.get("rule")) or _text(item.get("id"))
            if not rule_id:
                duplicates.append({"environment": name, "index": index, "error": "rule_id ausente"})
                continue
            scope = item.get("scope", "")
            scope_key = _canonical(scope)
            key = _canonical([rule_id, scope_key])
            if key in seen:
                duplicates.append(
                    {"environment": name, "index": index, "error": "supressão duplicada", "key": key}
                )
                continue
            seen.add(key)
            record = entries.setdefault(
                key,
                {
                    "key": key,
                    "rule_id": rule_id,
                    "scope": scope,
                    "raw": {},
                    "present": {},
                },
            )
            record["present"][name] = {
                field: copy.deepcopy(item.get(field)) for field in compared
            }
    results: list[dict[str, Any]] = []
    for key in sorted(entries):
        record = entries[key]
        present = record["present"]
        differences: list[dict[str, Any]] = []
        for field in compared:
            values = {name: present[name][field] for name in names if name in present}
            distinct = {_canonical(value) for value in values.values()}
            if len(distinct) > 1:
                differences.append({"field": field, "values": values})
        only_in = sorted(present)
        missing_in = [name for name in names if name not in present]
        shared = len(present) == len(names)
        status = (
            "divergent"
            if differences
            else "shared" if shared else "environment_specific"
        )
        results.append(
            {
                "key": key,
                "rule_id": record["rule_id"],
                "scope": record["scope"],
                "present_in": only_in,
                "only_in": only_in,
                "missing_in": missing_in,
                "differences": differences,
                "status": status,
                "review_required": bool(differences or missing_in),
            }
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "environments": names,
        "fields": compared,
        "entries": results,
        "invalid": duplicates,
        "summary": {
            "total": len(results),
            "shared": sum(1 for item in results if item["status"] == "shared"),
            "divergent": sum(1 for item in results if item["status"] == "divergent"),
            "environment_specific": sum(
                1 for item in results if item["status"] == "environment_specific"
            ),
        },
        "copy_actions": [],
        "limitations": [LIMITATIONS["declarative"], LIMITATIONS["no_auto_apply"]],
    }


def build_content_package(
    name: Any,
    version: Any,
    environment: Any,
    rules: Any,
    *,
    generated_at: Any = None,
    source: Any = None,
    tags: Any = None,
) -> dict[str, Any]:
    """G-0877: descreve um pacote versionado de conteúdo por ambiente."""
    rule_list = _iter_rules(rules)
    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "name": _cap_text(name, "name"),
        "version": _cap_text(version, "version"),
        "environment": _cap_text(environment, "environment"),
        "generated_at": _text(generated_at),
        "source": _text(source),
        "tags": sorted(set(_strings(tags))),
        "rule_count": len(rule_list),
        "rules": [
            {"id": rule["id"], "digest": _rule_fingerprint(rule)} for rule in rule_list
        ],
    }
    if not manifest["name"] or not manifest["version"] or not manifest["environment"]:
        raise DetectionLifecycleError("name, version e environment são obrigatórios")
    manifest["rules_digest"] = _digest(manifest["rules"])
    manifest["manifest_digest"] = _digest(manifest)
    return {
        "manifest": manifest,
        "rules": rule_list,
        "limitations": [LIMITATIONS["no_auto_apply"], LIMITATIONS["declarative"]],
    }


def _package_rules(value: Any) -> list[dict[str, Any]]:
    return _iter_rules(value)


def release_notes(previous: Any, current: Any, *, version: Any = None) -> dict[str, Any]:
    """G-0878: gera notas com regras adicionadas, alteradas e removidas."""
    before = {rule["id"]: rule for rule in _package_rules(previous)}
    after = {rule["id"]: rule for rule in _package_rules(current)}
    added: list[dict[str, Any]] = []
    modified: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    unchanged: list[str] = []
    for rule_id in sorted(set(before) | set(after)):
        old, new = before.get(rule_id), after.get(rule_id)
        if old is None:
            added.append({"id": rule_id, "title": new["title"], "digest": _rule_fingerprint(new)})
            continue
        if new is None:
            removed.append({"id": rule_id, "title": old["title"], "digest": _rule_fingerprint(old)})
            continue
        old_digest, new_digest = _rule_fingerprint(old), _rule_fingerprint(new)
        if old_digest == new_digest:
            unchanged.append(rule_id)
            continue
        keys = sorted(set(old) | set(new))
        changes = [
            {"field": key, "before": _digest(old.get(key)), "after": _digest(new.get(key))}
            for key in keys
            if _digest(old.get(key)) != _digest(new.get(key))
        ]
        modified.append(
            {
                "id": rule_id,
                "title": new["title"],
                "digest_before": old_digest,
                "digest_after": new_digest,
                "changes": changes,
            }
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "version": _text(version),
        "added": added,
        "modified": modified,
        "removed": removed,
        "unchanged": unchanged,
        "summary": {
            "added": len(added),
            "modified": len(modified),
            "removed": len(removed),
            "unchanged": len(unchanged),
        },
        "limitations": [LIMITATIONS["declarative"]],
    }


def verify_package(package: Any, *, base_dir: Any = None) -> dict[str, Any]:
    """G-0879: valida integridade declarada e, se houver base local, hashes reais.

    ``package`` pode conter ``manifest``, ``rules`` e ``files``
    (``{caminho: sha256 | {"sha256": ...}}``). Com ``base_dir``, cada arquivo
    é lido apenas dentro daquele diretório; sem ele, apenas a forma do hash e a
    coerência entre manifesto e regras são verificadas.
    """
    data = _dict(package, "package")
    manifest = data.get("manifest") if isinstance(data.get("manifest"), dict) else {}
    declared_files = data.get("files", manifest.get("files", {}))
    if declared_files is None:
        declared_files = {}
    if not isinstance(declared_files, dict):
        raise DetectionLifecycleError("files deve ser um mapeamento")
    results: list[dict[str, Any]] = []
    for name in sorted(_text(key) for key in declared_files):
        entry = declared_files[name]
        expected = entry.get("sha256") if isinstance(entry, dict) else entry
        expected = _text(expected).lower().removeprefix("sha256:")
        valid_shape = bool(_SHA256.fullmatch(expected))
        status = "invalid_hash" if not valid_shape else "unverifiable"
        observed = ""
        if valid_shape and base_dir is not None:
            target = _resolve_path(name, base_dir)
            if not target.is_file():
                status = "missing"
            else:
                try:
                    if target.stat().st_size > MAX_FILE_BYTES:
                        status = "unreadable"
                    else:
                        observed = hashlib.sha256(target.read_bytes()).hexdigest()
                        status = "ok" if observed == expected else "mismatch"
                except OSError:
                    status = "unreadable"
        results.append(
            {
                "path": name,
                "expected_sha256": expected,
                "observed_sha256": observed,
                "status": status,
            }
        )
    manifest_checks: list[dict[str, Any]] = []
    rules = data.get("rules")
    if rules is not None and isinstance(manifest, dict) and "rules_digest" in manifest:
        actual = _digest(
            [
                {"id": rule["id"], "digest": _rule_fingerprint(rule)}
                for rule in _iter_rules(rules)
            ]
        )
        manifest_checks.append(
            {
                "field": "rules_digest",
                "status": "ok" if actual == manifest["rules_digest"] else "mismatch",
            }
        )
    if isinstance(manifest, dict) and "manifest_digest" in manifest:
        copy_manifest = dict(manifest)
        copy_manifest.pop("manifest_digest", None)
        actual_manifest = _digest(copy_manifest)
        manifest_checks.append(
            {
                "field": "manifest_digest",
                "status": (
                    "ok"
                    if actual_manifest == manifest["manifest_digest"]
                    else "mismatch"
                ),
            }
        )
    problems = [
        item for item in results if item["status"] not in ("ok", "unverifiable")
    ] + [item for item in manifest_checks if item["status"] != "ok"]
    return {
        "schema_version": SCHEMA_VERSION,
        "files": results,
        "manifest_checks": manifest_checks,
        "verified_locally": base_dir is not None,
        "integrity": not problems,
        "problem_count": len(problems),
        "limitations": [
            "Sem base_dir, hashes declarados não comprovam o conteúdo dos arquivos.",
            LIMITATIONS["no_network"],
        ],
    }


# ---------------------------------------------------------------------------
# G-0880 a G-0883: YARA, Sigma, controles
# ---------------------------------------------------------------------------


def import_yara_rules(source: Any, *, evidence: Any = None) -> dict[str, Any]:
    """G-0880: importa metadados de regras YARA e anexa evidência estática.

    O texto é lido como dados: apenas cabeçalhos, meta, tags, strings e a
    presença de ``condition`` são registrados. Tags e referências são
    declarações da regra; a evidência vem do operador e nunca é inferida.
    """
    text = _cap_text(source, "source")
    if not text:
        raise DetectionLifecycleError("source está vazio")
    masked = _mask_yara_noncode(text)
    rules: list[dict[str, Any]] = []
    for match in _YARA_RULE.finditer(masked):
        name = match.group(1)
        tags = sorted(
            {tag for tag in re.split(r"[,\s]+", _text(match.group(2))) if tag}
        )
        start = match.end()
        depth = 1
        index = start
        while index < len(masked) and depth:
            if masked[index] == "{":
                depth += 1
            elif masked[index] == "}":
                depth -= 1
            index += 1
        if depth:
            raise DetectionLifecycleError(f"regra {name} sem chave de fechamento")
        body = text[start : index - 1]
        meta: dict[str, str] = {}
        string_count = 0
        condition = False
        section = "meta"
        for line in body.splitlines():
            stripped = line.strip()
            lowered = stripped.lower()
            if lowered.startswith("strings:"):
                section = "strings"
                continue
            if lowered.startswith("condition:"):
                section = "condition"
                condition = True
                continue
            if section == "meta":
                item = _META_LINE.match(line)
                if item:
                    meta[item.group(1)] = _meta_value(item.group(2))
            elif section == "strings" and _STRING_LINE.match(line):
                string_count += 1
        references: list[str] = []
        for key, value in meta.items():
            lowered = key.lower()
            if "ref" in lowered or lowered in {"url", "source", "attack", "mitre"}:
                references.extend(_strings(value))
        evidence_source: dict[str, Any] = {}
        if isinstance(evidence, dict):
            if name in evidence:
                evidence_source[name] = evidence[name]
            else:
                evidence_source = evidence
        elif isinstance(evidence, list):
            for item in evidence:
                ref = _text(_dict(item, "evidence").get("reference"))
                if ref:
                    evidence_source.setdefault(ref, []).append(item)
        linked: list[dict[str, Any]] = []
        for ref in sorted(set(references)):
            for item in _list(evidence_source.get(ref, []), "evidence"):
                record = _dict(item, "evidence")
                linked.append(
                    {
                        "reference": ref,
                        "source": _text(record.get("source")),
                        "location": _text(record.get("location")),
                        "sha256": _text(record.get("sha256")),
                        "note": _text(record.get("note")),
                    }
                )
        rules.append(
            {
                "name": name,
                "tags": tags,
                "meta": meta,
                "references": sorted(set(references)),
                "strings_count": string_count,
                "has_condition": condition,
                "evidence": linked,
                "unmatched_references": sorted(
                    ref for ref in set(references) if not evidence_source.get(ref)
                ),
            }
        )
    if not rules:
        raise DetectionLifecycleError("nenhuma regra YARA reconhecida")
    return {
        "schema_version": SCHEMA_VERSION,
        "rule_count": len(rules),
        "rules": rules,
        "limitations": [
            "A leitura cobre apenas o subconjunto estrutural de YARA documentado.",
            LIMITATIONS["no_detonation"],
            LIMITATIONS["declarative"],
        ],
    }


def validate_yara_rules(
    source: Any,
    *,
    benign_corpus: Any = None,
    test_samples: Any = None,
) -> dict[str, Any]:
    """G-0881: valida regras importadas contra corpus benigno e amostras fornecidas.

    Usa o motor local ``modules.yara_engine`` (subconjunto documentado) sobre
    bytes fornecidos pelo operador. Amostras podem declarar ``expect`` como
    ``match`` ou ``no_match``. Nenhum arquivo é buscado ou executado fora do
    motor determinístico local.
    """
    imported = import_yara_rules(source)
    names = [rule["name"] for rule in imported["rules"]]
    benign = _list(benign_corpus, "benign_corpus")
    tests = _list(test_samples, "test_samples")
    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "rules": names,
        "evaluated": False,
        "compile_errors": [],
        "samples": [],
        "summary": {
            "benign_samples": len(benign),
            "test_samples": len(tests),
            "false_positives": 0,
            "unexpected_matches": 0,
            "missed_matches": 0,
        },
        "limitations": [
            "O motor local cobre apenas um subconjunto da linguagem YARA.",
            LIMITATIONS["no_detonation"],
            LIMITATIONS["no_network"],
        ],
    }
    if not benign and not tests:
        report["compile_errors"].append("nenhuma amostra fornecida: validação não executada")
        return report
    try:
        from .modules import yara_engine
    except Exception as exc:  # pragma: no cover - dependência local indisponível
        report["compile_errors"].append(f"motor YARA local indisponível: {exc}")
        return report
    try:
        ruleset = yara_engine.compile_rules(_text(source))
    except Exception as exc:
        report["compile_errors"].append(f"compilação falhou: {exc}")
        return report
    report["evaluated"] = True
    for kind, items in (("benign", benign), ("test", tests)):
        for index, raw in enumerate(items):
            sample = _dict(raw, f"{kind}[{index}]")
            data = _decode_sample(sample)
            expect = _text(sample.get("expect")).lower() or (
                "no_match" if kind == "benign" else "match"
            )
            if expect not in ("match", "no_match"):
                raise DetectionLifecycleError(f"expect inválido: {expect}")
            try:
                scan = yara_engine.scan(ruleset, data)
            except Exception as exc:
                report["samples"].append(
                    {
                        "kind": kind,
                        "name": _text(sample.get("name")) or f"{kind}-{index}",
                        "status": "error",
                        "error": str(exc),
                    }
                )
                continue
            matched = sorted(
                item["rule"] for item in scan.get("matches", []) if item.get("rule") in names
            )
            observed = "match" if matched else "no_match"
            ok = observed == expect
            status = "ok" if ok else ("false_positive" if kind == "benign" else "mismatch")
            if kind == "benign" and not ok:
                report["summary"]["false_positives"] += 1
            elif kind == "test" and not ok:
                if expect == "match":
                    report["summary"]["missed_matches"] += 1
                else:
                    report["summary"]["unexpected_matches"] += 1
            report["samples"].append(
                {
                    "kind": kind,
                    "name": _text(sample.get("name")) or f"{kind}-{index}",
                    "expect": expect,
                    "observed": observed,
                    "matched_rules": matched,
                    "status": status,
                }
            )
    report["passed"] = not any(
        item["status"] not in ("ok",) for item in report["samples"]
    )
    return report


def _logsource_key(rule: dict[str, Any]) -> tuple[str, str, str]:
    source = rule.get("logsource")
    source = source if isinstance(source, dict) else {}
    return (
        _text(source.get("product")),
        _text(source.get("category")),
        _text(source.get("service")),
    )


def sigma_coverage_report(rules: Any, inventory: Any, *, formats_field: str = "formats") -> dict[str, Any]:
    """G-0882: cobertura de formatos de log por fonte/regra Sigma.

    ``inventory`` é ``{chave: formatos}`` ou uma lista de registros com
    ``product``/``category``/``service`` e ``formats``. A chave de uma regra é
    ``service`` > ``category`` > ``product``; correspondência por produto é
    aceita como parcial e sinalizada.
    """
    rule_list = _package_rules(rules)
    entries: dict[str, dict[str, Any]] = {}
    if isinstance(inventory, dict):
        for key, value in inventory.items():
            record = value if isinstance(value, dict) else {formats_field: value}
            entries[_text(key)] = {
                "formats": sorted(set(_strings(record.get(formats_field)))),
                "product": _text(record.get("product")),
                "category": _text(record.get("category")),
                "service": _text(record.get("service")),
            }
    else:
        for index, raw in enumerate(_list(inventory, "inventory")):
            record = _dict(raw, f"inventory[{index}]")
            key = (
                _text(record.get("service"))
                or _text(record.get("category"))
                or _text(record.get("product"))
                or f"source-{index + 1}"
            )
            entries[key] = {
                "formats": sorted(set(_strings(record.get(formats_field)))),
                "product": _text(record.get("product")),
                "category": _text(record.get("category")),
                "service": _text(record.get("service")),
            }
    covered = 0
    results: list[dict[str, Any]] = []
    for rule in rule_list:
        product, category, service = _logsource_key(rule)
        key = service or category or product
        exact = entries.get(key) if key else None
        partial = None
        if exact is None and product:
            for name, entry in entries.items():
                if entry["product"] == product or name == product:
                    partial = {"key": name, **entry}
                    break
        match = exact or partial
        formats = sorted(set(match["formats"])) if match else []
        is_covered = bool(formats)
        covered += int(is_covered)
        results.append(
            {
                "id": rule["id"],
                "title": rule["title"],
                "logsource": {"product": product, "category": category, "service": service},
                "source_key": key,
                "covered": is_covered,
                "match_type": "exact" if exact else ("partial" if partial else "none"),
                "formats": formats,
                "required_formats": sorted(set(_strings(rule.get("required_formats")))),
            }
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "rules": results,
        "inventory_sources": sorted(entries),
        "format_index": {
            fmt: sorted(name for name, entry in entries.items() if fmt in entry["formats"])
            for fmt in sorted({fmt for entry in entries.values() for fmt in entry["formats"]})
        },
        "summary": {
            "rules": len(results),
            "covered": covered,
            "uncovered": len(results) - covered,
            "coverage_ratio": round(covered / len(results), 4) if results else 0.0,
        },
        "limitations": [LIMITATIONS["declarative"], LIMITATIONS["no_network"]],
    }


def map_controls(rules: Any, controls: Any, *, mapping: Any = None) -> dict[str, Any]:
    """G-0883: associa regras a requisitos de auditoria e controles internos.

    ``controls`` é uma lista de ``{"id", "name", "source", "tags"}``.
    ``mapping`` é um mapeamento explícito ``{rule_id: [control_id]}``. Sem
    mapeamento explícito, apenas correspondências literais entre tags da regra
    e identificadores/tags de controle são registradas (``method: tag``).
    """
    rule_list = _package_rules(rules)
    control_list = _list(controls, "controls")
    known: dict[str, dict[str, Any]] = {}
    for index, raw in enumerate(control_list):
        item = _dict(raw, f"controls[{index}]")
        control_id = _text(item.get("id"))
        if not control_id:
            raise DetectionLifecycleError(f"controls[{index}].id é obrigatório")
        known[control_id] = {
            "id": control_id,
            "name": _text(item.get("name")),
            "source": _text(item.get("source")),
            "tags": sorted(set(_strings(item.get("tags")))),
        }
    explicit = _dict(mapping, "mapping") if mapping is not None else {}
    results: list[dict[str, Any]] = []
    used: set[str] = set()
    for rule in rule_list:
        declared = sorted(set(_strings(rule.get("controls"))))
        declared.extend(
            _strings((rule.get("meta") or {}).get("controls"))
            if isinstance(rule.get("meta"), dict)
            else []
        )
        explicit_ids = sorted(set(_strings(explicit.get(rule["id"]))))
        tags = {tag.lower() for tag in _strings(rule.get("tags"))}
        tag_ids = [
            control_id
            for control_id, item in known.items()
            if control_id.lower() in tags
            or any(tag.lower() in tags for tag in item["tags"])
        ]
        matched = sorted(set(declared + explicit_ids + tag_ids))
        used.update(matched)
        results.append(
            {
                "id": rule["id"],
                "title": rule["title"],
                "controls": matched,
                "explicit": explicit_ids,
                "by_tag": sorted(set(tag_ids)),
                "unknown_controls": sorted(set(matched) - set(known)),
                "method": "explicit" if explicit_ids else ("tag" if tag_ids else ("declared" if declared else "none")),
            }
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "rules": results,
        "controls": [
            {**known[control_id], "rules": sorted(rule["id"] for rule in results if control_id in rule["controls"])}
            for control_id in sorted(known)
        ],
        "unmapped_rules": [rule["id"] for rule in results if not rule["controls"]],
        "unused_controls": sorted(set(known) - used),
        "limitations": [
            "Associações não provam conformidade; apenas registram o que foi declarado.",
            LIMITATIONS["declarative"],
        ],
    }


# ---------------------------------------------------------------------------
# G-0884 a G-0890: campos, sensores e captura
# ---------------------------------------------------------------------------


def parser_catalog(backends: Any) -> dict[str, Any]:
    """G-0884: catálogo de parsers aceitos por backend de consulta."""
    source = _dict(backends, "backends")
    catalog: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    for backend_name in sorted(_text(key) for key in source):
        raw = _dict(source[backend_name], f"backends[{backend_name}]")
        parsers = raw.get("parsers", raw.get("formats", []))
        seen: set[str] = set()
        for index, item in enumerate(_list(parsers, f"backends[{backend_name}].parsers")):
            record = _dict(item, f"parser[{index}]")
            name = _text(record.get("name")) or _text(record.get("id"))
            if not name:
                raise DetectionLifecycleError("parser sem nome")
            if name in seen:
                conflicts.append(
                    {"backend": backend_name, "kind": "duplicate_parser", "name": name}
                )
            seen.add(name)
            catalog.append(
                {
                    "backend": backend_name,
                    "name": name,
                    "format": _text(record.get("format")),
                    "version": _text(record.get("version")),
                    "fields": sorted(set(_strings(record.get("fields")))),
                    "notes": _text(record.get("notes")),
                }
            )
    by_format: dict[str, list[str]] = {}
    by_field: dict[str, list[str]] = {}
    signatures: dict[tuple[str, str], set[str]] = {}
    for item in catalog:
        label = f"{item['backend']}:{item['name']}"
        if item["format"]:
            by_format.setdefault(item["format"], []).append(label)
        for field in item["fields"]:
            by_field.setdefault(field, []).append(label)
        if item["format"]:
            signatures.setdefault((item["format"], item["version"]), set()).add(label)
    for (fmt, version), labels in sorted(signatures.items(), key=lambda pair: _canonical(pair[0])):
        if len(labels) > 1:
            conflicts.append(
                {
                    "backend": "*",
                    "kind": "overlapping_format_version",
                    "format": fmt,
                    "version": version,
                    "parsers": sorted(labels),
                }
            )
    return {
        "schema_version": SCHEMA_VERSION,
        "parsers": catalog,
        "by_format": {key: sorted(value) for key, value in sorted(by_format.items())},
        "by_field": {key: sorted(value) for key, value in sorted(by_field.items())},
        "conflicts": conflicts,
        "limitations": [LIMITATIONS["declarative"]],
    }


def detect_field_renames(versions: Any, *, threshold: float = 0.6) -> dict[str, Any]:
    """G-0885: detecta campos renomeados entre versões de agentes.

    ``versions`` é uma lista ordenada de ``{"version", "fields": [...]}``.
    Renames explícitos são declarados em ``{"version", "renames": [{"from",
    "to"}]}``; os demais são apenas candidatos por similaridade de nomes.
    """
    if not isinstance(threshold, (int, float)) or isinstance(threshold, bool) or not 0 < threshold <= 1:
        raise DetectionLifecycleError("threshold deve estar em (0, 1]")
    items = _list(versions, "versions")
    parsed: list[dict[str, Any]] = []
    for index, raw in enumerate(items):
        record = raw if isinstance(raw, dict) else {"version": f"v{index + 1}", "fields": raw}
        fields = sorted(set(_strings(record.get("fields"))))
        renames: dict[str, str] = {}
        for entry in _list(record.get("renames"), f"versions[{index}].renames"):
            pair = _dict(entry, "rename")
            old, new = _text(pair.get("from")), _text(pair.get("to"))
            if old and new:
                renames[old] = new
        parsed.append(
            {"version": _text(record.get("version")) or f"v{index + 1}", "fields": fields, "renames": renames}
        )
    transitions: list[dict[str, Any]] = []
    for previous, current in zip(parsed, parsed[1:]):
        removed = [field for field in previous["fields"] if field not in current["fields"]]
        added = [field for field in current["fields"] if field not in previous["fields"]]
        candidates: list[dict[str, Any]] = []
        used: set[str] = set()
        for old in removed:
            if old in current["renames"]:
                new = current["renames"][old]
                candidates.append({"from": old, "to": new, "status": "declared", "score": 1.0})
                used.add(new)
        for old in removed:
            scores = [
                (difflib.SequenceMatcher(None, old.lower(), new.lower()).ratio(), new)
                for new in added
                if new not in used
            ]
            if not scores:
                continue
            score, new = max(scores, key=lambda item: (item[0], item[1]))
            if score >= threshold:
                candidates.append(
                    {"from": old, "to": new, "status": "inferred", "score": round(score, 4)}
                )
                used.add(new)
        transitions.append(
            {
                "from_version": previous["version"],
                "to_version": current["version"],
                "removed": removed,
                "added": added,
                "renames": candidates,
            }
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "threshold": threshold,
        "transitions": transitions,
        "limitations": [
            "Renames inferidos por similaridade são candidatos, não fatos.",
            LIMITATIONS["declarative"],
        ],
    }


def _mapping_pairs(mapping: Any, schema: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if isinstance(mapping, dict):
        iterator: Any = (
            [{**value, "from": key} for key, value in mapping.items()]
            if all(isinstance(value, dict) for value in mapping.values())
            else [{"from": key, "to": value} for key, value in mapping.items()]
        )
    else:
        iterator = _list(mapping, "mapping")
    for index, raw in enumerate(iterator):
        item = _dict(raw, f"mapping[{index}]")
        declared_schema = _text(item.get("schema")).lower()
        if schema and declared_schema and declared_schema != schema.lower():
            continue
        old, new = _text(item.get("from")), _text(item.get("to"))
        if old and new:
            pairs.append((old, new))
    return pairs


def _map_field(field: str, pairs: list[tuple[str, str]]) -> str:
    base, separator, modifier = field.partition("|")
    for old, new in pairs:
        if base == old:
            return new + (separator + modifier if separator else "")
    return field


def normalize_fields(events: Any, mapping: Any, *, rules: Any = None, schema: str = "") -> dict[str, Any]:
    """G-0886: normaliza campos ECS/OCSF em eventos e regras importadas.

    ``mapping`` é ``{campo_origem: campo_canônico}`` ou uma lista de
    ``{"from", "to", "schema"}``. Os campos originais são preservados; nenhuma
    regra é avaliada nesta função.
    """
    pairs = _mapping_pairs(mapping, schema)
    normalized_events: list[dict[str, Any]] = []
    for index, raw in enumerate(_list(events, "events")):
        event = copy.deepcopy(_dict(raw, f"events[{index}]"))
        result: dict[str, Any] = {}
        mapped: list[dict[str, str]] = []
        for field in sorted(event):
            target = _map_field(field, pairs)
            if target == field:
                result[field] = copy.deepcopy(event[field])
            else:
                result[target] = copy.deepcopy(event[field])
                mapped.append({"from": field, "to": target})
        normalized_events.append(
            {"original": event, "normalized": result, "mapped": mapped}
        )
    normalized_rules: list[dict[str, Any]] = []
    unmapped_rule_fields: list[dict[str, str]] = []
    for rule in _package_rules(rules):
        converted = copy.deepcopy(rule)
        detection = converted.get("detection")
        if isinstance(detection, dict):
            for name, selection in detection.items():
                if not isinstance(selection, dict):
                    continue
                replacement: dict[str, Any] = {}
                for field in selection:
                    target = _map_field(field, pairs)
                    if target != field:
                        unmapped_rule_fields.append(
                            {"rule": converted["id"], "from": field, "to": target}
                        )
                    replacement[target] = copy.deepcopy(selection[field])
                detection[name] = replacement
        normalized_rules.append(converted)
    return {
        "schema_version": SCHEMA_VERSION,
        "schema_filter": schema,
        "mapping": sorted(pairs),
        "events": normalized_events,
        "rules": normalized_rules,
        "rule_fields_remapped": unmapped_rule_fields,
        "limitations": [
            "Esta função não avalia regras; apenas reescreve nomes de campos.",
            LIMITATIONS["declarative"],
        ],
    }


def map_sensor_fields(fields: Any = None, *, overrides: Any = None) -> dict[str, Any]:
    """G-0887: mapeador Zeek/Suricata -> schema interno.

    O mapa padrão é um ponto de partida documentado, não uma autoridade.
    ``fields`` é ``{sensor: [campos observados]}``; ``overrides`` segue o mesmo
    formato do mapa padrão e substitui entradas por sensor.
    """
    sensor_map = copy.deepcopy(DEFAULT_FIELD_MAP)
    if overrides is not None:
        for sensor, pairs in _dict(overrides, "overrides").items():
            name = _text(sensor).lower()
            if not isinstance(pairs, dict):
                raise DetectionLifecycleError("overrides deve mapear sensores para campos")
            sensor_map.setdefault(name, {}).update(
                {_text(key): _text(value) for key, value in pairs.items() if _text(key) and _text(value)}
            )
    observed = fields if isinstance(fields, dict) else {}
    result: dict[str, Any] = {}
    conflicts: list[dict[str, Any]] = []
    for sensor in sorted(sensor_map):
        mapping = sensor_map[sensor]
        reversed_index: dict[str, list[str]] = {}
        for source, internal in mapping.items():
            reversed_index.setdefault(internal, []).append(source)
        for internal, sources in reversed_index.items():
            if len(sources) > 1:
                conflicts.append({"sensor": sensor, "internal": internal, "sources": sorted(sources)})
        seen = observed.get(sensor, observed.get(sensor.upper(), []))
        unmapped = sorted(set(_strings(seen)) - set(mapping))
        result[sensor] = {
            "mapping": {key: mapping[key] for key in sorted(mapping)},
            "observed_fields": sorted(set(_strings(seen))),
            "unmapped": unmapped,
        }
    by_internal: dict[str, list[dict[str, str]]] = {}
    for sensor, entry in result.items():
        for source, internal in entry["mapping"].items():
            by_internal.setdefault(internal, []).append({"sensor": sensor, "field": source})
    return {
        "schema_version": SCHEMA_VERSION,
        "sensors": result,
        "by_internal": {key: sorted(value, key=_canonical) for key, value in sorted(by_internal.items())},
        "conflicts": conflicts,
        "limitations": [
            "O mapa embutido é um exemplo documentado; confirme os nomes com o exportador.",
            LIMITATIONS["declarative"],
        ],
    }


def import_ids_alerts(alerts: Any, *, source: Any = None) -> dict[str, Any]:
    """G-0888: importa alertas IDS preservando revisão e metadados da assinatura.

    Cada alerta é copiado integralmente em ``raw``. Campos ausentes geram
    avisos, nunca valores inventados.
    """
    items = _list(alerts, "alerts")
    normalized: list[dict[str, Any]] = []
    invalid: list[dict[str, Any]] = []
    for index, raw in enumerate(items):
        item = _dict(raw, f"alerts[{index}]")
        signature_id = _text(item.get("signature_id")) or _text(item.get("sid"))
        if not signature_id:
            invalid.append({"index": index, "error": "signature_id ausente"})
            continue
        revision = item.get("signature_revision", item.get("signature_rev", item.get("rev")))
        timestamp = item.get("timestamp", item.get("ts", ""))
        metadata = item.get("metadata", item.get("meta", {}))
        if not isinstance(metadata, dict):
            metadata = {"value": metadata}
        warnings: list[str] = []
        if revision in (None, ""):
            warnings.append("signature_revision ausente")
        if not timestamp:
            warnings.append("timestamp ausente")
        normalized.append(
            {
                "signature_id": signature_id,
                "signature_revision": _text(revision) or None,
                "signature": _text(item.get("signature", item.get("alert", {}).get("signature") if isinstance(item.get("alert"), dict) else "")),
                "timestamp": _text(timestamp),
                "sensor": _text(item.get("sensor", item.get("sensor_name"))),
                "source": _text(source or item.get("source")),
                "flow": {
                    "src_ip": _text(item.get("src_ip", item.get("id.orig_h"))),
                    "src_port": item.get("src_port", item.get("id.orig_p")),
                    "dst_ip": _text(item.get("dest_ip", item.get("dst_ip", item.get("id.resp_h")))),
                    "dst_port": item.get("dest_port", item.get("id.resp_p")),
                    "proto": _text(item.get("proto")),
                },
                "metadata": copy.deepcopy(metadata),
                "references": sorted(set(_strings(item.get("references", item.get("ref"))))),
                "warnings": warnings,
                "raw": copy.deepcopy(item),
            }
        )
    by_signature: dict[str, int] = {}
    by_sensor: dict[str, int] = {}
    for alert in normalized:
        by_signature[alert["signature_id"]] = by_signature.get(alert["signature_id"], 0) + 1
        if alert["sensor"]:
            by_sensor[alert["sensor"]] = by_sensor.get(alert["sensor"], 0) + 1
    return {
        "schema_version": SCHEMA_VERSION,
        "source": _text(source),
        "alerts": normalized,
        "invalid": invalid,
        "summary": {
            "imported": len(normalized),
            "invalid": len(invalid),
            "by_signature": dict(sorted(by_signature.items())),
            "by_sensor": dict(sorted(by_sensor.items())),
        },
        "limitations": [
            "Alertas são registros fornecidos, não confirmação da atividade.",
            LIMITATIONS["no_network"],
        ],
    }


def _flow_key(alert: dict[str, Any]) -> str:
    flow = alert.get("flow") if isinstance(alert.get("flow"), dict) else {}
    return _canonical(
        [
            _text(flow.get("src_ip")),
            _text(flow.get("src_port")),
            _text(flow.get("dst_ip")),
            _text(flow.get("dst_port")),
            _text(flow.get("proto")),
        ]
    )


def compare_sensor_alerts(alerts: Any, *, window_seconds: Any = None) -> dict[str, Any]:
    """G-0889: compara alertas de múltiplos sensores para o mesmo fluxo.

    Entrada aceita uma lista de alertas normalizados ou a saída de
    ``import_ids_alerts``. Agrupa por tupla de fluxo; ``window_seconds`` é
    informativo (registrado no relatório) e nunca causa fusão de eventos.
    """
    if window_seconds is not None and (
        not isinstance(window_seconds, int) or isinstance(window_seconds, bool) or window_seconds <= 0
    ):
        raise DetectionLifecycleError("window_seconds deve ser inteiro positivo")
    if isinstance(alerts, dict) and "alerts" in alerts:
        alerts = alerts["alerts"]
    groups: dict[str, list[dict[str, Any]]] = {}
    for index, raw in enumerate(_list(alerts, "alerts")):
        alert = _dict(raw, f"alerts[{index}]")
        groups.setdefault(_flow_key(alert), []).append(alert)
    flows: list[dict[str, Any]] = []
    for key in sorted(groups):
        members = groups[key]
        sensors = sorted({alert.get("sensor", "") for alert in members if alert.get("sensor")})
        signatures = sorted({alert.get("signature_id", "") for alert in members})
        revisions = sorted({alert.get("signature_revision", "") for alert in members})
        if len(sensors) < 2:
            agreement = "single_sensor"
        elif len(signatures) == 1:
            agreement = "consistent"
        else:
            agreement = "divergent"
        flows.append(
            {
                "flow_key": key,
                "flow": members[0].get("flow", {}),
                "alerts": [
                    {
                        "sensor": alert.get("sensor", ""),
                        "signature_id": alert.get("signature_id", ""),
                        "signature_revision": alert.get("signature_revision"),
                        "timestamp": alert.get("timestamp", ""),
                    }
                    for alert in members
                ],
                "sensors": sensors,
                "signature_ids": signatures,
                "signature_revisions": revisions,
                "agreement": agreement,
            }
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "window_seconds": window_seconds,
        "flows": flows,
        "divergent_flows": [flow["flow_key"] for flow in flows if flow["agreement"] == "divergent"],
        "summary": {
            "flows": len(flows),
            "multi_sensor": sum(1 for flow in flows if len(flow["sensors"]) > 1),
            "divergent": sum(1 for flow in flows if flow["agreement"] == "divergent"),
        },
        "limitations": [
            "Alertas de sensores distintos não são fundidos nem deduplicados.",
            LIMITATIONS["declarative"],
        ],
    }


def capture_context(data: Any, *, required: Any = None) -> dict[str, Any]:
    """G-0890: registra versão do sensor e conjunto de regras no instante da captura.

    Todos os valores são declarações do operador. Campos obrigatórios ausentes
    são listados em ``missing``; nada é preenchido com palpite.
    """
    source = _dict(data, "data")
    fields = (
        list(_strings(required))
        if required is not None
        else ["sensor", "sensor_version", "ruleset", "ruleset_version", "captured_at"]
    )
    record: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "sensor": _text(source.get("sensor")),
        "sensor_version": _text(source.get("sensor_version")),
        "ruleset": _text(source.get("ruleset")),
        "ruleset_version": _text(source.get("ruleset_version")),
        "captured_at": _text(source.get("captured_at")),
        "capture_sha256": _text(source.get("capture_sha256", source.get("sha256"))).lower(),
        "notes": _text(source.get("notes")),
        "evidence": copy.deepcopy(source.get("evidence", {})),
    }
    missing = [field for field in fields if not record.get(field)]
    warnings: list[str] = []
    if record["capture_sha256"] and not _SHA256.fullmatch(record["capture_sha256"]):
        warnings.append("capture_sha256 não possui formato SHA-256")
    return {
        "record": record,
        "required_fields": fields,
        "completeness": {"complete": not missing, "missing": missing},
        "warnings": warnings,
        "limitations": [
            "Versões e horários são os declarados pelo operador, não são verificados.",
            LIMITATIONS["declarative"],
        ],
    }


# ---------------------------------------------------------------------------
# G-0891 a G-0895: governança de regras
# ---------------------------------------------------------------------------


def ruleset_drift(approved: Any, observed: Any, *, key: str = "id") -> dict[str, Any]:
    """G-0891: relatório de drift entre pacote aprovado e pacote observado."""
    field = _cap_text(key, "key") or "id"
    def index_rules(value: Any) -> dict[str, dict[str, Any]]:
        result: dict[str, dict[str, Any]] = {}
        for rule in _package_rules(value):
            rule_key = _text(rule.get(field)) or _text(rule.get("id"))
            result[rule_key] = rule
        return result

    before, after = index_rules(approved), index_rules(observed)
    added, removed, changed, unchanged = [], [], [], []
    for name in sorted(set(before) | set(after)):
        old, new = before.get(name), after.get(name)
        if old is None:
            added.append({"id": name, "title": new["title"], "digest": _rule_fingerprint(new)})
        elif new is None:
            removed.append({"id": name, "title": old["title"], "digest": _rule_fingerprint(old)})
        elif _rule_fingerprint(old) == _rule_fingerprint(new):
            unchanged.append(name)
        else:
            changed.append(
                {
                    "id": name,
                    "title": new["title"],
                    "digest_before": _rule_fingerprint(old),
                    "digest_after": _rule_fingerprint(new),
                }
            )
    return {
        "schema_version": SCHEMA_VERSION,
        "key": field,
        "added": added,
        "removed": removed,
        "changed": changed,
        "unchanged": unchanged,
        "unapproved": added,
        "summary": {
            "approved": len(before),
            "observed": len(after),
            "unapproved_count": len(added),
            "missing_approved": len(removed),
            "changed": len(changed),
        },
        "limitations": [
            "Drift é detectado por hash; a causa da mudança exige revisão humana.",
            LIMITATIONS["no_auto_apply"],
        ],
    }


def _approval_ids(value: Any) -> set[str]:
    if isinstance(value, dict):
        if "approvals" in value:
            return _approval_ids(value["approvals"])
        result: set[str] = set()
        for key, item in value.items():
            if isinstance(item, dict):
                result.add(_text(item.get("rule_id")) or _text(key))
            else:
                result.add(_text(key))
        return result
    result = set()
    for index, raw in enumerate(_list(value, "approvals")):
        item = _dict(raw, f"approvals[{index}]")
        result.add(_text(item.get("rule_id")) or _text(item.get("id")))
    return result


def update_checklist(
    package: Any,
    *,
    approvals: Any = None,
    tests: Any = None,
    inventory: Any = None,
    attribution: Any = None,
    rationale: Any = None,
    reviewed_diff: Any = None,
) -> dict[str, Any]:
    """G-0892: checklist de validação antes da atualização de regras."""
    rules = _package_rules(package)
    rule_ids = [rule["id"] for rule in rules]
    checks: list[dict[str, Any]] = []

    def add(check_id: str, ok: bool, detail: str, *, pending: bool = False) -> None:
        checks.append(
            {
                "id": check_id,
                "status": "pending" if pending else ("pass" if ok else "fail"),
                "detail": detail,
            }
        )

    manifest = package.get("manifest") if isinstance(package, dict) else None
    add(
        "manifest_present",
        isinstance(manifest, dict) and bool(manifest.get("rules_digest")),
        "manifesto com rules_digest é obrigatório",
    )
    integrity = verify_package(package)
    add(
        "manifest_integrity",
        integrity["integrity"],
        f"problemas: {integrity['problem_count']}",
    )
    if approvals is None:
        add("approvals_recorded", False, "aprovações não fornecidas", pending=True)
    else:
        approved = _approval_ids(approvals)
        missing = sorted(set(rule_ids) - approved)
        add("approvals_recorded", not missing, f"sem aprovação: {missing}")
    if tests is None:
        add("tests_recorded", False, "testes não fornecidos", pending=True)
    else:
        tested = _approval_ids(tests)
        missing = sorted(set(rule_ids) - tested)
        add("tests_recorded", not missing, f"sem teste registrado: {missing}")
    if inventory is None:
        add("field_coverage", False, "inventário de fontes não fornecido", pending=True)
    else:
        coverage = sigma_coverage_report(rules, inventory)
        add(
            "field_coverage",
            coverage["summary"]["uncovered"] == 0,
            f"fontes descobertas: {coverage['summary']['uncovered']}",
        )
    if attribution is None:
        add("attribution_complete", False, "atribuição não fornecida", pending=True)
    else:
        report = attribution_report(package) if isinstance(attribution, bool) else attribution_report({"rules": attribution})
        add(
            "attribution_complete",
            not report["missing"],
            f"regras sem licença/autor: {len(report['missing'])}",
        )
    if rationale is None:
        add("rationale_present", False, "justificativas não fornecidas", pending=True)
    else:
        recorded = record_rationale(rules, rationale)
        add(
            "rationale_present",
            not recorded["gaps"],
            f"regras sem justificativa: {len(recorded['gaps'])}",
        )
    add(
        "diff_reviewed",
        isinstance(reviewed_diff, dict) and bool(_text(reviewed_diff.get("reviewer"))),
        "revisão técnica explícita é obrigatória",
        pending=reviewed_diff is None,
    )
    blocking = [check["id"] for check in checks if check["status"] != "pass"]
    return {
        "schema_version": SCHEMA_VERSION,
        "rule_count": len(rules),
        "checks": checks,
        "ready": not blocking,
        "blocking": blocking,
        "limitations": [LIMITATIONS["no_auto_apply"], LIMITATIONS["declarative"]],
    }


def record_rationale(rules: Any, rationales: Any, *, as_of: Any = None) -> dict[str, Any]:
    """G-0893: armazena justificativas de thresholds e exceções por regra.

    O armazenamento é em memória, no relatório retornado: nenhum arquivo é
    gravado e nenhuma regra é alterada. Exceções temporárias exigem
    ``expires_at``.
    """
    rule_list = _package_rules(rules)
    ids = {rule["id"] for rule in rule_list}
    source = _dict(rationales, "rationales")
    stored: dict[str, list[dict[str, Any]]] = {}
    gaps: list[dict[str, Any]] = []
    for rule_id in sorted(ids):
        entries = _list(source.get(rule_id, []), f"rationales[{rule_id}]")
        valid: list[dict[str, Any]] = []
        for index, raw in enumerate(entries):
            item = _dict(raw, f"rationales[{rule_id}][{index}]")
            kind = _text(item.get("kind")) or "threshold"
            reason, owner = _text(item.get("reason")), _text(item.get("owner"))
            expires = _text(item.get("expires_at"))
            problems: list[str] = []
            if not reason:
                problems.append("reason ausente")
            if not owner:
                problems.append("owner ausente")
            if kind == "exception" and not expires:
                problems.append("expires_at obrigatório para exceção")
            valid.append(
                {
                    "kind": kind,
                    "reason": reason,
                    "owner": owner,
                    "created_at": _text(item.get("created_at")),
                    "expires_at": expires,
                    "scope": _text(item.get("scope")),
                    "issues": problems,
                }
            )
        stored[rule_id] = valid
        if not valid or any(entry["issues"] for entry in valid):
            gaps.append({"rule_id": rule_id, "reason": "ausente ou incompleto"})
    unknown = sorted(set(source) - ids)
    return {
        "schema_version": SCHEMA_VERSION,
        "as_of": _text(as_of),
        "rationales": stored,
        "gaps": gaps,
        "unknown_rule_ids": unknown,
        "limitations": ["Relatório em memória; nada é persistido em disco."],
    }


def fork_rule(
    rule: Any,
    *,
    fork_id: Any,
    changes: Any = None,
    upstream_id: Any = None,
    note: Any = None,
) -> dict[str, Any]:
    """G-0894: fork local de regra upstream sem sobrescrever o original."""
    original = _normalize_rule(_dict(rule, "rule"), 0)
    fork_name = _cap_text(fork_id, "fork_id")
    if not fork_name:
        raise DetectionLifecycleError("fork_id é obrigatório")
    edits = _dict(changes, "changes") if changes is not None else {}
    rejected = sorted(set(edits) & FORK_IMMUTABLE_FIELDS)
    unknown = sorted(set(edits) - FORK_EDITABLE_FIELDS - FORK_IMMUTABLE_FIELDS)
    if rejected or unknown:
        raise DetectionLifecycleError(
            f"alterações não permitidas: {rejected + unknown}"
        )
    fork = copy.deepcopy(original)
    for key, value in edits.items():
        fork[key] = copy.deepcopy(value)
    fork["id"] = fork_name
    fork["upstream"] = original["id"]
    lineage = {
        "fork_id": fork_name,
        "upstream_id": _text(upstream_id) or original["id"],
        "upstream_digest": _rule_fingerprint(original),
        "fork_digest": _rule_fingerprint(fork),
        "note": _text(note),
    }
    return {
        "upstream": original,
        "fork": fork,
        "lineage": lineage,
        "limitations": [
            "O objeto original é copiado, nunca modificado.",
            LIMITATIONS["no_auto_apply"],
        ],
    }


def attribution_report(package: Any) -> dict[str, Any]:
    """G-0895: exibe licença e atribuição das regras importadas por pacote."""
    rules = _package_rules(package)
    manifest = package.get("manifest", {}) if isinstance(package, dict) else {}
    entries: list[dict[str, Any]] = []
    missing: list[str] = []
    for rule in rules:
        license_name = _text(rule.get("license"))
        author = _text(rule.get("author"))
        source = _text(rule.get("source")) or _text(rule.get("project"))
        if not license_name or not author:
            missing.append(rule["id"])
        entries.append(
            {
                "id": rule["id"],
                "title": rule["title"],
                "license": license_name or None,
                "author": author or None,
                "source": source or None,
                "references": sorted(set(_strings(rule.get("references")))),
            }
        )
    by_license: dict[str, list[str]] = {}
    for entry in entries:
        by_license.setdefault(entry["license"] or "unknown", []).append(entry["id"])
    notice = [
        f"{entry['id']}: licença={entry['license'] or 'não declarada'}; "
        f"autor={entry['author'] or 'não declarado'}; fonte={entry['source'] or 'não declarada'}"
        for entry in entries
    ]
    return {
        "schema_version": SCHEMA_VERSION,
        "package": {
            "name": _text(manifest.get("name")),
            "version": _text(manifest.get("version")),
            "environment": _text(manifest.get("environment")),
        },
        "entries": entries,
        "by_license": {key: sorted(value) for key, value in sorted(by_license.items())},
        "missing": missing,
        "notice_lines": notice,
        "limitations": [
            "O texto integral da licença não é reproduzido; o operador deve obtê-lo da fonte.",
            LIMITATIONS["no_network"],
        ],
    }


# ---------------------------------------------------------------------------
# G-0896 a G-0900: equivalência, exemplos e exportação
# ---------------------------------------------------------------------------


def _condition_tokens(expression: str) -> list[str]:
    tokens = [match.group(0) for match in _CONDITION_TOKEN.finditer(expression)]
    covered = "".join(tokens)
    left = expression
    for token in tokens:
        left = left.replace(token, "", 1)
    if left.strip():
        raise DetectionLifecycleError(f"condição contém caractere não suportado: {left.strip()!r}")
    return tokens


def _condition_ast(expression: str) -> Any:
    tokens = _condition_tokens(expression)
    position = 0

    def peek() -> str | None:
        return tokens[position] if position < len(tokens) else None

    def take() -> str:
        nonlocal position
        token = tokens[position]
        position += 1
        return token

    def combine(operator: str, nodes: list[Any]) -> Any:
        flat: list[Any] = []
        for node in nodes:
            if isinstance(node, tuple) and node[0] == operator:
                flat.extend(node[1])
            else:
                flat.append(node)
        unique = sorted({_canonical(node): node for node in flat}.values())
        if len(unique) == 1:
            return unique[0]
        return (operator, unique)

    def parse_not() -> Any:
        token = peek()
        if token and token.upper() == "NOT":
            take()
            inner = parse_not()
            if isinstance(inner, tuple) and inner[0] == "not":
                return inner[1]
            return ("not", inner)
        if token == "(":
            take()
            node = parse_or()
            if peek() != ")":
                raise DetectionLifecycleError("parêntese sem fechamento")
            take()
            return node
        if token is None:
            raise DetectionLifecycleError("condição terminou antes de um identificador")
        value = take()
        if value in ("(", ")"):
            raise DetectionLifecycleError(f"token inesperado: {value}")
        if value.upper() in ("AND", "OR", "NOT"):
            raise DetectionLifecycleError(f"operador sem operando: {value}")
        return ("ident", value)

    def parse_and() -> Any:
        nodes = [parse_not()]
        while peek() and peek().upper() == "AND":
            take()
            nodes.append(parse_not())
        return combine("and", nodes)

    def parse_or() -> Any:
        nodes = [parse_and()]
        while peek() and peek().upper() == "OR":
            take()
            nodes.append(parse_and())
        return combine("or", nodes)

    ast = parse_or()
    if position != len(tokens):
        raise DetectionLifecycleError(f"token não consumido: {tokens[position]}")
    return ast


def _ast_text(node: Any) -> str:
    if isinstance(node, tuple) and node[0] == "ident":
        return f"id({node[1]})"
    if isinstance(node, tuple) and node[0] == "not":
        return f"not({_ast_text(node[1])})"
    if isinstance(node, tuple) and node[0] in ("and", "or"):
        return f"{node[0]}({', '.join(_ast_text(item) for item in node[1])})"
    return _canonical(node)


def _selection_canonical(selection: Any) -> Any:
    if isinstance(selection, dict):
        return [{"field": key, "value": _selection_canonical(selection[key])} for key in sorted(selection)]
    if isinstance(selection, list):
        return [_selection_canonical(item) for item in selection]
    if isinstance(selection, bool):
        return "true" if selection else "false"
    if isinstance(selection, (int, float)) and not isinstance(selection, bool):
        return str(selection)
    return _text(selection)


def normalize_rule_ast(rule: Any) -> dict[str, Any]:
    """G-0896: normaliza seleções e condição em uma assinatura comparável.

    A normalização é sintática e documentada como heurística: AND/OR são
    comutativos e associativos, operandos repetidos são removidos e dupla
    negação é eliminada. Nomes de regra e identificadores de seleção são
    preservados (a equivalência é de lógica declarada, não de semântica).
    """
    item = _normalize_rule(_dict(rule, "rule"), 0)
    detection = item.get("detection")
    if not isinstance(detection, dict):
        raise DetectionLifecycleError("detection deve ser um mapeamento")
    selections = {
        name: _selection_canonical(value)
        for name, value in detection.items()
        if name not in ("condition", "timeframe")
    }
    raw_conditions = detection.get("condition")
    if raw_conditions is None:
        conditions: list[Any] = []
    elif isinstance(raw_conditions, str):
        conditions = [raw_conditions]
    else:
        conditions = _list(raw_conditions, "detection.condition")
    if not conditions:
        conditions = [""]
    asts: list[Any] = []
    errors: list[str] = []
    for expression in conditions:
        text = _text(expression)
        if not text:
            errors.append("condition vazia")
            continue
        try:
            asts.append(_condition_ast(text))
        except DetectionLifecycleError as exc:
            errors.append(str(exc))
    canonical = {
        "selections": [selections[key] for key in sorted(selections)],
        "condition": [_ast_text(ast) for ast in asts],
    }
    signature = _digest(canonical)
    return {
        "id": item["id"],
        "title": item["title"],
        "canonical": canonical,
        "ast_text": list(canonical["condition"]),
        "signature": signature,
        "valid": not errors,
        "errors": errors,
        "limitations": [
            "Comparação sintática: valores e nomes diferentes podem ser semanticamente iguais.",
        ],
    }


def compare_rule_asts(left: Any, right: Any) -> dict[str, Any]:
    """G-0896: compara duas regras por AST normalizada."""
    a, b = normalize_rule_ast(left), normalize_rule_ast(right)
    equivalent = a["valid"] and b["valid"] and a["signature"] == b["signature"]
    differences: list[dict[str, Any]] = []
    if a["canonical"]["selections"] != b["canonical"]["selections"]:
        differences.append({"field": "selections", "left": a["canonical"]["selections"], "right": b["canonical"]["selections"]})
    if a["canonical"]["condition"] != b["canonical"]["condition"]:
        differences.append({"field": "condition", "left": a["canonical"]["condition"], "right": b["canonical"]["condition"]})
    return {
        "schema_version": SCHEMA_VERSION,
        "left": {"id": a["id"], "signature": a["signature"]},
        "right": {"id": b["id"], "signature": b["signature"]},
        "equivalent": equivalent,
        "differences": differences,
        "errors": a["errors"] + b["errors"],
        "limitations": a["limitations"],
    }


def find_duplicate_rules(rules: Any) -> dict[str, Any]:
    """G-0897: encontra regras com nomes distintos e condições equivalentes."""
    normalized = [normalize_rule_ast(rule) for rule in _package_rules(rules)]
    groups: dict[str, list[dict[str, str]]] = {}
    for item in normalized:
        if item["valid"]:
            groups.setdefault(item["signature"], []).append(
                {"id": item["id"], "title": item["title"]}
            )
    duplicates = [
        {"signature": signature, "members": sorted(members, key=_canonical)}
        for signature, members in sorted(groups.items())
        if len(members) > 1
    ]
    return {
        "schema_version": SCHEMA_VERSION,
        "duplicates": duplicates,
        "invalid_rules": [item["id"] for item in normalized if not item["valid"]],
        "summary": {
            "rules": len(normalized),
            "duplicate_groups": len(duplicates),
            "rules_in_duplicates": sum(len(group["members"]) for group in duplicates),
        },
        "limitations": [
            "Duplicatas são candidatas à revisão; nenhuma regra é removida ou fundida.",
        ],
    }


def synthetic_log_examples(
    product: Any, *, category: Any = None, count: int = 2, fields: Any = None
) -> dict[str, Any]:
    """G-0898: eventos sintéticos por sistema operacional e produto.

    Todos os valores são fictícios e determinísticos; nenhum dado real é
    carregado. Produtos conhecidos: windows, linux, macos, zeek, suricata.
    """
    if not isinstance(count, int) or isinstance(count, bool) or not 1 <= count <= MAX_EXAMPLES:
        raise DetectionLifecycleError(f"count deve estar entre 1 e {MAX_EXAMPLES}")
    name = _text(product).lower()
    kind = _text(category).lower()
    keys = [key for key in SYNTHETIC_TEMPLATES if key[0] == name]
    if kind:
        exact = [key for key in keys if key[1] == kind]
        keys = exact or keys
    if not keys:
        template = {"product": name or "generic", "value": "synthetic-example"}
        used_category = kind or "generic"
    else:
        selected = keys[0]
        used_category = selected[1]
        template = SYNTHETIC_TEMPLATES[selected]
    overrides = _dict(fields, "fields") if fields is not None else {}
    events = []
    for index in range(count):
        event = copy.deepcopy(template)
        event.update(copy.deepcopy(overrides))
        event.update(
            {
                "example_id": f"synthetic-{name or 'generic'}-{used_category}-{index + 1}",
                "synthetic": True,
            }
        )
        events.append(event)
    return {
        "schema_version": SCHEMA_VERSION,
        "product": name,
        "category": used_category,
        "events": events,
        "limitations": [LIMITATIONS["synthetic"], LIMITATIONS["declarative"]],
    }


def sigma_compatibility(rules: Any, *, supported: Any = None) -> dict[str, Any]:
    """G-0899: compatibilidade declarada entre regras e versões Sigma.

    Nenhuma conversão é executada: o relatório compara apenas a versão
    declarada com as versões suportadas localmente e sinaliza recursos cuja
    compatibilidade não pode ser afirmada.
    """
    versions = tuple(_strings(supported)) if supported is not None else SUPPORTED_SIGMA_VERSIONS
    entries: list[dict[str, Any]] = []
    for rule in _package_rules(rules):
        declared = _text(rule.get("spec_version"))
        if not declared:
            status, reason = "unknown", "spec_version não declarada"
        elif declared.lower() in {item.lower() for item in versions}:
            status, reason = "compatible", ""
        elif declared.lower().startswith(LEGACY_SIGMA_PREFIX):
            status, reason = "legacy", f"versão {declared} anterior ao formato suportado"
        else:
            status, reason = "unsupported", f"versão {declared} não suportada localmente"
        notes: list[str] = []
        if reason:
            notes.append(reason)
        if "correlation" in rule:
            notes.append("correlação declarada: formato não avaliado por este módulo")
        if declared and declared not in KNOWN_SIGMA_VERSIONS and status == "compatible":
            notes.append("versão fora da lista de versões conhecidas pelo módulo")
        entries.append(
            {
                "id": rule["id"],
                "title": rule["title"],
                "declared_spec_version": declared or None,
                "status": status,
                "notes": notes,
            }
        )
    summary: dict[str, int] = {}
    for entry in entries:
        summary[entry["status"]] = summary.get(entry["status"], 0) + 1
    return {
        "schema_version": SCHEMA_VERSION,
        "supported_versions": list(versions),
        "rules": entries,
        "summary": summary,
        "limitations": [
            "Compatibilidade é declarada, não validada contra um conversor externo.",
            LIMITATIONS["no_network"],
        ],
    }


def _write_json_atomic(path: Path, payload: Any) -> None:
    descriptor, temporary = tempfile.mkstemp(prefix=".detection-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        os.replace(temporary, path)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def export_package(package: Any, *, tests: Any = None, output_dir: Any = None) -> dict[str, Any]:
    """G-0900: exporta pacote aprovado em estrutura simples com manifesto e testes.

    A estrutura retornada contém ``manifest.json``, ``rules.json`` e
    ``tests.json``. Se ``output_dir`` for informado, os três arquivos são
    gravados de forma atômica apenas dentro daquele diretório local.
    """
    source = _dict(package, "package")
    rules = _package_rules(source)
    test_list = _package_rules(tests) if tests is not None else []
    manifest_source = source.get("manifest") if isinstance(source.get("manifest"), dict) else {}
    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "name": _text(manifest_source.get("name")) or _text(source.get("name")),
        "version": _text(manifest_source.get("version")) or _text(source.get("version")),
        "environment": _text(manifest_source.get("environment")) or _text(source.get("environment")),
        "rules": [
            {"id": rule["id"], "digest": _rule_fingerprint(rule)} for rule in rules
        ],
        "tests": [
            {"id": rule["id"], "digest": _rule_fingerprint(rule)} for rule in test_list
        ],
    }
    manifest["rules_digest"] = _digest(manifest["rules"])
    manifest["tests_digest"] = _digest(manifest["tests"])
    manifest["manifest_digest"] = _digest(manifest)
    files = {
        "manifest.json": _digest(manifest),
        "rules.json": _digest(rules),
        "tests.json": _digest(test_list),
    }
    export = {"manifest": manifest, "rules": rules, "tests": test_list, "files": files}
    written: list[str] = []
    if output_dir is not None:
        base = Path(_cap_text(output_dir, "output_dir")).resolve()
        base.mkdir(parents=True, exist_ok=True)
        if not base.is_dir():
            raise DetectionLifecycleError("output_dir não é um diretório")
        payloads = {
            "manifest.json": manifest,
            "rules.json": rules,
            "tests.json": test_list,
        }
        for name in sorted(payloads):
            target = _resolve_path(name, base)
            _write_json_atomic(target, payloads[name])
            written.append(str(target))
    return {
        "schema_version": SCHEMA_VERSION,
        "export": export,
        "written": written,
        "limitations": [
            "A exportação não implica aprovação nem implantação.",
            LIMITATIONS["no_auto_apply"],
        ],
    }
