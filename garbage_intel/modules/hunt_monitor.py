"""Monitores de hunting e gestão de fila de alertas — lote G01 (grupo G).

Criação de monitores (limiar, ausência, first-seen e taxa), comparação
de instantâneos de inventário (hosts, usuários, processos, DNS, portas,
software, serviços, registro e arquivos), supressão documentada de
ruído, tuning de limiar, agrupamento por causa raiz, priorização,
envelhecimento e escalonamento da fila de alertas, roteamento,
resumo diário, exportação e métrica de ruído.

Tudo é offline e só biblioteca padrão: as entradas são dicts e listas
já fornecidos pelo operador (resultados de monitores, inventários e
alertas coletados em hosts sob sua responsabilidade). Nenhuma função
faz requisição de rede, executa conteúdo ou escreve em disco, e as
entradas nunca são mutadas.

Limitação LGPD: este módulo só processa dados operacionais já
coletados pelo próprio operador. Nada aqui busca dados pessoais de
terceiros, nada sai do host e nada serve para doxxing.
"""

from __future__ import annotations

import copy
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError
from ..offline_common import stable_id

__all__ = [
    "create_threshold_monitor",
    "create_absence_monitor",
    "create_first_seen_monitor",
    "create_rate_monitor",
    "diff_monitor_results",
    "diff_host_inventory_snapshots",
    "diff_user_inventory_snapshots",
    "diff_process_inventory_snapshots",
    "diff_dns_resolutions",
    "diff_open_ports_snapshot",
    "diff_installed_software",
    "diff_running_services",
    "diff_registry_snapshot",
    "diff_file_listing_snapshot",
    "suppress_known_noise_alert",
    "tune_alert_threshold",
    "group_alerts_by_root_cause",
    "prioritize_alert_queue",
    "age_alert_queue",
    "escalate_stale_alerts",
    "acknowledge_alert_batch",
    "route_alert_to_owner",
    "render_alert_digest",
    "export_alert_history",
    "compute_alert_noise_ratio",
]

_MAX_ITEMS = 10000
_SEVERITIES = ("critica", "alta", "media", "baixa")
_SEVERITY_RANK = {"critica": 4, "alta": 3, "media": 2, "baixa": 1}
_THRESHOLD_OPERATORS = (">", ">=", "<", "<=", "==", "!=")
_NOISY_STATUSES = frozenset({"suppressed", "false_positive", "dismissed", "falso_positivo", "suprimido", "descartado"})
_CLOSED_STATUSES = frozenset({"acknowledged", "resolved", "closed", "reconhecido", "resolvido", "fechado"})


def _require_str(value: Any, field: str) -> str:
    """Valida que o valor é uma string não vazia e devolve sem espaços nas bordas."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} precisa ser uma string não vazia")
    return value.strip()


def _require_number(value: Any, field: str) -> int | float:
    """Valida que o valor é numérico (sem bool) e o devolve."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"{field} precisa ser numérico")
    return value


def _require_positive(value: Any, field: str) -> int | float:
    """Valida que o valor é numérico e maior que zero."""
    number = _require_number(value, field)
    if number <= 0:
        raise ValidationError(f"{field} precisa ser maior que zero")
    return number


def _require_list(value: Any, field: str) -> list[Any]:
    """Valida que o valor é uma lista dentro do limite de tamanho."""
    if not isinstance(value, list):
        raise ValidationError(f"{field} precisa ser uma lista")
    if len(value) > _MAX_ITEMS:
        raise ValidationError(f"{field} excede o limite de {_MAX_ITEMS} itens")
    return value


def _require_dict(value: Any, field: str) -> dict[str, Any]:
    """Valida que o valor é um dict."""
    if not isinstance(value, dict):
        raise ValidationError(f"{field} precisa ser um dict")
    return value


def _parse_ts(value: Any, field: str) -> datetime:
    """Converte string ISO 8601 (com ou sem 'Z') ou datetime em datetime com tz."""
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        text = value.strip().replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            raise ValidationError(f"{field} não é um timestamp ISO 8601 válido: {value!r}") from None
    else:
        raise ValidationError(f"{field} precisa ser um timestamp ISO 8601")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _iso_now() -> str:
    """Timestamp UTC atual em ISO 8601."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _check_severity(severity: str) -> str:
    """Valida a severidade contra o vocabulário conhecido."""
    value = _require_str(severity, "severity")
    if value.lower() not in _SEVERITIES:
        raise ValidationError(f"severity inválida: {value!r}; use uma de {list(_SEVERITIES)}")
    return value.lower()


def _monitor_base(monitor_type: str, name: str, severity: str) -> dict[str, Any]:
    """Monta o esqueleto comum de um monitor, com id estável."""
    spec = {"type": monitor_type, "name": _require_str(name, "name"), "severity": _check_severity(severity)}
    spec["id"] = stable_id(spec)
    spec["created_at"] = _iso_now()
    spec["enabled"] = True
    return spec


def _keyed(items: list[dict[str, Any]], key_fields: tuple[str, ...], label: str) -> dict[Any, dict[str, Any]]:
    """Indexa uma lista de dicts por chave composta; rejeita itens sem chave."""
    indexed: dict[Any, dict[str, Any]] = {}
    for item in items:
        _require_dict(item, label)
        key_parts = []
        for field in key_fields:
            value = item.get(field)
            if value is None or (isinstance(value, str) and not value.strip()):
                raise ValidationError(f"item de {label} sem campo obrigatório {field!r}: {item!r}")
            key_parts.append(value)
        key = key_parts[0] if len(key_parts) == 1 else tuple(key_parts)
        indexed[key] = item
    return indexed


def _field_changes(old: dict[str, Any], new: dict[str, Any], skip: set[str]) -> dict[str, dict[str, Any]]:
    """Compara dois dicts campo a campo e devolve {campo: {old, new}}."""
    changes: dict[str, dict[str, Any]] = {}
    for field in sorted(set(old) | set(new)):
        if field in skip:
            continue
        if old.get(field) != new.get(field):
            changes[field] = {"old": copy.deepcopy(old.get(field)), "new": copy.deepcopy(new.get(field))}
    return changes


def _diff_keyed(
    old_items: list[dict[str, Any]],
    new_items: list[dict[str, Any]],
    key_fields: tuple[str, ...],
    label: str,
) -> dict[str, Any]:
    """Diff genérico de inventários: adicionados, removidos e alterados por chave."""
    old_index = _keyed(_require_list(old_items, "old"), key_fields, label)
    new_index = _keyed(_require_list(new_items, "new"), key_fields, label)
    added = [copy.deepcopy(new_index[k]) for k in new_index if k not in old_index]
    removed = [copy.deepcopy(old_index[k]) for k in old_index if k not in new_index]
    changed = []
    for key in sorted(old_index, key=str):
        if key not in new_index:
            continue
        changes = _field_changes(old_index[key], new_index[key], set(key_fields))
        if changes:
            changed.append({"key": key, "changes": changes})
    return {"added": added, "removed": removed, "changed": changed,
            "added_count": len(added), "removed_count": len(removed), "changed_count": len(changed)}


# ---------------------------------------------------------------------------
# Criação de monitores
# ---------------------------------------------------------------------------


def create_threshold_monitor(
    name: str,
    metric: str,
    threshold: int | float,
    *,
    operator: str = ">",
    window_seconds: int = 300,
    severity: str = "media",
    description: str | None = None,
) -> dict[str, Any]:
    """Cria um monitor que dispara quando uma métrica cruza um limiar definido.

    ``operator`` compara o valor observado com ``threshold`` (``>``, ``>=``,
    ``<``, ``<=``, ``==`` ou ``!=``). ``window_seconds`` é a janela de
    agregação da métrica em segundos.
    """
    if operator not in _THRESHOLD_OPERATORS:
        raise ValidationError(f"operator inválido: {operator!r}; use um de {list(_THRESHOLD_OPERATORS)}")
    window = _require_positive(window_seconds, "window_seconds")
    spec = _monitor_base("threshold", name, severity)
    spec.update({
        "metric": _require_str(metric, "metric"),
        "threshold": _require_number(threshold, "threshold"),
        "operator": operator,
        "window_seconds": window,
        "description": description.strip() if isinstance(description, str) and description.strip() else None,
    })
    return spec


def create_absence_monitor(
    name: str,
    event: str,
    expected_interval_seconds: int | float,
    *,
    grace_seconds: int | float = 0,
    severity: str = "alta",
    description: str | None = None,
) -> dict[str, Any]:
    """Cria um monitor que dispara quando um evento esperado deixa de ocorrer.

    ``expected_interval_seconds`` é o intervalo máximo esperado entre duas
    ocorrências do evento; ``grace_seconds`` é a tolerância extra antes de
    considerar a ausência.
    """
    interval = _require_positive(expected_interval_seconds, "expected_interval_seconds")
    grace = _require_number(grace_seconds, "grace_seconds")
    if grace < 0:
        raise ValidationError("grace_seconds não pode ser negativo")
    spec = _monitor_base("absence", name, severity)
    spec.update({
        "event": _require_str(event, "event"),
        "expected_interval_seconds": interval,
        "grace_seconds": grace,
        "description": description.strip() if isinstance(description, str) and description.strip() else None,
    })
    return spec


def create_first_seen_monitor(
    name: str,
    field: str,
    *,
    known_values: list[Any] | None = None,
    severity: str = "media",
    description: str | None = None,
) -> dict[str, Any]:
    """Cria um monitor que dispara no primeiro aparecimento de um valor novo.

    ``field`` é o campo observado (ex.: ``process_name``) e
    ``known_values`` é a lista de valores já conhecidos, que não disparam.
    """
    known = _require_list(known_values, "known_values") if known_values is not None else []
    spec = _monitor_base("first_seen", name, severity)
    spec.update({
        "field": _require_str(field, "field"),
        "known_values": sorted({str(v) for v in known}),
        "description": description.strip() if isinstance(description, str) and description.strip() else None,
    })
    return spec


def create_rate_monitor(
    name: str,
    event: str,
    max_events: int,
    window_seconds: int,
    *,
    severity: str = "alta",
    description: str | None = None,
) -> dict[str, Any]:
    """Cria um monitor que dispara quando a taxa de eventos excede o limite.

    Dispara quando mais de ``max_events`` ocorrências de ``event`` aparecem
    dentro de ``window_seconds`` segundos.
    """
    if isinstance(max_events, bool) or not isinstance(max_events, int) or max_events < 1:
        raise ValidationError("max_events precisa ser um inteiro maior que zero")
    window = _require_positive(window_seconds, "window_seconds")
    spec = _monitor_base("rate", name, severity)
    spec.update({
        "event": _require_str(event, "event"),
        "max_events": max_events,
        "window_seconds": window,
        "description": description.strip() if isinstance(description, str) and description.strip() else None,
    })
    return spec


# ---------------------------------------------------------------------------
# Diffs de resultados e inventários
# ---------------------------------------------------------------------------


def _normalize_monitor_run(run: Any, label: str) -> dict[str, dict[str, Any]]:
    """Normaliza uma execução de monitor para {nome: resultado}."""
    if isinstance(run, dict):
        results = run.get("results", run)
    else:
        results = run
    if isinstance(results, dict):
        mapping = {}
        for name, result in results.items():
            _require_dict(result, f"{label}[{name!r}]")
            mapping[_require_str(name, "nome do monitor")] = result
        return mapping
    _require_list(results, label)
    mapping = {}
    for result in results:
        _require_dict(result, label)
        name = result.get("monitor") or result.get("name")
        mapping[_require_str(name, "monitor/name")] = result
    return mapping


def diff_monitor_results(run_a: dict[str, Any] | list[dict[str, Any]], run_b: dict[str, Any] | list[dict[str, Any]]) -> dict[str, Any]:
    """Compara resultados de duas execuções do mesmo monitor e lista mudanças.

    Cada execução pode ser um dict ``{nome: resultado}`` ou uma lista de
    resultados com ``monitor``/``name``, ``triggered`` e ``value``.
    Devolve monitores adicionados, removidos, alterados (com os campos que
    mudaram) e os que ficaram iguais.
    """
    first = _normalize_monitor_run(run_a, "run_a")
    second = _normalize_monitor_run(run_b, "run_b")
    added = sorted(set(second) - set(first))
    removed = sorted(set(first) - set(second))
    changed: list[dict[str, Any]] = []
    unchanged: list[str] = []
    for name in sorted(set(first) & set(second)):
        diffs: dict[str, dict[str, Any]] = {}
        for field in sorted(set(first[name]) | set(second[name])):
            if field in {"monitor", "name"}:
                continue
            if first[name].get(field) != second[name].get(field):
                diffs[field] = {"old": copy.deepcopy(first[name].get(field)), "new": copy.deepcopy(second[name].get(field))}
        if diffs:
            changed.append({"monitor": name, "changes": diffs})
        else:
            unchanged.append(name)
    return {"added": added, "removed": removed, "changed": changed, "unchanged": unchanged,
            "added_count": len(added), "removed_count": len(removed),
            "changed_count": len(changed), "unchanged_count": len(unchanged)}


def diff_host_inventory_snapshots(old_hosts: list[dict[str, Any]], new_hosts: list[dict[str, Any]]) -> dict[str, Any]:
    """Compara dois instantâneos de inventário de hosts e lista diferenças.

    Cada host é um dict com ``hostname`` (ou ``host``/``id``) e demais
    campos (SO, IPs, último visto...). Devolve adicionados, removidos e
    alterados com os campos que mudaram.
    """
    for hosts in (old_hosts, new_hosts):
        for host in _require_list(hosts, "hosts"):
            _require_dict(host, "host")
            if not (host.get("hostname") or host.get("host") or host.get("id")):
                raise ValidationError(f"host sem identificador (hostname/host/id): {host!r}")
    normalized_old = [{**h, "_key": h.get("hostname") or h.get("host") or h.get("id")} for h in old_hosts]
    normalized_new = [{**h, "_key": h.get("hostname") or h.get("host") or h.get("id")} for h in new_hosts]
    result = _diff_keyed(normalized_old, normalized_new, ("_key",), "hosts")
    for entry in result["added"] + result["removed"]:
        entry.pop("_key", None)
    for entry in result["changed"]:
        entry["host"] = entry.pop("key")
    return result


def diff_user_inventory_snapshots(old_users: list[dict[str, Any]], new_users: list[dict[str, Any]]) -> dict[str, Any]:
    """Compara dois instantâneos de inventário de usuários e lista diferenças.

    Cada usuário é um dict com ``username`` (ou ``user``) e demais campos
    (grupos, último logon, status...).
    """
    for users in (old_users, new_users):
        for user in _require_list(users, "users"):
            _require_dict(user, "user")
            if not (user.get("username") or user.get("user")):
                raise ValidationError(f"usuário sem identificador (username/user): {user!r}")
    normalized_old = [{**u, "_key": u.get("username") or u.get("user")} for u in old_users]
    normalized_new = [{**u, "_key": u.get("username") or u.get("user")} for u in new_users]
    result = _diff_keyed(normalized_old, normalized_new, ("_key",), "users")
    for entry in result["added"] + result["removed"]:
        entry.pop("_key", None)
    for entry in result["changed"]:
        entry["username"] = entry.pop("key")
    return result


def diff_process_inventory_snapshots(old_processes: list[dict[str, Any]], new_processes: list[dict[str, Any]]) -> dict[str, Any]:
    """Compara dois instantâneos de processos em execução e lista diferenças.

    Cada processo é um dict com ``host`` e ``pid`` (a chave) e demais campos
    (nome, linha de comando, usuário, processo pai...).
    """
    result = _diff_keyed(_require_list(old_processes, "old_processes"), _require_list(new_processes, "new_processes"),
                        ("host", "pid"), "processes")
    for entry in result["changed"]:
        entry["host"], entry["pid"] = entry.pop("key")
    return result


def _normalize_dns(snapshot: Any, label: str) -> dict[str, set[str]]:
    """Normaliza um instantâneo DNS para {domínio: {ips}}."""
    mapping: dict[str, set[str]] = {}
    if isinstance(snapshot, dict):
        items = snapshot.items()
        for domain, ips in items:
            if isinstance(ips, str):
                ips = [ips]
            mapping[_require_str(domain, "domínio")] = {str(ip) for ip in _require_list(ips, f"ips de {domain!r}")}
        return mapping
    for entry in _require_list(snapshot, label):
        _require_dict(entry, label)
        domain = _require_str(entry.get("domain"), "domain")
        ips = entry.get("ips") or entry.get("ip") or entry.get("addresses") or []
        if isinstance(ips, str):
            ips = [ips]
        mapping[domain] = {str(ip) for ip in _require_list(ips, f"ips de {domain!r}")}
    return mapping


def diff_dns_resolutions(old_resolutions: Any, new_resolutions: Any) -> dict[str, Any]:
    """Compara resoluções DNS entre dois períodos e lista domínios novos ou sumidos.

    Aceita dict ``{domínio: [ips]}`` ou lista de ``{domain, ips}``.
    Devolve domínios adicionados, removidos e os que mudaram de IPs.
    """
    old = _normalize_dns(old_resolutions, "old_resolutions")
    new = _normalize_dns(new_resolutions, "new_resolutions")
    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    changed = []
    for domain in sorted(set(old) & set(new)):
        added_ips = sorted(new[domain] - old[domain])
        removed_ips = sorted(old[domain] - new[domain])
        if added_ips or removed_ips:
            changed.append({"domain": domain, "added_ips": added_ips, "removed_ips": removed_ips})
    return {"added_domains": added, "removed_domains": removed, "changed": changed,
            "added_count": len(added), "removed_count": len(removed), "changed_count": len(changed)}


def _normalize_ports(snapshot: Any, label: str) -> dict[str, dict[int, str | None]]:
    """Normaliza um instantâneo de portas para {host: {porta: serviço}}."""
    mapping: dict[str, dict[int, str | None]] = {}
    if isinstance(snapshot, dict):
        for host, ports in snapshot.items():
            host = _require_str(host, "host")
            mapping[host] = {}
            for entry in _require_list(ports, f"portas de {host!r}"):
                if isinstance(entry, dict):
                    port = entry.get("port")
                    mapping[host][int(port)] = entry.get("service")
                else:
                    mapping[host][int(entry)] = None
        return mapping
    for entry in _require_list(snapshot, label):
        _require_dict(entry, label)
        host = _require_str(entry.get("host"), "host")
        port = entry.get("port")
        if port is None:
            raise ValidationError(f"entrada de porta sem campo 'port': {entry!r}")
        mapping.setdefault(host, {})[int(port)] = entry.get("service")
    return mapping


def diff_open_ports_snapshot(old_ports: Any, new_ports: Any) -> dict[str, Any]:
    """Compara instantâneos de portas abertas por host e lista mudanças.

    Aceita dict ``{host: [portas]}`` ou lista de ``{host, port, service}``.
    Devolve hosts adicionados/removidos e, por host, portas abertas,
    fechadas e serviços alterados.
    """
    old = _normalize_ports(old_ports, "old_ports")
    new = _normalize_ports(new_ports, "new_ports")
    added_hosts = sorted(set(new) - set(old))
    removed_hosts = sorted(set(old) - set(new))
    changed: list[dict[str, Any]] = []
    for host in sorted(set(old) & set(new)):
        opened = sorted(new[host].keys() - old[host].keys())
        closed = sorted(old[host].keys() - new[host].keys())
        service_changes = [{"port": p, "old": old[host][p], "new": new[host][p]}
                           for p in sorted(set(old[host]) & set(new[host])) if old[host][p] != new[host][p]]
        if opened or closed or service_changes:
            changed.append({"host": host, "opened_ports": opened, "closed_ports": closed,
                            "service_changes": service_changes})
    return {"added_hosts": added_hosts, "removed_hosts": removed_hosts, "changed": changed,
            "added_count": len(added_hosts), "removed_count": len(removed_hosts),
            "changed_count": len(changed)}


def diff_installed_software(old_software: list[dict[str, Any]], new_software: list[dict[str, Any]]) -> dict[str, Any]:
    """Compara listas de software instalado e lista adições e remoções.

    Cada item é um dict com ``host`` e ``name`` (a chave) e ``version``.
    Mudança de versão aparece em ``changed``.
    """
    result = _diff_keyed(_require_list(old_software, "old_software"), _require_list(new_software, "new_software"),
                        ("host", "name"), "software")
    for entry in result["changed"]:
        entry["host"], entry["name"] = entry.pop("key")
    return result


def diff_running_services(old_services: list[dict[str, Any]], new_services: list[dict[str, Any]]) -> dict[str, Any]:
    """Compara serviços em execução entre dois instantâneos e lista mudanças.

    Cada serviço é um dict com ``host`` e ``name`` (ou ``service``) e
    demais campos (estado, binário...).
    """
    def _norm(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = []
        for item in _require_list(items, "services"):
            _require_dict(item, "service")
            name = item.get("name") or item.get("service")
            if not name:
                raise ValidationError(f"serviço sem identificador (name/service): {item!r}")
            out.append({**item, "_key_name": name})
        return out

    result = _diff_keyed(_norm(old_services), _norm(new_services), ("host", "_key_name"), "services")
    for entry in result["added"] + result["removed"]:
        entry.pop("_key_name", None)
    for entry in result["changed"]:
        entry["host"], entry["name"] = entry.pop("key")
        entry["changes"].pop("_key_name", None)
    return result


def diff_registry_snapshot(old_keys: Any, new_keys: Any) -> dict[str, Any]:
    """Compara instantâneos de chaves de registro e lista alterações.

    Aceita dict ``{caminho: valor}`` ou lista de ``{key, value, type}``.
    Devolve chaves adicionadas, removidas e com valor/tipo alterado.
    """
    def _norm(snapshot: Any, label: str) -> dict[str, dict[str, Any]]:
        mapping: dict[str, dict[str, Any]] = {}
        if isinstance(snapshot, dict):
            for key, value in snapshot.items():
                mapping[_require_str(key, "chave de registro")] = {"value": value}
            return mapping
        for entry in _require_list(snapshot, label):
            _require_dict(entry, label)
            key = _require_str(entry.get("key") or entry.get("path"), "key/path")
            mapping[key] = {"value": entry.get("value"), "type": entry.get("type")}
        return mapping

    old = _norm(old_keys, "old_keys")
    new = _norm(new_keys, "new_keys")
    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    changed = []
    for key in sorted(set(old) & set(new)):
        if old[key] != new[key]:
            changed.append({"key": key, "old": copy.deepcopy(old[key]), "new": copy.deepcopy(new[key])})
    return {"added": added, "removed": removed, "changed": changed,
            "added_count": len(added), "removed_count": len(removed), "changed_count": len(changed)}


def diff_file_listing_snapshot(old_files: list[dict[str, Any]], new_files: list[dict[str, Any]]) -> dict[str, Any]:
    """Compara listagens de arquivos de um diretório e lista mudanças.

    Cada arquivo é um dict com ``path`` (a chave) e ``size``, ``sha256``
    e/ou ``mtime``. Mudança de hash, tamanho ou data aparece em
    ``changed`` com os campos alterados.
    """
    result = _diff_keyed(_require_list(old_files, "old_files"), _require_list(new_files, "new_files"),
                        ("path",), "files")
    for entry in result["changed"]:
        entry["path"] = entry.pop("key")
    return result


# ---------------------------------------------------------------------------
# Supressão, tuning e fila de alertas
# ---------------------------------------------------------------------------


def suppress_known_noise_alert(
    alert_id: str,
    rule: str,
    reason: str,
    analyst: str,
    *,
    expires_at: str | None = None,
    now: str | None = None,
) -> dict[str, Any]:
    """Registra supressão documentada de alerta sabidamente ruidoso.

    A supressão exige motivo e analista (auditoria) e pode ter expiração;
    sem ``expires_at`` ela vale por tempo indeterminado e deve ser revisada.
    """
    alert = _require_str(alert_id, "alert_id")
    _require_str(rule, "rule")
    _require_str(reason, "reason")
    _require_str(analyst, "analyst")
    created = _parse_ts(now, "now") if now is not None else datetime.now(timezone.utc)
    expiry = _parse_ts(expires_at, "expires_at") if expires_at is not None else None
    if expiry is not None and expiry <= created:
        raise ValidationError("expires_at precisa ser posterior à criação da supressão")
    record = {
        "alert_id": alert, "rule": rule.strip(), "reason": reason.strip(),
        "analyst": analyst.strip(), "status": "active",
        "created_at": created.isoformat().replace("+00:00", "Z"),
        "expires_at": expiry.isoformat().replace("+00:00", "Z") if expiry else None,
    }
    record["suppression_id"] = stable_id({k: v for k, v in record.items() if k != "suppression_id"})
    return record


def tune_alert_threshold(
    history: list[dict[str, Any]],
    current_threshold: int | float,
    *,
    target_false_positive_rate: float = 0.10,
    min_samples: int = 10,
) -> dict[str, Any]:
    """Ajusta limiar de alerta a partir do histórico de falsos positivos.

    ``history`` é a lista de eventos que dispararam o alerta, cada um com
    ``value`` (numérico) e ``false_positive`` (bool). Para cada valor
    candidato a limiar, calcula a taxa de falsos positivos entre os eventos
    com valor maior ou igual ao candidato e sugere o menor limiar (mais
    sensível) cuja taxa fique dentro de ``target_false_positive_rate``.
    Com menos de ``min_samples`` amostras, mantém o limiar atual.
    """
    _require_list(history, "history")
    current = _require_number(current_threshold, "current_threshold")
    target = _require_number(target_false_positive_rate, "target_false_positive_rate")
    if not 0 <= target <= 1:
        raise ValidationError("target_false_positive_rate precisa estar entre 0 e 1")
    if isinstance(min_samples, bool) or not isinstance(min_samples, int) or min_samples < 1:
        raise ValidationError("min_samples precisa ser um inteiro maior que zero")
    samples = []
    for event in history:
        _require_dict(event, "history")
        samples.append((_require_number(event.get("value"), "value"), bool(event.get("false_positive", False))))
    if len(samples) < min_samples:
        return {"current_threshold": current, "suggested_threshold": current,
                "changed": False, "reason": "amostras insuficientes",
                "samples": len(samples), "min_samples": min_samples,
                "current_false_positive_rate": None, "suggested_false_positive_rate": None}

    def fp_rate(threshold: int | float) -> float | None:
        fired = [fp for value, fp in samples if value >= threshold]
        if not fired:
            return None
        return sum(fired) / len(fired)

    current_rate = fp_rate(current)
    best: int | float | None = None
    best_rate: float | None = None
    for candidate in sorted({value for value, _ in samples}):
        rate = fp_rate(candidate)
        if rate is not None and rate <= target:
            best, best_rate = candidate, rate
            break
    if best is None:
        best = max(value for value, _ in samples)
        best_rate = fp_rate(best)
    return {"current_threshold": current, "suggested_threshold": best,
            "changed": best != current, "reason": "ajuste pelo histórico de falsos positivos",
            "samples": len(samples), "min_samples": min_samples,
            "current_false_positive_rate": current_rate,
            "suggested_false_positive_rate": best_rate,
            "alerts_at_suggested": sum(1 for value, _ in samples if value >= best)}


def group_alerts_by_root_cause(alerts: list[dict[str, Any]], *, group_by: tuple[str, ...] = ("entity", "rule")) -> list[dict[str, Any]]:
    """Agrupa alertas que provavelmente têm a mesma causa raiz.

    Por padrão agrupa por entidade afetada + regra. ``group_by`` pode
    listar outros campos (ex.: ``("source", "signature")``). Cada grupo
    traz os ids dos alertas, contagem, severidade máxima e janela de tempo.
    """
    _require_list(alerts, "alerts")
    if not group_by:
        raise ValidationError("group_by não pode ser vazio")
    groups: dict[tuple[Any, ...], dict[str, Any]] = {}
    for alert in alerts:
        _require_dict(alert, "alert")
        key = tuple(alert.get(field) for field in group_by)
        bucket = groups.setdefault(key, {"group_key": {field: alert.get(field) for field in group_by},
                                         "alert_ids": [], "count": 0, "max_severity": "baixa",
                                         "first_seen": None, "last_seen": None, "sources": set()})
        alert_id = alert.get("id") or alert.get("alert_id")
        bucket["alert_ids"].append(alert_id)
        bucket["count"] += 1
        severity = str(alert.get("severity", "baixa")).lower()
        if _SEVERITY_RANK.get(severity, 0) > _SEVERITY_RANK.get(bucket["max_severity"], 0):
            bucket["max_severity"] = severity
        if alert.get("source"):
            bucket["sources"].add(alert["source"])
        created = alert.get("created_at") or alert.get("timestamp")
        if created:
            try:
                stamp = _parse_ts(created, "created_at")
            except ValidationError:
                stamp = None
            if stamp is not None:
                iso = stamp.isoformat().replace("+00:00", "Z")
                if bucket["first_seen"] is None or iso < bucket["first_seen"]:
                    bucket["first_seen"] = iso
                if bucket["last_seen"] is None or iso > bucket["last_seen"]:
                    bucket["last_seen"] = iso
    result = []
    for bucket in groups.values():
        bucket["sources"] = sorted(bucket["sources"])
        result.append(bucket)
    result.sort(key=lambda g: (-g["count"], -_SEVERITY_RANK.get(g["max_severity"], 0)))
    return result


def _alert_age(alert: dict[str, Any], now_dt: datetime) -> float | None:
    """Idade de um alerta em segundos, ou None sem timestamp válido."""
    created = alert.get("created_at") or alert.get("timestamp")
    if not created:
        return None
    try:
        return (now_dt - _parse_ts(created, "created_at")).total_seconds()
    except ValidationError:
        return None


def prioritize_alert_queue(alerts: list[dict[str, Any]], *, now: str | datetime | None = None) -> list[dict[str, Any]]:
    """Ordena a fila de alertas por severidade, idade e entidade afetada.

    A pontuação é ``rank(severidade) * 1_000_000 + idade em segundos``:
    severidade manda primeiro e, dentro dela, o alerta mais antigo.
    Cada cópia devolvida ganha ``priority_rank`` e ``priority_score``.
    """
    now_dt = _parse_ts(now, "now") if now is not None else datetime.now(timezone.utc)
    scored: list[dict[str, Any]] = []
    for alert in _require_list(alerts, "alerts"):
        _require_dict(alert, "alert")
        severity = str(alert.get("severity", "baixa")).lower()
        rank = _SEVERITY_RANK.get(severity, 0)
        age = _alert_age(alert, now_dt)
        age = age if age is not None and age > 0 else 0.0
        item = copy.deepcopy(alert)
        item["priority_score"] = rank * 1_000_000 + age
        scored.append(item)
    scored.sort(key=lambda a: (-a["priority_score"], str(a.get("entity") or a.get("host") or "")))
    for position, item in enumerate(scored, start=1):
        item["priority_rank"] = position
    return scored


def age_alert_queue(alerts: list[dict[str, Any]], now: str | datetime, *, stale_after_seconds: int | float = 86400) -> list[dict[str, Any]]:
    """Calcula a idade de cada alerta pendente e sinaliza os mais antigos.

    Devolve cópias ordenadas do mais antigo para o mais novo, cada uma com
    ``age_seconds`` e ``stale`` (idade acima de ``stale_after_seconds``).
    Alertas sem timestamp válido recebem ``age_seconds`` None e não são
    marcados como parados.
    """
    now_dt = _parse_ts(now, "now")
    stale_limit = _require_positive(stale_after_seconds, "stale_after_seconds")
    aged: list[dict[str, Any]] = []
    for alert in _require_list(alerts, "alerts"):
        _require_dict(alert, "alert")
        item = copy.deepcopy(alert)
        age = _alert_age(alert, now_dt)
        item["age_seconds"] = age
        item["stale"] = age is not None and age > stale_limit
        aged.append(item)
    aged.sort(key=lambda a: (a["age_seconds"] is None, -(a["age_seconds"] or 0)))
    return aged


def escalate_stale_alerts(
    alerts: list[dict[str, Any]],
    now: str | datetime,
    *,
    stale_after_seconds: int | float = 86400,
    from_level: str = "tier1",
    to_level: str = "tier2",
) -> list[dict[str, Any]]:
    """Escala alertas parados há muito tempo sem triagem.

    Só escala alertas parados (idade acima de ``stale_after_seconds``) e
    ainda abertos (sem reconhecimento, resolução, fechamento ou marcação
    de falso positivo/supressão). Devolve um registro de escalonamento
    por alerta, sem alterar a lista de entrada.
    """
    now_dt = _parse_ts(now, "now")
    stale_limit = _require_positive(stale_after_seconds, "stale_after_seconds")
    source = _require_str(from_level, "from_level")
    target = _require_str(to_level, "to_level")
    if source == target:
        raise ValidationError("from_level e to_level precisam ser diferentes")
    escalations: list[dict[str, Any]] = []
    for alert in _require_list(alerts, "alerts"):
        _require_dict(alert, "alert")
        status = str(alert.get("status", "open")).lower()
        if status in _CLOSED_STATUSES or status in _NOISY_STATUSES:
            continue
        age = _alert_age(alert, now_dt)
        if age is None or age <= stale_limit:
            continue
        escalations.append({
            "alert_id": alert.get("id") or alert.get("alert_id"),
            "age_seconds": age,
            "from_level": source,
            "to_level": target,
            "reason": f"alerta parado há {age:.0f}s sem triagem",
            "escalated_at": now_dt.isoformat().replace("+00:00", "Z"),
        })
    return escalations


def acknowledge_alert_batch(
    alerts: list[dict[str, Any]],
    alert_ids: list[str],
    analyst: str,
    *,
    note: str | None = None,
    now: str | None = None,
) -> dict[str, Any]:
    """Registra reconhecimento em lote de alertas por um analista.

    Devolve os ids reconhecidos, os não encontrados e a lista de alertas
    atualizada (cópias com ``status`` = ``acknowledged``). A lista de
    entrada não é alterada.
    """
    _require_list(alerts, "alerts")
    _require_list(alert_ids, "alert_ids")
    _require_str(analyst, "analyst")
    if not alert_ids:
        raise ValidationError("alert_ids não pode ser vazio")
    stamp = _parse_ts(now, "now") if now is not None else datetime.now(timezone.utc)
    stamp_iso = stamp.isoformat().replace("+00:00", "Z")
    wanted = {_require_str(alert_id, "alert_id") for alert_id in alert_ids}
    acknowledged: list[str] = []
    updated: list[dict[str, Any]] = []
    for alert in alerts:
        _require_dict(alert, "alert")
        item = copy.deepcopy(alert)
        alert_id = str(alert.get("id") or alert.get("alert_id") or "")
        if alert_id in wanted:
            item["status"] = "acknowledged"
            item["acknowledged_by"] = analyst.strip()
            item["acknowledged_at"] = stamp_iso
            if note:
                item["acknowledgement_note"] = note
            acknowledged.append(alert_id)
        updated.append(item)
    not_found = sorted(wanted - set(acknowledged))
    return {"acknowledged": sorted(acknowledged), "not_found": not_found,
            "analyst": analyst.strip(), "acknowledged_at": stamp_iso,
            "note": note, "updated_alerts": updated,
            "acknowledged_count": len(acknowledged)}


def route_alert_to_owner(alert: dict[str, Any], owners: dict[str, Any] | list[dict[str, Any]]) -> dict[str, Any]:
    """Encaminha alerta ao responsável pelo ativo afetado.

    ``owners`` pode ser um dict ``{ativo: {owner, contact}}`` ou uma lista
    de dicts com ``asset``/``host``, ``owner`` e ``contact``. Sem dono
    cadastrado, devolve ``routed`` False com o motivo.
    """
    _require_dict(alert, "alert")
    asset = alert.get("entity") or alert.get("host") or alert.get("asset")
    alert_id = alert.get("id") or alert.get("alert_id")
    if not asset:
        raise ValidationError("alert precisa de entity/host/asset para roteamento")
    mapping: dict[str, dict[str, Any]] = {}
    if isinstance(owners, dict):
        for key, value in owners.items():
            mapping[str(key)] = value if isinstance(value, dict) else {"owner": value}
    else:
        for entry in _require_list(owners, "owners"):
            _require_dict(entry, "owner")
            key = entry.get("asset") or entry.get("host") or entry.get("entity")
            if key:
                mapping[str(key)] = entry
    owner = mapping.get(str(asset))
    if owner is None:
        return {"alert_id": alert_id, "asset": asset, "owner": None, "contact": None,
                "routed": False, "reason": f"sem responsável cadastrado para {asset}"}
    return {"alert_id": alert_id, "asset": asset,
            "owner": owner.get("owner"), "contact": owner.get("contact"),
            "routed": True, "reason": "encaminhado ao responsável pelo ativo"}


def render_alert_digest(alerts: list[dict[str, Any]], period_label: str, *, now: str | None = None) -> dict[str, Any]:
    """Gera resumo diário dos alertas com contagens por severidade e fonte.

    Devolve o resumo estruturado (totais, por severidade, por fonte,
    entidades mais afetadas e janela de tempo) e o mesmo conteúdo em
    Markdown no campo ``text``.
    """
    _require_list(alerts, "alerts")
    label = _require_str(period_label, "period_label")
    by_severity: dict[str, int] = {s: 0 for s in _SEVERITIES}
    by_source: dict[str, int] = {}
    by_entity: dict[str, int] = {}
    stamps: list[str] = []
    for alert in alerts:
        _require_dict(alert, "alert")
        severity = str(alert.get("severity", "baixa")).lower()
        by_severity[severity] = by_severity.get(severity, 0) + 1
        source = str(alert.get("source") or "desconhecida")
        by_source[source] = by_source.get(source, 0) + 1
        entity = str(alert.get("entity") or alert.get("host") or "desconhecida")
        by_entity[entity] = by_entity.get(entity, 0) + 1
        created = alert.get("created_at") or alert.get("timestamp")
        if created:
            stamps.append(str(created))
    top_entities = [{"entity": entity, "count": count}
                    for entity, count in sorted(by_entity.items(), key=lambda kv: (-kv[1], kv[0]))[:5]]
    lines = [f"# Resumo de alertas — {label}", "", f"Total: {len(alerts)} alerta(s).", "",
             "## Por severidade"]
    for severity in _SEVERITIES:
        lines.append(f"- {severity}: {by_severity.get(severity, 0)}")
    lines.append("")
    lines.append("## Por fonte")
    for source in sorted(by_source):
        lines.append(f"- {source}: {by_source[source]}")
    lines.append("")
    lines.append("## Entidades mais afetadas")
    for entry in top_entities:
        lines.append(f"- {entry['entity']}: {entry['count']}")
    digest = {"period": label, "generated_at": now or _iso_now(), "total": len(alerts),
              "by_severity": by_severity, "by_source": by_source,
              "top_entities": top_entities,
              "first_alert": min(stamps) if stamps else None,
              "last_alert": max(stamps) if stamps else None,
              "text": "\n".join(lines)}
    return digest


def export_alert_history(
    alerts: list[dict[str, Any]],
    start: str | datetime,
    end: str | datetime,
    *,
    severities: list[str] | None = None,
) -> dict[str, Any]:
    """Exporta o histórico de alertas filtrado por período e severidade.

    Filtra por ``created_at`` dentro de ``[start, end]`` e, se informado,
    por severidade. Devolve os alertas ordenados por data de criação.
    """
    start_dt = _parse_ts(start, "start")
    end_dt = _parse_ts(end, "end")
    if end_dt < start_dt:
        raise ValidationError("end precisa ser posterior a start")
    wanted: set[str] | None = None
    if severities is not None:
        wanted = {_check_severity(s) for s in _require_list(severities, "severities")}
    exported: list[dict[str, Any]] = []
    for alert in _require_list(alerts, "alerts"):
        _require_dict(alert, "alert")
        created = alert.get("created_at") or alert.get("timestamp")
        if not created:
            continue
        try:
            stamp = _parse_ts(created, "created_at")
        except ValidationError:
            continue
        if not (start_dt <= stamp <= end_dt):
            continue
        if wanted is not None and str(alert.get("severity", "baixa")).lower() not in wanted:
            continue
        exported.append(copy.deepcopy(alert))
    exported.sort(key=lambda a: str(a.get("created_at") or a.get("timestamp") or ""))
    return {"start": start_dt.isoformat().replace("+00:00", "Z"),
            "end": end_dt.isoformat().replace("+00:00", "Z"),
            "severities": sorted(wanted) if wanted is not None else None,
            "count": len(exported), "alerts": exported}


def compute_alert_noise_ratio(alerts: list[dict[str, Any]], *, start: str | datetime | None = None, end: str | datetime | None = None) -> dict[str, Any]:
    """Calcula a proporção de alertas ruidosos sobre o total no período.

    Ruído é o alerta com status de supressão, falso positivo ou descarte,
    ou marcado com ``noisy``/``false_positive`` verdadeiro. Com período
    informado, só conta alertas com ``created_at`` dentro dele.
    """
    start_dt = _parse_ts(start, "start") if start is not None else None
    end_dt = _parse_ts(end, "end") if end is not None else None
    if start_dt and end_dt and end_dt < start_dt:
        raise ValidationError("end precisa ser posterior a start")
    total = 0
    noisy = 0
    for alert in _require_list(alerts, "alerts"):
        _require_dict(alert, "alert")
        if start_dt or end_dt:
            created = alert.get("created_at") or alert.get("timestamp")
            if not created:
                continue
            try:
                stamp = _parse_ts(created, "created_at")
            except ValidationError:
                continue
            if start_dt and stamp < start_dt:
                continue
            if end_dt and stamp > end_dt:
                continue
        total += 1
        status = str(alert.get("status", "")).lower()
        if status in _NOISY_STATUSES or alert.get("noisy") is True or alert.get("false_positive") is True:
            noisy += 1
    ratio = (noisy / total) if total else 0.0
    return {"total": total, "noisy": noisy, "informative": total - noisy,
            "noise_ratio": ratio,
            "period": {"start": start_dt.isoformat().replace("+00:00", "Z") if start_dt else None,
                       "end": end_dt.isoformat().replace("+00:00", "Z") if end_dt else None}}
