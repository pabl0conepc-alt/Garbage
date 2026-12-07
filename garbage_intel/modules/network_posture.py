"""Postura de segurança da rede do operador — lote H02 (grupo H).

Agrega apenas inventários, achados e varreduras fornecidos pelo
próprio operador (hosts, portas, serviços, achados de auditoria,
agendas de varredura). Tudo é offline e somente leitura: as
funções recebem listas/dicts em memória e devolvem snapshots,
diffs, pontuações, rankings e relatórios. Nenhuma rede é acessada
e nenhum host é sondado.

Limitação LGPD: este módulo só processa dados da rede do próprio
operador, sob sua responsabilidade. Nada aqui busca dados de
terceiros, nada sai do host e nada serve para doxxing.
"""

from __future__ import annotations

import re
from datetime import date, datetime
from typing import Any

from ..errors import ValidationError
from ..offline_common import stable_id

_MAX_ITEMS = 100_000

_SEVERITY_RANK = {"alta": 3, "media": 2, "baixa": 1, "info": 0}
_SEVERITY_WEIGHT = {"alta": 10, "media": 5, "baixa": 2, "info": 0}

# Pesos de exposição por porta/serviço conhecido.
_PORT_WEIGHTS = {
    21: 8, 22: 3, 23: 10, 25: 4, 53: 3, 80: 4, 110: 5, 143: 5,
    443: 2, 445: 9, 1433: 8, 1521: 8, 3306: 8, 3389: 9, 5432: 8,
    5900: 8, 6379: 8, 8080: 5, 8443: 4, 27017: 8, 9200: 7, 11211: 8,
    161: 6, 69: 7, 111: 7, 2049: 7, 5060: 5,
}

# Mapeamento de achados para controles CIS/NIST (resumo).
_COMPLIANCE_MAP: dict[str, dict[str, str]] = {
    "open_telnet": {"cis": "CIS 2.2.4", "nist": "NIST AC-17(8)"},
    "open_ftp": {"cis": "CIS 2.2.4", "nist": "NIST AC-17(8)"},
    "open_rdp": {"cis": "CIS 2.2.4", "nist": "NIST AC-17(2)"},
    "open_smb": {"cis": "CIS 2.2.4", "nist": "NIST AC-17(2)"},
    "weak_password": {"cis": "CIS 5.4.1", "nist": "NIST IA-5"},
    "no_mfa": {"cis": "CIS 6.1.2", "nist": "NIST IA-2"},
    "unpatched": {"cis": "CIS 7.1", "nist": "NIST SI-2"},
    "default_credential": {"cis": "CIS 5.4.1", "nist": "NIST IA-5"},
    "open_database": {"cis": "CIS 3.3", "nist": "NIST SC-7"},
    "no_firewall": {"cis": "CIS 3.3", "nist": "NIST SC-7"},
    "exposed_admin": {"cis": "CIS 3.3", "nist": "NIST AC-6"},
    "weak_tls": {"cis": "CIS 3.10", "nist": "NIST SC-8"},
    "no_logging": {"cis": "CIS 8.2", "nist": "NIST AU-2"},
    "no_backup": {"cis": "CIS 11.1", "nist": "NIST CP-9"},
    "open_snmp": {"cis": "CIS 2.2.4", "nist": "NIST CM-7"},
}


def _require_list(value: Any, what: str) -> list[Any]:
    """Valida que a entrada é uma lista dentro do limite."""
    if not isinstance(value, list):
        raise ValidationError(f"{what} precisa ser uma lista")
    if len(value) > _MAX_ITEMS:
        raise ValidationError(f"{what} excede o limite de {_MAX_ITEMS} itens")
    return value


def _require_mapping(value: Any, what: str) -> dict[str, Any]:
    """Valida que a entrada é um dicionário."""
    if not isinstance(value, dict):
        raise ValidationError(f"{what} precisa ser um dicionário")
    return value


def _parse_date(value: Any) -> date | None:
    """Converte data/datetime ISO para date."""
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value.strip()).date()
        except ValueError:
            return None
    return None


def _host_key(host: dict[str, Any]) -> str:
    """Identificador canônico de um host no inventário."""
    return str(host.get("ip") or host.get("hostname") or host.get("name") or "?").strip()


def _ports_of(host: dict[str, Any]) -> list[int]:
    """Lista de portas abertas de um host, normalizada."""
    ports = host.get("ports") or host.get("open_ports") or []
    result: list[int] = []
    for port in ports:
        if isinstance(port, dict):
            port = port.get("port")
        try:
            result.append(int(port))
        except (TypeError, ValueError):
            continue
    return sorted(set(result))


def _severity_of(item: dict[str, Any]) -> str:
    """Severidade normalizada de um achado."""
    severity = str(item.get("severity", "info")).lower()
    return severity if severity in _SEVERITY_RANK else "info"


def network_baseline_snapshot(hosts: Any) -> dict[str, Any]:
    """Gera snapshot de baseline da rede (hosts, portas, serviços).

    Recebe uma lista de dicts com ``ip``/``hostname``, ``ports`` e
    ``services``. Devolve o snapshot com contagens, o inventário
    normalizado e um ``snapshot_id`` estável (SHA-256 canônico).
    """
    hosts = _require_list(hosts, "os hosts")
    inventory: list[dict[str, Any]] = []
    total_ports = 0
    services: set[str] = set()
    for host in hosts:
        if not isinstance(host, dict):
            raise ValidationError("cada host precisa ser um dicionário")
        ports = _ports_of(host)
        host_services = [str(item) for item in (host.get("services") or [])]
        services.update(host_services)
        total_ports += len(ports)
        inventory.append({
            "ip": _host_key(host),
            "hostname": str(host.get("hostname") or ""),
            "ports": ports,
            "services": sorted(set(host_services)),
            "os": str(host.get("os") or ""),
            "exposed": bool(host.get("exposed", False)),
        })
    inventory.sort(key=lambda item: item["ip"])
    snapshot = {
        "hosts": len(inventory),
        "total_open_ports": total_ports,
        "services": sorted(services),
        "inventory": inventory,
        "created_at": datetime.now().isoformat(),
    }
    snapshot["snapshot_id"] = stable_id(snapshot)
    return snapshot


def network_drift_report(baseline: Any, current: Any) -> dict[str, Any]:
    """Relata desvios da rede em relação ao baseline salvo.

    Compara dois snapshots (ou dois inventários de hosts) e lista
    hosts adicionados/removidos e portas abertas/fechadas por host.
    """
    baseline = _require_mapping(baseline, "o baseline")
    current = _require_mapping(current, "o snapshot atual")
    base_inventory = {item["ip"]: item for item in baseline.get("inventory", []) if isinstance(item, dict)}
    current_inventory = {item["ip"]: item for item in current.get("inventory", []) if isinstance(item, dict)}
    added_hosts = sorted(set(current_inventory) - set(base_inventory))
    removed_hosts = sorted(set(base_inventory) - set(current_inventory))
    port_changes: list[dict[str, Any]] = []
    for ip in sorted(set(base_inventory) & set(current_inventory)):
        base_ports = set(base_inventory[ip].get("ports", []))
        current_ports = set(current_inventory[ip].get("ports", []))
        opened = sorted(current_ports - base_ports)
        closed = sorted(base_ports - current_ports)
        if opened or closed:
            port_changes.append({"ip": ip, "opened": opened, "closed": closed})
    total_changes = len(added_hosts) + len(removed_hosts) + len(port_changes)
    return {
        "added_hosts": added_hosts,
        "removed_hosts": removed_hosts,
        "port_changes": port_changes,
        "total_changes": total_changes,
        "drift": total_changes > 0,
    }


def attack_surface_summary(hosts: Any) -> dict[str, Any]:
    """Resume superfície de ataque (portas, serviços, exposições).

    Agrega o inventário: portas mais comuns, serviços expostos e
    hosts com exposição externa.
    """
    hosts = _require_list(hosts, "os hosts")
    port_counts: dict[int, int] = {}
    service_counts: dict[str, int] = {}
    exposed_hosts: list[str] = []
    external_ports: list[int] = []
    for host in hosts:
        if not isinstance(host, dict):
            raise ValidationError("cada host precisa ser um dicionário")
        ports = _ports_of(host)
        for port in ports:
            port_counts[port] = port_counts.get(port, 0) + 1
        for service in host.get("services") or []:
            service_counts[str(service)] = service_counts.get(str(service), 0) + 1
        if host.get("exposed"):
            exposed_hosts.append(_host_key(host))
            external_ports.extend(ports)
    return {
        "hosts": len(hosts),
        "exposed_hosts": sorted(exposed_hosts),
        "exposed_host_count": len(exposed_hosts),
        "total_open_ports": sum(port_counts.values()),
        "top_ports": sorted(port_counts.items(), key=lambda item: (-item[1], item[0]))[:10],
        "top_services": sorted(service_counts.items(), key=lambda item: (-item[1], item[0]))[:10],
        "external_ports": sorted(set(external_ports)),
    }


def exposure_score_compute(hosts: Any) -> dict[str, Any]:
    """Calcula pontuação de exposição por host e para a rede.

    Cada porta aberta soma um peso (serviços de risco pesam mais)
    e hosts expostos externamente dobram a soma. A pontuação vai
    de 0 a 100 por host; a rede usa a média dos hosts.
    """
    hosts = _require_list(hosts, "os hosts")
    per_host: list[dict[str, Any]] = []
    for host in hosts:
        if not isinstance(host, dict):
            raise ValidationError("cada host precisa ser um dicionário")
        score = 0
        for port in _ports_of(host):
            score += _PORT_WEIGHTS.get(port, 3)
        if host.get("exposed"):
            score *= 2
        score = min(100, score)
        per_host.append({"ip": _host_key(host), "score": score, "ports": _ports_of(host), "exposed": bool(host.get("exposed", False))})
    per_host.sort(key=lambda item: item["score"], reverse=True)
    network_score = round(sum(item["score"] for item in per_host) / len(per_host), 2) if per_host else 0.0
    return {"per_host": per_host, "network_score": network_score, "hosts": len(per_host)}


def remediation_priority_rank(findings: Any) -> dict[str, Any]:
    """Ordena achados por risco e esforço de correção.

    Recebe achados com ``severity`` e ``effort`` (``baixo``,
    ``medio``, ``alto``). A prioridade é risco dividido pelo
    esforço: severidade alta com esforço baixo vem primeiro.
    """
    findings = _require_list(findings, "os achados")
    effort_weight = {"baixo": 1, "medio": 2, "alto": 3}
    ranked: list[dict[str, Any]] = []
    for item in findings:
        if not isinstance(item, dict):
            raise ValidationError("cada achado precisa ser um dicionário")
        severity = _severity_of(item)
        effort = str(item.get("effort", "medio")).lower()
        if effort not in effort_weight:
            effort = "medio"
        priority = round(_SEVERITY_RANK[severity] * 10 / effort_weight[effort], 2)
        ranked.append({**item, "severity": severity, "effort": effort, "priority": priority})
    ranked.sort(key=lambda item: (-item["priority"], -_SEVERITY_RANK[item["severity"]]))
    return {"ranked": ranked, "total": len(ranked)}


def network_posture_report(hosts: Any, findings: Any = None) -> dict[str, Any]:
    """Gera relatório geral de postura de segurança da rede.

    Combina o resumo da superfície de ataque, a pontuação de
    exposição e a contagem de achados por severidade.
    """
    hosts = _require_list(hosts, "os hosts")
    findings = _require_list(findings, "os achados") if findings is not None else []
    for item in findings:
        if not isinstance(item, dict):
            raise ValidationError("cada achado precisa ser um dicionário")
    surface = attack_surface_summary(hosts)
    exposure = exposure_score_compute(hosts)
    counts = {"alta": 0, "media": 0, "baixa": 0, "info": 0}
    for item in findings:
        counts[_severity_of(item)] += 1
    total_weight = sum(_SEVERITY_WEIGHT[_severity_of(item)] for item in findings)
    verdict = "critica" if counts["alta"] >= 5 or exposure["network_score"] >= 70 else "ruim" if counts["alta"] >= 1 or exposure["network_score"] >= 40 else "razoavel" if counts["media"] >= 1 else "boa"
    return {
        "surface": surface,
        "exposure": exposure,
        "finding_counts": counts,
        "total_findings": len(findings),
        "risk_score": min(100, total_weight),
        "verdict": verdict,
    }


def scan_schedule_gap_report(subnets: Any, scans: Any, reference_date: Any = None) -> dict[str, Any]:
    """Aponta sub-redes sem varredura recente.

    Recebe a lista de sub-redes e as varreduras (``subnet`` e
    ``scanned_at`` ISO). Sub-redes sem varredura ou com última
    varredura há mais de 30 dias são sinalizadas.
    """
    subnets = _require_list(subnets, "as sub-redes")
    scans = _require_list(scans, "as varreduras")
    reference = _parse_date(reference_date) if reference_date is not None else date.today()
    if reference is None:
        raise ValidationError("reference_date inválida; use YYYY-MM-DD")
    last_scan: dict[str, date] = {}
    for scan in scans:
        if not isinstance(scan, dict):
            raise ValidationError("cada varredura precisa ser um dicionário")
        scanned_at = _parse_date(scan.get("scanned_at"))
        if scanned_at is None:
            continue
        subnet = str(scan.get("subnet", ""))
        if subnet not in last_scan or scanned_at > last_scan[subnet]:
            last_scan[subnet] = scanned_at
    gaps: list[dict[str, Any]] = []
    for subnet in subnets:
        subnet = str(subnet)
        last = last_scan.get(subnet)
        if last is None:
            gaps.append({"subnet": subnet, "last_scan": None, "days_since_scan": None, "status": "nunca varrida"})
        else:
            days = (reference - last).days
            if days > 30:
                gaps.append({"subnet": subnet, "last_scan": last.isoformat(), "days_since_scan": days, "status": "desatualizada"})
    return {"gaps": gaps, "subnets": len(subnets), "scanned_subnets": len(last_scan), "reference_date": reference.isoformat()}


def asset_criticality_rank(assets: Any) -> dict[str, Any]:
    """Classifica ativos por criticidade (serviço, dados, exposição).

    Recebe ativos com ``name``, ``services`` (lista),
    ``sensitive_data`` (bool) e ``exposed`` (bool). A criticidade
    soma serviços críticos, dados sensíveis e exposição externa.
    """
    assets = _require_list(assets, "os ativos")
    critical_services = {"database", "db", "directory", "ad", "ldap", "dns", "mail", "vpn", "firewall", "backup"}
    ranked: list[dict[str, Any]] = []
    for asset in assets:
        if not isinstance(asset, dict):
            raise ValidationError("cada ativo precisa ser um dicionário")
        services = [str(item).lower() for item in (asset.get("services") or [])]
        score = 0
        reasons: list[str] = []
        critical = sorted(set(services) & critical_services)
        if critical:
            score += 30
            reasons.append(f"serviços críticos: {', '.join(critical)}")
        if asset.get("sensitive_data"):
            score += 30
            reasons.append("dados sensíveis")
        if asset.get("exposed"):
            score += 25
            reasons.append("exposto externamente")
        if len(services) >= 5:
            score += 15
            reasons.append(f"{len(services)} serviços")
        score = min(100, score)
        level = "critica" if score >= 70 else "alta" if score >= 40 else "media" if score >= 20 else "baixa"
        ranked.append({"name": str(asset.get("name") or asset.get("ip") or "?"), "score": score, "level": level, "reasons": reasons})
    ranked.sort(key=lambda item: item["score"], reverse=True)
    return {"ranked": ranked, "total": len(ranked)}


def network_evidence_bundle(findings: Any, sources: Any) -> dict[str, Any]:
    """Empacota achados e fontes em bundle de evidência.

    Devolve o bundle com ``bundle_id`` estável (SHA-256 canônico),
    contagens por severidade e a lista de fontes.
    """
    findings = _require_list(findings, "os achados")
    sources = _require_list(sources, "as fontes")
    for item in findings:
        if not isinstance(item, dict):
            raise ValidationError("cada achado precisa ser um dicionário")
    counts = {"alta": 0, "media": 0, "baixa": 0, "info": 0}
    for item in findings:
        counts[_severity_of(item)] += 1
    bundle = {
        "findings": findings,
        "sources": [str(item) for item in sources],
        "counts": counts,
        "total": len(findings),
        "created_at": datetime.now().isoformat(),
    }
    bundle["bundle_id"] = stable_id(bundle)
    return bundle


def operator_network_report(hosts: Any, findings: Any = None) -> dict[str, Any]:
    """Gera resumo executivo da rede para o operador.

    Devolve um ``summary`` em texto com os números principais, os
    5 achados de maior severidade e recomendações.
    """
    hosts = _require_list(hosts, "os hosts")
    findings = _require_list(findings, "os achados") if findings is not None else []
    posture = network_posture_report(hosts, findings)
    top = sorted(findings, key=lambda item: -_SEVERITY_RANK[_severity_of(item)])[:5]
    recommendations: list[str] = []
    if posture["finding_counts"]["alta"]:
        recommendations.append(f"Corrigir os {posture['finding_counts']['alta']} achado(s) de severidade alta.")
    if posture["surface"]["exposed_host_count"]:
        recommendations.append(f"Revisar os {posture['surface']['exposed_host_count']} host(s) expostos externamente.")
    if posture["exposure"]["network_score"] >= 40:
        recommendations.append("Reduzir a exposição fechando portas desnecessárias nos hosts com maior pontuação.")
    if not recommendations:
        recommendations.append("Manter a rotina de varreduras e revisar o baseline a cada mudança na rede.")
    summary = (
        f"Rede com {posture['surface']['hosts']} host(s), "
        f"{posture['surface']['total_open_ports']} porta(s) aberta(s) e "
        f"{posture['total_findings']} achado(s) "
        f"({posture['finding_counts']['alta']} alto(s)). "
        f"Pontuação de exposição: {posture['exposure']['network_score']}. "
        f"Veredito: {posture['verdict']}."
    )
    return {
        "summary": summary,
        "posture": posture,
        "top_findings": top,
        "recommendations": recommendations,
    }


def network_timeline_build(events: Any) -> dict[str, Any]:
    """Monta linha do tempo de eventos de rede a partir de fontes.

    Recebe eventos com ``timestamp`` (ISO), ``type``, ``host`` e
    ``detail``. Devolve a linha ordenada, com lacunas acima de 1
    hora marcadas, e contagens por tipo.
    """
    events = _require_list(events, "os eventos")
    parsed: list[dict[str, Any]] = []
    for event in events:
        if not isinstance(event, dict):
            raise ValidationError("cada evento precisa ser um dicionário")
        raw_timestamp = event.get("timestamp")
        if isinstance(raw_timestamp, datetime):
            moment = raw_timestamp
        elif isinstance(raw_timestamp, date):
            moment = datetime.combine(raw_timestamp, datetime.min.time())
        elif isinstance(raw_timestamp, str):
            try:
                moment = datetime.fromisoformat(raw_timestamp.strip())
            except ValueError:
                raise ValidationError(f"timestamp inválido: {raw_timestamp!r}") from None
        else:
            raise ValidationError("cada evento precisa de um timestamp ISO")
        parsed.append({**event, "_moment": moment})
    parsed.sort(key=lambda item: item["_moment"])
    timeline: list[dict[str, Any]] = []
    gaps: list[dict[str, Any]] = []
    previous: datetime | None = None
    for event in parsed:
        moment = event["_moment"]
        if previous is not None:
            gap_seconds = (moment - previous).total_seconds()
            if gap_seconds > 3600:
                gaps.append({"from": previous.isoformat(), "to": moment.isoformat(), "gap_hours": round(gap_seconds / 3600, 2)})
        entry = {key: value for key, value in event.items() if key != "_moment"}
        entry["timestamp"] = moment.isoformat()
        timeline.append(entry)
        previous = moment
    by_type: dict[str, int] = {}
    for event in timeline:
        event_type = str(event.get("type", "desconhecido"))
        by_type[event_type] = by_type.get(event_type, 0) + 1
    return {"timeline": timeline, "gaps": gaps, "by_type": by_type, "total": len(timeline)}


def compliance_mapping_report(findings: Any) -> dict[str, Any]:
    """Mapeia achados para controles CIS/NIST.

    Recebe achados com ``key`` (ou ``check``) e devolve cada um
    com os controles correspondentes; chaves desconhecidas caem
    no mapeamento genérico CIS 3.3 / NIST CM-7.
    """
    findings = _require_list(findings, "os achados")
    generic = {"cis": "CIS 3.3", "nist": "NIST CM-7"}
    mapped: list[dict[str, Any]] = []
    uncovered: list[str] = []
    for item in findings:
        if not isinstance(item, dict):
            raise ValidationError("cada achado precisa ser um dicionário")
        key = str(item.get("key") or item.get("check") or "?")
        controls = _COMPLIANCE_MAP.get(key, generic)
        if key not in _COMPLIANCE_MAP:
            uncovered.append(key)
        mapped.append({**item, "key": key, "cis": controls["cis"], "nist": controls["nist"]})
    return {"mapped": mapped, "total": len(mapped), "uncovered_keys": sorted(set(uncovered))}


def finding_dedup_report(findings: Any) -> dict[str, Any]:
    """Remove achados duplicados entre fontes diferentes.

    Dois achados são iguais quando compartilham ``host``,
    ``check``/``key`` e ``port``. Devolve a lista deduplicada e
    quantos duplicados foram removidos.
    """
    findings = _require_list(findings, "os achados")
    seen: dict[tuple[str, str, str], dict[str, Any]] = {}
    duplicates = 0
    for item in findings:
        if not isinstance(item, dict):
            raise ValidationError("cada achado precisa ser um dicionário")
        dedup_key = (
            str(item.get("host") or item.get("ip") or ""),
            str(item.get("check") or item.get("key") or ""),
            str(item.get("port") or ""),
        )
        if dedup_key in seen:
            duplicates += 1
            continue
        seen[dedup_key] = item
    return {"findings": list(seen.values()), "total": len(seen), "duplicates_removed": duplicates}


def weekly_posture_digest(snapshots: Any) -> dict[str, Any]:
    """Gera resumo semanal de postura a partir de snapshots.

    Recebe snapshots semanais com ``week`` (ISO), ``hosts``,
    ``open_ports``, ``findings`` e ``score``. Devolve tendência
    (variação da pontuação), melhor e pior semana e médias.
    """
    snapshots = _require_list(snapshots, "os snapshots")
    if not snapshots:
        raise ValidationError("os snapshots estão vazios")
    weeks: list[dict[str, Any]] = []
    for item in snapshots:
        if not isinstance(item, dict):
            raise ValidationError("cada snapshot precisa ser um dicionário")
        week = _parse_date(item.get("week"))
        if week is None:
            raise ValidationError(f"semana inválida: {item.get('week')!r}")
        weeks.append({
            "week": week.isoformat(),
            "hosts": int(item.get("hosts", 0)),
            "open_ports": int(item.get("open_ports", 0)),
            "findings": int(item.get("findings", 0)),
            "score": float(item.get("score", 0)),
        })
    weeks.sort(key=lambda item: item["week"])
    first = weeks[0]["score"]
    last = weeks[-1]["score"]
    trend = round(last - first, 2)
    best = min(weeks, key=lambda item: item["score"])
    worst = max(weeks, key=lambda item: item["score"])
    return {
        "weeks": weeks,
        "trend": trend,
        "trend_direction": "melhorou" if trend < 0 else "piorou" if trend > 0 else "estável",
        "best_week": best,
        "worst_week": worst,
        "average_score": round(sum(item["score"] for item in weeks) / len(weeks), 2),
        "average_findings": round(sum(item["findings"] for item in weeks) / len(weeks), 2),
    }


def scan_result_archive_index(scans: Any) -> dict[str, Any]:
    """Indexa varreduras arquivadas para consulta e comparação.

    Recebe varreduras com ``scan_id``, ``date`` (ISO), ``subnet``,
    ``hosts`` e ``findings``. Devolve o índice ordenado por data
    e agrupado por sub-rede.
    """
    scans = _require_list(scans, "as varreduras")
    indexed: list[dict[str, Any]] = []
    by_subnet: dict[str, list[dict[str, Any]]] = {}
    for scan in scans:
        if not isinstance(scan, dict):
            raise ValidationError("cada varredura precisa ser um dicionário")
        scan_date = _parse_date(scan.get("date"))
        if scan_date is None:
            raise ValidationError(f"data inválida: {scan.get('date')!r}")
        entry = {
            "scan_id": str(scan.get("scan_id") or "?"),
            "date": scan_date.isoformat(),
            "subnet": str(scan.get("subnet") or ""),
            "hosts": int(scan.get("hosts", 0)),
            "findings": int(scan.get("findings", 0)),
            "tool": str(scan.get("tool") or ""),
        }
        indexed.append(entry)
        by_subnet.setdefault(entry["subnet"], []).append(entry)
    indexed.sort(key=lambda item: item["date"], reverse=True)
    return {"index": indexed, "by_subnet": by_subnet, "total": len(indexed)}
