"""Artefatos móveis Android — lote D04 (grupo D).

Parsers offline e somente leitura de artefatos Android fornecidos
pelo operador como texto exportado ou linhas já exportadas:
logcat, tombstones, ANRs, dropbox do sistema, batterystats,
usagestats, appops, keystore, verified boot (vbmeta/AVB), APEX,
perfis ART/dex, content providers, intent filters, device admin
e serviços de acessibilidade.

Nada aqui executa comandos nem acessa o dispositivo ou a rede:
a entrada é sempre texto ou linhas entregues pelo operador.
O inventário do keystore lista apenas metadados (alias, tipo,
algoritmo) — nenhum material de chave é lido, decifrado ou
exibido.

Limitação LGPD: os artefatos podem conter dados pessoais do
dono do dispositivo (apps usados, permissões, mensagens de log).
Este módulo só normaliza artefatos de um dispositivo que o
próprio operador possui e forneceu; nada é correlacionado com
terceiros e nada serve para doxxing.
"""

from __future__ import annotations

import re
from typing import Any

from ..errors import ValidationError
from ..offline_common import load_json

_MAX_TEXT = 50_000_000
_MAX_ROWS = 100_000

_RE_LOGCAT = re.compile(
    r"^(\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{3})\s+(\d+)\s+(\d+)\s+([VDIWEF])\s+([^:]+):\s*(.*)$"
)
_RE_LOGCAT_ALT = re.compile(
    r"^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{3})\s+(\d+)\s+(\d+)\s+([VDIWEF])\s+([^:]+):\s*(.*)$"
)

_PRIORITY_NAMES = {
    "V": "verbose",
    "D": "debug",
    "I": "info",
    "W": "warning",
    "E": "error",
    "F": "fatal",
}


def _require_text(text: Any, what: str) -> str:
    """Valida que a entrada é texto não vazio e dentro do limite."""
    if not isinstance(text, str):
        raise ValidationError(f"{what} precisa ser texto")
    if not text.strip():
        raise ValidationError(f"{what} está vazio")
    if len(text) > _MAX_TEXT:
        raise ValidationError(f"{what} excede o limite de {_MAX_TEXT} caracteres")
    return text


def _lines(text: str) -> list[str]:
    """Devolve as linhas não vazias do texto."""
    return [line.strip() for line in text.splitlines() if line.strip()]


def _load_rows(source: Any, what: str) -> list[dict[str, Any]]:
    """Normaliza linhas exportadas: JSON, lista ou dict único."""
    if isinstance(source, str):
        try:
            data = load_json(source, _MAX_TEXT, error=ValidationError)
        except ValidationError:
            raise
        except Exception as exc:
            raise ValidationError(f"{what} não é JSON válido: {exc}") from exc
    elif isinstance(source, (list, dict)):
        data = source
    else:
        raise ValidationError(f"{what} precisa ser JSON, lista ou dicionário")
    if isinstance(data, dict):
        rows = data.get("rows") or data.get("entries") or [data]
    elif isinstance(data, list):
        rows = data
    else:
        raise ValidationError(f"{what} precisa ser uma lista de linhas")
    if len(rows) > _MAX_ROWS:
        raise ValidationError(f"{what} excede o limite de {_MAX_ROWS} linhas")
    return [row for row in rows if isinstance(row, dict)]


def _get(row: dict[str, Any], *keys: str) -> Any:
    """Devolve o primeiro valor presente entre as chaves dadas."""
    for key in keys:
        if key in row and row[key] is not None:
            return row[key]
    return None


def _to_int(value: Any) -> int | None:
    """Converte valor para int, aceitando decimal e hexadecimal."""
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        try:
            return int(text, 16) if text.lower().startswith("0x") else int(text)
        except ValueError:
            return None
    return None


def _to_float(value: Any) -> float | None:
    """Converte valor para float."""
    if value is None:
        return None
    try:
        return float(str(value).replace(",", ""))
    except (TypeError, ValueError):
        return None


def _rows_or_text_lines(source: Any, what: str) -> list[dict[str, Any]]:
    """Aceita linhas exportadas ou texto com um registro por linha."""
    if isinstance(source, str) and not source.strip().startswith(("[", "{")):
        text = _require_text(source, what)
        return [{"line": line} for line in _lines(text)]
    return _load_rows(source, what)


# ---------------------------------------------------------------------------
# Logs do sistema
# ---------------------------------------------------------------------------


def parse_logcat_export(text: str) -> dict[str, Any]:
    """Normaliza logcat exportado por tag e prioridade.

    Lê linhas no formato threadtime (``MM-DD HH:MM:SS.mmm PID
    TID P Tag: mensagem``) ou com ano. Devolve as entradas com
    data, pid, tid, prioridade, tag e mensagem, além do resumo
    por prioridade e por tag.
    """
    text = _require_text(text, "o logcat exportado")
    entries: list[dict[str, Any]] = []
    by_priority: dict[str, int] = {}
    by_tag: dict[str, int] = {}
    for line in _lines(text):
        match = _RE_LOGCAT.match(line) or _RE_LOGCAT_ALT.match(line)
        if not match:
            continue
        timestamp, pid, tid, priority, tag, message = match.groups()
        priority_name = _PRIORITY_NAMES.get(priority, priority)
        entries.append(
            {
                "timestamp": timestamp,
                "pid": int(pid),
                "tid": int(tid),
                "priority": priority,
                "priority_name": priority_name,
                "tag": tag.strip(),
                "message": message,
            }
        )
        by_priority[priority_name] = by_priority.get(priority_name, 0) + 1
        by_tag[tag.strip()] = by_tag.get(tag.strip(), 0) + 1
    if not entries:
        raise ValidationError("nenhuma linha de logcat reconhecida")
    return {
        "entries": entries,
        "total": len(entries),
        "by_priority": by_priority,
        "by_tag": by_tag,
    }


def parse_tombstones(text: str) -> dict[str, Any]:
    """Analisa tombstones de crashes nativos Android.

    Lê blocos de tombstone com cabeçalho (pid, tid, nome, sinal),
    o sinal recebido e o backtrace. Devolve um item por crash com
    sinal, processo e frames do backtrace.
    """
    text = _require_text(text, "o tombstone")
    blocks = re.split(r"(?m)(?=^\*\*\* \*\*\*|\*\*\* tombstone)", text)
    crashes: list[dict[str, Any]] = []
    for block in blocks:
        if not re.search(r"(?i)tombstone|pid:|signal", block):
            continue
        pid_match = re.search(r"(?im)^\s*pid:\s*(\d+)", block)
        tid_match = re.search(r"(?im)^\s*tid:\s*(\d+)", block)
        name_match = re.search(r"(?im)^\s*name:\s*(.+?)\s*$", block)
        signal_match = re.search(
            r"(?im)signal\s+(\d+)\s*\((\w+)\)(?:,?\s*code\s+(-?\d+))?", block
        )
        time_match = re.search(
            r"(?im)^(?:time|timestamp)\s*:\s*(.+?)\s*$", block
        )
        frames: list[str] = []
        in_bt = False
        for line in block.splitlines():
            if re.search(r"(?i)backtrace:", line):
                in_bt = True
                continue
            if in_bt:
                frame = re.match(r"\s*#\d+\s+(.+?)\s*$", line)
                if frame:
                    frames.append(frame.group(1))
                elif line.strip() == "":
                    continue
                elif re.match(r"^\s*[A-Z][A-Za-z ]+:", line):
                    in_bt = False
        if pid_match or signal_match or frames:
            crashes.append(
                {
                    "pid": int(pid_match.group(1)) if pid_match else None,
                    "tid": int(tid_match.group(1)) if tid_match else None,
                    "name": name_match.group(1).strip() if name_match else None,
                    "signal": int(signal_match.group(1)) if signal_match else None,
                    "signal_name": signal_match.group(2) if signal_match else None,
                    "signal_code": (
                        int(signal_match.group(3))
                        if signal_match and signal_match.group(3)
                        else None
                    ),
                    "timestamp": time_match.group(1).strip() if time_match else None,
                    "backtrace": frames,
                }
            )
    if not crashes:
        raise ValidationError("nenhum tombstone reconhecido")
    return {"crashes": crashes, "total": len(crashes)}


def parse_anr_traces(text: str) -> dict[str, Any]:
    """Extrai ANRs (Application Not Responding).

    Lê o ``traces.txt`` com blocos por processo (``Cmd line:``,
    ``pid``, ``"main" prio=...``) e pilhas de threads. Devolve um
    item por ANR com processo, pid e a pilha da thread principal.
    """
    text = _require_text(text, "o traces.txt")
    blocks = re.split(r"(?m)(?=^Cmd line:)", text)
    anrs: list[dict[str, Any]] = []
    for block in blocks:
        if not re.search(r"(?i)anr|Cmd line|\"main\"", block):
            continue
        cmd_match = re.search(r"(?im)^Cmd line:\s*(.+?)\s*$", block)
        pid_match = re.search(r"(?im)pid\s+(\d+)", block)
        main_stack: list[str] = []
        in_main = False
        for line in block.splitlines():
            if re.match(r'^\s*"main"', line):
                in_main = True
                main_stack.append(line.strip())
                continue
            if in_main:
                if re.match(r'^\s*"', line):
                    break
                if line.strip():
                    main_stack.append(line.strip())
        if cmd_match or pid_match:
            anrs.append(
                {
                    "process": cmd_match.group(1).strip() if cmd_match else None,
                    "pid": int(pid_match.group(1)) if pid_match else None,
                    "main_thread_stack": main_stack,
                    "block_snippet": block.strip()[:500],
                }
            )
    if not anrs:
        raise ValidationError("nenhum ANR encontrado no traces.txt")
    return {"anrs": anrs, "total": len(anrs)}


def parse_dropbox_entries(source: Any) -> dict[str, Any]:
    """Lista entradas do dropbox do sistema Android.

    Aceita linhas exportadas (ou texto ``dumpsys dropbox``) com
    tag, horário e tamanho. Devolve as entradas e o resumo por tag.
    """
    if isinstance(source, str) and not source.strip().startswith(("[", "{")):
        text = _require_text(source, "o dropbox")
        entries: list[dict[str, Any]] = []
        by_tag: dict[str, int] = {}
        for line in _lines(text):
            match = re.match(
                r"^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)(?:\s+.*?(?:size|bytes)\s*[:=]?\s*(\d+))?",
                line,
            )
            if not match:
                continue
            tag = match.group(2)
            entries.append(
                {
                    "timestamp": match.group(1),
                    "tag": tag,
                    "size_bytes": int(match.group(3)) if match.group(3) else None,
                    "line": line,
                }
            )
            by_tag[tag] = by_tag.get(tag, 0) + 1
        if not entries:
            raise ValidationError("nenhuma entrada do dropbox encontrada")
        return {"entries": entries, "total": len(entries), "by_tag": by_tag}
    rows = _load_rows(source, "o dropbox")
    entries = []
    by_tag = {}
    for row in rows:
        tag = _get(row, "tag", "name")
        if not tag:
            continue
        entries.append(
            {
                "timestamp": _get(row, "timestamp", "time", "date"),
                "tag": str(tag),
                "size_bytes": _to_int(_get(row, "size", "size_bytes")),
                "flags": _get(row, "flags"),
            }
        )
        by_tag[str(tag)] = by_tag.get(str(tag), 0) + 1
    if not entries:
        raise ValidationError("nenhuma entrada do dropbox encontrada")
    return {"entries": entries, "total": len(entries), "by_tag": by_tag}


# ---------------------------------------------------------------------------
# Bateria / uso / permissões
# ---------------------------------------------------------------------------


def parse_batterystats(source: Any) -> dict[str, Any]:
    """Analisa batterystats por app e wakelock.

    Aceita linhas exportadas (ou texto ``dumpsys batterystats``)
    com uid, pacote, energia consumida e wakelocks. Devolve os
    registros por app e o consumo total.
    """
    if isinstance(source, str) and not source.strip().startswith(("[", "{")):
        text = _require_text(source, "o batterystats")
        rows: list[dict[str, Any]] = []
        for line in _lines(text):
            match = re.search(
                r"(?i)(?:uid|package|app)\s*[:=]\s*(\S+).*?(?:energy|power|consumed|mah)\s*[:=]?\s*([\d.]+)",
                line,
            )
            if match:
                rows.append({"package": match.group(1), "energy_mah": float(match.group(2))})
            else:
                pkg_match = re.search(r"([a-z][a-z0-9_]*(\.[a-z0-9_]+)+)", line)
                if pkg_match and re.search(r"(?i)wakelock|mah|power", line):
                    rows.append({"package": pkg_match.group(1)})
        if not rows:
            raise ValidationError("nenhum registro encontrado no batterystats")
        source = rows
    rows = _load_rows(source, "o batterystats")
    apps: list[dict[str, Any]] = []
    total_energy = 0.0
    for row in rows:
        package = _get(row, "package", "app", "package_name")
        if not package:
            continue
        energy = _to_float(_get(row, "energy_mah", "energy", "power_mah", "mah")) or 0.0
        total_energy += energy
        apps.append(
            {
                "package": str(package),
                "uid": _to_int(_get(row, "uid")),
                "energy_mah": energy,
                "wakelocks": _get(row, "wakelocks", "wakelock_count"),
                "cpu_seconds": _to_float(_get(row, "cpu_seconds", "cpu_time")),
            }
        )
    if not apps:
        raise ValidationError("nenhum registro encontrado no batterystats")
    return {
        "apps": apps,
        "total": len(apps),
        "total_energy_mah": round(total_energy, 3),
    }


def parse_usagestats(source: Any) -> dict[str, Any]:
    """Reconstrói o uso de apps (usagestats).

    Aceita linhas exportadas com pacote, último uso, tempo total
    em primeiro plano e lançamentos. Devolve o uso por app e o
    tempo total.
    """
    rows = _load_rows(source, "o usagestats")
    usage: list[dict[str, Any]] = []
    total_foreground = 0
    for row in rows:
        package = _get(row, "package", "package_name", "app")
        if not package:
            continue
        foreground = _to_int(_get(row, "total_time_foreground", "foreground_ms", "total_time"))
        if foreground:
            total_foreground += foreground
        usage.append(
            {
                "package": str(package),
                "last_used": _get(row, "last_used", "last_time_used", "last_used_time"),
                "total_time_foreground_ms": foreground,
                "launch_count": _to_int(_get(row, "launch_count", "launches")),
            }
        )
    if not usage:
        raise ValidationError("nenhum registro de uso encontrado no usagestats")
    usage.sort(key=lambda u: u["total_time_foreground_ms"] or 0, reverse=True)
    return {
        "usage": usage,
        "total": len(usage),
        "total_foreground_ms": total_foreground,
    }


def parse_appops_history(source: Any) -> dict[str, Any]:
    """Lista o histórico de permissões usadas (appops).

    Aceita linhas exportadas com pacote, operação (op), modo e
    último uso. Devolve o histórico e o resumo por operação.
    """
    rows = _load_rows(source, "o appops")
    history: list[dict[str, Any]] = []
    by_op: dict[str, int] = {}
    for row in rows:
        package = _get(row, "package", "package_name", "app")
        op = _get(row, "op", "operation", "op_code")
        if not package or op is None:
            continue
        op_str = str(op)
        history.append(
            {
                "package": str(package),
                "op": op_str,
                "mode": _get(row, "mode", "op_mode"),
                "last_time": _get(row, "last_time", "last_used", "time"),
                "duration_ms": _to_int(_get(row, "duration", "duration_ms")),
            }
        )
        by_op[op_str] = by_op.get(op_str, 0) + 1
    if not history:
        raise ValidationError("nenhum registro de appops encontrado")
    return {"history": history, "total": len(history), "by_op": by_op}


# ---------------------------------------------------------------------------
# Segurança do dispositivo
# ---------------------------------------------------------------------------


def parse_keystore_inventory(source: Any) -> dict[str, Any]:
    """Inventaria chaves do keystore Android.

    Aceita linhas exportadas com alias, tipo e algoritmo. Lista
    apenas metadados — nenhum material de chave é lido, decifrado
    ou exibido.
    """
    rows = _load_rows(source, "o inventário do keystore")
    keys: list[dict[str, Any]] = []
    by_algorithm: dict[str, int] = {}
    for row in rows:
        alias = _get(row, "alias", "name", "key_alias")
        if not alias:
            continue
        algorithm = str(_get(row, "algorithm", "alg") or "unknown")
        keys.append(
            {
                "alias": str(alias),
                "type": _get(row, "type", "key_type"),
                "algorithm": algorithm,
                "key_size": _to_int(_get(row, "key_size", "size")),
                "hardware_backed": bool(_get(row, "hardware_backed") or False),
            }
        )
        by_algorithm[algorithm] = by_algorithm.get(algorithm, 0) + 1
    if not keys:
        raise ValidationError("nenhuma chave encontrada no inventário do keystore")
    return {"keys": keys, "total": len(keys), "by_algorithm": by_algorithm}


def parse_verified_boot(text: str) -> dict[str, Any]:
    """Verifica o estado do verified boot (vbmeta/AVB).

    Lê a saída do ``avbtool info_image``/``getprop`` com estado
    (green/yellow/orange/red), versão do AVB e índice de rollback.
    Devolve o estado e se a cadeia de boot é considerada íntegra.
    """
    text = _require_text(text, "a saída do verified boot")
    if not re.search(r"(?i)verified boot|vbmeta|avb", text):
        raise ValidationError("nenhuma informação de verified boot encontrada")
    state_match = re.search(
        r"(?im)^\s*(?:verified boot state|vbmeta state|state)\s*[:=]\s*(green|yellow|orange|red)\s*$",
        text,
    )
    if not state_match:
        state_match = re.search(r"(?i)\b(green|yellow|orange|red)\b", text)
    state = state_match.group(1).lower() if state_match else None
    version_match = re.search(r"(?i)avb version\s*[:=]\s*([\d.]+)", text)
    rollback_match = re.search(r"(?i)rollback index\s*[:=]\s*(\d+)", text)
    locked_match = re.search(r"(?i)(?:bootloader|device) locked\s*[:=]?\s*(yes|no|true|false)", text)
    locked = None
    if locked_match:
        locked = locked_match.group(1).lower() in ("yes", "true")
    return {
        "state": state,
        "verified": state == "green",
        "avb_version": version_match.group(1) if version_match else None,
        "rollback_index": int(rollback_match.group(1)) if rollback_match else None,
        "locked": locked,
    }


def parse_apex_inventory(source: Any) -> dict[str, Any]:
    """Inventaria pacotes APEX do Android.

    Aceita linhas exportadas (ou texto ``apex list``) com nome,
    versão, caminho e estado de ativação. Devolve os pacotes e o
    resumo por estado.
    """
    if isinstance(source, str) and not source.strip().startswith(("[", "{")):
        text = _require_text(source, "a lista de APEX")
        rows: list[dict[str, Any]] = []
        for line in _lines(text):
            match = re.match(
                r"(\S+)\s+([\d.]+)?\s*(active|inactive)?", line
            )
            if match and "." in match.group(1):
                rows.append(
                    {
                        "name": match.group(1),
                        "version": match.group(2),
                        "active": match.group(3) == "active" if match.group(3) else None,
                    }
                )
        if not rows:
            raise ValidationError("nenhum pacote APEX encontrado")
        source = rows
    rows = _load_rows(source, "o inventário de APEX")
    packages: list[dict[str, Any]] = []
    by_state: dict[str, int] = {}
    for row in rows:
        name = _get(row, "name", "apex_name", "package")
        if not name:
            continue
        active = _get(row, "active", "is_active")
        state = "active" if active else ("inactive" if active is False else "unknown")
        packages.append(
            {
                "name": str(name),
                "version": _get(row, "version", "version_code"),
                "path": _get(row, "path", "apex_path"),
                "active": bool(active) if active is not None else None,
                "state": state,
            }
        )
        by_state[state] = by_state.get(state, 0) + 1
    if not packages:
        raise ValidationError("nenhum pacote APEX encontrado")
    return {"packages": packages, "total": len(packages), "by_state": by_state}


def parse_dex_profiles(source: Any) -> dict[str, Any]:
    """Lê perfis ART/dex de apps.

    Aceita linhas exportadas (ou texto) com pacote, arquivos dex
    e contagem de entradas do perfil. Devolve os perfis por app.
    """
    if isinstance(source, str) and not source.strip().startswith(("[", "{")):
        text = _require_text(source, "os perfis dex")
        rows: list[dict[str, Any]] = []
        for line in _lines(text):
            match = re.search(r"([a-z][a-z0-9_]*(\.[a-z0-9_]+)+)", line)
            if match:
                entries_match = re.search(r"(?i)entries\s*[:=]\s*(\d+)", line)
                rows.append(
                    {
                        "package": match.group(1),
                        "entries": int(entries_match.group(1)) if entries_match else None,
                    }
                )
        if not rows:
            raise ValidationError("nenhum perfil dex encontrado")
        source = rows
    rows = _load_rows(source, "os perfis dex")
    profiles: list[dict[str, Any]] = []
    for row in rows:
        package = _get(row, "package", "package_name", "app")
        if not package:
            continue
        profiles.append(
            {
                "package": str(package),
                "dex_files": _get(row, "dex_files", "dex_paths"),
                "profile_entries": _to_int(_get(row, "profile_entries", "entries", "count")),
                "profile_path": _get(row, "profile_path", "path"),
            }
        )
    if not profiles:
        raise ValidationError("nenhum perfil dex encontrado")
    return {"profiles": profiles, "total": len(profiles)}


# ---------------------------------------------------------------------------
# Manifesto de apps
# ---------------------------------------------------------------------------


def parse_content_providers(source: Any) -> dict[str, Any]:
    """Lista content providers declarados por apps.

    Aceita linhas exportadas do AndroidManifest (ou o XML como
    texto) com autoridade, pacote e exportação. Devolve os
    providers e quantos são exportados.
    """
    if isinstance(source, str) and not source.strip().startswith(("[", "{")):
        text = _require_text(source, "o manifesto")
        providers: list[dict[str, Any]] = []
        for match in re.finditer(
            r"<provider\b([^>]*?)(?:/>|>)", text, re.IGNORECASE | re.DOTALL
        ):
            attrs = match.group(1)
            authority_match = re.search(r'android:authorities="([^"]+)"', attrs)
            exported_match = re.search(r'android:exported="(true|false)"', attrs)
            name_match = re.search(r'android:name="([^"]+)"', attrs)
            if not authority_match:
                continue
            providers.append(
                {
                    "authority": authority_match.group(1),
                    "name": name_match.group(1) if name_match else None,
                    "exported": exported_match.group(1) == "true" if exported_match else None,
                    "package": None,
                }
            )
        if not providers:
            raise ValidationError("nenhum content provider encontrado no manifesto")
        exported = sum(1 for p in providers if p["exported"])
        return {
            "providers": providers,
            "total": len(providers),
            "exported": exported,
        }
    rows = _load_rows(source, "os content providers")
    providers = []
    for row in rows:
        authority = _get(row, "authority", "authorities")
        if not authority:
            continue
        providers.append(
            {
                "authority": str(authority),
                "name": _get(row, "name", "provider_name"),
                "exported": bool(_get(row, "exported") or False),
                "package": _get(row, "package", "package_name"),
            }
        )
    if not providers:
        raise ValidationError("nenhum content provider encontrado")
    exported = sum(1 for p in providers if p["exported"])
    return {"providers": providers, "total": len(providers), "exported": exported}


def parse_intent_filters(source: Any) -> dict[str, Any]:
    """Lista intent filters declarados por apps.

    Aceita linhas exportadas do AndroidManifest (ou o XML como
    texto) com ação, categoria, componente e pacote. Devolve os
    filtros e o resumo por ação.
    """
    if isinstance(source, str) and not source.strip().startswith(("[", "{")):
        text = _require_text(source, "o manifesto")
        filters: list[dict[str, Any]] = []
        by_action: dict[str, int] = {}
        for match in re.finditer(
            r"<intent-filter\b(.*?)</intent-filter>", text, re.IGNORECASE | re.DOTALL
        ):
            block = match.group(1)
            actions = re.findall(r'<action\s+android:name="([^"]+)"', block)
            categories = re.findall(r'<category\s+android:name="([^"]+)"', block)
            if not actions:
                continue
            for action in actions:
                filters.append(
                    {
                        "action": action,
                        "categories": categories,
                        "component": None,
                        "package": None,
                    }
                )
                by_action[action] = by_action.get(action, 0) + 1
        if not filters:
            raise ValidationError("nenhum intent filter encontrado no manifesto")
        return {"filters": filters, "total": len(filters), "by_action": by_action}
    rows = _load_rows(source, "os intent filters")
    filters = []
    by_action = {}
    for row in rows:
        action = _get(row, "action", "action_name")
        if not action:
            continue
        filters.append(
            {
                "action": str(action),
                "categories": _get(row, "categories", "category") or [],
                "component": _get(row, "component", "component_name"),
                "package": _get(row, "package", "package_name"),
            }
        )
        by_action[str(action)] = by_action.get(str(action), 0) + 1
    if not filters:
        raise ValidationError("nenhum intent filter encontrado")
    return {"filters": filters, "total": len(filters), "by_action": by_action}


def parse_device_admin(source: Any) -> dict[str, Any]:
    """Lista administradores de dispositivo ativos.

    Aceita linhas exportadas (ou texto ``dumpsys device_policy``)
    com componente, estado e políticas. Devolve os admins e
    quantos estão ativos.
    """
    if isinstance(source, str) and not source.strip().startswith(("[", "{")):
        text = _require_text(source, "o device_policy")
        admins: list[dict[str, Any]] = []
        for line in _lines(text):
            match = re.search(r"([a-z][a-z0-9_.]*/[A-Za-z0-9_.$]+)", line)
            if match:
                admins.append(
                    {
                        "component": match.group(1),
                        "active": "active" in line.lower(),
                        "policies": None,
                    }
                )
        if not admins:
            raise ValidationError("nenhum administrador de dispositivo encontrado")
        return {
            "admins": admins,
            "total": len(admins),
            "active": sum(1 for a in admins if a["active"]),
        }
    rows = _load_rows(source, "os administradores de dispositivo")
    admins = []
    for row in rows:
        component = _get(row, "component", "admin", "component_name")
        if not component:
            continue
        admins.append(
            {
                "component": str(component),
                "active": bool(_get(row, "active", "is_active") or False),
                "policies": _get(row, "policies", "policy_list"),
            }
        )
    if not admins:
        raise ValidationError("nenhum administrador de dispositivo encontrado")
    return {
        "admins": admins,
        "total": len(admins),
        "active": sum(1 for a in admins if a["active"]),
    }


def parse_accessibility_services(source: Any) -> dict[str, Any]:
    """Lista serviços de acessibilidade habilitados.

    Aceita linhas exportadas (ou texto de configurações) com
    serviço, pacote e estado. Devolve os serviços e quantos estão
    habilitados.
    """
    if isinstance(source, str) and not source.strip().startswith(("[", "{")):
        text = _require_text(source, "a lista de acessibilidade")
        services: list[dict[str, Any]] = []
        for line in _lines(text):
            match = re.search(r"([a-z][a-z0-9_.]*/[A-Za-z0-9_.$]+)", line)
            if match:
                services.append(
                    {
                        "service": match.group(1),
                        "package": match.group(1).split("/")[0],
                        "enabled": "enabled" in line.lower(),
                    }
                )
        if not services:
            raise ValidationError("nenhum serviço de acessibilidade encontrado")
        return {
            "services": services,
            "total": len(services),
            "enabled": sum(1 for s in services if s["enabled"]),
        }
    rows = _load_rows(source, "os serviços de acessibilidade")
    services = []
    for row in rows:
        service = _get(row, "service", "service_name", "component")
        if not service:
            continue
        services.append(
            {
                "service": str(service),
                "package": _get(row, "package", "package_name"),
                "enabled": bool(_get(row, "enabled", "is_enabled") or False),
            }
        )
    if not services:
        raise ValidationError("nenhum serviço de acessibilidade encontrado")
    return {
        "services": services,
        "total": len(services),
        "enabled": sum(1 for s in services if s["enabled"]),
    }
