"""Artefatos Unix — lote D01 (grupo D).

Parsers offline e somente leitura de exports de logs e arquivos de
configuração/histórico Unix/Linux fornecidos pelo operador: rsyslog,
syslog-ng, journal remoto, auditd, faillog, login.defs, PAM, SSSD,
Kerberos, Samba, NFS, CUPS, bluetoothd, NetworkManager, passwd/shadow,
nsswitch, históricos de shell (bash, zsh, fish, Python, MySQL, psql),
viminfo/swap, tmux/screen, scrollback e storage do VS Code.

Limitação LGPD: este módulo só normaliza artefatos já coletados pelo
próprio operador em hosts sob sua responsabilidade. Os artefatos podem
conter nomes de usuário e comandos digitados; nada aqui busca dados de
terceiros, nada sai do host e nada serve para doxxing. As funções
recebem texto já exportado — nenhuma lê arquivo do disco por conta
própria e nenhuma faz rede.
"""

from __future__ import annotations

import json
import re
from typing import Any

from ..errors import ValidationError

_MAX_TEXT = 50_000_000
_MAX_LINES = 200_000

_FACILITIES = (
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news",
    "uucp", "cron", "authpriv", "ftp", "ntp", "audit", "alert", "clock",
    "local0", "local1", "local2", "local3", "local4", "local5", "local6",
    "local7",
)
_SEVERITIES = (
    "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
)

_SYSLOG_BSD_RE = re.compile(
    r"^(?:<(\d+)>)?"
    r"(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(\S+)\s+"
    r"([\w.\-]+)(?:\[(\d+)\])?:\s*(.*)$"
)
_SYSLOG_RFC5424_RE = re.compile(
    r"^<(\d+)>(\d+)\s+"
    r"(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)"
    r"(?:\s+\[(.*?)\])?\s*(.*)$"
)
_SSSD_RE = re.compile(
    r"^\(([^)]+)\):\s+\[(.+)\]\s+\[([^\]]+)\]\s+\((0x[0-9a-fA-F]+)\):\s*(.*)$"
)
_SAMBA_RE = re.compile(
    r"^\[(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?),\s*(\d+)\]\s+"
    r"([^:]+):\s*(.*)$"
)
_KRB_RE = re.compile(
    r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+"
    r"(\S+?)(?:\[(\d+)\])?(?:\((\w+)\))?:\s*(.*)$"
)
_CUPS_PAGE_RE = re.compile(
    r"^(\S+)\s+(\S+)\s+(\d+)\s+(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4})"
    r"\s+(\d+)\s+(\d+)\s+(.*)$"
)
_CUPS_ACCESS_RE = re.compile(
    r"^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+\"([^\"]*)\"\s+(\d{3})\s+(\S+)"
    r"(?:\s+\"([^\"]*)\"\s+\"([^\"]*)\")?"
)
_ZSH_EXT_RE = re.compile(r"^:\s*(\d+):(\d+);(.*)$")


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
    """Divide o texto em linhas, respeitando o limite de linhas."""
    lines = text.splitlines()
    if len(lines) > _MAX_LINES:
        raise ValidationError(f"o texto excede o limite de {_MAX_LINES} linhas")
    return lines


def _facility_severity(pri: int) -> tuple[str, str]:
    """Devolve (facility, severity) a partir do PRI do syslog."""
    facility = _FACILITIES[pri >> 3] if (pri >> 3) < len(_FACILITIES) else f"facility{pri >> 3}"
    severity = _SEVERITIES[pri & 7]
    return facility, severity


def _syslog_entry(
    *,
    timestamp: str | None,
    hostname: str | None,
    program: str | None,
    pid: str | None,
    message: str,
    pri: int | None = None,
    structured: str | None = None,
) -> dict[str, Any]:
    """Monta uma entrada de syslog normalizada."""
    entry: dict[str, Any] = {
        "timestamp": timestamp,
        "hostname": hostname,
        "program": program,
        "pid": int(pid) if pid and pid.isdigit() else None,
        "message": message,
        "facility": None,
        "severity": None,
        "severity_level": None,
    }
    if pri is not None:
        facility, severity = _facility_severity(pri)
        entry["facility"] = facility
        entry["severity"] = severity
        entry["severity_level"] = pri & 7
    if structured:
        entry["structured_data"] = structured
    return entry


def _parse_syslog_line(line: str) -> dict[str, Any] | None:
    """Tenta interpretar uma linha como syslog BSD ou RFC 5424."""
    match = _SYSLOG_RFC5424_RE.match(line)
    if match:
        pri = int(match.group(1))
        return _syslog_entry(
            timestamp=None if match.group(3) == "-" else match.group(3),
            hostname=None if match.group(4) == "-" else match.group(4),
            program=None if match.group(5) == "-" else match.group(5),
            pid=None if match.group(6) == "-" else match.group(6),
            message=match.group(9) or "",
            pri=pri,
            structured=match.group(8) or None,
        )
    match = _SYSLOG_BSD_RE.match(line)
    if match:
        pri = int(match.group(1)) if match.group(1) else None
        return _syslog_entry(
            timestamp=match.group(2),
            hostname=match.group(3),
            program=match.group(4),
            pid=match.group(5),
            message=match.group(6) or "",
            pri=pri,
        )
    return None


# ---------------------------------------------------------------------------
# Logs de syslog / journal


def parse_rsyslog_export(text: str) -> dict[str, Any]:
    """Normaliza exports de log rsyslog com facility e severidade.

    Aceita linhas BSD (``Mmm dd hh:mm:ss host programa[pid]: msg``,
    com PRI opcional ``<134>``) e RFC 5424 (``<pri>versão timestamp
    host app pid msgid [sd] msg``). Linhas sem formato reconhecido
    entram em ``unparsed`` em vez de serem descartadas.
    """
    text = _require_text(text, "o export rsyslog")
    entries: list[dict[str, Any]] = []
    unparsed: list[str] = []
    for line in _lines(text):
        if not line.strip():
            continue
        entry = _parse_syslog_line(line)
        if entry is None:
            unparsed.append(line)
        else:
            entries.append(entry)
    return {
        "entries": entries,
        "entry_count": len(entries),
        "unparsed": unparsed,
        "unparsed_count": len(unparsed),
    }


def parse_syslog_ng_export(text: str) -> dict[str, Any]:
    """Normaliza exports de log syslog-ng.

    O syslog-ng grava o mesmo formato BSD do syslog clássico, com a
    origem (``source``) às vezes embutida no programa
    (``programa[pid]:``) e dados estruturados opcionais. Linhas no
    formato RFC 5424 também são aceitas. Devolve as entradas com
    facility/severidade quando há PRI e um resumo por programa.
    """
    text = _require_text(text, "o export syslog-ng")
    entries: list[dict[str, Any]] = []
    unparsed: list[str] = []
    for line in _lines(text):
        if not line.strip():
            continue
        entry = _parse_syslog_line(line)
        if entry is None:
            unparsed.append(line)
        else:
            entries.append(entry)
    by_program: dict[str, int] = {}
    for entry in entries:
        key = entry["program"] or "desconhecido"
        by_program[key] = by_program.get(key, 0) + 1
    return {
        "entries": entries,
        "entry_count": len(entries),
        "by_program": by_program,
        "unparsed": unparsed,
        "unparsed_count": len(unparsed),
    }


def parse_journal_remote(text: str) -> dict[str, Any]:
    """Lê journals remotos recebidos via systemd-journal-remote.

    O formato de exportação do journal separa entradas por linhas em
    branco; cada linha é ``CHAVE=valor``. Campos especiais: ``MESSAGE``,
    ``PRIORITY``, ``_SYSTEMD_UNIT``, ``_HOSTNAME``,
    ``__REALTIME_TIMESTAMP`` (microssegundos desde a época Unix) e
    ``__CURSOR``. Valores binários aparecem como
    ``CHAVE`` seguido de tamanho em binário — aqui são marcados como
    ``binary`` em vez de decodificados.
    """
    text = _require_text(text, "o journal remoto")
    entries: list[dict[str, Any]] = []
    current: dict[str, Any] = {}
    for line in _lines(text):
        if not line.strip():
            if current:
                entries.append(current)
                current = {}
            continue
        if "=" not in line:
            current.setdefault("unparsed_lines", []).append(line)
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key == "__REALTIME_TIMESTAMP":
            try:
                micros = int(value.strip())
                current["timestamp_us"] = micros
                current["timestamp"] = micros // 1_000_000
            except ValueError:
                current["__REALTIME_TIMESTAMP"] = value
        elif key == "PRIORITY":
            try:
                level = int(value.strip())
            except ValueError:
                level = None
            current["priority"] = level
            current["severity"] = _SEVERITIES[level] if level is not None and 0 <= level < 8 else None
        elif key in ("MESSAGE", "__CURSOR", "_SYSTEMD_UNIT", "_HOSTNAME",
                     "SYSLOG_IDENTIFIER", "_PID", "_COMM", "_EXE"):
            current[key.lower().lstrip("_")] = value
        else:
            current[key] = value
    if current:
        entries.append(current)
    units: dict[str, int] = {}
    for entry in entries:
        unit = entry.get("systemd_unit") or entry.get("_systemd_unit")
        if unit:
            units[str(unit)] = units.get(str(unit), 0) + 1
    return {
        "entries": entries,
        "entry_count": len(entries),
        "by_unit": units,
    }


# ---------------------------------------------------------------------------
# Auditoria e autenticação


def parse_audit_rules(text: str) -> dict[str, Any]:
    """Lista regras de auditoria (auditctl).

    Interpreta a saída de ``auditctl -l``: regras de watch
    (``-w caminho -p perms -k chave``), regras de syscall
    (``-a lista,ação -F campo=valor -S syscall ... -k chave``) e
    remoções (``-d``). Comentários e linhas vazias são ignorados.
    """
    text = _require_text(text, "as regras de auditoria")
    rules: list[dict[str, Any]] = []
    for line in _lines(text):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        tokens = stripped.split()
        rule: dict[str, Any] = {
            "raw": stripped,
            "kind": None,
            "path": None,
            "permissions": None,
            "list": None,
            "action": None,
            "fields": {},
            "syscalls": [],
            "key": None,
        }
        index = 0
        while index < len(tokens):
            token = tokens[index]
            if token == "-w" and index + 1 < len(tokens):
                rule["kind"] = "watch"
                rule["path"] = tokens[index + 1]
                index += 2
            elif token == "-p" and index + 1 < len(tokens):
                rule["permissions"] = tokens[index + 1]
                index += 2
            elif token == "-k" and index + 1 < len(tokens):
                rule["key"] = tokens[index + 1]
                index += 2
            elif token == "-a" and index + 1 < len(tokens):
                rule["kind"] = "syscall"
                parts = tokens[index + 1].split(",", 1)
                rule["list"] = parts[0]
                rule["action"] = parts[1] if len(parts) > 1 else None
                index += 2
            elif token == "-d":
                rule["kind"] = "delete"
                index += 1
            elif token == "-F" and index + 1 < len(tokens):
                field = tokens[index + 1]
                if "=" in field:
                    name, value = field.split("=", 1)
                    rule["fields"][name] = value
                index += 2
            elif token == "-S" and index + 1 < len(tokens):
                rule["syscalls"].append(tokens[index + 1])
                index += 2
            else:
                index += 1
        rules.append(rule)
    return {"rules": rules, "rule_count": len(rules)}


def parse_auditd_config(text: str) -> dict[str, Any]:
    """Lê configuração do auditd (espaço, rotação, ação).

    Interpreta ``auditd.conf`` (``chave = valor`` por linha, ``#``
    inicia comentário). Normaliza valores numéricos e destaca as
    chaves de espaço (``space_left``, ``space_left_action``,
    ``admin_space_left_action``), rotação (``max_log_file``,
    ``num_logs``, ``max_log_file_action``) e dispersão
    (``disp_qos``, ``dispatcher``).
    """
    text = _require_text(text, "a configuração do auditd")
    settings: dict[str, Any] = {}
    for line in _lines(text):
        stripped = line.split("#", 1)[0].strip()
        if not stripped or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        key = key.strip()
        value = value.strip()
        if value.isdigit():
            settings[key] = int(value)
        else:
            settings[key] = value
    space_keys = ("space_left", "space_left_action", "admin_space_left",
                  "admin_space_left_action", "disk_full_action",
                  "disk_error_action")
    rotation_keys = ("max_log_file", "num_logs", "max_log_file_action",
                     "max_log_file_size")
    return {
        "settings": settings,
        "space": {k: settings[k] for k in space_keys if k in settings},
        "rotation": {k: settings[k] for k in rotation_keys if k in settings},
        "setting_count": len(settings),
    }


def parse_faillog_records(text: str) -> dict[str, Any]:
    """Lista falhas de login por conta (faillog).

    Interpreta a saída de ``faillog`` (tabela com ``Username``,
    ``Failures``, ``Max. Failures`` e ``Latest failure``). A data da
    última falha, quando presente, fica em ``latest_failure`` como
    texto original. Contas sem falhas entram com ``failures`` 0.
    """
    text = _require_text(text, "o faillog")
    records: list[dict[str, Any]] = []
    for line in _lines(text):
        stripped = line.strip()
        if not stripped or stripped.startswith("Username"):
            continue
        match = re.match(
            r"^(\S+)\s+(\d+)\s+(\d+)(?:\s+(.*))?$", stripped
        )
        if not match:
            continue
        latest = (match.group(4) or "").strip()
        records.append({
            "username": match.group(1),
            "failures": int(match.group(2)),
            "max_failures": int(match.group(3)),
            "latest_failure": latest or None,
        })
    return {
        "records": records,
        "record_count": len(records),
        "accounts_with_failures": sum(1 for r in records if r["failures"] > 0),
        "total_failures": sum(r["failures"] for r in records),
    }


def parse_login_defs(text: str) -> dict[str, Any]:
    """Lê políticas de senha e expiração (login.defs).

    Interpreta ``login.defs`` (``CHAVE valor`` por linha, ``#``
    inicia comentário). Destaca as chaves de senha e expiração
    (``PASS_MAX_DAYS``, ``PASS_MIN_DAYS``, ``PASS_WARN_AGE``,
    ``PASS_MIN_LEN``, ``UID_MIN``, ``UID_MAX``, ``ENCRYPT_METHOD``).
    """
    text = _require_text(text, "o login.defs")
    settings: dict[str, Any] = {}
    for line in _lines(text):
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        parts = stripped.split(None, 1)
        if len(parts) != 2:
            continue
        key, value = parts[0].strip(), parts[1].strip()
        if value.lstrip("-").isdigit():
            settings[key] = int(value)
        else:
            settings[key] = value
    password_keys = ("PASS_MAX_DAYS", "PASS_MIN_DAYS", "PASS_WARN_AGE",
                     "PASS_MIN_LEN", "ENCRYPT_METHOD")
    return {
        "settings": settings,
        "password_policy": {k: settings[k] for k in password_keys if k in settings},
        "setting_count": len(settings),
    }


def parse_pam_tally(text: str) -> dict[str, Any]:
    """Lista contadores de falha PAM (pam_tally2/faillock).

    Aceita a tabela do ``pam_tally2`` (``Login Failures Latest
    failure From``) e a saída do ``faillock`` (``usuário:`` seguida
    de linhas ``data hora RHOST origem V``). Devolve por conta o
    número de falhas, a última falha e a origem, quando informadas.
    """
    text = _require_text(text, "o pam_tally/faillock")
    records: dict[str, dict[str, Any]] = {}
    current_user: str | None = None
    for line in _lines(text):
        stripped = line.strip()
        if not stripped or stripped.startswith("Login"):
            continue
        user_match = re.match(r"^(\S+):\s*$", stripped)
        if user_match:
            current_user = user_match.group(1)
            records.setdefault(current_user, {
                "username": current_user, "failures": 0,
                "latest_failure": None, "source": None,
            })
            continue
        if stripped.startswith("When"):
            continue
        fail_match = re.match(
            r"^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+)\s+(\S+)\s*$",
            stripped,
        )
        if fail_match and current_user:
            rec = records[current_user]
            rec["failures"] += 1
            rec["latest_failure"] = fail_match.group(1)
            rec["source"] = fail_match.group(3)
            continue
        tally_match = re.match(
            r"^(\S+)\s+(\d+)(?:\s+(\d{2}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}))?"
            r"(?:\s+(\S+))?\s*$",
            stripped,
        )
        if tally_match:
            username = tally_match.group(1)
            records[username] = {
                "username": username,
                "failures": int(tally_match.group(2)),
                "latest_failure": tally_match.group(3),
                "source": tally_match.group(4),
            }
            current_user = username
    ordered = list(records.values())
    return {
        "records": ordered,
        "record_count": len(ordered),
        "accounts_with_failures": sum(1 for r in ordered if r["failures"] > 0),
    }


def parse_sssd_logs(text: str) -> dict[str, Any]:
    """Lista eventos de autenticação do SSSD.

    Interpreta linhas do SSSD no formato
    ``(data hora): [sssd[componente]] [função] (0xNÍVEL): mensagem``.
    Devolve componente, função, nível de debug e mensagem, com
    contagem por componente.
    """
    text = _require_text(text, "os logs do SSSD")
    events: list[dict[str, Any]] = []
    unparsed: list[str] = []
    for line in _lines(text):
        if not line.strip():
            continue
        match = _SSSD_RE.match(line)
        if not match:
            unparsed.append(line)
            continue
        events.append({
            "timestamp": match.group(1),
            "component": match.group(2),
            "function": match.group(3),
            "level": match.group(4),
            "message": match.group(5),
        })
    by_component: dict[str, int] = {}
    for event in events:
        by_component[event["component"]] = by_component.get(event["component"], 0) + 1
    return {
        "events": events,
        "event_count": len(events),
        "by_component": by_component,
        "unparsed": unparsed,
        "unparsed_count": len(unparsed),
    }


def parse_kerberos_logs(text: str) -> dict[str, Any]:
    """Lista eventos Kerberos (tickets, falhas).

    Interpreta linhas do ``krb5kdc``/``kadmind`` no formato syslog
    (``Mmm dd hh:mm:ss host krb5kdc[pid]: TIPO ...``). Classifica cada
    evento como ``as_req``, ``tgs_req``, ``preauth_failed``,
    ``error`` ou ``other`` a partir do texto da mensagem.
    """
    text = _require_text(text, "os logs Kerberos")
    events: list[dict[str, Any]] = []
    unparsed: list[str] = []
    for line in _lines(text):
        if not line.strip():
            continue
        match = _KRB_RE.match(line)
        if not match:
            unparsed.append(line)
            continue
        message = match.group(6) or ""
        if "AS_REQ" in message:
            kind = "as_req"
        elif "TGS_REQ" in message:
            kind = "tgs_req"
        elif "PREAUTH_FAILED" in message or "pre-authentication failed" in message:
            kind = "preauth_failed"
        elif "error" in message.lower():
            kind = "error"
        else:
            kind = "other"
        events.append({
            "timestamp": match.group(1),
            "hostname": match.group(2),
            "program": match.group(3),
            "pid": int(match.group(4)) if match.group(4) else None,
            "level": match.group(5),
            "message": message,
            "kind": kind,
        })
    by_kind: dict[str, int] = {}
    for event in events:
        by_kind[event["kind"]] = by_kind.get(event["kind"], 0) + 1
    return {
        "events": events,
        "event_count": len(events),
        "by_kind": by_kind,
        "unparsed": unparsed,
        "unparsed_count": len(unparsed),
    }


def parse_samba_logs(text: str) -> dict[str, Any]:
    """Lista eventos de acesso e autenticação Samba.

    Interpreta linhas do ``smbd`` no formato
    ``[aaaa/mm/dd hh:mm:ss.ffffff, N] fonte: mensagem`` e também o
    formato syslog clássico. Devolve fonte, nível e mensagem, com
    contagem por nível.
    """
    text = _require_text(text, "os logs do Samba")
    events: list[dict[str, Any]] = []
    unparsed: list[str] = []
    for line in _lines(text):
        if not line.strip():
            continue
        match = _SAMBA_RE.match(line)
        if match:
            events.append({
                "timestamp": match.group(1),
                "level": int(match.group(2)),
                "source": match.group(3),
                "message": match.group(4),
            })
            continue
        syslog = _parse_syslog_line(line)
        if syslog is not None:
            events.append({
                "timestamp": syslog["timestamp"],
                "level": None,
                "source": syslog["program"],
                "message": syslog["message"],
            })
            continue
        unparsed.append(line)
    by_level: dict[str, int] = {}
    for event in events:
        key = str(event["level"]) if event["level"] is not None else "desconhecido"
        by_level[key] = by_level.get(key, 0) + 1
    return {
        "events": events,
        "event_count": len(events),
        "by_level": by_level,
        "unparsed": unparsed,
        "unparsed_count": len(unparsed),
    }


# ---------------------------------------------------------------------------
# Serviços de rede e impressão


def parse_nfs_exports(text: str) -> dict[str, Any]:
    """Lista exports NFS com hosts e opções.

    Interpreta ``/etc/exports``: cada linha tem um caminho seguido de
    um ou mais ``host(opções)``. Comentários (``#``) e linhas vazias
    são ignorados. Opções sem host explícito viram export para ``*``.
    """
    text = _require_text(text, "o /etc/exports")
    exports: list[dict[str, Any]] = []
    for line in _lines(text):
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        parts = stripped.split()
        path = parts[0]
        clients: list[dict[str, Any]] = []
        for token in parts[1:]:
            match = re.match(r"^([^()]+)\(([^)]*)\)$", token)
            if match:
                clients.append({
                    "host": match.group(1),
                    "options": [o for o in match.group(2).split(",") if o],
                })
            elif token.startswith("("):
                clients.append({
                    "host": "*",
                    "options": [o for o in token.strip("()").split(",") if o],
                })
            else:
                clients.append({"host": token, "options": []})
        exports.append({"path": path, "clients": clients})
    return {"exports": exports, "export_count": len(exports)}


def parse_cups_logs(text: str) -> dict[str, Any]:
    """Lista trabalhos de impressão dos logs CUPS.

    Interpreta o ``page_log`` (``impressora usuário job data hora
    página cópias ...``) e o ``access_log``/``error_log`` no formato
    de log HTTP do Apache. Linhas sem formato entram em ``unparsed``.
    """
    text = _require_text(text, "os logs do CUPS")
    jobs: list[dict[str, Any]] = []
    accesses: list[dict[str, Any]] = []
    unparsed: list[str] = []
    for line in _lines(text):
        if not line.strip():
            continue
        page = _CUPS_PAGE_RE.match(line)
        if page:
            jobs.append({
                "printer": page.group(1),
                "user": page.group(2),
                "job_id": int(page.group(3)),
                "timestamp": page.group(4),
                "page": int(page.group(5)),
                "copies": int(page.group(6)),
                "rest": page.group(7),
            })
            continue
        access = _CUPS_ACCESS_RE.match(line)
        if access:
            accesses.append({
                "host": access.group(1),
                "timestamp": access.group(2),
                "request": access.group(3),
                "status": int(access.group(4)),
                "size": access.group(5),
                "referer": access.group(6),
                "user_agent": access.group(7),
            })
            continue
        unparsed.append(line)
    return {
        "jobs": jobs,
        "job_count": len(jobs),
        "accesses": accesses,
        "access_count": len(accesses),
        "unparsed": unparsed,
        "unparsed_count": len(unparsed),
    }


def parse_bluetooth_logs(text: str) -> dict[str, Any]:
    """Lista eventos Bluetooth (bluetoothd).

    Interpreta linhas de syslog do ``bluetoothd`` (e do kernel
    ``bluetooth``/``hci``), extraindo endereço do dispositivo quando
    presente (``XX:XX:XX:XX:XX:XX``) e classificando o evento como
    ``pairing``, ``connection``, ``discovery`` ou ``other``.
    """
    text = _require_text(text, "os logs do bluetoothd")
    events: list[dict[str, Any]] = []
    unparsed: list[str] = []
    for line in _lines(text):
        if not line.strip():
            continue
        entry = _parse_syslog_line(line)
        if entry is None:
            unparsed.append(line)
            continue
        message = entry["message"]
        address = re.search(
            r"([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})", message
        )
        lowered = message.lower()
        if "pair" in lowered:
            kind = "pairing"
        elif "connect" in lowered:
            kind = "connection"
        elif "discover" in lowered or "inquiry" in lowered:
            kind = "discovery"
        else:
            kind = "other"
        events.append({
            "timestamp": entry["timestamp"],
            "hostname": entry["hostname"],
            "program": entry["program"],
            "message": message,
            "device_address": address.group(1).upper() if address else None,
            "kind": kind,
        })
    by_kind: dict[str, int] = {}
    for event in events:
        by_kind[event["kind"]] = by_kind.get(event["kind"], 0) + 1
    return {
        "events": events,
        "event_count": len(events),
        "by_kind": by_kind,
        "unparsed": unparsed,
        "unparsed_count": len(unparsed),
    }


def parse_networkmanager_logs(text: str) -> dict[str, Any]:
    """Lista eventos de rede do NetworkManager.

    Interpreta linhas de syslog do ``NetworkManager``, extraindo o
    estado da conexão (``connected``, ``disconnected``,
    ``connecting``, ``deactivating``), o nome da conexão e o
    dispositivo, quando informados na mensagem.
    """
    text = _require_text(text, "os logs do NetworkManager")
    events: list[dict[str, Any]] = []
    unparsed: list[str] = []
    for line in _lines(text):
        if not line.strip():
            continue
        entry = _parse_syslog_line(line)
        if entry is None:
            unparsed.append(line)
            continue
        message = entry["message"]
        state: str | None = None
        for candidate in ("connected", "disconnected", "connecting",
                          "deactivating", "activated", "failed"):
            if candidate in message.lower():
                state = candidate
                break
        connection = re.search(r"'([^']+)'", message)
        device = re.search(r"\b(?:device|wlan|eth|enp|wlp)\w*\b", message)
        events.append({
            "timestamp": entry["timestamp"],
            "hostname": entry["hostname"],
            "program": entry["program"],
            "message": message,
            "state": state,
            "connection": connection.group(1) if connection else None,
            "device_hint": device.group(0) if device else None,
        })
    by_state: dict[str, int] = {}
    for event in events:
        key = event["state"] or "desconhecido"
        by_state[key] = by_state.get(key, 0) + 1
    return {
        "events": events,
        "event_count": len(events),
        "by_state": by_state,
        "unparsed": unparsed,
        "unparsed_count": len(unparsed),
    }


# ---------------------------------------------------------------------------
# Contas, resolução de nomes e históricos


def parse_passwd_shadow(
    passwd_text: str,
    shadow_text: str | None = None,
    group_text: str | None = None,
) -> dict[str, Any]:
    """Correlaciona passwd/shadow/group com expiração e shell.

    Recebe o conteúdo de ``/etc/passwd`` e, opcionalmente, de
    ``/etc/shadow`` e ``/etc/group``. Para cada conta devolve uid,
    gid, shell, diretório home, se a senha está bloqueada (``!`` ou
    ``*`` no campo de senha), dias desde a última troca e dias até
    a expiração, além dos grupos a que pertence.
    """
    passwd_text = _require_text(passwd_text, "o /etc/passwd")
    accounts: dict[str, dict[str, Any]] = {}
    for line in _lines(passwd_text):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        fields = stripped.split(":")
        if len(fields) != 7:
            raise ValidationError(f"linha inválida no passwd: {stripped!r}")
        try:
            uid = int(fields[2])
            gid = int(fields[3])
        except ValueError as exc:
            raise ValidationError(f"uid/gid inválido no passwd: {stripped!r}") from exc
        accounts[fields[0]] = {
            "username": fields[0],
            "password_field": fields[1],
            "uid": uid,
            "gid": gid,
            "gecos": fields[4],
            "home": fields[5],
            "shell": fields[6],
            "locked": fields[1].startswith(("!", "*")),
            "last_change_days": None,
            "min_days": None,
            "max_days": None,
            "warn_days": None,
            "inactive_days": None,
            "expire_days": None,
            "groups": [],
        }
    if shadow_text is not None:
        shadow_text = _require_text(shadow_text, "o /etc/shadow")
        for line in _lines(shadow_text):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            fields = stripped.split(":")
            if len(fields) < 9:
                raise ValidationError(f"linha inválida no shadow: {stripped!r}")
            account = accounts.get(fields[0])
            if account is None:
                continue
            account["password_field"] = fields[1]
            account["locked"] = fields[1].startswith(("!", "*"))
            account["last_change_days"] = int(fields[2]) if fields[2] else None
            account["min_days"] = int(fields[3]) if fields[3] else None
            account["max_days"] = int(fields[4]) if fields[4] else None
            account["warn_days"] = int(fields[5]) if fields[5] else None
            account["inactive_days"] = int(fields[6]) if fields[6] else None
            account["expire_days"] = int(fields[7]) if fields[7] else None
    if group_text is not None:
        group_text = _require_text(group_text, "o /etc/group")
        for line in _lines(group_text):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            fields = stripped.split(":")
            if len(fields) < 4:
                continue
            group_name = fields[0]
            members = [m for m in fields[3].split(",") if m] if fields[3] else []
            for member in members:
                if member in accounts:
                    accounts[member]["groups"].append(group_name)
    ordered = list(accounts.values())
    return {
        "accounts": ordered,
        "account_count": len(ordered),
        "locked_count": sum(1 for a in ordered if a["locked"]),
        "nologin_count": sum(
            1 for a in ordered if a["shell"].endswith(("nologin", "false"))
        ),
    }


def parse_nsswitch_config(text: str) -> dict[str, Any]:
    """Lê fontes de resolução de nomes (nsswitch.conf).

    Interpreta ``nsswitch.conf`` (``banco: fonte [AÇÃO=valor] ...``).
    Comentários (``#``) e linhas vazias são ignorados. Devolve as
    fontes por banco e as ações de controle entre colchetes.
    """
    text = _require_text(text, "o nsswitch.conf")
    databases: dict[str, dict[str, Any]] = {}
    for line in _lines(text):
        stripped = line.split("#", 1)[0].strip()
        if not stripped or ":" not in stripped:
            continue
        name, rest = stripped.split(":", 1)
        name = name.strip()
        tokens = rest.split()
        sources: list[str] = []
        actions: dict[str, str] = {}
        for token in tokens:
            match = re.match(r"^\[(\w+)=(\w+)\]$", token)
            if match:
                actions[match.group(1)] = match.group(2)
            else:
                sources.append(token)
        databases[name] = {"sources": sources, "actions": actions}
    return {"databases": databases, "database_count": len(databases)}


def _history_entries(
    text: str,
    what: str,
    parse_line,
) -> dict[str, Any]:
    """Base comum dos históricos de shell: linhas -> entradas."""
    text = _require_text(text, what)
    entries: list[dict[str, Any]] = []
    for index, line in enumerate(_lines(text), start=1):
        if not line.strip():
            continue
        parsed = parse_line(line)
        if parsed is None:
            continue
        parsed["line"] = index
        entries.append(parsed)
    return {
        "entries": entries,
        "entry_count": len(entries),
    }


def parse_bash_history(text: str) -> dict[str, Any]:
    """Extrai histórico bash com timestamps quando houver.

    Linhas ``#1234567890`` (época Unix) marcam o instante do comando
    seguinte; sem elas, o comando fica sem timestamp. Devolve os
    comandos em ordem, com o timestamp quando disponível.
    """
    text = _require_text(text, "o .bash_history")
    entries: list[dict[str, Any]] = []
    pending_ts: int | None = None
    for index, line in enumerate(_lines(text), start=1):
        if not line.strip():
            continue
        ts_match = re.match(r"^#(\d{10,})$", line.strip())
        if ts_match:
            pending_ts = int(ts_match.group(1))
            continue
        entries.append({
            "command": line,
            "timestamp": pending_ts,
            "line": index,
        })
        pending_ts = None
    return {"entries": entries, "entry_count": len(entries)}


def parse_zsh_history(text: str) -> dict[str, Any]:
    """Extrai histórico zsh estendido com timestamps.

    Aceita o formato estendido ``: 1234567890:0;comando`` (época e
    duração em segundos) e linhas simples sem metadados. Devolve os
    comandos em ordem, com timestamp e duração quando presentes.
    """
    text = _require_text(text, "o .zsh_history")

    def parse_line(line: str) -> dict[str, Any] | None:
        match = _ZSH_EXT_RE.match(line)
        if match:
            return {
                "command": match.group(3),
                "timestamp": int(match.group(1)),
                "duration_seconds": int(match.group(2)),
            }
        return {"command": line, "timestamp": None, "duration_seconds": None}

    return _history_entries(text, "o .zsh_history", parse_line)


def parse_fish_history(text: str) -> dict[str, Any]:
    """Extrai histórico fish (YAML).

    Interpreta o formato YAML do ``fish_history`` sem depender de
    PyYAML: blocos ``- cmd: ...`` com ``when: <época>`` e
    ``paths:`` opcionais. Comandos multilinha usam ``cmd: |`` ou
    continuam indentados.
    """
    text = _require_text(text, "o fish_history")
    entries: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in _lines(text):
        if line.startswith("- cmd:"):
            if current is not None:
                entries.append(current)
            value = line[len("- cmd:"):].strip()
            current = {
                "command": "" if value in ("|", ">") else value,
                "timestamp": None,
                "paths": [],
            }
            continue
        if current is None:
            continue
        stripped = line.strip()
        if stripped.startswith("when:"):
            try:
                current["timestamp"] = int(stripped[len("when:"):].strip())
            except ValueError:
                current["timestamp"] = None
        elif stripped.startswith("- ") and line.startswith("    - "):
            current["paths"].append(stripped[2:].strip())
        elif line.startswith("  ") and stripped and not stripped.startswith(("when:", "paths:")):
            current["command"] += "\n" + line.strip()
    if current is not None:
        entries.append(current)
    for index, entry in enumerate(entries, start=1):
        entry["line"] = index
    return {"entries": entries, "entry_count": len(entries)}


def parse_python_history(text: str) -> dict[str, Any]:
    """Extrai histórico do REPL Python.

    O ``.python_history`` guarda uma linha por comando digitado no
    REPL (sem timestamps). Linhas vazias são ignoradas; blocos
    indentados (continuação de ``def``/``for`` etc.) são agrupados
    com a linha anterior.
    """
    text = _require_text(text, "o .python_history")
    entries: list[dict[str, Any]] = []
    for index, line in enumerate(_lines(text), start=1):
        if not line.strip():
            continue
        if line[:1] in (" ", "\t") and entries:
            entries[-1]["command"] += "\n" + line
            continue
        entries.append({"command": line, "line": index})
    return {"entries": entries, "entry_count": len(entries)}


def _sql_history(text: str, what: str) -> dict[str, Any]:
    """Agrupa linhas de histórico SQL em comandos até ``;``."""
    text = _require_text(text, what)
    entries: list[dict[str, Any]] = []
    buffer: list[str] = []
    start_line = 1
    for index, line in enumerate(_lines(text), start=1):
        if not line.strip():
            continue
        # Meta-comandos (``\d``, ``\l``...) são comandos próprios.
        if line.lstrip().startswith("\\"):
            if buffer:
                entries.append({"statement": "\n".join(buffer), "line": start_line})
                buffer = []
            entries.append({"statement": line, "line": index})
            continue
        if not buffer:
            start_line = index
        buffer.append(line)
        if line.rstrip().endswith(";"):
            entries.append({
                "statement": "\n".join(buffer),
                "line": start_line,
            })
            buffer = []
    if buffer:
        entries.append({"statement": "\n".join(buffer), "line": start_line})
    return {"entries": entries, "entry_count": len(entries)}


def parse_mysql_history(text: str) -> dict[str, Any]:
    """Extrai histórico do cliente MySQL.

    O ``.mysql_history`` guarda comandos SQL, possivelmente em várias
    linhas. As linhas são agrupadas em comandos até o ``;`` final;
    um comando sem ``;`` no fim do arquivo vira uma entrada parcial.
    """
    return _sql_history(text, "o .mysql_history")


def parse_psql_history(text: str) -> dict[str, Any]:
    """Extrai histórico do cliente PostgreSQL.

    O ``.psql_history`` guarda os comandos digitados no ``psql``,
    possivelmente em várias linhas. As linhas são agrupadas em
    comandos até o ``;`` final; meta-comandos (``\\d`` etc.) viram
    entradas próprias.
    """
    return _sql_history(text, "o .psql_history")


def parse_viminfo(text: str) -> dict[str, Any]:
    """Extrai histórico e registros do viminfo.

    Interpreta as seções do ``.viminfo``: registros (``"a  LINE 0``),
    marcas de arquivo (``'0  linha coluna caminho``), histórico de
    busca (``/padrão``), histórico de linha de comando (``:comando``)
    e lista de saltos (``-  linha coluna caminho``). Linhas de
    cabeçalho (``# ...``) delimitam as seções.
    """
    text = _require_text(text, "o .viminfo")
    registers: list[dict[str, Any]] = []
    file_marks: list[dict[str, Any]] = []
    search_history: list[str] = []
    command_history: list[str] = []
    jumps: list[dict[str, Any]] = []
    section = ""
    for line in _lines(text):
        if line.startswith("#"):
            lowered = line.lower()
            if "register" in lowered:
                section = "registers"
            elif "file mark" in lowered:
                section = "file_marks"
            elif "search" in lowered:
                section = "search"
            elif "command line" in lowered:
                section = "command"
            elif "jump" in lowered:
                section = "jumps"
            # Linhas "#" desconhecidas não trocam de seção.
            continue
        if not line.strip():
            continue
        if section == "registers" and line.startswith('"'):
            match = re.match(r'^"(\S)\s+(\S+)\s+(\d+)\s*(.*)$', line)
            if match:
                registers.append({
                    "name": match.group(1),
                    "kind": match.group(2),
                    "lines": int(match.group(3)),
                    "content": match.group(4),
                })
        elif section == "file_marks" and line.startswith("'"):
            match = re.match(r"^'(\d+)\s+(\d+)\s+(\d+)\s+(.*)$", line)
            if match:
                file_marks.append({
                    "mark": match.group(1),
                    "line": int(match.group(2)),
                    "column": int(match.group(3)),
                    "path": match.group(4),
                })
        elif section == "search" and line.startswith("/"):
            search_history.append(line[1:])
        elif section == "command" and line.startswith(":"):
            command_history.append(line[1:])
        elif section == "jumps" and line.startswith("-"):
            match = re.match(r"^-\s+(\d+)\s+(\d+)\s+(.*)$", line)
            if match:
                jumps.append({
                    "line": int(match.group(1)),
                    "column": int(match.group(2)),
                    "path": match.group(3),
                })
    return {
        "registers": registers,
        "file_marks": file_marks,
        "search_history": search_history,
        "command_history": command_history,
        "jumps": jumps,
        "register_count": len(registers),
        "file_mark_count": len(file_marks),
    }


def parse_vim_swap_files(text: str) -> dict[str, Any]:
    """Identifica arquivos swap do vim e arquivos em edição.

    Recebe uma listagem (uma entrada por linha, como a saída de
    ``find``/``ls``) com nomes ``.arquivo.swp``, ``.swo``, ``.swn``,
    ``.swm``, ``.swl`` ou ``.swk``. Para cada swap devolve o arquivo
    original, o tipo de swap e a geração (``swp`` é a mais recente).
    """
    text = _require_text(text, "a listagem de arquivos swap")
    swaps: list[dict[str, Any]] = []
    generation = {"swp": 0, "swo": 1, "swn": 2, "swm": 3, "swl": 4, "swk": 5}
    for line in _lines(text):
        stripped = line.strip()
        if not stripped:
            continue
        name = stripped.rsplit("/", 1)[-1]
        match = re.match(r"^\.(.+)\.(swp|swo|swn|swm|swl|swk)$", name)
        if not match:
            continue
        swaps.append({
            "swap_path": stripped,
            "original_file": match.group(1),
            "swap_type": match.group(2),
            "generation": generation[match.group(2)],
        })
    return {"swaps": swaps, "swap_count": len(swaps)}


def parse_tmux_history(text: str) -> dict[str, Any]:
    """Extrai histórico de sessões tmux.

    Recebe o texto capturado de um painel (``tmux capture-pane -p``
    ou ``-S -`` para o histórico completo). Devolve as linhas com
    índice, ignorando linhas vazias no fim. Não executa tmux: o
    texto já vem exportado pelo operador.
    """
    text = _require_text(text, "o histórico do tmux")
    lines = [line for line in _lines(text)]
    while lines and not lines[-1].strip():
        lines.pop()
    entries = [{"line_number": i + 1, "text": line} for i, line in enumerate(lines)]
    return {"entries": entries, "entry_count": len(entries)}


def parse_screen_logs(text: str) -> dict[str, Any]:
    """Lê logs de sessões screen.

    Recebe o conteúdo de um ``screenlog.N`` (saída bruta da sessão,
    incluindo escapes de controle quando presentes). Devolve as
    linhas numeradas, com os caracteres de controle removidos.
    """
    text = _require_text(text, "o log do screen")
    entries = []
    for index, line in enumerate(_lines(text), start=1):
        cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", line)
        if not cleaned.strip() and index == len(text.splitlines()):
            continue
        entries.append({"line_number": index, "text": cleaned})
    return {"entries": entries, "entry_count": len(entries)}


def parse_terminal_scrollback(text: str) -> dict[str, Any]:
    """Extrai scrollback de terminais (kitty, alacritty).

    Recebe o scrollback exportado (``kitty --dump`` ou o buffer do
    terminal salvo em texto). Devolve as linhas numeradas, sem
    sequências de escape ANSI.
    """
    text = _require_text(text, "o scrollback do terminal")
    ansi = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07|\x1b[()][0-9A-B]")
    entries = []
    for index, line in enumerate(_lines(text), start=1):
        cleaned = ansi.sub("", line)
        entries.append({"line_number": index, "text": cleaned})
    while entries and not entries[-1]["text"].strip():
        entries.pop()
    return {"entries": entries, "entry_count": len(entries)}


def parse_vscode_workspace_storage(text: str) -> dict[str, Any]:
    """Lê storage de workspaces do VS Code.

    Aceita o conteúdo exportado do ``state.vscdb`` como JSON — seja
    um objeto direto (``{"folders": [...]}``) ou o formato
    ``{"ItemTable": {"chave": {"value": "..."}}}`` do VS Code, em
    que ``value`` pode ser outra string JSON. Devolve pastas do
    workspace e as chaves de estado encontradas.
    """
    text = _require_text(text, "o storage do workspace do VS Code")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"JSON inválido no storage do VS Code: {exc}") from exc
    if not isinstance(data, dict):
        raise ValidationError("o storage do VS Code precisa ser um objeto JSON")
    folders: list[str] = []
    state: dict[str, Any] = {}
    if isinstance(data.get("ItemTable"), dict):
        for key, item in data["ItemTable"].items():
            value = item.get("value") if isinstance(item, dict) else item
            if isinstance(value, str):
                try:
                    value = json.loads(value)
                except json.JSONDecodeError:
                    pass
            state[str(key)] = value
    else:
        state = dict(data)
    raw_folders = state.get("folders") or state.get("workspaceFolders") or []
    if isinstance(raw_folders, list):
        for folder in raw_folders:
            if isinstance(folder, dict) and folder.get("path"):
                folders.append(str(folder["path"]))
            elif isinstance(folder, str):
                folders.append(folder)
    return {
        "folders": folders,
        "folder_count": len(folders),
        "state_keys": sorted(state.keys()),
        "state": state,
    }


def parse_vscode_local_history(text: str) -> dict[str, Any]:
    """Reconstrói histórico local de arquivos do VS Code.

    Aceita o inventário do ``Local History`` como JSON
    (``{"entries": [{"resource": "...", "timestamp": 123, "source":
    "..."}]}``) ou como texto com uma entrada por linha no formato
    ``época<TAB>recurso``. Devolve as entradas ordenadas por
    timestamp quando ele existe.
    """
    text = _require_text(text, "o histórico local do VS Code")
    entries: list[dict[str, Any]] = []
    stripped = text.strip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"JSON inválido no histórico local: {exc}") from exc
        raw = data.get("entries") if isinstance(data, dict) else data
        if not isinstance(raw, list):
            raise ValidationError("o histórico local precisa ter uma lista de entradas")
        for item in raw:
            if not isinstance(item, dict) or not item.get("resource"):
                continue
            entries.append({
                "resource": str(item["resource"]),
                "timestamp": item.get("timestamp"),
                "source": item.get("source"),
            })
    else:
        for line in _lines(text):
            if not line.strip():
                continue
            parts = line.split("\t", 1)
            if len(parts) == 2 and parts[0].strip().isdigit():
                entries.append({
                    "resource": parts[1].strip(),
                    "timestamp": int(parts[0].strip()),
                    "source": None,
                })
            else:
                entries.append({
                    "resource": line.strip(),
                    "timestamp": None,
                    "source": None,
                })
    entries.sort(key=lambda e: (e["timestamp"] is None, e["timestamp"] or 0))
    return {"entries": entries, "entry_count": len(entries)}


__all__ = [
    "parse_rsyslog_export",
    "parse_syslog_ng_export",
    "parse_journal_remote",
    "parse_audit_rules",
    "parse_auditd_config",
    "parse_faillog_records",
    "parse_login_defs",
    "parse_pam_tally",
    "parse_sssd_logs",
    "parse_kerberos_logs",
    "parse_samba_logs",
    "parse_nfs_exports",
    "parse_cups_logs",
    "parse_bluetooth_logs",
    "parse_networkmanager_logs",
    "parse_passwd_shadow",
    "parse_nsswitch_config",
    "parse_bash_history",
    "parse_zsh_history",
    "parse_fish_history",
    "parse_python_history",
    "parse_mysql_history",
    "parse_psql_history",
    "parse_viminfo",
    "parse_vim_swap_files",
    "parse_tmux_history",
    "parse_screen_logs",
    "parse_terminal_scrollback",
    "parse_vscode_workspace_storage",
    "parse_vscode_local_history",
]
