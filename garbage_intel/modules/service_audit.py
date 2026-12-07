"""Auditoria de serviços e configuração do sistema — lote H02 (grupo H).

Analisa apenas textos exportados pelo próprio operador (``/etc/sudoers``,
``sysctl``, ``systemctl``/``ss``, ``crontab``, ``/etc/fstab``,
``login.defs``, PAM, ``/proc/cmdline``, GRUB, ``/etc/hosts``,
``resolv.conf``, ``nsswitch.conf``, NTP, SNMP, BIND, DHCP, OpenVPN,
WireGuard, CIS, ``find``, ``lsmod``, ``mokutil``/``efibootmgr``,
``/etc/passwd``, ``auditd``), todos lidos localmente a partir de
exports. Nada aqui acessa o sistema ao vivo, executa comandos ou
faz rede: as funções recebem ``str`` e devolvem dicts com achados
classificados por severidade (``alta``, ``media``, ``baixa``,
``info``) e um ``risk_score`` de 0 a 100.

Limitação LGPD: este módulo só processa exports de hosts sob
responsabilidade do próprio operador. Os achados podem mencionar
nomes de usuários locais do próprio host; nada aqui busca dados
de terceiros, nada sai do host e nada serve para doxxing.
"""

from __future__ import annotations

import re
from typing import Any

from ..errors import ValidationError

_MAX_TEXT = 2 * 1024 * 1024
_MAX_LINES = 100_000

_SEVERITY_WEIGHT = {"alta": 10, "media": 5, "baixa": 2, "info": 0}


def _require_text(value: Any, what: str) -> str:
    """Valida que a entrada é texto dentro do limite."""
    if not isinstance(value, str):
        raise ValidationError(f"{what} precisa ser texto")
    if len(value) > _MAX_TEXT:
        raise ValidationError(f"{what} excede o limite de {_MAX_TEXT} bytes")
    return value


def _require_mapping(value: Any, what: str) -> dict[str, Any]:
    """Valida que a entrada é um dicionário."""
    if not isinstance(value, dict):
        raise ValidationError(f"{what} precisa ser um dicionário")
    return value


def _require_list(value: Any, what: str) -> list[Any]:
    """Valida que a entrada é uma lista."""
    if not isinstance(value, list):
        raise ValidationError(f"{what} precisa ser uma lista")
    return value


def _lines(text: str) -> list[tuple[int, str]]:
    """Devolve as linhas numeradas, limitando a quantidade."""
    raw = text.splitlines()
    if len(raw) > _MAX_LINES:
        raise ValidationError(f"export excede o limite de {_MAX_LINES} linhas")
    return [(index + 1, line) for index, line in enumerate(raw)]


def _strip_comment(line: str, marker: str = "#") -> str:
    """Remove comentário de fim de linha e espaços ao redor."""
    if marker in line:
        line = line[: line.index(marker)]
    return line.strip()


def _finding(severity: str, check: str, detail: str, **extra: Any) -> dict[str, Any]:
    """Monta o dict canônico de um achado."""
    item: dict[str, Any] = {"severity": severity, "check": check, "detail": detail}
    item.update(extra)
    return item


def _result(source: str, findings: list[dict[str, Any]], **extra: Any) -> dict[str, Any]:
    """Monta o dict canônico de resultado com contagens e pontuação."""
    counts = {"alta": 0, "media": 0, "baixa": 0, "info": 0}
    for item in findings:
        counts[item["severity"]] = counts.get(item["severity"], 0) + 1
    score = min(100, sum(_SEVERITY_WEIGHT[item["severity"]] for item in findings))
    payload: dict[str, Any] = {
        "source": source,
        "findings": findings,
        "counts": counts,
        "total": len(findings),
        "risk_score": score,
    }
    payload.update(extra)
    return payload


def _kv_pairs(text: str) -> list[tuple[int, str, str]]:
    """Extrai pares chave=valor (ou chave valor) de um export."""
    pairs: list[tuple[int, str, str]] = []
    for number, raw in _lines(text):
        line = _strip_comment(raw)
        if not line:
            continue
        if "=" in line:
            key, _, value = line.partition("=")
        else:
            parts = line.split(None, 1)
            key = parts[0]
            value = parts[1] if len(parts) > 1 else ""
        pairs.append((number, key.strip().lower(), value.strip()))
    return pairs


def _kv_map(text: str) -> dict[str, tuple[int, str]]:
    """Mapa chave -> (linha, valor) para exports chave=valor."""
    mapping: dict[str, tuple[int, str]] = {}
    for number, key, value in _kv_pairs(text):
        mapping.setdefault(key, (number, value))
    return mapping


# ---------------------------------------------------------------------------
# sudoers / sysctl / serviços / cron / fstab / login.defs


def audit_sudoers_file(text: Any) -> dict[str, Any]:
    """Audita um export de /etc/sudoers.

    Sinaliza NOPASSWD, equivalência a root (``ALL=(ALL) ALL``),
    grupos amplos (``%sudo``, ``%wheel``, ``%admin``) com NOPASSWD,
    ``Defaults !authenticate`` e ``Defaults targetpw``.
    """
    text = _require_text(text, "o export do sudoers")
    findings: list[dict[str, Any]] = []
    for number, raw in _lines(text):
        line = _strip_comment(raw)
        if not line:
            continue
        lowered = line.lower()
        who = line.split()[0]
        if "nopasswd" in lowered:
            findings.append(
                _finding(
                    "alta",
                    "sudoers_nopasswd",
                    f"Entrada sem senha para {who}: comando pode rodar sem autenticação.",
                    line=number,
                    who=who,
                )
            )
        elif re.search(r"\(all(?::all)?\)\s+all\b", lowered):
            findings.append(
                _finding(
                    "alta",
                    "sudoers_root_equivalent",
                    f"Entrada concede equivalência a root para {who}.",
                    line=number,
                    who=who,
                )
            )
        if who.startswith("%") and who[1:].lower() in {"sudo", "wheel", "admin"}:
            if "nopasswd" not in lowered:
                findings.append(
                    _finding(
                        "media",
                        "sudoers_broad_group",
                        f"Grupo amplo {who} tem acesso sudo; revise a pertinência dos membros.",
                        line=number,
                        who=who,
                    )
                )
        if lowered.startswith("defaults"):
            if "!authenticate" in lowered:
                findings.append(
                    _finding(
                        "alta",
                        "sudoers_no_authenticate",
                        "Defaults !authenticate desliga a autenticação do sudo.",
                        line=number,
                    )
                )
            if "targetpw" in lowered:
                findings.append(
                    _finding(
                        "media",
                        "sudoers_targetpw",
                        "Defaults targetpw pede a senha do usuário alvo, não a do operador.",
                        line=number,
                    )
                )
    return _result("sudoers", findings)


_SYSCTL_EXPECTED = {
    "net.ipv4.ip_forward": ("0", "IP forwarding ativo permite rotear pacotes entre interfaces."),
    "net.ipv4.conf.all.send_redirects": ("0", "Envio de ICMP redirects ativo."),
    "net.ipv4.conf.default.send_redirects": ("0", "Envio de ICMP redirects ativo (default)."),
    "net.ipv4.conf.all.accept_redirects": ("0", "Aceite de ICMP redirects ativo."),
    "net.ipv4.conf.default.accept_redirects": ("0", "Aceite de ICMP redirects ativo (default)."),
    "net.ipv4.conf.all.accept_source_route": ("0", "Source routing aceito."),
    "net.ipv4.conf.default.accept_source_route": ("0", "Source routing aceito (default)."),
    "net.ipv4.conf.all.log_martians": ("1", "Pacotes martianos não são registrados."),
    "net.ipv4.conf.all.rp_filter": ("1", "Reverse path filtering desligado."),
    "net.ipv4.conf.default.rp_filter": ("1", "Reverse path filtering desligado (default)."),
    "net.ipv4.icmp_echo_ignore_broadcasts": ("1", "Resposta a ICMP broadcast ativa."),
    "net.ipv4.tcp_syncookies": ("1", "SYN cookies desligados."),
    "net.ipv6.conf.all.accept_redirects": ("0", "Aceite de ICMPv6 redirects ativo."),
    "kernel.randomize_va_space": ("2", "ASLR parcial ou desligado."),
    "kernel.dmesg_restrict": ("1", "dmesg acessível a usuários sem privilégio."),
    "kernel.kptr_restrict": ("2", "Ponteiros de kernel expostos via /proc/kallsyms."),
    "fs.suid_dumpable": ("0", "Binários setuid podem gerar core dumps."),
}


def parse_sysctl_audit(text: Any) -> dict[str, Any]:
    """Audita um export de sysctl (IP forward, redirects, rp_filter).

    Compara cada chave conhecida com o valor endurecido esperado e
    sinaliza chaves ausentes no export como achados de severidade
    baixa.
    """
    text = _require_text(text, "o export do sysctl")
    mapping = _kv_map(text)
    findings: list[dict[str, Any]] = []
    for key, (expected, detail) in _SYSCTL_EXPECTED.items():
        if key not in mapping:
            findings.append(
                _finding("baixa", "sysctl_missing", f"Chave {key} ausente no export; valor esperado {expected}.", key=key)
            )
            continue
        number, value = mapping[key]
        if value != expected:
            findings.append(
                _finding(
                    "alta" if key in {"net.ipv4.ip_forward", "kernel.randomize_va_space"} else "media",
                    "sysctl_insecure",
                    f"{key}={value} (esperado {expected}): {detail}",
                    line=number,
                    key=key,
                    value=value,
                    expected=expected,
                )
            )
    return _result("sysctl", findings, checked=len(_SYSCTL_EXPECTED))


_RISKY_LISTENERS = {
    "telnet": "alta", "telnetd": "alta", "ftpd": "alta", "vsftpd": "alta",
    "rshd": "alta", "rlogind": "alta", "tftpd": "alta", "snmpd": "media",
    "rpcbind": "media", "nfsd": "media", "mysqld": "media", "mariadbd": "media",
    "postgres": "media", "redis-server": "media", "mongod": "media",
    "memcached": "media", "vnc": "media", "x11vnc": "media", "cups": "baixa",
    "avahi-daemon": "baixa", "bluetoothd": "baixa", "smbd": "media",
    "nmbd": "media", "docker": "media", "elasticsearch": "media",
}


def systemd_service_exposure_audit(text: Any) -> dict[str, Any]:
    """Aponta serviços que escutam na rede sem necessidade.

    Aceita export no formato ``ss -tlnp`` (nome do serviço e
    endereço:porta por linha, com ``users:(("nome",...))`` quando
    disponível) ou linhas simples ``serviço endereço:porta``.
    Escuta em 0.0.0.0/[::] é sinalizada; serviços de risco conhecido
    em endereço externo recebem severidade alta.
    """
    text = _require_text(text, "o export de serviços/escuta")
    findings: list[dict[str, Any]] = []
    listeners: list[dict[str, Any]] = []
    for number, raw in _lines(text):
        line = raw.strip()
        if not line or line.lower().startswith(("netid", "state", "proto")):
            continue
        match = re.search(r"users:\(\(\"([^\"]+)\"", line)
        service = match.group(1) if match else None
        addr_match = re.search(r"(\[?[0-9a-fA-F:.]+\]?|\*):(\d{1,5})\b", line)
        if not addr_match:
            continue
        address = addr_match.group(1).strip("[]")
        port = int(addr_match.group(2))
        if service is None:
            tokens = line.split()
            service = tokens[0] if tokens else "desconhecido"
        external = address in {"0.0.0.0", "::", "*"} or address == ""
        listeners.append({"service": service, "address": address, "port": port, "external": external, "line": number})
        base = service.lower()
        risky = _RISKY_LISTENERS.get(base)
        if external and risky:
            findings.append(
                _finding(
                    risky,
                    "service_exposed_risky",
                    f"Serviço de risco {service} escutando em {address}:{port} (todas as interfaces).",
                    line=number, service=service, port=port,
                )
            )
        elif external:
            findings.append(
                _finding(
                    "media",
                    "service_exposed_external",
                    f"Serviço {service} escutando em {address}:{port} (todas as interfaces).",
                    line=number, service=service, port=port,
                )
            )
        else:
            findings.append(
                _finding(
                    "info",
                    "service_local_only",
                    f"Serviço {service} escutando só em {address}:{port}.",
                    line=number, service=service, port=port,
                )
            )
    return _result("systemctl+ss", findings, listeners=listeners)


_CRON_COMMANDS = {
    "curl", "wget", "sh", "bash", "zsh", "dash", "python", "python3",
    "perl", "ruby", "node", "php", "env", "nice", "ionice", "run-parts",
    "systemctl", "service", "rsync", "scp", "tar", "find", "rm", "cp",
    "mv", "echo", "test", "sleep",
}


def cron_job_risk_report(text: Any) -> dict[str, Any]:
    """Pontua o risco de jobs de cron a partir do crontab exportado.

    Aceita crontab de usuário (5 campos de tempo + comando) e de
    sistema (6 campos, com o usuário). Cada job recebe ``score``
    de 0 a 100; downloads canalizados para shell, frequência a
    cada minuto, scripts em /tmp e senhas em claro no comando
    somam pontos.
    """
    text = _require_text(text, "o export do crontab")
    jobs: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for number, raw in _lines(text):
        line = _strip_comment(raw)
        if not line:
            continue
        if line.startswith("@"):
            schedule, _, command = line.partition(" ")
            fields = [schedule]
            user = None
        else:
            parts = line.split(None, 5)
            if len(parts) < 6:
                continue
            fields, rest = parts[:5], parts[5]
            schedule = " ".join(fields)
            # Crontab de sistema tem o usuário antes do comando;
            # crontab de usuário não. O primeiro token do resto só
            # é usuário se parecer com nome de usuário e não for
            # um comando conhecido.
            tokens = rest.split(None, 1)
            user = None
            command = rest
            if len(tokens) == 2 and re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", tokens[0]) and tokens[0] not in _CRON_COMMANDS:
                user, command = tokens
        score = 0
        reasons: list[str] = []
        if re.search(r"(curl|wget)\b[^|]*\|\s*(sh|bash|zsh)\b", command):
            score += 40
            reasons.append("download canalizado para shell")
        if re.search(r"\b(curl|wget)\b", command):
            score += 10
            reasons.append("download de rede")
        if fields[0] in {"*", "*/1"} and fields[1] == "*":
            score += 25
            reasons.append("execução a cada minuto")
        if re.search(r"/(tmp|dev/shm|var/tmp)/", command):
            score += 25
            reasons.append("script em diretório temporário")
        if re.search(r"(?i)(--password|passwd|password)\s*=\s*\S+", command) or re.search(r"mysql\s+.*-p\S", command):
            score += 30
            reasons.append("senha em claro no comando")
        if re.search(r"\b(chmod\s+777|chmod\s+\+x\s+/tmp)", command):
            score += 20
            reasons.append("permissão permissiva no comando")
        if re.search(r"\b(rm\s+-rf\s+/)", command):
            score += 30
            reasons.append("remoção recursiva da raiz")
        score = min(100, score)
        job = {"line": number, "schedule": schedule, "user": user, "command": command, "score": score, "reasons": reasons}
        jobs.append(job)
        if score >= 40:
            findings.append(_finding("alta", "cron_high_risk", f"Job de risco {score}: {'; '.join(reasons)}.", line=number, command=command, score=score))
        elif score >= 20:
            findings.append(_finding("media", "cron_medium_risk", f"Job de risco {score}: {'; '.join(reasons)}.", line=number, command=command, score=score))
    jobs.sort(key=lambda job: job["score"], reverse=True)
    return _result("crontab", findings, jobs=jobs)


_FSTAB_HARDEN = {
    "/tmp": {"nosuid", "nodev", "noexec"},
    "/var/tmp": {"nosuid", "nodev", "noexec"},
    "/dev/shm": {"nosuid", "nodev", "noexec"},
    "/home": {"nosuid", "nodev"},
    "/var": {"nosuid", "nodev"},
    "/var/log": {"nosuid", "nodev", "noexec"},
    "/var/log/audit": {"nosuid", "nodev", "noexec"},
    "/boot": {"nosuid", "nodev", "noexec"},
}


def parse_fstab_audit(text: Any) -> dict[str, Any]:
    """Audita /etc/fstab (nosuid, noexec, nodev em partições).

    Para cada ponto de montagem conhecido verifica as opções
    endurecidas esperadas e sinaliza as ausentes.
    """
    text = _require_text(text, "o export do fstab")
    findings: list[dict[str, Any]] = []
    seen: set[str] = set()
    for number, raw in _lines(text):
        line = _strip_comment(raw)
        if not line:
            continue
        parts = line.split()
        if len(parts) < 4:
            findings.append(_finding("baixa", "fstab_malformed", f"Linha mal formada no fstab: {line!r}.", line=number))
            continue
        device, mount, _fstype, options = parts[0], parts[1], parts[2], parts[3]
        seen.add(mount)
        expected = _FSTAB_HARDEN.get(mount)
        if expected is None:
            continue
        present = {opt.strip() for opt in options.split(",")}
        missing = sorted(expected - present)
        for option in missing:
            findings.append(
                _finding(
                    "media",
                    "fstab_missing_option",
                    f"Ponto {mount} ({device}) sem a opção {option}.",
                    line=number, mount=mount, option=option, device=device,
                )
            )
    for mount in sorted(set(_FSTAB_HARDEN) - seen):
        findings.append(_finding("baixa", "fstab_missing_mount", f"Ponto de montagem {mount} ausente no fstab.", mount=mount))
    return _result("fstab", findings)


def parse_login_defs_audit(text: Any) -> dict[str, Any]:
    """Audita login.defs (idade de senha, UMASK, UID mínimo).

    Valores de referência: PASS_MAX_DAYS <= 90, PASS_MIN_DAYS >= 1,
    PASS_WARN_AGE >= 7, UMASK 027 e UID_MIN >= 1000.
    """
    text = _require_text(text, "o export do login.defs")
    mapping = _kv_map(text)
    findings: list[dict[str, Any]] = []

    def _int_value(key: str) -> int | None:
        if key not in mapping:
            return None
        try:
            return int(mapping[key][1], 0)
        except ValueError:
            return None

    max_days = _int_value("pass_max_days")
    if max_days is None:
        findings.append(_finding("baixa", "login_defs_missing", "PASS_MAX_DAYS ausente no login.defs.", key="PASS_MAX_DAYS"))
    elif max_days > 90 or max_days <= 0:
        findings.append(_finding("media", "login_defs_max_days", f"PASS_MAX_DAYS={max_days} permite senhas por mais de 90 dias.", key="PASS_MAX_DAYS", value=max_days))
    min_days = _int_value("pass_min_days")
    if min_days is None:
        findings.append(_finding("baixa", "login_defs_missing", "PASS_MIN_DAYS ausente no login.defs.", key="PASS_MIN_DAYS"))
    elif min_days < 1:
        findings.append(_finding("media", "login_defs_min_days", f"PASS_MIN_DAYS={min_days} permite trocar a senha imediatamente após a anterior.", key="PASS_MIN_DAYS", value=min_days))
    warn_age = _int_value("pass_warn_age")
    if warn_age is not None and warn_age < 7:
        findings.append(_finding("baixa", "login_defs_warn_age", f"PASS_WARN_AGE={warn_age} avisa com menos de 7 dias de antecedência.", key="PASS_WARN_AGE", value=warn_age))
    umask = mapping.get("umask")
    if umask is None:
        findings.append(_finding("baixa", "login_defs_missing", "UMASK ausente no login.defs.", key="UMASK"))
    elif umask[1] not in {"027", "077"}:
        findings.append(_finding("media", "login_defs_umask", f"UMASK={umask[1]} é permissiva; o recomendado é 027.", key="UMASK", value=umask[1]))
    uid_min = _int_value("uid_min")
    if uid_min is not None and uid_min < 1000:
        findings.append(_finding("media", "login_defs_uid_min", f"UID_MIN={uid_min} permite UIDs de usuário abaixo de 1000.", key="UID_MIN", value=uid_min))
    return _result("login.defs", findings)


# ---------------------------------------------------------------------------
# PAM / kernel cmdline / GRUB / hosts / resolv.conf / nsswitch / NTP


def parse_pam_config_audit(text: Any) -> dict[str, Any]:
    """Audita PAM exportado (nullok, tentativas, faillock).

    Sinaliza ``nullok`` (senha vazia permitida), ausência de
    bloqueio por tentativas (pam_faillock/pam_tally2), ausência de
    qualidade de senha (pam_pwquality/pam_cracklib) e ausência de
    histórico de senhas (``remember=``).
    """
    text = _require_text(text, "o export do PAM")
    findings: list[dict[str, Any]] = []
    saw_faillock = False
    saw_pwquality = False
    saw_remember = False
    saw_unix = False
    for number, raw in _lines(text):
        line = _strip_comment(raw)
        if not line:
            continue
        lowered = line.lower()
        if "nullok" in lowered:
            findings.append(_finding("alta", "pam_nullok", "nullok permite login com senha vazia.", line=number))
        if "pam_faillock" in lowered or "pam_tally2" in lowered:
            saw_faillock = True
            deny = re.search(r"deny\s*=\s*(\d+)", lowered)
            if deny and int(deny.group(1)) > 5:
                findings.append(_finding("media", "pam_deny_high", f"Bloqueio após {deny.group(1)} tentativas; o recomendado é 5 ou menos.", line=number))
        if "pam_pwquality" in lowered or "pam_cracklib" in lowered:
            saw_pwquality = True
        if "pam_unix" in lowered:
            saw_unix = True
        if "remember" in lowered:
            saw_remember = True
            remember = re.search(r"remember\s*=\s*(\d+)", lowered)
            if remember and int(remember.group(1)) < 5:
                findings.append(_finding("baixa", "pam_remember_low", f"Histórico de senhas com remember={remember.group(1)}; o recomendado é 5 ou mais.", line=number))
    if saw_unix and not saw_faillock:
        findings.append(_finding("media", "pam_no_lockout", "Nenhum módulo de bloqueio por tentativas (pam_faillock/pam_tally2) no PAM."))
    if saw_unix and not saw_pwquality:
        findings.append(_finding("media", "pam_no_pwquality", "Nenhum módulo de qualidade de senha (pam_pwquality/pam_cracklib) no PAM."))
    if saw_unix and not saw_remember:
        findings.append(_finding("baixa", "pam_no_remember", "Nenhum histórico de senhas (remember=) no PAM."))
    return _result("PAM", findings)


def parse_kernel_cmdline_audit(text: Any) -> dict[str, Any]:
    """Audita a linha de comando do kernel (mitigações, lockdown).

    Sinaliza mitigações desligadas (``mitigations=off``,
    ``spectre_v2=off`` e similares), ``audit=0``, ``lockdown=none``,
    SELinux/AppArmor desligados e IOMMU desligado.
    """
    text = _require_text(text, "a linha de comando do kernel")
    line = " ".join(text.split())
    if not line:
        raise ValidationError("a linha de comando do kernel está vazia")
    tokens = line.split()
    params: dict[str, str] = {}
    for token in tokens:
        if "=" in token:
            key, _, value = token.partition("=")
            params[key] = value
        else:
            params[token] = ""
    findings: list[dict[str, Any]] = []
    if params.get("mitigations") == "off":
        findings.append(_finding("alta", "cmdline_mitigations_off", "mitigations=off desliga as mitigações de CPU (Spectre/Meltdown)."))
    for key in ("spectre_v2", "spec_store_bypass_disable", "mds", "tsx_async_abort", "l1tf", "srbds"):
        if params.get(key) == "off":
            findings.append(_finding("alta", "cmdline_mitigation_off", f"{key}=off desliga uma mitigação de CPU."))
    if params.get("audit") == "0":
        findings.append(_finding("media", "cmdline_audit_off", "audit=0 desliga a auditoria do kernel."))
    if params.get("lockdown") == "none":
        findings.append(_finding("media", "cmdline_lockdown_none", "lockdown=none desliga o lockdown do kernel."))
    if params.get("selinux") == "0":
        findings.append(_finding("alta", "cmdline_selinux_off", "selinux=0 desliga o SELinux."))
    if params.get("apparmor") == "0":
        findings.append(_finding("alta", "cmdline_apparmor_off", "apparmor=0 desliga o AppArmor."))
    if params.get("iommu") == "off":
        findings.append(_finding("media", "cmdline_iommu_off", "iommu=off desliga a proteção de DMA."))
    if params.get("slub_debug") in {"off", "0"}:
        findings.append(_finding("baixa", "cmdline_slub_debug_off", "slub_debug desligado reduz a detecção de corrupção de heap."))
    if "lockdown" not in params:
        findings.append(_finding("baixa", "cmdline_lockdown_missing", "Parâmetro lockdown ausente na linha de comando do kernel."))
    return _result("/proc/cmdline", findings, parameters=params)


def parse_grub_config_audit(text: Any) -> dict[str, Any]:
    """Audita o GRUB (senha, timeout, parâmetros inseguros).

    Sinaliza ausência de senha do GRUB, timeout de boot acima de
    5 segundos e parâmetros inseguros na linha do kernel.
    """
    text = _require_text(text, "o export do GRUB")
    findings: list[dict[str, Any]] = []
    mapping = _kv_map(text)
    has_superusers = "set superusers" in text.lower() or "superusers" in mapping
    has_password = bool(re.search(r"(?i)password(_pbkdf2)?\s", text))
    if not has_superusers and not has_password:
        findings.append(_finding("alta", "grub_no_password", "GRUB sem senha: qualquer um com acesso físico pode editar a entrada de boot."))
    elif has_superusers and not has_password:
        findings.append(_finding("media", "grub_superusers_no_password", "superusers definido no GRUB sem senha correspondente."))
    timeout = mapping.get("grub_timeout")
    if timeout is not None:
        try:
            seconds = int(timeout[1])
        except ValueError:
            seconds = None
        if seconds is not None and seconds > 5:
            findings.append(_finding("media", "grub_timeout_high", f"GRUB_TIMEOUT={seconds} dá tempo demais para editar a entrada de boot.", value=seconds))
        elif seconds == 0 and not has_password:
            findings.append(_finding("baixa", "grub_timeout_zero", "GRUB_TIMEOUT=0 sem senha pode dificultar a recuperação do boot."))
    cmdline = mapping.get("grub_cmdline_linux")
    if cmdline is not None:
        for bad in ("mitigations=off", "selinux=0", "apparmor=0", "audit=0", "iommu=off"):
            if bad in cmdline[1]:
                findings.append(_finding("alta", "grub_insecure_cmdline", f"GRUB_CMDLINE_LINUX contém parâmetro inseguro: {bad}.", value=bad))
    return _result("grub.cfg", findings)


_KNOWN_PUBLIC_DOMAINS = {
    "google.com", "www.google.com", "gmail.com", "microsoft.com",
    "outlook.com", "apple.com", "icloud.com", "facebook.com",
    "amazon.com", "github.com", "cloudflare.com", "bb.com.br",
    "caixa.gov.br", "itau.com.br", "bradesco.com.br", "santander.com.br",
}


def parse_hosts_file_audit(text: Any) -> dict[str, Any]:
    """Audita /etc/hosts (entradas suspeitas, redirecionamentos).

    Sinaliza domínios públicos conhecidos apontando para IPs que
    não são de bloqueio (127.0.0.1/0.0.0.0), entradas duplicadas e
    ausência da entrada localhost.
    """
    text = _require_text(text, "o export do /etc/hosts")
    findings: list[dict[str, Any]] = []
    seen_hosts: dict[str, int] = {}
    has_localhost = False
    for number, raw in _lines(text):
        line = _strip_comment(raw)
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            findings.append(_finding("baixa", "hosts_malformed", f"Linha mal formada em /etc/hosts: {line!r}.", line=number))
            continue
        ip, hosts = parts[0], parts[1:]
        if "localhost" in hosts:
            has_localhost = True
        for host in hosts:
            if host in seen_hosts:
                findings.append(_finding("media", "hosts_duplicate", f"Host {host} aparece também na linha {seen_hosts[host]}.", line=number, host=host))
            else:
                seen_hosts[host] = number
            if host.lower() in _KNOWN_PUBLIC_DOMAINS and ip not in {"127.0.0.1", "0.0.0.0", "::1"}:
                findings.append(_finding("alta", "hosts_suspicious_redirect", f"Domínio público {host} redirecionado para {ip}.", line=number, host=host, ip=ip))
            elif ip == "0.0.0.0":
                findings.append(_finding("info", "hosts_blocked", f"Host {host} bloqueado via 0.0.0.0.", line=number, host=host))
    if not has_localhost:
        findings.append(_finding("media", "hosts_no_localhost", "Entrada localhost ausente em /etc/hosts."))
    return _result("hosts", findings)


def parse_resolv_conf_audit(text: Any) -> dict[str, Any]:
    """Audita resolv.conf (servidores, search domains).

    Sinaliza ausência de nameserver, mais de 3 nameservers e
    domínios de busca suspeitos; servidores públicos conhecidos
    são apenas registrados como informação.
    """
    text = _require_text(text, "o export do resolv.conf")
    findings: list[dict[str, Any]] = []
    nameservers: list[str] = []
    for number, raw in _lines(text):
        line = _strip_comment(raw)
        if not line:
            continue
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "nameserver" and len(parts) >= 2:
            nameservers.append(parts[1])
        elif parts[0] == "search" and len(parts) >= 2:
            for domain in parts[1:]:
                if domain.endswith((".local", ".lan")):
                    findings.append(_finding("info", "resolv_search_local", f"Domínio de busca local: {domain}.", line=number))
                else:
                    findings.append(_finding("info", "resolv_search_domain", f"Domínio de busca: {domain}.", line=number))
        elif parts[0] == "options":
            findings.append(_finding("info", "resolv_options", f"Opções do resolver: {' '.join(parts[1:])}.", line=number))
    if not nameservers:
        findings.append(_finding("alta", "resolv_no_nameserver", "Nenhum nameserver definido no resolv.conf."))
    if len(nameservers) > 3:
        findings.append(_finding("media", "resolv_too_many_nameservers", f"{len(nameservers)} nameservers definidos; o limite prático é 3."))
    public_dns = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "208.67.222.222"}
    for server in nameservers:
        if server in public_dns:
            findings.append(_finding("info", "resolv_public_dns", f"Nameserver público conhecido: {server}."))
    return _result("resolv.conf", findings, nameservers=nameservers)


def parse_nsswitch_audit(text: Any) -> dict[str, Any]:
    """Audita nsswitch.conf (fontes de resolução e ordem).

    Sinaliza ``dns`` antes de ``files`` em hosts, ausência de
    ``dns`` em hosts e fontes inesperadas em passwd/group.
    """
    text = _require_text(text, "o export do nsswitch.conf")
    findings: list[dict[str, Any]] = []
    databases: dict[str, list[str]] = {}
    for number, raw in _lines(text):
        line = _strip_comment(raw)
        if not line or ":" not in line:
            continue
        database, _, sources = line.partition(":")
        databases[database.strip().lower()] = sources.split()
    if "hosts" not in databases:
        findings.append(_finding("media", "nsswitch_no_hosts", "Banco hosts ausente no nsswitch.conf."))
    else:
        sources = databases["hosts"]
        if "dns" not in sources:
            findings.append(_finding("media", "nsswitch_hosts_no_dns", "Banco hosts sem a fonte dns."))
        elif sources.index("dns") < sources.index("files") if "files" in sources else False:
            findings.append(_finding("media", "nsswitch_dns_before_files", "dns é consultado antes de files no banco hosts."))
        if "mdns4_minimal" in sources and "[NOTFOUND=return]" not in " ".join(sources):
            findings.append(_finding("baixa", "nsswitch_mdns_no_guard", "mdns4_minimal sem [NOTFOUND=return] pode atrasar a resolução."))
    for database in ("passwd", "group", "shadow"):
        if database in databases and databases[database] and databases[database][0] != "files":
            findings.append(_finding("media", f"nsswitch_{database}_not_files_first", f"Banco {database} não consulta files primeiro: {' '.join(databases[database])}."))
    return _result("nsswitch.conf", findings, databases=databases)


def parse_ntp_config_audit(text: Any) -> dict[str, Any]:
    """Audita a config NTP (servidores, autenticação, restrict).

    Sinaliza menos de 2 servidores, ausência de linhas ``restrict``
    e ausência de autenticação (keys).
    """
    text = _require_text(text, "o export do ntp.conf")
    findings: list[dict[str, Any]] = []
    servers: list[str] = []
    has_restrict = False
    has_keys = False
    for number, raw in _lines(text):
        line = _strip_comment(raw)
        if not line:
            continue
        parts = line.split()
        if parts[0] in {"server", "pool"} and len(parts) >= 2:
            servers.append(parts[1])
        elif parts[0] == "restrict":
            has_restrict = True
            if len(parts) >= 2 and parts[1] == "default" and "nomodify" not in parts and "notrap" not in parts:
                findings.append(_finding("media", "ntp_restrict_default_weak", "restrict default sem nomodify/notrap.", line=number))
        elif parts[0] in {"keys", "trustedkey", "controlkey", "requestkey"}:
            has_keys = True
    if len(servers) < 2:
        findings.append(_finding("media", "ntp_few_servers", f"Apenas {len(servers)} servidor(es) NTP configurado(s); o recomendado é 2 ou mais."))
    if not has_restrict:
        findings.append(_finding("media", "ntp_no_restrict", "Nenhuma linha restrict no ntp.conf; qualquer host pode consultar/alterar o serviço."))
    if not has_keys:
        findings.append(_finding("baixa", "ntp_no_auth", "Nenhuma autenticação NTP (keys/trustedkey) configurada."))
    return _result("ntp.conf", findings, servers=servers)


# ---------------------------------------------------------------------------
# SNMP / BIND / DHCP / OpenVPN / WireGuard


def parse_snmp_config_audit(text: Any) -> dict[str, Any]:
    """Audita a config SNMP (comunidades, views, acesso).

    Sinaliza comunidades padrão (public/private), comunidades de
    escrita (rwcommunity), acesso sem restrição de origem e views
    que expõem a árvore inteira.
    """
    text = _require_text(text, "o export do snmpd.conf")
    findings: list[dict[str, Any]] = []
    for number, raw in _lines(text):
        line = _strip_comment(raw)
        if not line:
            continue
        parts = line.split()
        if not parts:
            continue
        directive = parts[0].lower()
        if directive in {"rocommunity", "rwcommunity"} and len(parts) >= 2:
            community = parts[1]
            if community.lower() in {"public", "private"}:
                findings.append(_finding("alta", "snmp_default_community", f"Comunidade padrão {community} em uso ({directive}).", line=number, community=community))
            if directive == "rwcommunity":
                findings.append(_finding("alta", "snmp_write_community", f"Comunidade de escrita {community} permite alterar o agente SNMP.", line=number, community=community))
            if len(parts) < 3:
                findings.append(_finding("media", "snmp_community_unrestricted", f"Comunidade {community} sem restrição de origem.", line=number, community=community))
        elif directive == "com2sec" and len(parts) >= 3:
            if parts[2].lower() in {"public", "private"}:
                findings.append(_finding("alta", "snmp_default_community", f"Comunidade padrão {parts[2]} em com2sec.", line=number, community=parts[2]))
            if parts[1] in {"default", "0.0.0.0/0"}:
                findings.append(_finding("media", "snmp_com2sec_open", f"com2sec {parts[1]} aceita qualquer origem.", line=number))
        elif directive == "view" and len(parts) >= 4:
            if parts[3].lower() == "included" and parts[2] in {".1", "iso", "system"}:
                findings.append(_finding("media", "snmp_broad_view", f"View {parts[1]} expõe a árvore {parts[2]} inteira.", line=number))
        elif directive == "agentaddress" and len(parts) >= 2:
            if parts[1].startswith(("udp:0.0.0.0", "0.0.0.0")):
                findings.append(_finding("media", "snmp_listen_all", "Agente SNMP escutando em todas as interfaces.", line=number))
    return _result("snmpd.conf", findings)


def parse_bind_config_audit(text: Any) -> dict[str, Any]:
    """Audita named.conf (zonas, recursion, allow-transfer).

    Sinaliza recursão aberta, transferência de zona liberada,
    consultas sem restrição e escuta em todas as interfaces.
    """
    text = _require_text(text, "o export do named.conf")
    findings: list[dict[str, Any]] = []
    lowered = text.lower()
    if re.search(r"recursion\s+yes\s*;", lowered):
        findings.append(_finding("alta", "bind_recursion_open", "recursion yes: o servidor pode atuar como resolvedor aberto."))
    if re.search(r"allow-recursion\s*\{\s*(any|none)?\s*;\s*\}", lowered) or "allow-recursion { any; }" in lowered:
        findings.append(_finding("alta", "bind_allow_recursion_any", "allow-recursion { any; } permite recursão para qualquer origem."))
    if re.search(r"allow-transfer\s*\{\s*any\s*;\s*\}", lowered):
        findings.append(_finding("alta", "bind_allow_transfer_any", "allow-transfer { any; } permite transferência de zona para qualquer um."))
    elif "allow-transfer" not in lowered and re.search(r'zone\s+"[^"]+"\s*\{', lowered):
        findings.append(_finding("media", "bind_no_allow_transfer", "Nenhum allow-transfer definido; a transferência de zona pode estar liberada por padrão."))
    if re.search(r"allow-query\s*\{\s*any\s*;\s*\}", lowered):
        findings.append(_finding("media", "bind_allow_query_any", "allow-query { any; } permite consultas de qualquer origem."))
    if re.search(r"listen-on\s+port\s+53\s*\{\s*any\s*;\s*\}", lowered):
        findings.append(_finding("media", "bind_listen_all", "listen-on { any; } escuta em todas as interfaces."))
    version = re.search(r'version\s+"([^"]+)"\s*;', lowered)
    if version and version.group(1) not in {"none", "not currently configured"}:
        findings.append(_finding("media", "bind_version_exposed", f"O servidor expõe a versão: {version.group(1)}."))
    if "dnssec-validation" in lowered and "dnssec-validation no" in lowered:
        findings.append(_finding("baixa", "bind_dnssec_off", "dnssec-validation no desliga a validação DNSSEC."))
    return _result("named.conf", findings)


def parse_dhcp_server_config_audit(text: Any) -> dict[str, Any]:
    """Audita dhcpd.conf (ranges, opções, hosts fixos).

    Sinaliza ranges muito amplos, ausência de ``authoritative``,
    lease padrão longo e hosts fixos sem endereço fixo.
    """
    text = _require_text(text, "o export do dhcpd.conf")
    findings: list[dict[str, Any]] = []
    ranges: list[dict[str, Any]] = []
    fixed_hosts: list[str] = []
    has_authoritative = False
    for number, raw in _lines(text):
        line = _strip_comment(raw)
        if not line:
            continue
        lowered = line.lower()
        if lowered.startswith("authoritative"):
            has_authoritative = True
        range_match = re.match(r"range\s+([\d.]+)\s+([\d.]+)\s*;", lowered)
        if range_match:
            ranges.append({"start": range_match.group(1), "end": range_match.group(2), "line": number})
            start_last = int(range_match.group(1).rsplit(".", 1)[-1])
            end_last = int(range_match.group(2).rsplit(".", 1)[-1])
            if end_last - start_last > 200:
                findings.append(_finding("media", "dhcp_wide_range", f"Range {range_match.group(1)}-{range_match.group(2)} cobre mais de 200 endereços.", line=number))
        host_match = re.match(r"host\s+(\S+)\s*\{", lowered)
        if host_match:
            fixed_hosts.append(host_match.group(1))
        lease_match = re.match(r"default-lease-time\s+(\d+)\s*;", lowered)
        if lease_match and int(lease_match.group(1)) > 86400:
            findings.append(_finding("baixa", "dhcp_long_lease", f"default-lease-time {lease_match.group(1)}s é maior que 1 dia.", line=number))
        if re.match(r"ddns-update-style\s+(interim|ad-hoc)\s*;", lowered):
            findings.append(_finding("baixa", "dhcp_ddns_updates", "Atualizações dinâmicas de DNS ativas; revise quem pode atualizar zonas."))
    if not has_authoritative:
        findings.append(_finding("baixa", "dhcp_not_authoritative", "Servidor não declarado authoritative; pode competir com outro DHCP na rede."))
    if not ranges:
        findings.append(_finding("media", "dhcp_no_range", "Nenhum range DHCP definido no dhcpd.conf."))
    return _result("dhcpd.conf", findings, ranges=ranges, fixed_hosts=fixed_hosts)


_WEAK_CIPHERS = {"bf-cbc", "des-cbc", "des-ede3-cbc", "des-ede-cbc", "rc2-cbc", "seed-cbc", "idea-cbc", "none"}
_WEAK_AUTHS = {"none", "sha1", "md5"}


def parse_openvpn_config_audit(text: Any) -> dict[str, Any]:
    """Audita a config de servidor OpenVPN (cifras, auth, tls).

    Sinaliza cifras fracas, autenticação fraca ou ausente, falta
    de tls-auth/tls-crypt, compressão e ``client-cert-not-required``.
    """
    text = _require_text(text, "a config do OpenVPN")
    mapping: dict[str, list[tuple[int, str]]] = {}
    for number, raw in _lines(text):
        line = _strip_comment(raw, "#")
        line = _strip_comment(line, ";")
        if not line:
            continue
        parts = line.split(None, 1)
        mapping.setdefault(parts[0].lower(), []).append((number, parts[1] if len(parts) > 1 else ""))
    findings: list[dict[str, Any]] = []

    def _first(key: str) -> tuple[int, str] | None:
        values = mapping.get(key)
        return values[0] if values else None

    cipher = _first("cipher") or _first("data-ciphers")
    if cipher is None:
        findings.append(_finding("baixa", "openvpn_no_cipher", "Nenhuma cifra explícita; o padrão do servidor pode ser fraco."))
    elif cipher[1].lower() in _WEAK_CIPHERS:
        findings.append(_finding("alta", "openvpn_weak_cipher", f"Cifra fraca em uso: {cipher[1]}.", line=cipher[0]))
    auth = _first("auth")
    if auth is None:
        findings.append(_finding("media", "openvpn_no_auth", "Nenhum digest de autenticação configurado."))
    elif auth[1].lower() in _WEAK_AUTHS:
        findings.append(_finding("alta", "openvpn_weak_auth", f"Autenticação fraca: {auth[1]}.", line=auth[0]))
    if "tls-auth" not in mapping and "tls-crypt" not in mapping:
        findings.append(_finding("media", "openvpn_no_tls_auth", "Sem tls-auth nem tls-crypt: o servidor aceita pacotes de qualquer origem antes do TLS."))
    if "comp-lzo" in mapping or mapping.get("compress", [(0, "")])[0][1] not in {"", "stub"} and "compress" in mapping:
        findings.append(_finding("media", "openvpn_compression", "Compressão ativa no túnel (risco de oráculo de compressão)."))
    if "client-cert-not-required" in mapping:
        findings.append(_finding("alta", "openvpn_no_client_cert", "client-cert-not-required permite clientes sem certificado."))
    if "duplicate-cn" in mapping:
        findings.append(_finding("media", "openvpn_duplicate_cn", "duplicate-cn permite o mesmo certificado em várias sessões."))
    if "auth-user-pass" in mapping and "tls-auth" not in mapping:
        findings.append(_finding("media", "openvpn_user_pass_no_tls", "auth-user-pass sem tls-auth expõe o login a sondagem."))
    return _result("openvpn", findings)


def parse_wireguard_config_audit(text: Any) -> dict[str, Any]:
    """Audita a config WireGuard (chaves, AllowedIPs, keepalive).

    Sinaliza AllowedIPs 0.0.0.0/0 sem justificativa registrada,
    ausência de PresharedKey, keepalive desligado e Endpoint sem
    porta; nunca devolve o conteúdo de chaves.
    """
    text = _require_text(text, "a config do WireGuard")
    findings: list[dict[str, Any]] = []
    section = ""
    peers = 0
    has_private_key = False
    for number, raw in _lines(text):
        line = _strip_comment(raw)
        if not line:
            continue
        section_match = re.match(r"\[(Interface|Peer)\]", line)
        if section_match:
            section = section_match.group(1)
            if section == "Peer":
                peers += 1
            continue
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if section == "Interface" and key == "privatekey":
            has_private_key = True
        if section == "Peer" and key == "allowedips":
            ips = [item.strip() for item in value.split(",")]
            if "0.0.0.0/0" in ips or "::/0" in ips:
                findings.append(_finding("media", "wireguard_full_tunnel", "AllowedIPs 0.0.0.0/0 ou ::/0: túnel completo; todo o tráfego passa pelo peer.", line=number))
            if not ips:
                findings.append(_finding("alta", "wireguard_no_allowedips", "Peer sem AllowedIPs.", line=number))
        if section == "Peer" and key == "persistentkeepalive":
            try:
                keepalive = int(value)
            except ValueError:
                keepalive = None
            if keepalive == 0:
                findings.append(_finding("baixa", "wireguard_keepalive_off", "PersistentKeepalive 0: o túnel pode cair atrás de NAT.", line=number))
        if section == "Peer" and key == "endpoint":
            if ":" not in value:
                findings.append(_finding("baixa", "wireguard_endpoint_no_port", f"Endpoint sem porta explícita: {value}.", line=number))
        if section == "Peer" and key == "presharedkey":
            findings.append(_finding("info", "wireguard_presharedkey_present", "PresharedKey presente no peer (conteúdo nunca exibido).", line=number))
    if not has_private_key:
        findings.append(_finding("alta", "wireguard_no_privatekey", "Seção Interface sem PrivateKey."))
    if peers == 0:
        findings.append(_finding("media", "wireguard_no_peers", "Nenhum peer configurado."))
    return _result("wireguard", findings, peers=peers)


# ---------------------------------------------------------------------------
# CIS / serviços / setuid / world-writable / módulos / boot / contas


def cis_linux_baseline_check(data: Any) -> dict[str, Any]:
    """Aplica verificações estilo CIS sobre dados exportados do Linux.

    Recebe um dict com chaves de origem (``sudoers``, ``sysctl``,
    ``login_defs``, ``pam``, ``fstab``, ``passwd``,
    ``kernel_cmdline``) e o texto exportado de cada uma. Cada
    achado vira um controle CIS (``control``) e o resultado traz
    a contagem de controles passados e falhados.
    """
    data = _require_mapping(data, "os dados exportados")
    if not data:
        raise ValidationError("os dados exportados estão vazios")
    runners: dict[str, Any] = {
        "sudoers": (audit_sudoers_file, "CIS 5.2"),
        "sysctl": (parse_sysctl_audit, "CIS 3.2"),
        "login_defs": (parse_login_defs_audit, "CIS 5.4"),
        "pam": (parse_pam_config_audit, "CIS 5.3"),
        "fstab": (parse_fstab_audit, "CIS 1.1"),
        "passwd": (user_account_audit, "CIS 5.4"),
        "kernel_cmdline": (parse_kernel_cmdline_audit, "CIS 1.5"),
    }
    findings: list[dict[str, Any]] = []
    ignored: list[str] = []
    checked_sources: list[str] = []
    for source, text in data.items():
        runner = runners.get(source)
        if runner is None:
            ignored.append(str(source))
            continue
        func, control = runner
        result = func(text)
        checked_sources.append(source)
        for item in result["findings"]:
            entry = dict(item)
            entry["control"] = control
            entry["source"] = source
            findings.append(entry)
    passed = sum(1 for item in findings if item["severity"] == "info")
    failed = len(findings) - passed
    return _result("CIS Linux", findings, checked_sources=checked_sources, ignored_sources=ignored, passed=passed, failed=failed)


def cis_router_baseline_check(text: Any) -> dict[str, Any]:
    """Aplica verificações estilo CIS sobre config de roteador.

    Sinaliza ``enable password`` em vez de ``enable secret``,
    falta de ``service password-encryption``, HTTP ativo, Telnet
    em VTY, SNMP com comunidade padrão e SSH versão 1.
    """
    text = _require_text(text, "a config do roteador")
    findings: list[dict[str, Any]] = []
    lowered = text.lower()
    if re.search(r"^\s*enable password\b", lowered, re.MULTILINE):
        findings.append(_finding("alta", "cis_router_enable_password", "enable password em uso; use enable secret (hash).", control="CIS 1.2"))
    if "service password-encryption" not in lowered:
        findings.append(_finding("media", "cis_router_no_password_encryption", "service password-encryption ausente; senhas ficam em claro na config.", control="CIS 1.2"))
    if re.search(r"^\s*ip http server\b", lowered, re.MULTILINE):
        findings.append(_finding("alta", "cis_router_http_server", "Servidor HTTP ativo no roteador; use apenas HTTPS.", control="CIS 2.1"))
    if re.search(r"^\s*ip http secure-server\b", lowered, re.MULTILINE):
        findings.append(_finding("info", "cis_router_https_server", "Servidor HTTPS ativo no roteador.", control="CIS 2.1"))
    if re.search(r"transport input.*telnet", lowered):
        findings.append(_finding("alta", "cis_router_telnet_vty", "Telnet permitido em VTY; restrinja a SSH.", control="CIS 2.2"))
    if "aaa new-model" not in lowered:
        findings.append(_finding("media", "cis_router_no_aaa", "AAA não configurado (aaa new-model ausente).", control="CIS 5.1"))
    if "logging" not in lowered:
        findings.append(_finding("media", "cis_router_no_logging", "Nenhum logging configurado no roteador.", control="CIS 3.1"))
    if "banner motd" not in lowered:
        findings.append(_finding("baixa", "cis_router_no_banner", "Banner de aviso (banner motd) ausente.", control="CIS 1.1"))
    snmp = re.search(r"snmp-server community (\S+)", lowered)
    if snmp and snmp.group(1) in {"public", "private"}:
        findings.append(_finding("alta", "cis_router_snmp_default", f"Comunidade SNMP padrão {snmp.group(1)} em uso.", control="CIS 2.4"))
    if re.search(r"ip ssh version 1\b", lowered):
        findings.append(_finding("alta", "cis_router_ssh_v1", "SSH versão 1 ativa no roteador.", control="CIS 2.2"))
    return _result("CIS router", findings)


_UNNECESSARY_SERVICES = {
    "telnet": "alta", "telnetd": "alta", "rsh": "alta", "rlogin": "alta",
    "rexec": "alta", "tftp": "alta", "talk": "alta", "ntalk": "alta",
    "finger": "alta", "chargen": "alta", "daytime": "alta", "echo": "alta",
    "discard": "alta", "vsftpd": "media", "xinetd": "media", "rpcbind": "media",
}
_REVIEW_SERVICES = {
    "cups", "avahi-daemon", "bluetooth", "nfs-server", "samba", "smbd",
    "apache2", "httpd", "mysqld", "mariadb", "postgresql", "docker",
    "libvirtd", "snapd", "ModemManager",
}


def service_hardening_report(text: Any) -> dict[str, Any]:
    """Lista serviços desnecessários ativos e sugere desativação.

    Aceita export de ``systemctl list-units`` (nome, loaded,
    active, running). Serviços historicamente inseguros recebem
    sugestão de desativação imediata; outros recebem revisão.
    """
    text = _require_text(text, "o export do systemctl")
    findings: list[dict[str, Any]] = []
    services: list[dict[str, Any]] = []
    for number, raw in _lines(text):
        line = raw.strip()
        if not line or line.lower().startswith(("unit ", "load ", "●")):
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        name = parts[0].removesuffix(".service")
        state = parts[2]
        substate = parts[3]
        if state != "active" or substate != "running":
            continue
        services.append({"service": name, "state": state, "substate": substate, "line": number})
        severity = _UNNECESSARY_SERVICES.get(name)
        if severity:
            findings.append(_finding(severity, "service_unnecessary", f"Serviço {name} ativo e desnecessário na maioria dos hosts; considere systemctl disable --now {name}.", line=number, service=name, suggestion=f"systemctl disable --now {name}"))
        elif name in _REVIEW_SERVICES:
            findings.append(_finding("media", "service_review", f"Serviço {name} ativo; revise se é necessário neste host.", line=number, service=name))
    return _result("systemctl", findings, services=services)


_KNOWN_SETUID = {
    "/usr/bin/sudo", "/bin/su", "/usr/bin/su", "/usr/bin/passwd",
    "/usr/bin/chsh", "/usr/bin/chfn", "/usr/bin/newgrp", "/bin/mount",
    "/bin/umount", "/usr/bin/mount", "/usr/bin/umount", "/usr/bin/ping",
    "/bin/ping", "/usr/bin/pkexec", "/usr/lib/polkit-1/polkit-agent-helper-1",
}


def _parse_mode_token(token: str) -> int | None:
    """Converte um modo octal ou simbólico (rwsr-xr-x) para int."""
    if re.fullmatch(r"[0-7]{3,4}", token):
        return int(token, 8)
    if re.fullmatch(r"[dbclps-][rwxstS-]{9}", token):
        mode = 0
        if token[3] in "sS":
            mode |= 0o4000
        if token[6] in "sS":
            mode |= 0o2000
        if token[9] in "tT":
            mode |= 0o1000
        for index, char in enumerate(token[1:10]):
            if char in "rwxst":
                mode |= 1 << (8 - index)
        return mode
    return None


def _find_mode_and_path(line: str) -> tuple[int | None, str | None]:
    """Extrai (modo, caminho) de uma linha de export de find.

    Aceita ``caminho modo``, ``modo caminho`` e saída de
    ``find -ls`` (modo simbólico seguido de campos e o caminho
    no fim da linha).
    """
    tokens = line.split()
    mode_index = None
    mode = None
    for index, token in enumerate(tokens):
        parsed = _parse_mode_token(token)
        if parsed is not None:
            mode_index = index
            mode = parsed
            break
    if mode is None or mode_index is None:
        return None, None
    path = None
    for token in reversed(tokens[:mode_index]):
        if token.startswith("/"):
            path = token
            break
    if path is None:
        for token in tokens[mode_index + 1:]:
            if token.startswith("/"):
                path = token
                break
    return mode, path


def setuid_binary_inventory(text: Any) -> dict[str, Any]:
    """Inventaria binários setuid/setgid a partir de export de find.

    Aceita linhas ``caminho modo`` ou saída de ``find -ls``. Binários
    setuid fora da lista conhecida e qualquer setuid em /tmp recebem
    severidade maior.
    """
    text = _require_text(text, "o export do find")
    findings: list[dict[str, Any]] = []
    inventory: list[dict[str, Any]] = []
    for number, raw in _lines(text):
        line = raw.strip()
        if not line:
            continue
        mode, path = _find_mode_and_path(line)
        if mode is None or path is None:
            continue
        is_setuid = bool(mode & 0o4000)
        is_setgid = bool(mode & 0o2000)
        if not (is_setuid or is_setgid):
            continue
        entry = {"path": path, "mode": oct(mode), "setuid": is_setuid, "setgid": is_setgid, "line": number}
        inventory.append(entry)
        if path.startswith(("/tmp/", "/dev/shm/", "/var/tmp/")):
            findings.append(_finding("alta", "setuid_in_tmp", f"Binário setuid/setgid em diretório temporário: {path}.", line=number, path=path))
        elif is_setuid and path not in _KNOWN_SETUID:
            findings.append(_finding("media", "setuid_unusual", f"Binário setuid fora da lista conhecida: {path}.", line=number, path=path))
        elif is_setgid:
            findings.append(_finding("baixa", "setgid_binary", f"Binário setgid: {path}.", line=number, path=path))
        else:
            findings.append(_finding("info", "setuid_known", f"Binário setuid conhecido: {path}.", line=number, path=path))
    return _result("find", findings, inventory=inventory)


_SENSITIVE_DIRS = ("/etc/", "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/root/", "/boot/", "/usr/local/bin/")


def world_writable_file_report(text: Any) -> dict[str, Any]:
    """Lista arquivos world-writable em diretórios sensíveis.

    Aceita linhas ``caminho modo`` ou saída de ``find -ls``. Arquivos
    world-writable em diretórios sensíveis são alta; diretórios
    world-writable sem sticky bit são média.
    """
    text = _require_text(text, "o export do find")
    findings: list[dict[str, Any]] = []
    entries: list[dict[str, Any]] = []
    for number, raw in _lines(text):
        line = raw.strip()
        if not line:
            continue
        mode, path = _find_mode_and_path(line)
        if mode is None or path is None:
            continue
        if not (mode & 0o002):
            continue
        is_dir = line.split()[0].startswith("d") if line.split() else False
        sticky = bool(mode & 0o1000)
        entry = {"path": path, "mode": oct(mode), "is_dir": is_dir, "sticky": sticky, "line": number}
        entries.append(entry)
        if is_dir and not sticky:
            findings.append(_finding("media", "world_writable_dir_no_sticky", f"Diretório world-writable sem sticky bit: {path}.", line=number, path=path))
        elif any(path.startswith(prefix) for prefix in _SENSITIVE_DIRS):
            findings.append(_finding("alta", "world_writable_sensitive", f"Arquivo world-writable em diretório sensível: {path}.", line=number, path=path))
        else:
            findings.append(_finding("media", "world_writable_file", f"Arquivo world-writable: {path}.", line=number, path=path))
    return _result("find", findings, entries=entries)


_RISKY_MODULES = {"dccp", "sctp", "rds", "tipc", "firewire_core", "bluetooth", "usb_storage"}


def kernel_module_audit(text: Any, allowed_modules: Any = None) -> dict[str, Any]:
    """Compara módulos carregados com a lista permitida do operador.

    Recebe export de ``lsmod`` e, opcionalmente, a lista de módulos
    permitidos. Módulos fora da lista e módulos raramente necessários
    (dccp, sctp, rds, tipc) são sinalizados.
    """
    text = _require_text(text, "o export do lsmod")
    if allowed_modules is not None:
        if not isinstance(allowed_modules, (list, tuple, set)):
            raise ValidationError("allowed_modules precisa ser uma lista")
        allowed = {str(item).strip() for item in allowed_modules}
    else:
        allowed = None
    findings: list[dict[str, Any]] = []
    modules: list[dict[str, Any]] = []
    for number, raw in _lines(text):
        line = raw.strip()
        if not line or line.lower().startswith("module "):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        name = parts[0]
        try:
            size = int(parts[1])
        except ValueError:
            size = None
        used_by = parts[2] if len(parts) > 2 else "0"
        modules.append({"module": name, "size": size, "used_by": used_by, "line": number})
        if name in _RISKY_MODULES:
            findings.append(_finding("media", "kernel_module_risky", f"Módulo raramente necessário carregado: {name}.", line=number, module=name))
        elif allowed is not None and name not in allowed:
            findings.append(_finding("media", "kernel_module_not_allowed", f"Módulo {name} fora da lista permitida do operador.", line=number, module=name))
    return _result("lsmod", findings, modules=modules)


def boot_integrity_audit(text: Any) -> dict[str, Any]:
    """Verifica Secure Boot e parâmetros de boot a partir de exports.

    Aceita saída de ``mokutil --sb-state`` e ``efibootmgr``. Secure
    Boot desligado é alta; ausência de entradas de boot é média.
    """
    text = _require_text(text, "o export de boot")
    findings: list[dict[str, Any]] = []
    secure_boot: str | None = None
    entries: list[dict[str, Any]] = []
    for number, raw in _lines(text):
        line = raw.strip()
        if not line:
            continue
        lowered = line.lower()
        if "secureboot" in lowered:
            if "enabled" in lowered:
                secure_boot = "enabled"
            elif "disabled" in lowered:
                secure_boot = "disabled"
                findings.append(_finding("alta", "boot_secureboot_disabled", "Secure Boot desligado.", line=number))
        boot_match = re.match(r"Boot([0-9A-Fa-f]{4})(\*?)\s+(.*)", line)
        if boot_match:
            entries.append({"id": boot_match.group(1), "active": bool(boot_match.group(2)), "label": boot_match.group(3).strip(), "line": number})
    if secure_boot is None:
        findings.append(_finding("baixa", "boot_secureboot_unknown", "Estado do Secure Boot não informado no export."))
    if not entries:
        findings.append(_finding("media", "boot_no_entries", "Nenhuma entrada de boot encontrada no export."))
    order = re.search(r"BootOrder:\s*([0-9A-Fa-f,]+)", text)
    return _result("mokutil/efibootmgr", findings, secure_boot=secure_boot, entries=entries, boot_order=order.group(1) if order else None)


# ---------------------------------------------------------------------------
# Contas / política de senha / sessão / auditd


def user_account_audit(text: Any) -> dict[str, Any]:
    """Audita /etc/passwd exportado (UID 0 extra, shell, contas sem senha).

    Sinaliza UID 0 fora do root, campo de senha vazio, shell de
    login em contas de sistema e UIDs duplicados.
    """
    text = _require_text(text, "o export do /etc/passwd")
    findings: list[dict[str, Any]] = []
    accounts: list[dict[str, Any]] = []
    seen_uids: dict[int, str] = {}
    for number, raw in _lines(text):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 7:
            findings.append(_finding("baixa", "passwd_malformed", f"Linha mal formada no passwd: {line!r}.", line=number))
            continue
        user, password_field, uid_str, _gid, _gecos, home, shell = parts[:7]
        try:
            uid = int(uid_str)
        except ValueError:
            findings.append(_finding("baixa", "passwd_bad_uid", f"UID inválido para {user}: {uid_str}.", line=number, user=user))
            continue
        accounts.append({"user": user, "uid": uid, "home": home, "shell": shell, "line": number})
        if uid == 0 and user != "root":
            findings.append(_finding("alta", "passwd_extra_uid0", f"Conta {user} tem UID 0 (privilégio de root).", line=number, user=user))
        if password_field == "":
            findings.append(_finding("alta", "passwd_empty_password", f"Conta {user} sem senha definida.", line=number, user=user))
        if uid in seen_uids and seen_uids[uid] != user:
            findings.append(_finding("media", "passwd_duplicate_uid", f"UID {uid} usado por {seen_uids[uid]} e {user}.", line=number, user=user))
        seen_uids.setdefault(uid, user)
        if uid < 1000 and user != "root" and shell not in {"/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false"}:
            findings.append(_finding("media", "passwd_system_shell", f"Conta de sistema {user} (UID {uid}) com shell de login {shell}.", line=number, user=user, shell=shell))
        if uid >= 1000 and shell in {"/usr/sbin/nologin", "/sbin/nologin", "/bin/false"}:
            findings.append(_finding("info", "passwd_user_no_login", f"Conta de usuário {user} sem shell de login.", line=number, user=user))
    return _result("passwd", findings, accounts=accounts)


def password_policy_audit(pam_text: Any, login_defs_text: Any = "") -> dict[str, Any]:
    """Avalia a política de senhas a partir de PAM e login.defs.

    Combina os dois exports e verifica idade máxima, bloqueio por
    tentativas, qualidade de senha e histórico. Cada verificação
    vira um item em ``checks`` com ``status`` pass/fail.
    """
    pam_text = _require_text(pam_text, "o export do PAM")
    login_defs_text = _require_text(login_defs_text, "o export do login.defs")
    checks: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    pam_lower = pam_text.lower()
    defs = _kv_map(login_defs_text)

    def _check(key: str, label: str, ok: bool, detail: str) -> None:
        checks.append({"key": key, "label": label, "status": "pass" if ok else "fail", "detail": detail})
        if not ok:
            findings.append(_finding("media", f"password_policy_{key}", detail))

    max_days = defs.get("pass_max_days")
    max_days_ok = False
    if max_days is not None:
        try:
            max_days_ok = 0 < int(max_days[1], 0) <= 90
        except ValueError:
            max_days_ok = False
    _check("max_age", "Idade máxima da senha <= 90 dias", max_days_ok,
           "PASS_MAX_DAYS ausente ou maior que 90 dias." if not max_days_ok else f"PASS_MAX_DAYS={max_days[1]}.")
    _check("lockout", "Bloqueio por tentativas (faillock/tally2)",
           "pam_faillock" in pam_lower or "pam_tally2" in pam_lower,
           "Nenhum módulo de bloqueio por tentativas no PAM.")
    _check("quality", "Qualidade de senha (pwquality/cracklib)",
           "pam_pwquality" in pam_lower or "pam_cracklib" in pam_lower,
           "Nenhum módulo de qualidade de senha no PAM.")
    _check("history", "Histórico de senhas (remember >= 5)",
           bool(re.search(r"remember\s*=\s*([5-9]|\d{2,})", pam_lower)),
           "Histórico de senhas ausente ou menor que 5 no PAM.")
    _check("nullok", "Sem nullok no PAM", "nullok" not in pam_lower,
           "nullok presente no PAM: senha vazia permitida.")
    passed = sum(1 for item in checks if item["status"] == "pass")
    return _result("PAM/login.defs", findings, checks=checks, passed=passed, failed=len(checks) - passed)


def session_timeout_audit(text: Any) -> dict[str, Any]:
    """Audita timeouts de sessão (TMOUT, SSH ClientAlive).

    Aceita exports de variáveis de shell e de sshd_config. TMOUT
    ausente ou acima de 900 segundos e ClientAliveInterval 0 ou
    ausente são sinalizados.
    """
    text = _require_text(text, "o export de sessão/SSH")
    findings: list[dict[str, Any]] = []
    tmout: int | None = None
    interval: int | None = None
    count_max: int | None = None
    for number, raw in _lines(text):
        line = _strip_comment(raw)
        if not line:
            continue
        tmout_match = re.match(r"(?i)(?:export\s+)?TMOUT\s*=\s*(\d+)", line)
        if tmout_match:
            tmout = int(tmout_match.group(1))
            continue
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        key, value = parts[0].lower(), parts[1].strip()
        if key == "clientaliveinterval":
            try:
                interval = int(value)
            except ValueError:
                pass
        elif key == "clientalivecountmax":
            try:
                count_max = int(value)
            except ValueError:
                pass
    if tmout is None:
        findings.append(_finding("media", "session_no_tmout", "TMOUT ausente: sessões de shell não expiram por inatividade."))
    elif tmout > 900:
        findings.append(_finding("media", "session_tmout_high", f"TMOUT={tmout}s é maior que 900s (15 min)."))
    elif tmout == 0:
        findings.append(_finding("media", "session_tmout_zero", "TMOUT=0 desliga o timeout de sessão."))
    if interval is None:
        findings.append(_finding("media", "session_no_clientalive", "ClientAliveInterval ausente no sshd_config."))
    elif interval == 0:
        findings.append(_finding("media", "session_clientalive_zero", "ClientAliveInterval 0 desliga o keepalive do SSH."))
    elif interval > 300:
        findings.append(_finding("baixa", "session_clientalive_high", f"ClientAliveInterval={interval}s é maior que 300s."))
    if count_max is not None and count_max > 3:
        findings.append(_finding("baixa", "session_countmax_high", f"ClientAliveCountMax={count_max} permite muitas falhas antes de encerrar a sessão."))
    return _result("shell/ssh", findings, tmout=tmout, client_alive_interval=interval, client_alive_count_max=count_max)


_AUDITD_WATCHES = {
    "/etc/passwd": "monitoramento de contas",
    "/etc/shadow": "monitoramento de senhas",
    "/etc/sudoers": "monitoramento de sudo",
    "/etc/ssh/sshd_config": "monitoramento de SSH",
    "/etc/group": "monitoramento de grupos",
    "/var/log": "monitoramento de logs",
}
_AUDITD_SYSCALLS = {"execve", "open", "openat", "chmod", "fchmod", "chown", "setuid", "mount", "unlink", "init_module", "delete_module"}


def auditd_config_audit(text: Any) -> dict[str, Any]:
    """Audita regras do auditd exportadas (cobertura de eventos).

    Verifica watches (-w) de arquivos sensíveis, cobertura de
    syscalls relevantes e modo imutável (-e 2).
    """
    text = _require_text(text, "o export do auditd")
    findings: list[dict[str, Any]] = []
    watches: list[str] = []
    syscalls: set[str] = set()
    immutable = False
    for number, raw in _lines(text):
        line = _strip_comment(raw)
        if not line:
            continue
        watch_match = re.match(r"-w\s+(\S+)", line)
        if watch_match:
            watches.append(watch_match.group(1))
            continue
        syscall_match = re.findall(r"-S\s+([a-z0-9_]+)", line)
        syscalls.update(syscall_match)
        if re.match(r"-e\s+2\b", line):
            immutable = True
        elif re.match(r"-e\s+1\b", line):
            findings.append(_finding("baixa", "auditd_not_immutable", "auditd em modo -e 1: as regras podem ser alteradas em runtime.", line=number))
    for path, label in _AUDITD_WATCHES.items():
        if path not in watches:
            findings.append(_finding("media", "auditd_missing_watch", f"Sem watch (-w) para {path} ({label}).", path=path))
    missing_syscalls = sorted(_AUDITD_SYSCALLS - syscalls)
    for syscall in missing_syscalls:
        findings.append(_finding("baixa", "auditd_missing_syscall", f"Syscall {syscall} sem regra de auditoria.", syscall=syscall))
    if not immutable:
        findings.append(_finding("media", "auditd_not_immutable", "auditd sem modo imutável (-e 2)."))
    return _result("auditd", findings, watches=watches, syscalls=sorted(syscalls), immutable=immutable)
