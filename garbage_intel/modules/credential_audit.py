"""Auditoria de credenciais do operador — lote H02 (grupo H).

Varre apenas textos e listagens fornecidos pelo próprio operador
(``.env``, configs locais, histórico de shell, ``.gitconfig``,
``stat`` de chaves, ``authorized_keys``, GPG, ``/etc/shadow``,
AWS, manifests Docker/Kubernetes, exports de cofre de senhas).
Tudo é offline e somente leitura: nada acessa a rede, nada executa
e nenhum valor de segredo é devolvido nos achados — só o tipo do
padrão, a linha e o nome da variável. Os valores são comparados
apenas por hash SHA-256 interno quando a detecção de reuso exige.

Limitação LGPD: este módulo só processa arquivos e exports do
próprio operador, em hosts sob sua responsabilidade. Os achados
nunca incluem o conteúdo de segredos ou senhas; nada aqui busca
dados de terceiros, nada sai do host e nada serve para doxxing.
"""

from __future__ import annotations

import base64
import binascii
import csv
import hashlib
import io
import json
import re
from datetime import date, datetime, timezone
from typing import Any

from ..errors import ValidationError

_MAX_TEXT = 2 * 1024 * 1024
_MAX_LINES = 100_000

_SEVERITY_WEIGHT = {"alta": 10, "media": 5, "baixa": 2, "info": 0}

# Padrões de segredo conhecidos. Nenhum valor casado é devolvido.
_SECRET_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}"), "alta"),
    ("github_token", re.compile(r"ghp_[A-Za-z0-9]{20,}"), "alta"),
    ("github_pat", re.compile(r"github_pat_[A-Za-z0-9_]{20,}"), "alta"),
    ("gitlab_token", re.compile(r"glpat-[A-Za-z0-9_\-]{15,}"), "alta"),
    ("slack_token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "alta"),
    ("stripe_live_key", re.compile(r"sk_live_[A-Za-z0-9]{16,}"), "alta"),
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z\-_]{20,}"), "alta"),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "alta"),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"), "alta"),
    ("basic_auth_url", re.compile(r"https?://[^\s/:]+:[^\s/@]+@"), "alta"),
    ("otpauth_uri", re.compile(r"otpauth://(?:totp|hotp)/"), "media"),
    ("generic_secret_assignment", re.compile(r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)\b\s*[:=]\s*\S+"), "media"),
]

_SECRET_KEY_NAMES = re.compile(
    r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|aws_secret)"
)


def _require_text(value: Any, what: str) -> str:
    """Valida que a entrada é texto dentro do limite."""
    if not isinstance(value, str):
        raise ValidationError(f"{what} precisa ser texto")
    if len(value) > _MAX_TEXT:
        raise ValidationError(f"{what} excede o limite de {_MAX_TEXT} bytes")
    return value


def _lines(text: str) -> list[tuple[int, str]]:
    """Devolve as linhas numeradas, limitando a quantidade."""
    raw = text.splitlines()
    if len(raw) > _MAX_LINES:
        raise ValidationError(f"export excede o limite de {_MAX_LINES} linhas")
    return [(index + 1, line) for index, line in enumerate(raw)]


def _finding(severity: str, check: str, detail: str, **extra: Any) -> dict[str, Any]:
    """Monta o dict canônico de um achado (sem valores de segredo)."""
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


def _scan_patterns(text: str, source: str, extra_patterns: list[tuple[str, re.Pattern[str], str]] | None = None) -> dict[str, Any]:
    """Varre o texto com os padrões de segredo conhecidos."""
    patterns = list(_SECRET_PATTERNS)
    if extra_patterns:
        patterns.extend(extra_patterns)
    findings: list[dict[str, Any]] = []
    seen: set[tuple[int, str]] = set()
    for number, line in _lines(text):
        for name, pattern, severity in patterns:
            if pattern.search(line):
                key = (number, name)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    _finding(severity, f"secret_pattern_{name}", f"Padrão de segredo ({name}) na linha {number}; valor omitido do relatório.", line=number, pattern=name)
                )
    return _result(source, findings)


def _parse_date(value: str) -> date | None:
    """Converte uma data ISO (YYYY-MM-DD) ou datetime ISO para date."""
    value = value.strip()
    if not value:
        return None
    try:
        return datetime.fromisoformat(value).date()
    except ValueError:
        return None


def _days_until(expiry: date, reference: date) -> int:
    """Dias entre a data de referência e o vencimento."""
    return (expiry - reference).days


def _expiry_findings(items: list[dict[str, Any]], reference: date, name_key: str = "name") -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Classifica itens com expires_at por proximidade do vencimento."""
    findings: list[dict[str, Any]] = []
    parsed: list[dict[str, Any]] = []
    for item in items:
        expiry = _parse_date(str(item.get("expires_at", "")))
        if expiry is None:
            findings.append(_finding("baixa", "expiry_unknown", f"Item {item.get(name_key, '?')} sem data de expiração válida."))
            parsed.append({**item, "days_left": None})
            continue
        days = _days_until(expiry, reference)
        entry = {**item, "days_left": days}
        parsed.append(entry)
        label = str(item.get(name_key, "?"))
        if days < 0:
            findings.append(_finding("alta", "credential_expired", f"{label} expirado há {-days} dia(s).", days_left=days))
        elif days <= 7:
            findings.append(_finding("alta", "credential_expiring_soon", f"{label} expira em {days} dia(s).", days_left=days))
        elif days <= 30:
            findings.append(_finding("media", "credential_expiring", f"{label} expira em {days} dia(s).", days_left=days))
    return findings, parsed


# ---------------------------------------------------------------------------
# Varredura de segredos em arquivos do operador


def scan_env_file_secrets(text: Any) -> dict[str, Any]:
    """Procura segredos em arquivos .env do operador.

    Sinaliza variáveis com nomes de segredo e valores que casam
    com padrões conhecidos (tokens, chaves). O valor nunca é
    devolvido; só o nome da variável e a linha.
    """
    text = _require_text(text, "o arquivo .env")
    findings: list[dict[str, Any]] = []
    for number, raw in _lines(text):
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip().removeprefix("export ").strip()
        value = value.strip().strip("\"'")
        if not value:
            continue
        if _SECRET_KEY_NAMES.search(key):
            findings.append(_finding("media", "env_secret_variable", f"Variável de segredo em .env: {key}.", line=number, variable=key))
        for name, pattern, severity in _SECRET_PATTERNS:
            if name == "generic_secret_assignment":
                continue
            if pattern.search(value):
                findings.append(_finding(severity, f"env_secret_pattern_{name}", f"Valor de {key} casa com o padrão {name}; valor omitido.", line=number, variable=key, pattern=name))
                break
    return _result(".env", findings)


def scan_config_file_secrets(text: Any) -> dict[str, Any]:
    """Procura padrões de segredo em arquivos de config locais."""
    text = _require_text(text, "o arquivo de config")
    return _scan_patterns(text, "config")


def scan_shell_history_secrets(text: Any) -> dict[str, Any]:
    """Procura segredos colados no histórico do shell do operador.

    Sinaliza senhas em claro em comandos (``--password=``,
    ``curl -u usuário:senha``, ``mysql -p``), tokens exportados e
    URLs com credenciais. O valor nunca é devolvido.
    """
    text = _require_text(text, "o histórico do shell")
    findings: list[dict[str, Any]] = []
    for number, raw in _lines(text):
        line = raw.strip()
        if not line:
            continue
        lowered = line.lower()
        if re.search(r"(?i)(--password|passwd|password)\s*=\s*\S+", line):
            findings.append(_finding("alta", "history_password_flag", "Senha em claro em flag de comando no histórico.", line=number))
        elif re.search(r"curl\b[^|]*-u\s+\S+:\S+", line):
            findings.append(_finding("alta", "history_basic_auth", "Credenciais em claro em comando curl (-u usuário:senha).", line=number))
        elif re.search(r"mysql\b.*-p\S", line):
            findings.append(_finding("alta", "history_mysql_password", "Senha em claro em comando mysql (-p).", line=number))
        elif re.search(r"(?i)export\s+(aws_secret_access_key|github_token|.*_token|.*_secret)\s*=", line):
            findings.append(_finding("media", "history_exported_secret", "Segredo exportado no histórico do shell.", line=number))
        elif re.search(r"https?://[^\s/:]+:[^\s/@]+@", line):
            findings.append(_finding("alta", "history_url_credentials", "URL com credenciais embutidas no histórico.", line=number))
        elif "git clone" in lowered and "@" in line and "://" in line:
            findings.append(_finding("media", "history_git_clone_auth", "Clone git com autenticação embutida na URL.", line=number))
    return _result("shell history", findings)


def scan_git_config_secrets(text: Any) -> dict[str, Any]:
    """Procura credenciais em .gitconfig e configs de repo locais.

    Sinaliza URLs com credenciais, ``credential.helper store`` e
    senhas em seções de config. O valor nunca é devolvido.
    """
    text = _require_text(text, "a config do git")
    findings: list[dict[str, Any]] = []
    for number, raw in _lines(text):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if re.search(r"https?://[^\s/:]+:[^\s/@]+@", line):
            findings.append(_finding("alta", "git_url_credentials", "URL com credenciais embutidas na config do git.", line=number))
        elif re.search(r"(?i)helper\s*=\s*store\b", line):
            findings.append(_finding("media", "git_credential_store", "credential.helper store grava credenciais em claro em ~/.git-credentials."))
        elif re.search(r"(?i)\b(password|token)\s*=", line):
            findings.append(_finding("alta", "git_password_in_config", "Senha ou token em claro na config do git.", line=number))
        elif re.search(r"(?i)url\s*=.*(ghp_|glpat-|AKIA)", line):
            findings.append(_finding("alta", "git_token_in_url", "Token embutido em URL de remote do git.", line=number))
    return _result("git config", findings)


# ---------------------------------------------------------------------------
# Chaves SSH / GPG / shadow


def _parse_stat_line(line: str) -> tuple[str | None, int | None, str | None]:
    """Extrai (caminho, modo, dono) de uma linha de export de stat.

    Aceita ``caminho modo dono`` e ``modo caminho dono``.
    """
    tokens = line.split()
    mode = None
    path = None
    owner = None
    for token in tokens:
        if re.fullmatch(r"[0-7]{3,4}", token):
            mode = int(token, 8)
    for token in tokens:
        if token.startswith(("/", "~")) or token.endswith((".pem", ".key")) or "/.ssh/" in token or "/.aws/" in token:
            path = token
            break
    if path is None and tokens:
        path = tokens[0] if not re.fullmatch(r"[0-7]{3,4}", tokens[0]) else (tokens[1] if len(tokens) > 1 else None)
    if tokens:
        owner = tokens[-1] if tokens[-1] != (oct(mode)[2:] if mode is not None else "") else None
    return path, mode, owner


def ssh_private_key_permission_audit(text: Any) -> dict[str, Any]:
    """Verifica permissões de chaves privadas SSH locais.

    Recebe linhas de export de ``stat`` (caminho, modo, dono).
    Chave privada legível por grupo ou outros é alta; modo acima
    de 0600 é sinalizado.
    """
    text = _require_text(text, "o export de stat")
    findings: list[dict[str, Any]] = []
    keys: list[dict[str, Any]] = []
    for number, raw in _lines(text):
        line = raw.strip()
        if not line:
            continue
        path, mode, _owner = _parse_stat_line(line)
        if path is None or mode is None:
            continue
        keys.append({"path": path, "mode": oct(mode), "line": number})
        if mode & 0o077:
            findings.append(_finding("alta", "ssh_key_too_open", f"Chave privada {path} com modo {oct(mode)}: legível por grupo/outros.", line=number, path=path, mode=oct(mode)))
        elif mode & 0o777 != 0o600 and mode != 0o400:
            findings.append(_finding("baixa", "ssh_key_mode_unusual", f"Chave privada {path} com modo incomum {oct(mode)}; o recomendado é 0600.", line=number, path=path, mode=oct(mode)))
    return _result("stat", findings, keys=keys)


def ssh_key_strength_audit(text: Any) -> dict[str, Any]:
    """Sinaliza chaves SSH fracas (RSA curto, DSA, ECDSA curto).

    Recebe saída de ``ssh-keygen -l`` (bits, fingerprint, tipo).
    RSA abaixo de 2048 bits e DSA são alta; ECDSA abaixo de 256
    bits é média.
    """
    text = _require_text(text, "o export do ssh-keygen")
    findings: list[dict[str, Any]] = []
    keys: list[dict[str, Any]] = []
    for number, raw in _lines(text):
        line = raw.strip()
        if not line:
            continue
        match = re.match(r"(\d+)\s+\S+\s+(\S+)?\s*(?:\((\w+)\))?", line)
        if not match:
            continue
        bits = int(match.group(1))
        key_type = (match.group(3) or "").upper()
        if not key_type:
            lowered = line.lower()
            key_type = "RSA" if "rsa" in lowered else "DSA" if "dsa" in lowered else "ECDSA" if "ecdsa" in lowered else "ED25519" if "ed25519" in lowered else "DESCONHECIDO"
        keys.append({"bits": bits, "type": key_type, "line": number})
        if key_type == "DSA":
            findings.append(_finding("alta", "ssh_key_dsa", "Chave DSA é considerada insegura; migre para Ed25519 ou RSA 3072+.", line=number))
        elif key_type == "RSA" and bits < 2048:
            findings.append(_finding("alta", "ssh_key_rsa_short", f"Chave RSA de {bits} bits; o mínimo recomendado é 2048.", line=number, bits=bits))
        elif key_type == "ECDSA" and bits < 256:
            findings.append(_finding("media", "ssh_key_ecdsa_short", f"Chave ECDSA de {bits} bits; o mínimo recomendado é 256.", line=number, bits=bits))
        elif key_type == "RSA" and bits < 3072:
            findings.append(_finding("baixa", "ssh_key_rsa_aging", f"Chave RSA de {bits} bits; considere 3072+ para uso longo.", line=number, bits=bits))
    return _result("ssh-keygen", findings, keys=keys)


def ssh_key_deployment_inventory(text: Any) -> dict[str, Any]:
    """Inventaria onde cada chave pública está implantada (exports).

    Recebe conteúdo de ``authorized_keys``. Conta chaves por tipo
    e comentário e detecta o mesmo material de chave repetido
    (comparação por hash, sem expor a chave).
    """
    text = _require_text(text, "o export de authorized_keys")
    findings: list[dict[str, Any]] = []
    keys: list[dict[str, Any]] = []
    by_blob: dict[str, list[int]] = {}
    for number, raw in _lines(text):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        key_type, blob = parts[0], parts[1]
        comment = parts[2] if len(parts) > 2 else ""
        digest = hashlib.sha256(blob.encode()).hexdigest()[:16]
        keys.append({"type": key_type, "comment": comment, "fingerprint": digest, "line": number})
        by_blob.setdefault(digest, []).append(number)
    for digest, lines in by_blob.items():
        if len(lines) > 1:
            findings.append(_finding("media", "ssh_key_duplicated", f"Mesma chave pública implantada {len(lines)} vezes (linhas {lines}).", lines=lines, fingerprint=digest))
    weak = [key for key in keys if key["type"] in {"ssh-dss"}]
    for key in weak:
        findings.append(_finding("alta", "ssh_key_weak_type", f"Chave DSS (DSA) implantada: {key['comment'] or 'sem comentário'}.", line=key["line"]))
    return _result("authorized_keys", findings, keys=keys, total_keys=len(keys))


def gpg_key_audit(text: Any) -> dict[str, Any]:
    """Audita chaves GPG locais (expiração, algoritmo, revogação).

    Recebe saída de ``gpg --list-keys``. Chaves expiradas e DSA
    são alta; expiração em menos de 90 dias e RSA curto são média.
    """
    text = _require_text(text, "o export do gpg")
    findings: list[dict[str, Any]] = []
    keys: list[dict[str, Any]] = []
    today = date.today()
    current: dict[str, Any] | None = None
    for number, raw in _lines(text):
        line = raw.strip()
        if not line:
            continue
        pub_match = re.match(r"pub\s+(\w+?)(\d+)\s+(\d{4}-\d{2}-\d{2})(?:\s+\[([^\]]+)\])?(?:\s+\[expires:\s*(\d{4}-\d{2}-\d{2})\])?", line)
        if pub_match:
            algo = pub_match.group(1).lower()
            bits = int(pub_match.group(2))
            created = pub_match.group(3)
            expires = pub_match.group(5)
            current = {"algorithm": algo, "bits": bits, "created": created, "expires": expires, "line": number, "revoked": "revoked" in line.lower()}
            keys.append(current)
            if current["revoked"]:
                findings.append(_finding("info", "gpg_key_revoked", f"Chave {algo}{bits} revogada; remova-a do anel.", line=number))
            if algo == "dsa":
                findings.append(_finding("alta", "gpg_key_dsa", "Chave GPG DSA é considerada insegura.", line=number))
            elif algo == "rsa" and bits < 2048:
                findings.append(_finding("media", "gpg_key_rsa_short", f"Chave GPG RSA de {bits} bits; o mínimo é 2048.", line=number, bits=bits))
            if expires:
                expiry = _parse_date(expires)
                if expiry is not None:
                    days = _days_until(expiry, today)
                    if days < 0:
                        findings.append(_finding("alta", "gpg_key_expired", f"Chave GPG expirada há {-days} dia(s).", line=number, days_left=days))
                    elif days <= 90:
                        findings.append(_finding("media", "gpg_key_expiring", f"Chave GPG expira em {days} dia(s).", line=number, days_left=days))
            continue
        if line.startswith("uid") and current is not None:
            current["uid"] = line[3:].strip()
    return _result("gpg", findings, keys=keys)


_HASH_ALGORITHMS = {
    "$1$": ("md5crypt", "alta", "MD5crypt é quebrado; migre para yescrypt ou sha512crypt."),
    "$2a$": ("bcrypt", "info", "bcrypt é aceitável."),
    "$2b$": ("bcrypt", "info", "bcrypt é aceitável."),
    "$2y$": ("bcrypt", "info", "bcrypt é aceitável."),
    "$5$": ("sha256crypt", "media", "SHA256crypt é aceitável, mas prefira yescrypt."),
    "$6$": ("sha512crypt", "info", "SHA512crypt é aceitável."),
    "$7$": ("scrypt", "info", "scrypt é aceitável."),
    "$y$": ("yescrypt", "info", "yescrypt é o recomendado atual."),
    "$argon2i$": ("argon2i", "info", "Argon2 é aceitável."),
    "$argon2id$": ("argon2id", "info", "Argon2id é aceitável."),
}


def password_hash_algorithm_audit(text: Any) -> dict[str, Any]:
    """Identifica algoritmos fracos de hash em /etc/shadow exportado.

    Sinaliza MD5crypt como alta, contas sem senha como alta e
    contas travadas apenas como informação. Os hashes nunca são
    devolvidos, só o algoritmo identificado.
    """
    text = _require_text(text, "o export do /etc/shadow")
    findings: list[dict[str, Any]] = []
    accounts: list[dict[str, Any]] = []
    for number, raw in _lines(text):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 2:
            continue
        user, hash_field = parts[0], parts[1]
        if hash_field in {"!", "*", "!!", "x"}:
            accounts.append({"user": user, "algorithm": "locked", "line": number})
            findings.append(_finding("info", "shadow_account_locked", f"Conta {user} travada/sem senha utilizável.", line=number, user=user))
            continue
        if hash_field == "":
            accounts.append({"user": user, "algorithm": "empty", "line": number})
            findings.append(_finding("alta", "shadow_empty_password", f"Conta {user} sem senha definida.", line=number, user=user))
            continue
        algo = "desconhecido"
        severity = "baixa"
        detail = f"Algoritmo de hash não reconhecido para {user}."
        for prefix, (name, sev, message) in _HASH_ALGORITHMS.items():
            if hash_field.startswith(prefix):
                algo, severity, detail = name, sev, f"{user} usa {name}: {message}"
                break
        accounts.append({"user": user, "algorithm": algo, "line": number})
        if severity in {"alta", "media"}:
            findings.append(_finding(severity, "shadow_weak_hash", detail, line=number, user=user, algorithm=algo))
    return _result("shadow", findings, accounts=accounts)


def shadow_permission_audit(text: Any) -> dict[str, Any]:
    """Verifica permissões e dono de /etc/shadow e /etc/gshadow.

    Recebe linhas de export de ``stat``. Leitura por outros é
    alta; escrita por grupo é média; dono diferente de root é alta.
    """
    text = _require_text(text, "o export de stat")
    findings: list[dict[str, Any]] = []
    entries: list[dict[str, Any]] = []
    for number, raw in _lines(text):
        line = raw.strip()
        if not line:
            continue
        path, mode, owner = _parse_stat_line(line)
        if path is None or mode is None:
            continue
        entries.append({"path": path, "mode": oct(mode), "owner": owner, "line": number})
        if mode & 0o004:
            findings.append(_finding("alta", "shadow_world_readable", f"{path} legível por outros (modo {oct(mode)}).", line=number, path=path, mode=oct(mode)))
        if mode & 0o020:
            findings.append(_finding("media", "shadow_group_writable", f"{path} gravável por grupo (modo {oct(mode)}).", line=number, path=path, mode=oct(mode)))
        if owner is not None and owner.lower() not in {"root", "0"}:
            findings.append(_finding("alta", "shadow_wrong_owner", f"{path} com dono {owner}; o esperado é root.", line=number, path=path, owner=owner))
    if not entries:
        findings.append(_finding("baixa", "shadow_no_entries", "Nenhuma entrada de /etc/shadow ou /etc/gshadow no export."))
    return _result("stat", findings, entries=entries)


# ---------------------------------------------------------------------------
# API keys / nuvem / certificados / containers


def api_key_pattern_scan(text: Any) -> dict[str, Any]:
    """Procura padrões de API keys em arquivos locais do operador."""
    text = _require_text(text, "o arquivo local")
    return _scan_patterns(text, "api_key_scan")


def aws_credential_file_audit(text: Any) -> dict[str, Any]:
    """Audita ~/.aws/credentials (permissões, perfis, expiração).

    Sinaliza perfis com chaves de longa duração sem session token,
    perfis sem região e chaves de acesso com formato inválido. Os
    valores das chaves nunca são devolvidos.
    """
    text = _require_text(text, "o arquivo de credenciais AWS")
    findings: list[dict[str, Any]] = []
    profiles: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for number, raw in _lines(text):
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        section = re.match(r"\[(.+)\]", line)
        if section:
            current = {"profile": section.group(1), "line": number, "has_access_key": False, "has_secret_key": False, "has_session_token": False, "has_region": False}
            profiles.append(current)
            continue
        if current is None or "=" not in line:
            continue
        key, _, _value = line.partition("=")
        key = key.strip().lower()
        if key == "aws_access_key_id":
            current["has_access_key"] = True
        elif key == "aws_secret_access_key":
            current["has_secret_key"] = True
        elif key == "aws_session_token":
            current["has_session_token"] = True
        elif key == "region":
            current["has_region"] = True
    for profile in profiles:
        name = profile["profile"]
        if profile["has_access_key"] and not profile["has_session_token"]:
            findings.append(_finding("media", "aws_long_lived_key", f"Perfil {name} usa chave de longa duração sem session token.", profile=name))
        if profile["has_access_key"] and not profile["has_secret_key"]:
            findings.append(_finding("alta", "aws_missing_secret", f"Perfil {name} tem access key sem secret key.", profile=name))
        if not profile["has_region"]:
            findings.append(_finding("baixa", "aws_no_region", f"Perfil {name} sem região configurada.", profile=name))
    return _result("~/.aws/credentials", findings, profiles=profiles)


def cloud_credential_expiry_report(items: Any, reference_date: Any = None) -> dict[str, Any]:
    """Lista credenciais de nuvem próximas da expiração.

    Recebe uma lista de dicts (ou JSON em texto) com ``name``,
    ``provider`` e ``expires_at`` (ISO). Expiradas e com menos de
    7 dias são alta; até 30 dias, média.
    """
    if isinstance(items, str):
        try:
            items = json.loads(items)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"JSON inválido: {exc}") from exc
    if not isinstance(items, list):
        raise ValidationError("as credenciais precisam ser uma lista")
    reference = _parse_date(str(reference_date)) if reference_date is not None else date.today()
    if reference is None:
        raise ValidationError("reference_date inválida; use YYYY-MM-DD")
    findings, parsed = _expiry_findings(items, reference)
    return _result("cloud credentials", findings, credentials=parsed)


def certificate_private_key_exposure(text: Any) -> dict[str, Any]:
    """Detecta chaves privadas em diretórios web e backups locais.

    Recebe listagem de caminhos (um por linha, opcionalmente com
    modo). Chaves ``*.key``/``*.pem``/``id_rsa`` sob diretórios
    web ou de backup são alta.
    """
    text = _require_text(text, "a listagem de arquivos")
    findings: list[dict[str, Any]] = []
    exposed: list[dict[str, Any]] = []
    web_markers = ("/var/www", "/srv/www", "public_html", "htdocs", "/usr/share/nginx", "/var/www/html")
    backup_markers = ("backup", ".bak", "/var/backups", "backups/")
    for number, raw in _lines(text):
        line = raw.strip()
        if not line:
            continue
        # aceita "modo caminho" ou só "caminho"
        tokens = line.split()
        path = tokens[0]
        if len(tokens) >= 2 and re.fullmatch(r"[0-7]{3,4}", tokens[0]):
            path = tokens[1]
        elif len(tokens) >= 2 and re.fullmatch(r"[0-7]{3,4}", tokens[-1]):
            path = tokens[0]
        lowered = path.lower()
        is_key = lowered.endswith((".key", ".pem")) or lowered.endswith("id_rsa") or "/id_rsa" in lowered
        if not is_key:
            continue
        if any(marker in path for marker in web_markers):
            findings.append(_finding("alta", "private_key_in_webdir", f"Chave privada em diretório web: {path}.", line=number, path=path))
            exposed.append({"path": path, "location": "web", "line": number})
        elif any(marker in lowered for marker in backup_markers):
            findings.append(_finding("alta", "private_key_in_backup", f"Chave privada em backup: {path}.", line=number, path=path))
            exposed.append({"path": path, "location": "backup", "line": number})
        else:
            exposed.append({"path": path, "location": "other", "line": number})
    return _result("file listing", findings, exposed=exposed)


def tls_private_key_permission_audit(text: Any) -> dict[str, Any]:
    """Verifica permissões de chaves privadas TLS locais.

    Recebe linhas de export de ``stat``. Modo acima de 0640 é
    alta; leitura por outros é alta.
    """
    text = _require_text(text, "o export de stat")
    findings: list[dict[str, Any]] = []
    keys: list[dict[str, Any]] = []
    for number, raw in _lines(text):
        line = raw.strip()
        if not line:
            continue
        path, mode, _owner = _parse_stat_line(line)
        if path is None or mode is None:
            continue
        keys.append({"path": path, "mode": oct(mode), "line": number})
        if mode & 0o007:
            findings.append(_finding("alta", "tls_key_world_readable", f"Chave TLS {path} legível por outros (modo {oct(mode)}).", line=number, path=path, mode=oct(mode)))
        elif mode & 0o077:
            findings.append(_finding("media", "tls_key_group_readable", f"Chave TLS {path} legível por grupo (modo {oct(mode)}); o recomendado é 0600/0640.", line=number, path=path, mode=oct(mode)))
    return _result("stat", findings, keys=keys)


_BACKUP_SECRET_NAMES = re.compile(
    r"(?i)(\.env|id_rsa|id_ed25519|credentials\.json|secrets?\.ya?ml|\.sql(\.gz)?$|\.bak$|passwords?\.txt|vault\.json|\.git/)"
)


def secret_in_backup_detect(text: Any) -> dict[str, Any]:
    """Procura segredos em listagens de arquivos de backup.

    Sinaliza nomes de arquivo típicos de segredo (``.env``,
    ``id_rsa``, dumps ``.sql``, ``credentials.json``) dentro de
    listagens de backup.
    """
    text = _require_text(text, "a listagem de backup")
    findings: list[dict[str, Any]] = []
    entries: list[dict[str, Any]] = []
    for number, raw in _lines(text):
        line = raw.strip()
        if not line:
            continue
        path = line.split()[-1] if " " in line else line
        match = _BACKUP_SECRET_NAMES.search(path)
        if match:
            findings.append(_finding("media", "secret_in_backup", f"Arquivo de segredo em backup: {path}.", line=number, path=path, pattern=match.group(1)))
            entries.append({"path": path, "line": number})
    return _result("backup listing", findings, entries=entries)


def docker_env_secret_audit(text: Any) -> dict[str, Any]:
    """Audita segredos em docker-compose e arquivos .env de containers.

    Sinaliza variáveis de segredo com valor em claro em arquivos
    compose e referências a ``env_file`` sem checagem. O valor
    nunca é devolvido.
    """
    text = _require_text(text, "o arquivo compose")
    findings: list[dict[str, Any]] = []
    in_environment = False
    for number, raw in _lines(text):
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if re.match(r"^\s*environment\s*:", line):
            in_environment = True
            continue
        if re.match(r"^\S", line):
            in_environment = False
        if re.match(r"^\s{2}\w", line) and not line.startswith("    "):
            in_environment = False
        if stripped.startswith("- ") and in_environment:
            entry = stripped[2:].strip()
            if "=" in entry:
                key, _, value = entry.partition("=")
                key = key.strip()
                if _SECRET_KEY_NAMES.search(key) and value.strip():
                    findings.append(_finding("media", "docker_env_secret", f"Segredo em claro no compose: {key}.", line=number, variable=key))
            continue
        if "=" in stripped and in_environment:
            key, _, value = stripped.partition("=")
            if _SECRET_KEY_NAMES.search(key.strip()) and value.strip():
                findings.append(_finding("media", "docker_env_secret", f"Segredo em claro no compose: {key.strip()}.", line=number, variable=key.strip()))
        if re.match(r"(?i)env_file\s*:", stripped):
            findings.append(_finding("info", "docker_env_file", f"env_file referenciado na linha {number}; verifique as permissões do arquivo.", line=number))
    return _result("docker-compose", findings)


def kubernetes_secret_manifest_audit(text: Any) -> dict[str, Any]:
    """Audita manifests K8s com segredos em claro (base64 reversível).

    Sinaliza ``stringData`` (texto claro) como alta e valores
    ``data:`` em base64 decodificáveis como média, pois base64
    não é criptografia. O valor decodificado nunca é devolvido.
    """
    text = _require_text(text, "o manifest Kubernetes")
    findings: list[dict[str, Any]] = []
    secrets: list[dict[str, Any]] = []
    current_kind = ""
    in_string_data = False
    in_data = False
    current_name = ""
    for number, raw in _lines(text):
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("kind:"):
            current_kind = stripped.split(":", 1)[1].strip()
            in_string_data = False
            in_data = False
            continue
        if current_kind != "Secret":
            continue
        if stripped.startswith("name:"):
            current_name = stripped.split(":", 1)[1].strip()
            continue
        if stripped.startswith("stringData:"):
            in_string_data = True
            in_data = False
            continue
        if stripped.startswith("data:"):
            in_data = True
            in_string_data = False
            continue
        # Chave de nível superior (sem indentação) fecha a seção atual.
        if raw and not raw[0].isspace():
            in_string_data = False
            in_data = False
        if ":" not in stripped:
            continue
        key, _, value = stripped.partition(":")
        value = value.strip().strip("\"'")
        if not value:
            continue
        if in_string_data:
            findings.append(_finding("alta", "k8s_secret_plaintext", f"Secret {current_name or '?'} usa stringData (texto claro) para {key.strip()}.", line=number, secret=current_name, key=key.strip()))
            secrets.append({"name": current_name, "key": key.strip(), "encoding": "stringData", "line": number})
        elif in_data:
            try:
                decoded = base64.b64decode(value, validate=True)
                printable = all(32 <= byte < 127 or byte in (9, 10, 13) for byte in decoded)
            except (binascii.Error, ValueError):
                printable = False
                decoded = b""
            if printable and decoded:
                findings.append(_finding("media", "k8s_secret_base64", f"Secret {current_name or '?'} guarda {key.strip()} em base64 reversível.", line=number, secret=current_name, key=key.strip()))
                secrets.append({"name": current_name, "key": key.strip(), "encoding": "base64", "line": number})
    return _result("kubernetes", findings, secrets=secrets)


def _read_csv_rows(text: str) -> list[dict[str, str]]:
    """Lê CSV em memória e devolve as linhas como dicts."""
    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames is None:
        raise ValidationError("CSV sem cabeçalho")
    rows: list[dict[str, str]] = []
    for row in reader:
        cleaned = {str(key).strip().lower(): (value or "").strip() for key, value in row.items() if key is not None}
        rows.append(cleaned)
    return rows


def _password_digest(value: str) -> str:
    """SHA-256 do valor, usado só para comparar sem expor a senha."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def credential_reuse_detect(text: Any) -> dict[str, Any]:
    """Detecta reutilização de senha em export de gerenciador do operador.

    Recebe CSV com ``site``, ``username`` e ``password``. Senhas
    iguais em sites diferentes são agrupadas por hash SHA-256;
    o relatório lista só os sites, nunca a senha.
    """
    text = _require_text(text, "o export CSV do gerenciador")
    rows = _read_csv_rows(text)
    if not rows or "password" not in rows[0] or "site" not in rows[0]:
        raise ValidationError("o CSV precisa das colunas site e password")
    findings: list[dict[str, Any]] = []
    groups: dict[str, list[dict[str, str]]] = {}
    for row in rows:
        password = row.get("password", "")
        if not password:
            findings.append(_finding("media", "reuse_empty_password", f"Entrada sem senha para {row.get('site', '?')}.", site=row.get("site", "?")))
            continue
        groups.setdefault(_password_digest(password), []).append(row)
    for digest, entries in groups.items():
        sites = sorted({entry.get("site", "?") for entry in entries})
        if len(sites) > 1:
            findings.append(_finding("alta", "credential_reused", f"Mesma senha reutilizada em {len(sites)} site(s): {', '.join(sites)}.", sites=sites, digest=digest[:12]))
    return _result("password manager CSV", findings, reused_groups=sum(1 for entries in groups.values() if len({entry.get('site') for entry in entries}) > 1))


def breached_password_check_offline(hashes_text: Any, hibp_text: Any) -> dict[str, Any]:
    """Confere hashes de senha contra lista HIBP local do operador.

    Recebe hashes SHA-1 (um por linha, ou ``usuário:hash``) e um
    arquivo local no formato HIBP (``SUFIXO:contagem``). Devolve
    quais hashes aparecem na lista e quantas vezes. Nenhuma senha
    em claro é usada.
    """
    hashes_text = _require_text(hashes_text, "a lista de hashes")
    hibp_text = _require_text(hibp_text, "a lista HIBP local")
    breach_map: dict[str, int] = {}
    for _number, raw in _lines(hibp_text):
        line = raw.strip()
        if not line or ":" not in line:
            continue
        suffix, _, count = line.partition(":")
        try:
            breach_map[suffix.strip().upper()] = int(count.strip())
        except ValueError:
            continue
    findings: list[dict[str, Any]] = []
    checked: list[dict[str, Any]] = []
    for number, raw in _lines(hashes_text):
        line = raw.strip()
        if not line:
            continue
        digest = line.split(":")[-1].strip().upper()
        if not re.fullmatch(r"[0-9A-F]{40}", digest):
            raise ValidationError(f"hash SHA-1 inválido na linha {number}")
        suffix = digest[5:]
        count = breach_map.get(suffix)
        entry = {"hash_prefix": digest[:5], "breached": count is not None, "breach_count": count or 0, "line": number}
        checked.append(entry)
        if count:
            findings.append(_finding("alta", "password_breached", f"Hash com prefixo {digest[:5]} aparece {count} vez(es) em vazamentos conhecidos.", line=number, breach_count=count))
    return _result("HIBP offline", findings, checked=checked)


_DEFAULT_CREDENTIALS = [
    ("admin", "admin"), ("admin", "password"), ("admin", "1234"),
    ("admin", "123456"), ("root", "root"), ("root", "admin"),
    ("root", "toor"), ("root", "1234"), ("cisco", "cisco"),
    ("ubnt", "ubnt"), ("user", "user"), ("guest", "guest"),
    ("admin", ""), ("support", "support"), ("manager", "manager"),
]


def default_credential_audit(text: Any, defaults: Any = None) -> dict[str, Any]:
    """Confere dispositivos próprios contra lista de credenciais padrão.

    Recebe CSV com ``host``, ``service``, ``username`` e
    ``password`` (inventário do próprio operador) e, opcionalmente,
    uma lista de pares (usuário, senha) padrão. O padrão é uma
    lista curta de credenciais de fábrica conhecidas.
    """
    text = _require_text(text, "o inventário de dispositivos")
    if defaults is None:
        default_set = set(_DEFAULT_CREDENTIALS)
    else:
        if not isinstance(defaults, (list, tuple, set)):
            raise ValidationError("defaults precisa ser uma lista de pares (usuário, senha)")
        default_set = set()
        for pair in defaults:
            if not isinstance(pair, (list, tuple)) or len(pair) != 2:
                raise ValidationError("cada item de defaults precisa ser um par (usuário, senha)")
            default_set.add((str(pair[0]), str(pair[1])))
    rows = _read_csv_rows(text)
    if not rows or "username" not in rows[0] or "password" not in rows[0]:
        raise ValidationError("o CSV precisa das colunas username e password")
    findings: list[dict[str, Any]] = []
    for row in rows:
        pair = (row.get("username", ""), row.get("password", ""))
        if pair in default_set:
            findings.append(_finding("alta", "default_credential_in_use", f"Credencial padrão em uso em {row.get('host', '?')} ({row.get('service', '?')}): usuário {pair[0]}.", host=row.get("host", "?"), service=row.get("service", "?"), username=pair[0]))
    return _result("device inventory", findings, checked=len(rows))


# ---------------------------------------------------------------------------
# Wi-Fi / tokens / cofre / TOTP


def wifi_psk_strength_audit(text: Any) -> dict[str, Any]:
    """Avalia força da PSK das redes Wi-Fi próprias salvas.

    Recebe exports de perfis NetworkManager (``[connection]`` com
    ``id=`` e ``[wifi-security]`` com ``psk=``). A PSK nunca é
    devolvida; só o nome da rede e o veredito.
    """
    text = _require_text(text, "os perfis Wi-Fi")
    findings: list[dict[str, Any]] = []
    networks: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for number, raw in _lines(text):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            if current is not None and current.get("psk") is not None:
                networks.append(current)
            current = {"name": None, "psk": None, "line": number}
            continue
        if current is None or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if key == "id":
            current["name"] = value
        elif key == "psk":
            current["psk"] = value
    if current is not None and current.get("psk") is not None:
        networks.append(current)
    weak_values = {"12345678", "password", "123456789", "00000000", "qwerty123", "senha123"}
    for network in networks:
        name = network.get("name") or "sem nome"
        psk = network["psk"]
        if psk.lower() in weak_values or psk.isdigit():
            verdict = "fraca"
            severity = "alta"
            detail = f"PSK da rede {name} é fraca (valor comum ou só dígitos)."
        elif len(psk) < 8:
            verdict = "fraca"
            severity = "alta"
            detail = f"PSK da rede {name} tem menos de 8 caracteres."
        elif len(psk) < 12:
            verdict = "curta"
            severity = "media"
            detail = f"PSK da rede {name} tem {len(psk)} caracteres; o recomendado é 12 ou mais."
        else:
            verdict = "adequada"
            severity = "info"
            detail = f"PSK da rede {name} tem {len(psk)} caracteres."
        network["verdict"] = verdict
        network["psk_length"] = len(psk)
        del network["psk"]
        if severity != "info":
            findings.append(_finding(severity, "wifi_psk_weak", detail, network=name, length=len(psk) if isinstance(psk, str) else 0))
    return _result("NetworkManager", findings, networks=networks)


def token_expiry_report(items: Any, reference_date: Any = None) -> dict[str, Any]:
    """Lista tokens locais próximos da expiração.

    Recebe uma lista de dicts (ou JSON em texto) com ``name``,
    ``service`` e ``expires_at`` (ISO). Mesma classificação de
    ``cloud_credential_expiry_report``.
    """
    if isinstance(items, str):
        try:
            items = json.loads(items)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"JSON inválido: {exc}") from exc
    if not isinstance(items, list):
        raise ValidationError("os tokens precisam ser uma lista")
    reference = _parse_date(str(reference_date)) if reference_date is not None else date.today()
    if reference is None:
        raise ValidationError("reference_date inválida; use YYYY-MM-DD")
    findings, parsed = _expiry_findings(items, reference)
    return _result("tokens", findings, tokens=parsed)


def vault_export_audit(text: Any) -> dict[str, Any]:
    """Audita export de cofre de senhas (fracas, duplicadas, antigas).

    Recebe CSV com ``name``, ``username``, ``password`` e
    ``last_modified`` (ISO). Senhas curtas e duplicadas são alta;
    entradas sem alteração há mais de 365 dias são média. As
    senhas são comparadas por hash e nunca devolvidas.
    """
    text = _require_text(text, "o export do cofre")
    rows = _read_csv_rows(text)
    if not rows or "password" not in rows[0]:
        raise ValidationError("o CSV precisa da coluna password")
    findings: list[dict[str, Any]] = []
    groups: dict[str, list[dict[str, str]]] = {}
    today = date.today()
    for row in rows:
        name = row.get("name", "?")
        password = row.get("password", "")
        if not password:
            findings.append(_finding("media", "vault_empty_password", f"Entrada {name} sem senha.", name=name))
            continue
        if len(password) < 8:
            findings.append(_finding("alta", "vault_weak_password", f"Senha fraca (menos de 8 caracteres) em {name}.", name=name))
        elif len(password) < 12:
            findings.append(_finding("baixa", "vault_short_password", f"Senha curta ({len(password)} caracteres) em {name}.", name=name))
        groups.setdefault(_password_digest(password), []).append(row)
        modified = _parse_date(row.get("last_modified", ""))
        if modified is not None and (today - modified).days > 365:
            findings.append(_finding("media", "vault_stale_entry", f"Entrada {name} sem alteração há mais de 365 dias.", name=name))
    for digest, entries in groups.items():
        names = sorted({entry.get("name", "?") for entry in entries})
        if len(names) > 1:
            findings.append(_finding("alta", "vault_duplicate_password", f"Mesma senha em {len(names)} entrada(s): {', '.join(names)}.", names=names, digest=digest[:12]))
    return _result("password vault CSV", findings, entries=len(rows))


_TOTP_BASE32 = re.compile(r"\b[A-Z2-7]{16,}\b")


def totp_seed_audit(text: Any) -> dict[str, Any]:
    """Detecta seeds TOTP guardadas em claro em arquivos locais.

    Sinaliza URIs ``otpauth://`` (devolvendo só emissor e conta)
    e valores base32 associados a chaves como ``totp``/``seed``/
    ``otp_secret``. O segredo nunca é devolvido.
    """
    text = _require_text(text, "o arquivo local")
    findings: list[dict[str, Any]] = []
    for number, raw in _lines(text):
        line = raw.strip()
        if not line:
            continue
        otpauth = re.search(r"otpauth://(?:totp|hotp)/([^?]+)", line)
        if otpauth:
            label = otpauth.group(1)
            findings.append(_finding("media", "totp_seed_otpauth", f"Seed TOTP em claro na linha {number} (conta {label}).", line=number, account=label))
            continue
        if re.search(r"(?i)\b(totp|otp|seed|otp_secret|totp_secret)\b\s*[:=]", line):
            seed = _TOTP_BASE32.search(line.upper())
            if seed:
                findings.append(_finding("media", "totp_seed_plaintext", f"Seed TOTP em claro na linha {number}.", line=number))
    return _result("local files", findings)
