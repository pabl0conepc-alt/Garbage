"""Extração de indicadores de binários — lote E02, grupo E.

Extratores offline e somente leitura de indicadores presentes em
bytes de um binário (ou nas strings já extraídas dele): URLs,
mutexes, chaves de registro, named pipes, serviços, carteiras
cripto, User-Agents, caminhos de arquivo, tarefas agendadas,
queries WMI e comandos PowerShell. Cada ocorrência vem com offset
e contexto para triagem.

Nada aqui executa o binário, acessa rede ou dado restrito, nada
burla autenticação: os indicadores são apenas padrões textuais
encontrados no material fornecido. Carteiras cripto são validadas
estruturalmente (formato e checksum Base58Check quando aplicável);
um endereço presente no binário não prova propriedade nem uso.

Limitação LGPD: caminhos, nomes de serviço/mutex e comandos podem
conter dados pessoais (nomes de usuário, hosts). As funções tratam
apenas o material que o operador forneceu no âmbito de uma
investigação legítima; nada aqui faz doxxing e nenhum dado restrito
é acessado. Os testes usam apenas fixtures sintéticas inventadas.
"""

from __future__ import annotations

import base64
import hashlib
import re
from typing import Any

from ..errors import ValidationError

__all__ = [
    "extract_urls_from_binary",
    "extract_mutex_names",
    "extract_registry_keys_from_strings",
    "extract_named_pipes",
    "extract_service_names",
    "extract_crypto_wallets",
    "extract_user_agents",
    "extract_file_paths_from_strings",
    "extract_scheduled_task_names",
    "extract_wmi_queries",
    "extract_powershell_commands",
]

MAX_INPUT_BYTES = 64 * 1024 * 1024
MIN_STRING_LEN = 4

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

_URL_RE = re.compile(
    r"(?:https?|ftp)://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+"
    r"|hxxps?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+"
    r"|www\.[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+",
    re.IGNORECASE,
)
_MUTEX_RE = re.compile(
    r"(?:Global|Local)\\[A-Za-z0-9_.\-]{3,64}"
    r"|[A-Za-z0-9_]{3,64}Mutex[A-Za-z0-9_]*"
    r"|MSWinZonesCacheCounterMutex[A-Za-z0-9_]*"
    r"|__[A-Za-z0-9_]{3,64}__",
)
_REGISTRY_RE = re.compile(
    r"(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKEY_CURRENT_CONFIG"
    r"|HKLM|HKCU|HKCR|HKU|HKCC)\\[A-Za-z0-9_\\.\-]{2,120}"
    r"|SOFTWARE\\[A-Za-z0-9_\\.\-]{2,120}"
    r"|SYSTEM\\CurrentControlSet\\[A-Za-z0-9_\\.\-]{2,120}"
    r"|Microsoft\\Windows\\CurrentVersion\\[A-Za-z0-9_\\.\-]{2,120}",
    re.IGNORECASE,
)
_PIPE_RE = re.compile(
    r"\\\\\.\\pipe\\[A-Za-z0-9_.\-]{2,64}"
    r"|\\\\\?\\pipe\\[A-Za-z0-9_.\-]{2,64}"
    r"|\\\\[A-Za-z0-9_.\-]{2,64}\\pipe\\[A-Za-z0-9_.\-]{2,64}",
    re.IGNORECASE,
)
_SERVICE_API_RE = re.compile(
    r"OpenSCManager|CreateService[AW]?|OpenService[AW]?|StartService[AW]?"
    r"|ControlService|DeleteService|ChangeServiceConfig",
)
_SERVICE_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9_\-]{2,48}(?:Service|Svc)\b")
_BTC_RE = re.compile(r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b")
_BTC_BECH32_RE = re.compile(r"\bbc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{11,71}\b")
_ETH_RE = re.compile(r"\b0x[0-9a-fA-F]{40}\b")
_XMR_RE = re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")
_LTC_RE = re.compile(r"\b[LM3][a-km-zA-HJ-NP-Z1-9]{25,34}\b")
_DOGE_RE = re.compile(r"\bD[5-9A-HJ-NP-U][1-9A-HJ-NP-Za-km-z]{32}\b")
_UA_RE = re.compile(
    r"Mozilla/[0-9.]+ \([^)]{3,120}\)"
    r"|User-Agent:\s*[^\r\n]{4,200}",
    re.IGNORECASE,
)
_WIN_PATH_RE = re.compile(
    r"[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n ]+\\)*[^\\/:*?\"<>|\r\n ]+"
    r"|\\\\[A-Za-z0-9_.\-$]+\\[A-Za-z0-9_\\.\-$]{2,120}",
)
_UNIX_PATH_RE = re.compile(
    r"(?:/(?:etc|usr|bin|sbin|var|tmp|home|opt|root|proc|sys|dev|lib|Library|Applications|Users)"
    r"/[A-Za-z0-9_.\-/]{2,120})",
)
_TASK_PATH_RE = re.compile(
    r"\\Microsoft\\Windows\\[A-Za-z0-9_\\.\- ]{2,120}"
    r"|schtasks(?:\.exe)?\s+/[A-Za-z]+[^\r\n]{0,120}",
    re.IGNORECASE,
)
_WMI_RE = re.compile(
    r"SELECT\s+[A-Za-z0-9_*, ]{1,80}\s+FROM\s+Win32_[A-Za-z0-9_]{2,40}[^\r\n]{0,120}"
    r"|ROOT\\(?:CIMV2|Microsoft\\Windows|SecurityCenter2?)(?:\\[A-Za-z0-9_]+)*"
    r"|SELECT\s+\*\s+FROM\s+__[A-Za-z0-9_]{2,40}[^\r\n]{0,120}",
    re.IGNORECASE,
)
_PS_KEYWORDS = (
    "Invoke-Expression", "IEX", "DownloadString", "DownloadFile",
    "-EncodedCommand", "-enc ", "Invoke-WebRequest", "iwr ",
    "Invoke-Command", "Start-Process", "New-Object Net.WebClient",
    "FromBase64String", "Bypass", "-ExecutionPolicy", "powershell",
    "Get-Process", "Stop-Process", "Set-MpPreference",
)
_PS_RE = re.compile(
    r"(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b(?:(?!Invoke-Expression)[^\r\n]){0,240}"
    r"|Invoke-Expression[^\r\n]{0,200}"
    r"|DownloadString\([^)]{0,120}\)"
    r"|FromBase64String\([^)]{0,120}\)"
    r"|-EncodedCommand\s+[A-Za-z0-9+/=]{8,}",
    re.IGNORECASE,
)


def _as_text(data: bytes | str) -> str:
    """Normaliza bytes/str para texto pesquisável (latin-1 preserva bytes)."""
    if data is None or not isinstance(data, (bytes, str)):
        raise ValidationError("data deve ser bytes ou str.")
    if isinstance(data, bytes):
        if len(data) > MAX_INPUT_BYTES:
            raise ValidationError("data excede o limite de 64 MiB.")
        if not data:
            raise ValidationError("data vazia.")
        return data.decode("latin-1")
    if len(data.encode("utf-8", "ignore")) > MAX_INPUT_BYTES:
        raise ValidationError("data excede o limite de 64 MiB.")
    if not data:
        raise ValidationError("data vazia.")
    return data


def _extract_strings(text: str) -> list[tuple[int, str]]:
    """Extrai strings ASCII imprimíveis com offset (mín. 4 caracteres)."""
    found: list[tuple[int, str]] = []
    current: list[str] = []
    start = 0
    for i, ch in enumerate(text):
        if 32 <= ord(ch) < 127:
            if not current:
                start = i
            current.append(ch)
        else:
            if len(current) >= MIN_STRING_LEN:
                found.append((start, "".join(current)))
            current = []
    if len(current) >= MIN_STRING_LEN:
        found.append((start, "".join(current)))
    return found


def _context(text: str, offset: int, length: int, radius: int = 40) -> str:
    """Trecho de contexto ao redor de uma ocorrência."""
    begin = max(0, offset - radius)
    end = min(len(text), offset + length + radius)
    snippet = text[begin:end].replace("\r", " ").replace("\n", " ")
    return snippet.strip()


def _occurrences(text: str, pattern: re.Pattern[str], kind: str) -> list[dict[str, Any]]:
    """Ocorrências de um regex com offset, valor e contexto, sem duplicar offsets."""
    out: list[dict[str, Any]] = []
    seen: set[tuple[int, str]] = set()
    for match in pattern.finditer(text):
        value = match.group(0).strip().rstrip(".,;\"'")
        if not value or (match.start(), value) in seen:
            continue
        seen.add((match.start(), value))
        out.append({
            "value": value, "offset": match.start(),
            "context": _context(text, match.start(), len(match.group(0))),
            "kind": kind,
        })
    return out


def extract_urls_from_binary(data: bytes | str) -> list[dict[str, Any]]:
    """Extrai URLs do binário com offset e contexto.

    Cobre http/https/ftp, a forma defanged ``hxxp`` e URLs
    iniciadas por ``www.``.
    """
    text = _as_text(data)
    return _occurrences(text, _URL_RE, "url")


def extract_mutex_names(data: bytes | str) -> list[dict[str, Any]]:
    """Extrai nomes de mutex (padrão de família e sincronização).

    Cobre nomes ``Global\\``/``Local\\``, nomes terminados em
    ``Mutex`` e o mutex conhecido ``MSWinZonesCacheCounterMutex``.
    """
    text = _as_text(data)
    return _occurrences(text, _MUTEX_RE, "mutex")


def extract_registry_keys_from_strings(data: bytes | str) -> list[dict[str, Any]]:
    """Extrai chaves de registro presentes nas strings.

    Cobre hives (HKLM, HKCU, ...) e caminhos conhecidos como
    ``SOFTWARE\\`` e ``SYSTEM\\CurrentControlSet\\``.
    """
    text = _as_text(data)
    results = _occurrences(text, _REGISTRY_RE, "registry_key")
    for item in results:
        upper = item["value"].upper()
        if upper.startswith("HKLM"):
            item["hive"] = "HKEY_LOCAL_MACHINE"
        elif upper.startswith("HKCU"):
            item["hive"] = "HKEY_CURRENT_USER"
        elif upper.startswith("HKCR"):
            item["hive"] = "HKEY_CLASSES_ROOT"
        elif upper.startswith("HKU"):
            item["hive"] = "HKEY_USERS"
        elif upper.startswith("HKCC"):
            item["hive"] = "HKEY_CURRENT_CONFIG"
        else:
            item["hive"] = item["value"].split("\\", 1)[0]
    return results


def extract_named_pipes(data: bytes | str) -> list[dict[str, Any]]:
    """Extrai nomes de named pipes.

    Cobre ``\\\\.\\pipe\\nome`` e pipes em hosts remotos.
    """
    text = _as_text(data)
    return _occurrences(text, _PIPE_RE, "named_pipe")


def extract_service_names(data: bytes | str) -> list[dict[str, Any]]:
    """Extrai nomes de serviços Windows.

    Considera nomes terminados em ``Service``/``Svc`` que aparecem
    próximos (até 400 bytes) de uma API do Service Control Manager,
    evitando falsos positivos de strings soltas.
    """
    text = _as_text(data)
    api_positions = [m.start() for m in _SERVICE_API_RE.finditer(text)]
    results: list[dict[str, Any]] = []
    seen: set[tuple[int, str]] = set()
    for match in _SERVICE_NAME_RE.finditer(text):
        value = match.group(0).strip()
        if (match.start(), value) in seen:
            continue
        if api_positions and not any(abs(match.start() - pos) <= 400 for pos in api_positions):
            continue
        if not api_positions:
            continue
        seen.add((match.start(), value))
        results.append({
            "value": value, "offset": match.start(),
            "context": _context(text, match.start(), len(match.group(0))),
            "kind": "service",
        })
    return results


def _b58check_valid(value: str) -> bool:
    """Valida o checksum Base58Check de um endereço (BTC/LTC/DOGE)."""
    try:
        num = 0
        for ch in value:
            num = num * 58 + _B58_ALPHABET.index(ch)
        raw = num.to_bytes((num.bit_length() + 7) // 8, "big")
        pad = 0
        for ch in value:
            if ch == "1":
                pad += 1
            else:
                break
        raw = b"\x00" * pad + raw
        if len(raw) < 4:
            return False
        payload, checksum = raw[:-4], raw[-4:]
        return hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] == checksum
    except (ValueError, OverflowError):
        return False


def extract_crypto_wallets(data: bytes | str) -> list[dict[str, Any]]:
    """Extrai endereços de carteiras cripto (BTC, ETH, XMR, LTC, DOGE).

    Endereços Base58 (BTC/LTC/DOGE) passam por validação de
    checksum; bech32 (bc1) por formato; ETH e XMR por formato.
    """
    text = _as_text(data)
    results: list[dict[str, Any]] = []
    seen: set[tuple[int, str]] = set()

    def add(pattern: re.Pattern[str], currency: str, validate=None) -> None:
        for match in pattern.finditer(text):
            value = match.group(0)
            if (match.start(), value) in seen:
                continue
            if validate is not None and not validate(value):
                continue
            seen.add((match.start(), value))
            results.append({
                "value": value, "offset": match.start(),
                "context": _context(text, match.start(), len(value)),
                "kind": "wallet", "currency": currency,
            })

    add(_BTC_RE, "BTC", _b58check_valid)
    add(_BTC_BECH32_RE, "BTC")
    add(_ETH_RE, "ETH")
    add(_XMR_RE, "XMR")
    add(_LTC_RE, "LTC", _b58check_valid)
    add(_DOGE_RE, "DOGE", _b58check_valid)
    results.sort(key=lambda item: item["offset"])
    return results


def extract_user_agents(data: bytes | str) -> list[dict[str, Any]]:
    """Extrai User-Agents HTTP embutidos.

    Cobre strings ``Mozilla/...`` e cabeçalhos ``User-Agent:``.
    """
    text = _as_text(data)
    return _occurrences(text, _UA_RE, "user_agent")


def extract_file_paths_from_strings(data: bytes | str) -> list[dict[str, Any]]:
    """Extrai caminhos de arquivo (Windows e Unix) das strings.

    Cobre ``C:\\...``, UNC (``\\\\servidor\\compartilhamento``) e
    caminhos Unix sob diretórios conhecidos.
    """
    text = _as_text(data)
    results = _occurrences(text, _WIN_PATH_RE, "file_path")
    results.extend(_occurrences(text, _UNIX_PATH_RE, "file_path"))
    results.sort(key=lambda item: item["offset"])
    return results


def extract_scheduled_task_names(data: bytes | str) -> list[dict[str, Any]]:
    """Extrai nomes de tarefas agendadas.

    Cobre caminhos ``\\Microsoft\\Windows\\...`` do Agendador de
    Tarefas e linhas de comando ``schtasks``.
    """
    text = _as_text(data)
    return _occurrences(text, _TASK_PATH_RE, "scheduled_task")


def extract_wmi_queries(data: bytes | str) -> list[dict[str, Any]]:
    """Extrai queries WMI embutidas (SELECT, namespaces).

    Cobre ``SELECT ... FROM Win32_*``, namespaces ``ROOT\\CIMV2``
    e consultas a classes ``__*``.
    """
    text = _as_text(data)
    return _occurrences(text, _WMI_RE, "wmi_query")


def extract_powershell_commands(data: bytes | str) -> list[dict[str, Any]]:
    """Extrai comandos PowerShell embutidos no binário.

    Cobre invocações de ``powershell.exe``/``pwsh``, cmdlets como
    ``Invoke-Expression`` e ``DownloadString``, e ``-EncodedCommand``
    com payload Base64.
    """
    text = _as_text(data)
    results = _occurrences(text, _PS_RE, "powershell")
    for item in results:
        matched = [kw for kw in _PS_KEYWORDS if kw.lower() in item["value"].lower()]
        item["keywords"] = matched
        encoded = re.search(r"-EncodedCommand\s+([A-Za-z0-9+/=]{8,})", item["value"], re.IGNORECASE)
        if encoded:
            try:
                decoded = base64.b64decode(encoded.group(1)).decode("utf-16-le", "replace")
                item["decoded_command"] = decoded
            except Exception:
                item["decoded_command"] = None
    return results
