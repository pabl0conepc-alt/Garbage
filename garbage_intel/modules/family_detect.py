"""Detecção de marcadores de famílias de malware — lote E02, grupo E.

Detectores offline e somente leitura: recebem bytes de um binário (ou
as strings já extraídas dele) e uma lista opcional de imports, e
devolvem quais marcadores conhecidos de cada família aparecem no
material. Nada aqui executa o binário, acessa rede ou dado restrito,
nada burla autenticação e nenhum dado pessoal é coletado: os
resultados são indicadores e pontuações, nunca provas definitivas de
infecção — marcadores isolados podem aparecer em software legítimo.

Limitação LGPD: strings, caminhos e nomes presentes no material
podem conter dados pessoais. As funções tratam apenas o material
que o operador forneceu no âmbito de uma investigação legítima;
nada aqui faz doxxing e nenhum dado restrito é acessado. Os testes
usam apenas fixtures sintéticas inventadas.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

from ..errors import ValidationError

__all__ = [
    "detect_emotet_markers",
    "detect_trickbot_markers",
    "detect_qakbot_markers",
    "detect_dridex_markers",
    "detect_zeus_markers",
    "detect_agenttesla_markers",
    "detect_remcos_markers",
    "detect_asyncrat_markers",
    "detect_njrat_markers",
    "detect_formbook_markers",
    "detect_lokibot_markers",
    "detect_redline_markers",
    "detect_vidar_markers",
    "detect_raccoon_markers",
    "detect_mirai_markers",
    "detect_gafgyt_markers",
    "detect_xorddos_markers",
    "detect_ramnit_markers",
    "detect_sality_markers",
    "detect_cobalt_strike_beacon",
]

MAX_INPUT_BYTES = 64 * 1024 * 1024

# Pesos por categoria de marcador.
_WEIGHTS = {"string": 8, "import": 15, "regex": 10}
_DETECT_THRESHOLD = 30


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


def _norm_imports(imports: Iterable[str] | None) -> list[str]:
    """Normaliza a lista de imports (nomes de API/DLL) para comparação."""
    if imports is None:
        return []
    if isinstance(imports, (str, bytes)):
        raise ValidationError("imports deve ser uma lista de nomes.")
    try:
        items = list(imports)
    except TypeError as exc:
        raise ValidationError("imports deve ser uma lista de nomes.") from exc
    out = []
    for item in items:
        if not isinstance(item, str):
            raise ValidationError("cada import deve ser str.")
        out.append(item)
    return out


def _detect(
    data: bytes | str,
    family: str,
    spec: dict[str, list[str]],
    imports: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Motor genérico de detecção por marcadores de uma família.

    Cada categoria (string, import, regex) soma pontos; o resultado
    traz os marcadores encontrados por categoria, a pontuação
    (0–100), o nível de confiança e se o limiar de detecção foi
    atingido.
    """
    text = _as_text(data)
    lowered = text.lower()
    import_list = _norm_imports(imports)
    import_blob = "\n".join(import_list).lower()

    markers: dict[str, list[str]] = {"strings": [], "imports": [], "regex": []}
    score = 0
    for marker in spec.get("strings", []):
        if marker.lower() in lowered:
            markers["strings"].append(marker)
            score += _WEIGHTS["string"]
    for marker in spec.get("imports", []):
        if marker.lower() in import_blob:
            markers["imports"].append(marker)
            score += _WEIGHTS["import"]
    for pattern in spec.get("regex", []):
        if re.search(pattern, text, re.IGNORECASE):
            markers["regex"].append(pattern)
            score += _WEIGHTS["regex"]
    score = min(score, 100)
    categories_hit = sum(1 for values in markers.values() if values)
    detected = score >= _DETECT_THRESHOLD and categories_hit >= 1
    confidence = "alta" if score >= 70 else "média" if score >= 40 else "baixa"
    return {
        "family": family,
        "detected": detected,
        "score": score,
        "confidence": confidence,
        "markers": markers,
        "categories_hit": categories_hit,
        "total_markers": sum(len(v) for v in markers.values()),
        "note": (
            "Indicadores estáticos; um marcador isolado não confirma a família. "
            "Confirme com análise dinâmica, YARA ou inteligência de ameaças."
        ),
    }


_SPECS: dict[str, dict[str, list[str]]] = {
    "Emotet": {
        "strings": ["emotet", "epoch", "control panel", "rundll32.exe", ".cpl", "winhttp"],
        "imports": ["WinHttpOpen", "WinHttpConnect", "WinHttpOpenRequest", "CryptEncrypt", "CryptDecrypt"],
        "regex": [r"epoch[0-9]", r"emotet", r"[A-Za-z0-9_]{4,}\.cpl"],
    },
    "TrickBot": {
        "strings": ["trickbot", "pwgrab", "injectdll", "dynconfig", "mcconf", "systeminfo"],
        "imports": ["WinHttpSendRequest", "CryptProtectMemory", "GetAdaptersInfo", "CreateToolhelp32Snapshot"],
        "regex": [r"trickbot", r"pwgrab\d*", r"injectDll(32|64)", r"dynconfig"],
    },
    "QakBot": {
        "strings": ["qakbot", "qbot", "obama", "__qbot", "pin.exe"],
        "imports": ["WSAStartup", "CryptUnprotectData", "CreateThread", "WinHttpSendRequest"],
        "regex": [r"qakbot", r"\bqbot\b", r"obama\d+"],
    },
    "Dridex": {
        "strings": ["dridex", "config.bin", "botnet", "dridexloader"],
        "imports": ["WinHttpOpen", "CryptImportKey", "CryptDecrypt", "InternetOpenA"],
        "regex": [r"dridex", r"config\.bin"],
    },
    "Zeus": {
        "strings": ["zeus", "zbot", "webinjects", "config.txt", "botnet"],
        "imports": ["HttpSendRequestA", "WSAConnect", "CryptEncrypt", "InternetReadFile"],
        "regex": [r"\bzeus\b", r"\bzbot\b", r"webinjects"],
    },
    "AgentTesla": {
        "strings": ["agenttesla", "smtp", "ftp://", "keylog", "mail.", "SmtpClient"],
        "imports": ["SmtpClient", "FtpWebRequest", "GetAsyncKeyState", "GetForegroundWindow"],
        "regex": [r"agenttesla", r"smtp\.[a-z0-9.-]+", r"ftp://[^\s\"']+"],
    },
    "Remcos": {
        "strings": ["remcos", "remcos.exe", "remote control", "keylogger"],
        "imports": ["GetAsyncKeyState", "SetWindowsHookEx", "GetClipboardData", "CreateRemoteThread"],
        "regex": [r"remcos", r"remcos\.exe"],
    },
    "AsyncRAT": {
        "strings": ["asyncrat", "asyncclient", "asyncrat.exe", "System.Net.Sockets"],
        "imports": ["TcpClient", "SslStream", "GetAsyncKeyState", "ScreenCapture"],
        "regex": [r"asyncrat", r"AsyncClient", r"AsyncRAT"],
    },
    "njRAT": {
        "strings": ["njrat", "njq8", "0xnjrat", "njrat.exe"],
        "imports": ["TcpClient", "GetForegroundWindow", "GetAsyncKeyState", "RegistryKey"],
        "regex": [r"njrat", r"njq8"],
    },
    "Formbook": {
        "strings": ["formbook", "xloader", "formgrabber", "formbook.exe"],
        "imports": ["HttpSendRequestW", "CryptEncrypt", "InternetOpenW", "WinHttpSendRequest"],
        "regex": [r"formbook", r"\bxloader\b"],
    },
    "LokiBot": {
        "strings": ["lokibot", "loki-bot", "stealer", "keylogger"],
        "imports": ["CryptUnprotectData", "FindFirstFileA", "InternetOpenA", "HttpSendRequestA"],
        "regex": [r"lokibot", r"loki-?bot"],
    },
    "RedLine": {
        "strings": ["redline", "redline stealer", "redlinestealer", "Login Data"],
        "imports": ["CryptUnprotectData", "GetEnvironmentVariableW", "WinHttpOpen", "SHGetFolderPathW"],
        "regex": [r"redline", r"RedLineStealer"],
    },
    "Vidar": {
        "strings": ["vidar", "vidar stealer", "cookies", "Login Data"],
        "imports": ["WinHttpSendRequest", "CryptUnprotectData", "GetAdaptersInfo"],
        "regex": [r"\bvidar\b"],
    },
    "Raccoon": {
        "strings": ["raccoon", "raccoon stealer", "raccoonstealer"],
        "imports": ["CryptUnprotectData", "WinHttpSendRequest", "GetEnvironmentVariableA"],
        "regex": [r"raccoon"],
    },
    "Mirai": {
        "strings": ["mirai", "/bin/busybox", "busybox", "telnet", "/dev/watchdog", "dvrhelper", "/proc/net/tcp"],
        "imports": ["socket", "connect", "fork", "execve"],
        "regex": [r"\bmirai\b", r"/bin/busybox", r"/dev/watchdog", r"dvrHelper"],
    },
    "Gafgyt": {
        "strings": ["gafgyt", "bashlite", "/bin/sh", "/proc/net/route", "Bashlite"],
        "imports": ["socket", "connect", "fork"],
        "regex": [r"gafgyt", r"bashlite"],
    },
    "XorDDoS": {
        "strings": ["xorddos", "/proc/self/exe", "xor"],
        "imports": ["socket", "connect", "ptrace"],
        "regex": [r"xorddos", r"XorDDoS"],
    },
    "Ramnit": {
        "strings": ["ramnit", "rmnnt", "svchost.exe", "ramnit.exe"],
        "imports": ["CreateRemoteThread", "WriteProcessMemory", "VirtualAllocEx", "LoadLibraryA"],
        "regex": [r"ramnit", r"rmnnt"],
    },
    "Sality": {
        "strings": ["sality", "salit", ".vba", "sality.exe"],
        "imports": ["CreateRemoteThread", "WriteProcessMemory", "GetProcAddress", "LoadLibraryA"],
        "regex": [r"sality"],
    },
    "Cobalt Strike": {
        "strings": ["cobalt strike", "cobaltstrike", "beacon", "beacon.dll", "malleable", "watermark"],
        "imports": ["WinHttpOpenRequest", "VirtualAlloc", "CreateThread", "Sleep", "InternetOpenA"],
        "regex": [r"cobalt.?strike", r"beacon\.dll", r"malleable-?c2", r"beacon_x64"],
    },
}


def detect_emotet_markers(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta marcadores Emotet (strings, imports, comportamento estático).

    Procura strings como ``emotet``/``epoch``, o uso de Rundll32/CPL e
    APIs WinHTTP e de criptografia típicas do loader.
    """
    return _detect(data, "Emotet", _SPECS["Emotet"], imports)


def detect_trickbot_markers(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta marcadores TrickBot (módulos, strings, imports).

    Procura módulos como ``pwgrab`` e ``injectDll``, o arquivo
    ``dynconfig`` e APIs de rede e enumeração de processos.
    """
    return _detect(data, "TrickBot", _SPECS["TrickBot"], imports)


def detect_qakbot_markers(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta marcadores QakBot (config, strings, imports).

    Procura strings como ``qakbot``/``qbot``/``obama`` e APIs de
    rede, criptografia e criação de threads.
    """
    return _detect(data, "QakBot", _SPECS["QakBot"], imports)


def detect_dridex_markers(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta marcadores Dridex (strings, imports, config).

    Procura ``dridex``, o arquivo de configuração ``config.bin`` e
    APIs WinHTTP e de criptografia.
    """
    return _detect(data, "Dridex", _SPECS["Dridex"], imports)


def detect_zeus_markers(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta marcadores Zeus/Zbot (strings, imports, config).

    Procura ``zeus``/``zbot``, ``webinjects`` e APIs WinINet de
    comunicação HTTP.
    """
    return _detect(data, "Zeus", _SPECS["Zeus"], imports)


def detect_agenttesla_markers(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta marcadores AgentTesla (strings, exfiltração, SMTP/FTP).

    Procura ``agenttesla``, endereços SMTP/FTP e APIs de keylogging
    e envio de e-mail.
    """
    return _detect(data, "AgentTesla", _SPECS["AgentTesla"], imports)


def detect_remcos_markers(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta marcadores Remcos (strings, config, comandos).

    Procura ``remcos`` e APIs de hook de teclado, clipboard e
    injeção remota.
    """
    return _detect(data, "Remcos", _SPECS["Remcos"], imports)


def detect_asyncrat_markers(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta marcadores AsyncRAT (strings, config, .NET).

    Procura ``asyncrat``/``AsyncClient`` e tipos .NET de sockets e
    captura de tela.
    """
    return _detect(data, "AsyncRAT", _SPECS["AsyncRAT"], imports)


def detect_njrat_markers(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta marcadores njRAT (strings, config, .NET).

    Procura ``njrat``/``njq8`` e tipos .NET de rede, janela em
    primeiro plano e registro.
    """
    return _detect(data, "njRAT", _SPECS["njRAT"], imports)


def detect_formbook_markers(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta marcadores Formbook (strings, injeção, config).

    Procura ``formbook``/``xloader`` e APIs WinINet/WinHTTP de
    comunicação com o C2.
    """
    return _detect(data, "Formbook", _SPECS["Formbook"], imports)


def detect_lokibot_markers(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta marcadores LokiBot (strings, roubo de credenciais).

    Procura ``lokibot`` e APIs de descriptografia DPAPI e
    enumeração de arquivos.
    """
    return _detect(data, "LokiBot", _SPECS["LokiBot"], imports)


def detect_redline_markers(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta marcadores RedLine (strings, roubo de credenciais).

    Procura ``redline``, o arquivo ``Login Data`` de navegadores e
    APIs DPAPI e de pastas do sistema.
    """
    return _detect(data, "RedLine", _SPECS["RedLine"], imports)


def detect_vidar_markers(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta marcadores Vidar (strings, exfiltração, config).

    Procura ``vidar``, arquivos de cookies/credenciais de navegador
    e APIs WinHTTP e DPAPI.
    """
    return _detect(data, "Vidar", _SPECS["Vidar"], imports)


def detect_raccoon_markers(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta marcadores Raccoon (strings, config, exfiltração).

    Procura ``raccoon`` e APIs DPAPI, WinHTTP e de variáveis de
    ambiente típicas do stealer.
    """
    return _detect(data, "Raccoon", _SPECS["Raccoon"], imports)


def detect_mirai_markers(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta marcadores Mirai (strings ELF, credenciais, DDoS).

    Procura ``mirai``, ``/bin/busybox``, ``/dev/watchdog`` e
    referências a Telnet e varredura de rede em binários ELF.
    """
    return _detect(data, "Mirai", _SPECS["Mirai"], imports)


def detect_gafgyt_markers(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta marcadores Gafgyt/Bashlite (strings ELF, DDoS).

    Procura ``gafgyt``/``bashlite``, ``/bin/sh`` e referências a
    tabelas de rotas em binários ELF.
    """
    return _detect(data, "Gafgyt", _SPECS["Gafgyt"], imports)


def detect_xorddos_markers(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta marcadores XorDDoS (strings ELF, XOR, DDoS).

    Procura ``xorddos`` e referências a ``/proc/self/exe`` em
    binários ELF.
    """
    return _detect(data, "XorDDoS", _SPECS["XorDDoS"], imports)


def detect_ramnit_markers(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta marcadores Ramnit (strings, injeção, propagação).

    Procura ``ramnit`` e APIs de injeção remota (escrita em
    processo remoto e criação de thread remota).
    """
    return _detect(data, "Ramnit", _SPECS["Ramnit"], imports)


def detect_sality_markers(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta marcadores Sality (strings, polimorfismo, propagação).

    Procura ``sality`` e APIs de injeção remota e resolução
    dinâmica de funções.
    """
    return _detect(data, "Sality", _SPECS["Sality"], imports)


def detect_cobalt_strike_beacon(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta beacon Cobalt Strike (config, watermark, strings).

    Procura ``cobalt strike``, ``beacon.dll``, perfil malleable-C2
    e APIs de rede, alocação e sleep do beacon.
    """
    return _detect(data, "Cobalt Strike", _SPECS["Cobalt Strike"], imports)
