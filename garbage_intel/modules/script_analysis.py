"""Análise de scripts maliciosos/ofuscados — lote E03, grupo E.

Análise offline, somente leitura, de PowerShell, JavaScript, HTA, VBScript
e Batch: decodificação de camadas, detecção de IEX, bypass de AMSI,
download cradles, ofuscação JS, arrays de strings, eval, HTA/VBS/batch,
payloads certutil, Squiblydoo e mshta.

Nada aqui executa o script analisado nem decodifica nada além de texto
já fornecido pelo operador; a decodificação é estática e limitada em
camadas e tamanho. Os resultados são indicadores de triagem, nunca
provas definitivas. Não há acesso a rede ou dado restrito.
"""

from __future__ import annotations

import base64
import binascii
import gzip
import re
import zlib
from typing import Any

from ..errors import ValidationError

__all__ = [
    "powershell_decode_layers",
    "detect_powershell_iex",
    "detect_powershell_amsi_bypass",
    "detect_powershell_download_cradle",
    "decode_powershell_base64",
    "analyze_js_obfuscation",
    "decode_js_string_array",
    "detect_js_eval_patterns",
    "analyze_hta_file",
    "analyze_vbs_file",
    "analyze_batch_file",
    "detect_batch_obfuscation",
    "decode_certutil_payload",
    "detect_squiblydoo",
    "detect_mshta_execution",
]

MAX_TEXT_CHARS = 1024 * 1024
MAX_LAYERS = 5

_IEX_PATTERNS = (
    r"\bInvoke-Expression\b", r"\bIEX\b", r"\biex\b",
    r"\bInvoke-Command\b", r"\bInvoke-Expression\s*\(", r"\$\s*\(\s*['\"]",
)
_AMSI_PATTERNS = {
    "amsiInitFailed": r"amsiInitFailed",
    "AmsiInitializeFailed": r"AmsiInitializeFailed",
    "AmsiUtils": r"AmsiUtils",
    "amsi\.dll": r"amsi\.dll",
    "amsiScanBuffer": r"amsiScanBuffer",
    "Set-MpPreference": r"Set-MpPreference\s+.*DisableRealtimeMonitoring",
    "amsi bypass via reflection": r"\[Ref\]\.Assembly\.GetType",
    "amsi context patch": r"\[System\.Runtime\.InteropServices\.Marshal\]",
    "amsi field patch": r"amsiInitFailed\s*=\s*\$true",
    "NonPublic static field": r"GetField\s*\(\s*['\"]amsiInitFailed['\"]",
}
_CRADLE_PATTERNS = {
    "DownloadString": r"DownloadString\s*\(",
    "DownloadFile": r"DownloadFile\s*\(",
    "DownloadData": r"DownloadData\s*\(",
    "Invoke-WebRequest": r"Invoke-WebRequest|iwr\b",
    "Invoke-RestMethod": r"Invoke-RestMethod|irm\b",
    "BitsTransfer": r"Start-BitsTransfer",
    "certutil urlcache": r"certutil[^ \n]*\s+.*-urlcache",
    "curl": r"\bcurl\b\s+.*https?://",
    "wget": r"\bwget\b\s+.*https?://",
    "WebClient": r"System\.Net\.WebClient",
    "Net.WebClient": r"Net\.WebClient",
}
_JS_EVAL_PATTERNS = {
    "eval": r"\beval\s*\(",
    "Function constructor": r"\bnew\s+Function\s*\(",
    "Function call": r"\bFunction\s*\(",
    "setTimeout string": r"setTimeout\s*\(\s*['\"]",
    "setInterval string": r"setInterval\s*\(\s*['\"]",
    "document.write": r"document\.write\s*\(",
    "execScript": r"execScript\s*\(",
}


def _checked_text(value: Any, field: str = "text") -> str:
    """Normaliza texto de entrada; levanta ValidationError se inválido."""
    if isinstance(value, (bytes, bytearray)):
        text = bytes(value).decode("utf-8", "replace")
    elif isinstance(value, str):
        text = value
    else:
        raise ValidationError(f"{field} deve ser str ou bytes", field=field)
    if not text:
        raise ValidationError(f"{field} vazio", field=field)
    if len(text) > MAX_TEXT_CHARS:
        raise ValidationError(f"{field} excede {MAX_TEXT_CHARS} caracteres", field=field)
    return text


def _find_all(pattern: str, text: str, flags: int = re.IGNORECASE) -> list[dict[str, Any]]:
    return [{"match": m.group(0), "offset": m.start(), "line": text.count("\n", 0, m.start()) + 1}
            for m in re.finditer(pattern, text, flags)]


def _try_base64_decode(blob: str) -> str | None:
    cleaned = re.sub(r"\s+", "", blob)
    if len(cleaned) < 8 or len(cleaned) % 4 != 0:
        return None
    if not re.fullmatch(r"[A-Za-z0-9+/=]+", cleaned):
        return None
    try:
        raw = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError):
        return None
    # UTF-8 primeiro quando não há NULs (payload UTF-16LE tem NULs
    # intercalados e decodifica como UTF-8 com caracteres de controle).
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is not None and "\x00" not in text and text.strip() \
            and sum(c.isprintable() for c in text) / max(1, len(text)) > 0.8:
        return text
    try:
        text = raw.decode("utf-16-le")
    except UnicodeDecodeError:
        return None
    if text.strip() and sum(c.isprintable() for c in text) / max(1, len(text)) > 0.8:
        return text
    return None


def _try_gzip(raw: bytes) -> str | None:
    try:
        out = gzip.decompress(raw)
    except (OSError, EOFError, zlib.error):
        return None
    try:
        return out.decode("utf-8")
    except UnicodeDecodeError:
        return out.decode("utf-16-le", "replace")


def powershell_decode_layers(text: str) -> dict[str, Any]:
    """Decodifica camadas de ofuscação PowerShell (-enc, base64, gzip, reverse, XOR).

    Aplica até 5 rodadas: base64 (UTF-16LE/UTF-8), gzip, string reversa e
    XOR de byte único; cada camada decodificada vira um registro com a
    técnica usada. Não executa nada do conteúdo.
    """
    source = _checked_text(text)
    layers: list[dict[str, Any]] = []
    current = source
    for layer in range(1, MAX_LAYERS + 1):
        decoded: str | None = None
        technique: str | None = None
        match = re.search(r"(?:-e(?:nc(?:odedCommand)?)?\s+)([A-Za-z0-9+/=]{8,})", current, re.IGNORECASE)
        if match:
            decoded = _try_base64_decode(match.group(1))
            technique = "base64 -enc"
        if decoded is None:
            for blob in re.findall(r"[A-Za-z0-9+/=]{16,}", current):
                decoded = _try_base64_decode(blob)
                if decoded is not None:
                    technique = "base64"
                    break
        if decoded is None:
            raw_bytes = current.encode("utf-8", "ignore")
            try:
                gz = gzip.decompress(base64.b64decode(re.sub(r"\s+", "", current))) if re.fullmatch(r"[A-Za-z0-9+/=\s]+", current.strip()) else None
            except (binascii.Error, OSError, EOFError, zlib.error):
                gz = None
            if gz is not None:
                try:
                    decoded = gz.decode("utf-8")
                    technique = "gzip+base64"
                except UnicodeDecodeError:
                    decoded = None
        if decoded is None and "reverse" in current.lower():
            rev_match = re.search(r"-join\s*\(\s*\[char\[\]\]\s*['\"]([^'\"]+)['\"]", current)
            if rev_match:
                decoded = rev_match.group(1)[::-1]
                technique = "reverse"
        if decoded is None:
            xor_match = re.search(r"-bxor\s+(\d{1,3})", current)
            if xor_match:
                key = int(xor_match.group(1)) & 0xFF
                decoded = "".join(chr(ord(c) ^ key) for c in current)
                technique = f"xor-{key}"
        if decoded is None or decoded == current:
            break
        layers.append({"layer": layer, "technique": technique, "decoded": decoded[:4096]})
        current = decoded
    return {"layers": layers, "layer_count": len(layers), "final": current[:4096],
            "obfuscated": bool(layers)}


def detect_powershell_iex(text: str) -> dict[str, Any]:
    """Detecta Invoke-Expression/IEX e execução de string como código."""
    source = _checked_text(text)
    found: list[dict[str, Any]] = []
    for pattern in _IEX_PATTERNS:
        for hit in _find_all(pattern, source):
            hit["pattern"] = pattern
            found.append(hit)
    # IEX com pipeline de download: iex (New-Object Net.WebClient).DownloadString(...)
    pipe = _find_all(r"\bIEX\s*\(\s*\(?\s*New-Object", source)
    return {"detected": bool(found), "count": len(found), "occurrences": found,
            "piped_download": bool(pipe)}


def detect_powershell_amsi_bypass(text: str) -> dict[str, Any]:
    """Detecta padrões de bypass do AMSI em PowerShell."""
    source = _checked_text(text)
    found: list[dict[str, Any]] = []
    for label, pattern in _AMSI_PATTERNS.items():
        for hit in _find_all(pattern, source):
            hit["technique"] = label
            found.append(hit)
    return {"detected": bool(found), "count": len(found), "techniques": sorted({f["technique"] for f in found}),
            "occurrences": found}


def detect_powershell_download_cradle(text: str) -> dict[str, Any]:
    """Detecta download cradles (DownloadString, BitsTransfer, certutil)."""
    source = _checked_text(text)
    found: list[dict[str, Any]] = []
    for label, pattern in _CRADLE_PATTERNS.items():
        for hit in _find_all(pattern, source):
            hit["technique"] = label
            found.append(hit)
    urls = re.findall(r"https?://[^\s'\"\)]+", source)
    return {"detected": bool(found), "count": len(found),
            "techniques": sorted({f["technique"] for f in found}),
            "occurrences": found, "urls": sorted(set(urls))[:20]}


def decode_powershell_base64(text: str) -> dict[str, Any]:
    """Decodifica blocos base64 PowerShell (UTF-16LE)."""
    source = _checked_text(text)
    blocks: list[dict[str, Any]] = []
    for match in re.finditer(r"[A-Za-z0-9+/=]{16,}", source):
        decoded = _try_base64_decode(match.group(0))
        if decoded is not None:
            blocks.append({"offset": match.start(), "encoded": match.group(0)[:80],
                           "decoded": decoded[:2048]})
    return {"blocks": blocks, "count": len(blocks)}


def analyze_js_obfuscation(text: str) -> dict[str, Any]:
    """Analisa ofuscação JavaScript (string arrays, eval, Function)."""
    source = _checked_text(text)
    lines = source.splitlines()
    long_lines = sum(1 for line in lines if len(line) > 500)
    hex_escapes = len(re.findall(r"\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}", source))
    string_array = bool(re.search(r"(?:var|let|const)\s+_0x[a-f0-9]+\s*=\s*\[", source))
    char_codes = len(re.findall(r"String\.fromCharCode", source))
    eval_hits = len(re.findall(r"\beval\s*\(", source))
    function_hits = len(re.findall(r"\bFunction\s*\(", source))
    identifiers = re.findall(r"\b_0x[a-f0-9]{4,}\b", source)
    entropy = 0.0
    if source:
        from collections import Counter
        counts = Counter(source)
        total = len(source)
        entropy = -sum((c / total) * __import__("math").log2(c / total) for c in counts.values())
    score = 0
    score += 2 if eval_hits else 0
    score += 2 if string_array else 0
    score += 2 if hex_escapes > 10 else (1 if hex_escapes else 0)
    score += 1 if long_lines else 0
    score += 1 if len(set(identifiers)) > 10 else 0
    score += 1 if char_codes else 0
    score += 1 if function_hits else 0
    return {"obfuscated": score >= 4, "score": score, "max_score": 10,
            "indicators": {"eval_count": eval_hits, "function_count": function_hits,
                           "hex_escapes": hex_escapes, "long_lines": long_lines,
                           "string_array": string_array, "char_codes": char_codes,
                           "obfuscated_identifiers": len(set(identifiers)),
                           "entropy": round(entropy, 2)}}


def decode_js_string_array(text: str) -> dict[str, Any]:
    """Decodifica array de strings de JS ofuscado (índices e rotação).

    Extrai o array literal ``_0x... = [...]``, resolve acessos
    ``_0xabc(0xN)`` para o índice correspondente e devolve o código com
    as strings substituídas. Suporta rotação simples quando o array é
    girado por ``push/shift`` explícito no texto.
    """
    source = _checked_text(text)
    match = re.search(r"(?:var|let|const)\s+(_0x[a-f0-9]+)\s*=\s*\[(.*?)\];", source, re.DOTALL)
    if not match:
        return {"present": False, "array_name": None, "strings": [], "decoded": source[:4096]}
    name, body = match.group(1), match.group(2)
    strings = re.findall(r"'([^'\\]*(?:\\.[^'\\]*)*)'|\"([^\"\\]*(?:\\.[^\"\\]*)*)\"", body)
    values = [a or b for a, b in strings]
    values = [v.encode("utf-8").decode("unicode_escape", "replace") if "\\" in v else v for v in values]
    # Rotação: _0xabc.push(_0xabc.shift()) repetido N vezes.
    rotations = len(re.findall(re.escape(name) + r"\.push\(" + re.escape(name) + r"\.shift\(\)\)", source))
    if rotations:
        values = values[rotations % len(values):] + values[: rotations % len(values)] if values else values
    decoded = source
    index_pattern = re.compile(re.escape(name) + r"\s*\(\s*(0x[0-9a-fA-F]+|\d+)\s*\)")
    resolved = 0

    def _replace(m: re.Match[str]) -> str:
        nonlocal resolved
        idx = int(m.group(1), 0)
        if 0 <= idx < len(values):
            resolved += 1
            return repr(values[idx])
        return m.group(0)

    decoded = index_pattern.sub(_replace, decoded)
    return {"present": True, "array_name": name, "strings": values,
            "rotations": rotations, "resolved": resolved, "decoded": decoded[:8192]}


def detect_js_eval_patterns(text: str) -> dict[str, Any]:
    """Detecta eval, Function e setTimeout com string."""
    source = _checked_text(text)
    found: list[dict[str, Any]] = []
    for label, pattern in _JS_EVAL_PATTERNS.items():
        for hit in _find_all(pattern, source):
            hit["pattern"] = label
            found.append(hit)
    return {"detected": bool(found), "count": len(found),
            "patterns": sorted({f["pattern"] for f in found}), "occurrences": found}


def analyze_hta_file(text: str) -> dict[str, Any]:
    """Analisa arquivo HTA (mshta, ActiveX, scripts embutidos)."""
    source = _checked_text(text)
    indicators: list[str] = []
    if re.search(r"<hta:application", source, re.IGNORECASE):
        indicators.append("tag hta:application")
    if re.search(r"ActiveXObject", source):
        indicators.append("ActiveXObject")
    if re.search(r"WScript\.Shell", source):
        indicators.append("WScript.Shell")
    if re.search(r"mshta", source, re.IGNORECASE):
        indicators.append("mshta")
    if re.search(r"Shell\.Application", source):
        indicators.append("Shell.Application")
    if re.search(r"<script", source, re.IGNORECASE):
        indicators.append("script embutido")
    if re.search(r"Run\s*\(", source):
        indicators.append("método Run (execução)")
    if re.search(r"RegWrite|RegRead", source):
        indicators.append("acesso a registro")
    urls = re.findall(r"https?://[^\s'\"\)]+", source)
    return {"is_hta": bool(re.search(r"<hta:application", source, re.IGNORECASE)),
            "indicators": indicators, "suspicious": len(indicators) >= 2,
            "urls": sorted(set(urls))[:20]}


def analyze_vbs_file(text: str) -> dict[str, Any]:
    """Analisa VBScript (CreateObject, WScript.Shell, execução)."""
    source = _checked_text(text)
    patterns = {
        "CreateObject": r"CreateObject\s*\(",
        "WScript.Shell": r"WScript\.Shell",
        "ShellExecute": r"ShellExecute",
        "RegWrite": r"RegWrite",
        "RegRead": r"RegRead",
        "Run": r"\.Run\s+",
        "Exec": r"\.Exec\s+",
        "Download": r"DownloadString|DownloadFile|MSXML2\.XMLHTTP|WinHttp",
        "FileSystemObject": r"Scripting\.FileSystemObject",
        "Sleep": r"WScript\.Sleep",
        "Eval": r"\bEval\s*\(",
        "Execute": r"\bExecute\s*\(",
    }
    found: list[dict[str, Any]] = []
    for label, pattern in patterns.items():
        for hit in _find_all(pattern, source):
            hit["technique"] = label
            found.append(hit)
    return {"detected": bool(found), "count": len(found),
            "techniques": sorted({f["technique"] for f in found}), "occurrences": found}


def analyze_batch_file(text: str) -> dict[str, Any]:
    """Analisa .bat/.cmd (comandos, loops, redirecionamentos)."""
    source = _checked_text(text)
    lines = [line.strip() for line in source.splitlines() if line.strip()]
    commands: list[dict[str, Any]] = []
    for line in lines:
        if line.lower().startswith("rem ") or line.startswith("::"):
            continue
        first = re.split(r"\s+", line, maxsplit=1)[0].lower()
        commands.append({"line": line[:200], "command": first})
    counts: dict[str, int] = {}
    for cmd in commands:
        counts[cmd["command"]] = counts.get(cmd["command"], 0) + 1
    return {"lines": len(lines), "commands": commands,
            "command_counts": dict(sorted(counts.items(), key=lambda kv: -kv[1])),
            "redirections": len(re.findall(r"[<>|]{1,2}", source)),
            "loops": len(re.findall(r"\bfor\s+/|goto\s+\w+|:loop", source, re.IGNORECASE)),
            "has_echo_off": bool(re.search(r"@echo\s+off", source, re.IGNORECASE))}


def detect_batch_obfuscation(text: str) -> dict[str, Any]:
    """Detecta ofuscação em batch (caret ^, variáveis, substrings)."""
    source = _checked_text(text)
    indicators: list[str] = []
    carets = len(re.findall(r"\^", source))
    if carets >= 3:
        indicators.append(f"{carets} carets (^) de escape")
    substrings = re.findall(r"%[A-Za-z_][A-Za-z0-9_]*:~[^%]+%", source)
    if substrings:
        indicators.append(f"{len(substrings)} substrings de variável (%var:~n,m%)")
    if re.search(r"%random%", source, re.IGNORECASE):
        indicators.append("uso de %random%")
    if re.search(r"set\s+\"?[A-Za-z_]+=[^\n]*%[A-Za-z_]+%", source, re.IGNORECASE):
        indicators.append("concatenação por variável set")
    if re.search(r"cmd\s+/c\s+\"?\s*%|%[A-Za-z_]+%\s*%", source):
        indicators.append("execução via variável expandida")
    if re.search(r"\^\s*[\r\n]", source):
        indicators.append("caret no fim de linha (continuação ofuscada)")
    return {"obfuscated": bool(indicators), "indicators": indicators,
            "caret_count": carets, "substring_count": len(substrings)}


def decode_certutil_payload(text: str) -> dict[str, Any]:
    """Detecta e decodifica payloads embutidos via certutil."""
    source = _checked_text(text)
    found = _find_all(r"certutil[^\r\n]*-decode(?:hex)?\s+\S+\s+\S+", source)
    blocks: list[dict[str, Any]] = []
    for match in re.finditer(r"certutil[^\r\n]*-decode(?:hex)?\s+(\S+)\s+(\S+)", source, re.IGNORECASE):
        blocks.append({"command": match.group(0), "input": match.group(1), "output": match.group(2)})
    # Payload base64 embutido logo após o comando (bloco de texto).
    for match in re.finditer(r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----", source):
        decoded = _try_base64_decode(match.group(1))
        if decoded is not None:
            blocks.append({"command": "certutil -decode (PEM embutido)", "input": "PEM",
                           "output": None, "decoded": decoded[:2048]})
    return {"detected": bool(found or blocks), "count": len(found),
            "commands": blocks}


def detect_squiblydoo(text: str) -> dict[str, Any]:
    """Detecta técnica Squiblydoo (regsvr32 com scrobj.dll)."""
    source = _checked_text(text)
    pattern = r"regsvr32[^\r\n]*scrobj\.dll"
    hits = _find_all(pattern, source)
    url = re.search(r"regsvr32[^\r\n]*https?://[^\s'\"\)]+", source, re.IGNORECASE)
    return {"detected": bool(hits), "count": len(hits), "occurrences": hits,
            "url": url.group(0).split()[-1] if url else None}


def detect_mshta_execution(text: str) -> dict[str, Any]:
    """Detecta execução via mshta em scripts e atalhos."""
    source = _checked_text(text)
    hits = _find_all(r"\bmshta(?:\.exe)?\b[^\r\n]*", source)
    urls = re.findall(r"mshta[^\r\n]*?(https?://[^\s'\"\)]+)", source, re.IGNORECASE)
    return {"detected": bool(hits), "count": len(hits), "occurrences": hits,
            "urls": sorted(set(urls))[:20]}
