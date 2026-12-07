"""Análise de macros em documentos: VBA e fórmulas Excel 4.0 (XLM).

Trabalha sobre o código de macro já extraído do documento (texto VBA ou
fórmulas XLM fornecido pelo operador): identifica gatilhos autoexec,
chamadas de shell, ofuscação e strings montadas com Chr(), e analisa
fórmulas XLM suspeitas.

Tudo é offline e passivo: nada aqui abre o documento original nem
executa a macro. Uma macro suspeita é um sinal para análise, não um
veredito — macros legítimas usam Shell e Chr() também.
"""

from __future__ import annotations

import re
from typing import Any

from ..errors import ValidationError

__all__ = [
    "analyze_vba_autoexec",
    "detect_vba_shell_calls",
    "score_vba_obfuscation",
    "decode_vba_chr_strings",
    "analyze_macro_formulas",
]

MAX_CODE_CHARS = 10 * 1024 * 1024

_AUTOEXEC_PATTERNS = (
    "AutoOpen", "Auto_Open", "Document_Open", "DocumentOpen",
    "Workbook_Open", "WorkbookOpen", "AutoClose", "Auto_Close",
    "Document_Close", "Workbook_BeforeClose", "AutoExec", "Auto_Exec",
    "Document_New", "Workbook_Activate", "Worksheet_Activate",
)

_SHELL_PATTERNS: list[tuple[str, str]] = [
    (r"\bShell\s*\(", "shell"),
    (r"\bWScript\.Shell\b", "wscript_shell"),
    (r"\bCreateObject\s*\(\s*[\"']WScript\.Shell[\"']\s*\)", "createobject_wscript_shell"),
    (r"\bShellExecute\w*\s*\(", "shellexecute"),
    (r"\bWinExec\s*\(", "winexec"),
    (r"\.Run\s*\(", "wscript_run"),
    (r"\bCreateObject\s*\(\s*[\"']Shell\.Application[\"']\s*\)", "shell_application"),
    (r"\bEnviron\s*\(", "environ"),
    (r"\bCall\s+Shell\b", "call_shell"),
]

_XLM_SUSPICIOUS = {
    "CALL": "executa função de DLL",
    "EXEC": "executa programa externo",
    "REGISTER": "registra função de DLL",
    "FORMULA": "escreve fórmula/código em célula",
    "GOTO": "desvio de execução",
    "RUN": "executa macro",
    "FOPEN": "abre arquivo",
    "FWRITE": "escreve em arquivo",
    "FILES": "lista arquivos",
    "HALT": "para a execução",
    "ERROR": "suprime erros",
    "SET.NAME": "define nome/variável",
    "DEFINE.NAME": "define nome",
    "WHILE": "loop de execução",
    "APP.ACTIVATE": "ativa aplicativo",
    "SEND.KEYS": "envia teclas",
}


def _require_code(code: Any, name: str = "code") -> str:
    """Valida o texto da macro."""
    if not isinstance(code, str):
        raise ValidationError(f"{name} deve ser uma string")
    if len(code) > MAX_CODE_CHARS:
        raise ValidationError(f"{name} excede {MAX_CODE_CHARS} caracteres")
    return code


def _lines(code: str) -> list[tuple[int, str]]:
    """Linhas numeradas (1-based) do código."""
    return list(enumerate(code.splitlines(), start=1))


def analyze_vba_autoexec(vba_code: str) -> dict[str, Any]:
    """Analisa gatilhos autoexec VBA (AutoOpen, Document_Open, ...).

    Devolve cada gatilho encontrado com o nome, a linha e o trecho.
    Macro sem gatilho autoexec não executa sozinha ao abrir o documento.
    """
    code = _require_code(vba_code, "vba_code")
    triggers: list[dict[str, Any]] = []
    for lineno, line in _lines(code):
        for pattern in _AUTOEXEC_PATTERNS:
            if re.search(rf"\b{re.escape(pattern)}\s*\(", line, re.IGNORECASE):
                triggers.append({"trigger": pattern, "line": lineno,
                                 "text": line.strip()[:200]})
                break
    return {"triggers": triggers, "count": len(triggers),
            "has_autoexec": bool(triggers)}


def detect_vba_shell_calls(vba_code: str) -> dict[str, Any]:
    """Detecta chamadas Shell/WScript.Shell em macros VBA."""
    code = _require_code(vba_code, "vba_code")
    calls: list[dict[str, Any]] = []
    for lineno, line in _lines(code):
        for pattern, kind in _SHELL_PATTERNS:
            match = re.search(pattern, line, re.IGNORECASE)
            if match:
                calls.append({"kind": kind, "line": lineno,
                              "text": line.strip()[:200]})
                break
    return {"calls": calls, "count": len(calls), "has_shell": bool(calls)}


def score_vba_obfuscation(vba_code: str) -> dict[str, Any]:
    """Pontua ofuscação VBA (strings fragmentadas, Chr(), variáveis).

    Pontuação 0..100 a partir de: uso de Chr()/ChrW(), concatenação de
    strings com ``&``, strings curtas fragmentadas, nomes de variável
    de 1 letra e chamadas a funções de decodificação (StrReverse,
    Replace, Mid). Código limpo pontua perto de 0.
    """
    code = _require_code(vba_code, "vba_code")
    score = 0
    reasons: list[str] = []
    chr_count = len(re.findall(r"\bChr[Ww]?\s*\(", code))
    if chr_count >= 10:
        score += 30
        reasons.append("muitos_chr")
    elif chr_count >= 3:
        score += 15
        reasons.append("alguns_chr")
    concat = len(re.findall(r'"\s*&\s*"', code))
    if concat >= 10:
        score += 20
        reasons.append("strings_fragmentadas")
    elif concat >= 3:
        score += 10
        reasons.append("algumas_strings_fragmentadas")
    short_strings = len(re.findall(r'"[^"]{1,2}"', code))
    if short_strings >= 10:
        score += 15
        reasons.append("muitas_strings_curtas")
    one_letter_vars = len(re.findall(r"\bDim\s+[a-zA-Z]\s+As\b", code))
    if one_letter_vars >= 3:
        score += 10
        reasons.append("variaveis_de_uma_letra")
    if re.search(r"\bStrReverse\s*\(", code, re.IGNORECASE):
        score += 15
        reasons.append("strreverse")
    if re.search(r"\bReplace\s*\(", code, re.IGNORECASE) and chr_count:
        score += 10
        reasons.append("replace_com_chr")
    score = min(score, 100)
    return {"score": score, "likely_obfuscated": score >= 50,
            "reasons": reasons,
            "metrics": {"chr_count": chr_count, "concat_count": concat,
                        "short_string_count": short_strings,
                        "one_letter_var_count": one_letter_vars}}


def decode_vba_chr_strings(vba_code: str) -> dict[str, Any]:
    """Decodifica strings montadas com Chr() em VBA.

    Encontra sequências ``Chr(72) & Chr(101) ...`` e também chamadas
    únicas ``Chr(72)`` em contexto de string, e devolve o texto
    decodificado com a linha e o trecho original.
    """
    code = _require_code(vba_code, "vba_code")
    decoded: list[dict[str, Any]] = []
    sequence = re.compile(
        r"Chr[Ww]?\s*\(\s*(\d{1,3})\s*\)"
        r"(?:\s*(?:&|\+)\s*Chr[Ww]?\s*\(\s*(\d{1,3})\s*\))*")
    for lineno, line in _lines(code):
        for match in sequence.finditer(line):
            numbers = [int(n) for n in re.findall(r"Chr[Ww]?\s*\(\s*(\d{1,3})\s*\)", match.group(0))]
            if not numbers or any(n > 255 for n in numbers):
                continue
            try:
                text = bytes(numbers).decode("utf-8", "replace")
            except ValueError:
                continue
            decoded.append({"decoded": text, "line": lineno,
                            "raw": match.group(0)[:200],
                            "char_count": len(numbers)})
    return {"decoded_strings": decoded, "count": len(decoded)}


def analyze_macro_formulas(xlm: Any) -> dict[str, Any]:
    """Analisa fórmulas Excel 4.0 (macros XLM).

    Aceita texto XLM (uma fórmula por linha) ou lista de fórmulas.
    Devolve as funções suspeitas encontradas (CALL, EXEC, REGISTER,
    FORMULA, GOTO...) com linha e explicação, e a contagem por função.
    """
    if isinstance(xlm, (list, tuple)):
        lines = [str(item) for item in xlm]
    elif isinstance(xlm, str):
        if len(xlm) > MAX_CODE_CHARS:
            raise ValidationError(f"xlm excede {MAX_CODE_CHARS} caracteres")
        lines = xlm.splitlines()
    else:
        raise ValidationError("xlm deve ser string ou lista de strings")
    findings: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue
        match = re.match(r"=?\s*([A-Za-z][A-Za-z0-9_.]*)\s*\(", stripped)
        if not match:
            continue
        func = match.group(1).upper()
        if func in _XLM_SUSPICIOUS:
            counts[func] = counts.get(func, 0) + 1
            findings.append({"function": func, "line": lineno,
                             "text": stripped[:200],
                             "description": _XLM_SUSPICIOUS[func]})
    return {"findings": findings, "count": len(findings),
            "by_function": counts, "has_suspicious": bool(findings)}
