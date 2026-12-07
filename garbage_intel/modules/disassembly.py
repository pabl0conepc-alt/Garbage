"""Importação e análise de desmontagem — lote E01, grupo E.

Parsers offline de saídas de objdump, radare2/Cutter, IDA Pro,
Ghidra e x64dbg, decodificador de comprimento de instrução
x86/x86-64 e perfis de opcodes/blocos básicos. Tudo trabalha sobre
textos ou bytes já fornecidos pelo operador; nada executa código
nem acessa rede.

Limitação LGPD: nomes de funções, símbolos e comentários podem
identificar um autor ou projeto. As funções tratam apenas o
material que o operador forneceu no âmbito de uma investigação
legítima; nada aqui faz doxxing e nenhum dado restrito é acessado.
Os testes usam apenas fixtures sintéticas inventadas.
"""

from __future__ import annotations

import json
import re
from typing import Any

from ..errors import ValidationError

__all__ = [
    "parse_objdump_disassembly",
    "parse_radare2_disassembly",
    "parse_ida_listing",
    "parse_ghidra_asm_export",
    "parse_x64dbg_trace",
    "x86_instruction_length",
    "opcode_histogram",
    "instruction_mix_profile",
    "opcode_ngram_profile",
    "split_basic_blocks",
]

_OBJDUMP_FUNC_RE = re.compile(r"^([0-9a-fA-F]+)\s+<([^>]+)>:$")
_OBJDUMP_INSN_RE = re.compile(
    r"^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s+)+)\s*(\S+)(?:\s+(.*?))?\s*$")
_IDA_INSN_RE = re.compile(
    r"^[\w.]+:([0-9a-fA-F]+)\s+((?:[0-9a-fA-F]{2}\s+)+)?\s*([a-zA-Z][\w.]*)\s*(.*)$")
_GHIDRA_INSN_RE = re.compile(
    r"^\s*([0-9a-fA-F]{4,}):?\s+((?:[0-9a-fA-F]{2}\s+)+)?\s*([a-zA-Z][\w.]*)\s*(.*)$")

_JUMP_MNEMONICS = {
    "jmp", "je", "jne", "jz", "jnz", "ja", "jae", "jb", "jbe", "jg", "jge",
    "jl", "jle", "jo", "jno", "js", "jns", "jp", "jnp", "jcxz", "jecxz",
    "jrcxz", "loop", "loope", "loopne", "call", "ret", "retn", "retf",
    "int", "int3", "syscall", "sysenter", "iret",
}
_CALL_MNEMONICS = {"call", "jmp", "je", "jne", "jz", "jnz", "ja", "jae",
                   "jb", "jbe", "jg", "jge", "jl", "jle", "jo", "jno"}

_ARITHMETIC = {"add", "sub", "mul", "imul", "div", "idiv", "inc", "dec",
               "neg", "adc", "sbb", "cmp", "test", "lea"}
_LOGIC = {"and", "or", "xor", "not", "shl", "shr", "sar", "sal", "rol",
          "ror", "rcl", "rcr"}
_CONTROL = _JUMP_MNEMONICS | {"nop", "hlt", "leave", "enter", "pushf", "popf"}
_MEMORY = {"mov", "movzx", "movsx", "movsxd", "movabs", "movs", "movsb",
           "movsw", "movsd", "movsq", "push", "pop", "xchg", "lea", "lds",
           "les", "lfs", "lgs", "lss"}
_STACK = {"push", "pop", "pusha", "popa", "pushf", "popf", "leave", "enter"}
_SIMD_PREFIXES = ("v", "p", "mm", "xmm", "ymm", "zmm", "ps", "pd", "ss", "sd")


def _require_text(value: Any, name: str) -> str:
    """Valida um texto não vazio."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} deve ser uma string não vazia")
    return value


def _parse_address(text: str) -> int:
    """Converte um endereço hexadecimal em inteiro."""
    return int(text, 16)


def _instruction(address: int, raw_bytes: str, mnemonic: str,
                 operands: str = "", comment: str = "") -> dict[str, Any]:
    """Monta um registro de instrução normalizado."""
    return {"address": address, "bytes": "".join(raw_bytes.split()).lower(),
            "mnemonic": mnemonic.lower(), "operands": operands.strip(),
            "comment": comment.strip()}


def parse_objdump_disassembly(text: str) -> dict[str, Any]:
    """Importa saída de ``objdump -d`` (endereço, bytes, mnemônico, operandos).

    Devolve ``functions`` (cada uma com ``name``, ``address`` e
    ``instructions``) e o total de instruções.
    """
    text = _require_text(text, "text")
    functions: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in text.splitlines():
        func_match = _OBJDUMP_FUNC_RE.match(line.strip())
        if func_match:
            current = {"name": func_match.group(2),
                       "address": _parse_address(func_match.group(1)),
                       "instructions": []}
            functions.append(current)
            continue
        insn_match = _OBJDUMP_INSN_RE.match(line)
        if insn_match and current is not None:
            address = _parse_address(insn_match.group(1))
            raw_bytes = insn_match.group(2)
            mnemonic = insn_match.group(3)
            rest = insn_match.group(4) or ""
            comment = ""
            if "#" in rest:
                rest, comment = rest.split("#", 1)
            current["instructions"].append(
                _instruction(address, raw_bytes, mnemonic, rest, comment))
    total = sum(len(f["instructions"]) for f in functions)
    return {"functions": functions, "total_functions": len(functions),
            "total_instructions": total}


def parse_radare2_disassembly(data: Any) -> dict[str, Any]:
    """Importa JSON de desmontagem do radare2/Cutter (pdfj/pdj).

    Aceita dict (saída de ``pdfj``) ou string JSON (``pdj`` ou
    ``pdfj``) e devolve funções/instruções normalizadas com
    ``offset``, ``bytes``, ``disasm`` (mnemônico + operandos),
    ``jump``/``fail`` e ``xrefs`` quando presentes.
    """
    if isinstance(data, str):
        try:
            parsed = json.loads(data)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"JSON do radare2 inválido: {exc}") from exc
    elif isinstance(data, dict):
        parsed = data
    else:
        raise ValidationError("data deve ser dict ou string JSON")
    ops: list[Any] = []
    name = None
    address = None
    if isinstance(parsed, dict):
        ops = parsed.get("ops") or []
        name = parsed.get("name")
        address = parsed.get("addr")
    elif isinstance(parsed, list):
        ops = parsed
    if not isinstance(ops, list):
        raise ValidationError("JSON do radare2 sem lista de ops")
    instructions: list[dict[str, Any]] = []
    for op in ops:
        if not isinstance(op, dict):
            raise ValidationError("ops do radare2 devem ser dicionários")
        disasm = str(op.get("disasm") or op.get("opcode") or "")
        parts = disasm.split(None, 1)
        mnemonic = parts[0] if parts else ""
        operands = parts[1] if len(parts) > 1 else ""
        instructions.append({
            "address": op.get("offset"),
            "bytes": str(op.get("bytes") or ""),
            "mnemonic": mnemonic.lower(),
            "operands": operands,
            "disasm": disasm,
            "jump": op.get("jump"),
            "fail": op.get("fail"),
            "xrefs": op.get("xrefs") or [],
            "comment": str(op.get("comment") or ""),
        })
    functions = []
    if name is not None:
        functions.append({"name": name, "address": address, "instructions": instructions})
    return {"functions": functions, "instructions": instructions,
            "total_instructions": len(instructions)}


def parse_ida_listing(text: str) -> dict[str, Any]:
    """Importa listagem .asm/.lst do IDA Pro (funções, xrefs, comentários).

    Reconhece cabeçalhos de função (``; Function: ...`` ou rótulos
    ``sub_...:``), instruções ``seg:addr bytes mnemônico operandos``
    e comentários/xrefs (``; CODE XREF: ...``).
    """
    text = _require_text(text, "text")
    functions: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    pending_xrefs: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        func_match = re.match(r"^;\s*Function:\s*(.+)$", stripped)
        if func_match:
            current = {"name": func_match.group(1).strip(), "address": None,
                       "instructions": [], "xrefs": []}
            functions.append(current)
            continue
        xref_match = re.match(r"^;\s*(?:CODE|DATA)\s+XREF:\s*(.+)$", stripped)
        if xref_match:
            if current is not None:
                current["xrefs"].append(xref_match.group(1).strip())
            else:
                pending_xrefs.append(xref_match.group(1).strip())
            continue
        label_match = re.match(r"^([a-zA-Z_][\w.]*):\s*$", stripped)
        if label_match and current is None:
            current = {"name": label_match.group(1), "address": None,
                       "instructions": [], "xrefs": pending_xrefs}
            functions.append(current)
            pending_xrefs = []
            continue
        insn_match = _IDA_INSN_RE.match(line)
        if insn_match:
            if current is None:
                current = {"name": None, "address": None, "instructions": [], "xrefs": []}
                functions.append(current)
            address = _parse_address(insn_match.group(1))
            if current["address"] is None:
                current["address"] = address
            raw_bytes = insn_match.group(2) or ""
            mnemonic = insn_match.group(3)
            rest = insn_match.group(4) or ""
            comment = ""
            if ";" in rest:
                rest, comment = rest.split(";", 1)
            current["instructions"].append(
                _instruction(address, raw_bytes, mnemonic, rest, comment))
    total = sum(len(f["instructions"]) for f in functions)
    return {"functions": functions, "total_functions": len(functions),
            "total_instructions": total}


def parse_ghidra_asm_export(text: str) -> dict[str, Any]:
    """Importa export .asm do Ghidra (funções e instruções).

    Reconhece cabeçalhos ``Function: nome`` (ou rótulos
    ``LAB_...:``/``FUN_...:``) e linhas de instrução com
    endereço, bytes e mnemônico.
    """
    text = _require_text(text, "text")
    functions: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in text.splitlines():
        stripped = line.strip()
        func_match = re.match(r"^(?:Function|FUN)[:\s]+([A-Za-z_][\w.]*)", stripped)
        if func_match:
            current = {"name": func_match.group(1), "address": None,
                       "instructions": [], "xrefs": []}
            functions.append(current)
            continue
        label_match = re.match(r"^([A-Za-z_][\w.]*):\s*$", stripped)
        if label_match:
            current = {"name": label_match.group(1), "address": None,
                       "instructions": [], "xrefs": []}
            functions.append(current)
            continue
        xref_match = re.match(r"^XREF\[(\d+)\]:\s*(.+)$", stripped)
        if xref_match and current is not None:
            current["xrefs"].append(xref_match.group(2).strip())
            continue
        insn_match = _GHIDRA_INSN_RE.match(line)
        if insn_match:
            if current is None:
                current = {"name": None, "address": None, "instructions": [], "xrefs": []}
                functions.append(current)
            address = _parse_address(insn_match.group(1))
            if current["address"] is None:
                current["address"] = address
            raw_bytes = insn_match.group(2) or ""
            mnemonic = insn_match.group(3)
            rest = insn_match.group(4) or ""
            comment = ""
            if ";" in rest:
                rest, comment = rest.split(";", 1)
            current["instructions"].append(
                _instruction(address, raw_bytes, mnemonic, rest, comment))
    total = sum(len(f["instructions"]) for f in functions)
    return {"functions": functions, "total_functions": len(functions),
            "total_instructions": total}


def parse_x64dbg_trace(text: str) -> dict[str, Any]:
    """Importa trace de execução do x64dbg (endereços visitados).

    Aceita linhas ``endereço | bytes | mnemônico operandos`` ou
    ``endereço mnemônico operandos`` e devolve a sequência de
    endereços visitados, a contagem de visitas por endereço e o
    número de passos únicos.
    """
    text = _require_text(text, "text")
    steps: list[dict[str, Any]] = []
    visits: dict[int, int] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = [p.strip() for p in stripped.split("|")]
        first = parts[0]
        match = re.match(r"^(?:0x)?([0-9a-fA-F]{4,})\b\s*(.*)$", first)
        if not match:
            continue
        address = _parse_address(match.group(1))
        rest = match.group(2)
        if len(parts) >= 3:
            rest = parts[2]
        elif len(parts) == 2:
            rest = parts[1]
        mnemonic = rest.split(None, 1)[0] if rest.split() else ""
        operands = rest.split(None, 1)[1] if len(rest.split(None, 1)) > 1 else ""
        steps.append({"step": len(steps), "address": address,
                      "mnemonic": mnemonic.lower(), "operands": operands})
        visits[address] = visits.get(address, 0) + 1
    return {"steps": steps, "total_steps": len(steps),
            "unique_addresses": len(visits),
            "visits": {hex(addr): count for addr, count in sorted(visits.items())},
            "most_visited": sorted(visits.items(), key=lambda kv: -kv[1])[:5]}


# Tamanhos de imediato por opcode (1 byte) para x86_instruction_length.
_IMM8_OPCODES = {0x04, 0x0C, 0x14, 0x1C, 0x24, 0x2C, 0x34, 0x3C, 0x6A, 0x6B,
                 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79,
                 0x7A, 0x7B, 0x7C, 0x7D, 0x7E, 0x7F, 0x80, 0x83, 0xA8, 0xB0, 0xB1, 0xB2,
                 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xC0, 0xC1, 0xC6, 0xCD, 0xD4,
                 0xD5, 0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xEB}
_IMM_Z_OPCODES = {0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D, 0x69, 0x81,
                  0xA9, 0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF, 0xC7,
                  0xE8, 0xE9}
_IMM16_OPCODES = {0xC2, 0xCA}
_MODRM_OPCODES = set(range(0x00, 0x40)) | {0x62, 0x63, 0x69, 0x6B, 0x80, 0x81,
    0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D,
    0x8E, 0x8F, 0xC0, 0xC1, 0xC4, 0xC5, 0xC6, 0xC7, 0xD0, 0xD1, 0xD2, 0xD3,
    0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF, 0xF6, 0xF7, 0xFE, 0xFF}


def x86_instruction_length(code: bytes) -> int:
    """Decodifica o comprimento de uma instrução x86/x86-64.

    Recebe os bytes a partir do início da instrução e devolve o
    comprimento em bytes, decodificando prefixos (legacy e REX),
    opcode (incluindo escape 0x0F), ModR/M, SIB, deslocamento e
    imediato. Levanta ``ValidationError`` para bytes vazios ou
    instrução truncada.
    """
    if not isinstance(code, (bytes, bytearray)):
        raise ValidationError("code deve ser bytes")
    code = bytes(code)
    if not code:
        raise ValidationError("code não pode estar vazio")
    pos = 0
    operand_16 = False
    address_32 = False
    rex_w = False
    rex = 0
    while pos < len(code):
        byte = code[pos]
        if byte in (0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65):
            pos += 1
        elif byte == 0x66:
            operand_16 = True
            pos += 1
        elif byte == 0x67:
            address_32 = True
            pos += 1
        elif 0x40 <= byte <= 0x4F:
            rex = byte
            rex_w = bool(byte & 0x08)
            pos += 1
        else:
            break
    if pos >= len(code):
        raise ValidationError("instrução truncada (só prefixos)")
    opcode = code[pos]
    pos += 1
    two_byte = False
    if opcode == 0x0F:
        if pos >= len(code):
            raise ValidationError("instrução truncada após escape 0x0F")
        opcode = code[pos]
        pos += 1
        two_byte = True
    has_modrm = False
    if two_byte:
        has_modrm = opcode in _MODRM_OPCODES or 0x80 <= opcode <= 0x9F or opcode in (0x0D, 0x1F, 0x38, 0x3A)
        if opcode == 0x38:
            # 0F 38 xx: terceiro byte de opcode, ModR/M segue.
            if pos >= len(code):
                raise ValidationError("instrução 0F 38 truncada")
            pos += 1
        elif opcode == 0x3A:
            if pos >= len(code):
                raise ValidationError("instrução 0F 3A truncada")
            pos += 1
    else:
        has_modrm = opcode in _MODRM_OPCODES
    disp_size = 0
    if has_modrm:
        if pos >= len(code):
            raise ValidationError("instrução truncada (falta ModR/M)")
        modrm = code[pos]
        pos += 1
        mod = modrm >> 6
        rm = modrm & 0x07
        sib_present = rm == 0x04 and mod != 0x03
        if sib_present:
            if pos >= len(code):
                raise ValidationError("instrução truncada (falta SIB)")
            sib = code[pos]
            pos += 1
            if mod == 0x00 and (sib & 0x07) == 0x05:
                disp_size = 4
            elif mod == 0x01:
                disp_size = 1
            elif mod == 0x02:
                disp_size = 4
        elif mod == 0x00 and rm == 0x05:
            disp_size = 4
        elif mod == 0x01:
            disp_size = 1
        elif mod == 0x02:
            disp_size = 4
    if pos + disp_size > len(code):
        raise ValidationError("instrução truncada (deslocamento)")
    pos += disp_size
    imm_size = 0
    if not two_byte:
        if opcode in _IMM8_OPCODES:
            imm_size = 1
        elif opcode in _IMM16_OPCODES:
            imm_size = 2
        elif opcode in _IMM_Z_OPCODES:
            imm_size = 2 if operand_16 else 4
            if opcode in (0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF) and rex_w:
                imm_size = 8
        elif opcode in (0xC8,):
            imm_size = 3
        elif opcode in (0x68,):
            imm_size = 2 if operand_16 else 4
        elif opcode == 0x9A:
            imm_size = 6
        elif opcode == 0xEA:
            imm_size = 7
        elif opcode in (0xA0, 0xA1, 0xA2, 0xA3):
            imm_size = 8 if rex_w else (4 if not address_32 else 4)
    else:
        if opcode == 0x3A:
            imm_size = 1
        elif opcode in (0xBA,):
            imm_size = 1
    if pos + imm_size > len(code):
        raise ValidationError("instrução truncada (imediato)")
    pos += imm_size
    return pos


def _mnemonics(instructions: Any) -> list[str]:
    """Extrai mnemônicos de instruções (dicts ou strings)."""
    if not isinstance(instructions, (list, tuple)):
        raise ValidationError("instructions deve ser uma lista")
    out: list[str] = []
    for ins in instructions:
        if isinstance(ins, dict):
            mnemonic = str(ins.get("mnemonic") or "")
        elif isinstance(ins, str):
            mnemonic = ins.split(None, 1)[0]
        else:
            raise ValidationError("instruções devem ser dicts ou strings")
        if not mnemonic:
            raise ValidationError("instrução sem mnemônico")
        out.append(mnemonic.lower())
    return out


def opcode_histogram(instructions: list[Any]) -> dict[str, Any]:
    """Calcula histograma de opcodes por função ou arquivo.

    Recebe instruções (dicts com ``mnemonic`` ou strings) e
    devolve a contagem por mnemônico, ordenada, com o total.
    """
    mnemonics = _mnemonics(instructions)
    counts: dict[str, int] = {}
    for mnemonic in mnemonics:
        counts[mnemonic] = counts.get(mnemonic, 0) + 1
    return {"histogram": dict(sorted(counts.items(), key=lambda kv: -kv[1])),
            "total": len(mnemonics), "unique": len(counts)}


def _category(mnemonic: str) -> str:
    """Classifica um mnemônico em uma categoria de mistura."""
    base = mnemonic.rstrip("bwlq")
    if mnemonic in _CONTROL or base in _CONTROL:
        return "control"
    if mnemonic in _ARITHMETIC or base in _ARITHMETIC:
        return "arithmetic"
    if mnemonic in _LOGIC or base in _LOGIC:
        return "logic"
    if mnemonic in _MEMORY or base in _MEMORY:
        return "memory"
    if mnemonic in _STACK or base in _STACK:
        return "stack"
    if (mnemonic.startswith(_SIMD_PREFIXES) or base.startswith(("v", "p"))
            or "xmm" in mnemonic or "ymm" in mnemonic or "zmm" in mnemonic):
        return "simd"
    if mnemonic in ("int", "int3", "syscall", "sysenter", "cpuid", "rdtsc"):
        return "system"
    return "other"


def instruction_mix_profile(instructions: list[Any]) -> dict[str, Any]:
    """Perfil de mistura de instruções por categoria.

    Categorias: aritmética, controle, memória, lógica, pilha,
    SIMD, sistema e outras. Devolve contagens e proporções.
    """
    mnemonics = _mnemonics(instructions)
    counts: dict[str, int] = {}
    for mnemonic in mnemonics:
        category = _category(mnemonic)
        counts[category] = counts.get(category, 0) + 1
    total = len(mnemonics)
    return {"categories": dict(sorted(counts.items(), key=lambda kv: -kv[1])),
            "proportions": {k: round(v / total, 3) for k, v in counts.items()} if total else {},
            "total": total}


def opcode_ngram_profile(instructions: list[Any], n: int = 2) -> dict[str, Any]:
    """Perfil de n-gramas de opcodes (sequências de 2–4) para comparação.

    Recebe instruções e devolve os n-gramas de mnemônicos com
    contagem, ordenados por frequência.
    """
    if n not in (2, 3, 4):
        raise ValidationError("n deve ser 2, 3 ou 4")
    mnemonics = _mnemonics(instructions)
    counts: dict[str, int] = {}
    for i in range(len(mnemonics) - n + 1):
        gram = " ".join(mnemonics[i:i + n])
        counts[gram] = counts.get(gram, 0) + 1
    return {"n": n, "ngrams": dict(sorted(counts.items(), key=lambda kv: -kv[1])),
            "total": sum(counts.values()), "unique": len(counts)}


def split_basic_blocks(instructions: list[Any]) -> dict[str, Any]:
    """Divide a listagem em blocos básicos (líderes e terminadores de salto).

    Recebe instruções ordenadas (dicts com ``address`` e
    ``mnemonic``, opcionalmente ``operands``) e devolve os blocos
    com ``start``, ``end``, instruções, terminador e sucessores.
    """
    if not isinstance(instructions, (list, tuple)):
        raise ValidationError("instructions deve ser uma lista")
    if not instructions:
        return {"blocks": [], "total_blocks": 0}
    normalized: list[dict[str, Any]] = []
    for ins in instructions:
        if not isinstance(ins, dict) or "address" not in ins or "mnemonic" not in ins:
            raise ValidationError("instruções devem ser dicts com address e mnemonic")
        normalized.append(ins)
    normalized = sorted(normalized, key=lambda i: i["address"])
    leaders: set[int] = {normalized[0]["address"]}
    for i, ins in enumerate(normalized):
        mnemonic = str(ins["mnemonic"]).lower()
        if mnemonic in _JUMP_MNEMONICS:
            # Alvo do salto (se numérico) é líder.
            operands = str(ins.get("operands") or "")
            target = re.search(r"0x([0-9a-fA-F]+)", operands)
            if target:
                leaders.add(int(target.group(1), 16))
            if i + 1 < len(normalized):
                leaders.add(normalized[i + 1]["address"])
    blocks: list[dict[str, Any]] = []
    current: list[dict[str, Any]] = []
    for ins in normalized:
        if ins["address"] in leaders and current:
            blocks.append(current)
            current = []
        current.append(ins)
    if current:
        blocks.append(current)
    out: list[dict[str, Any]] = []
    for block in blocks:
        last = block[-1]
        mnemonic = str(last["mnemonic"]).lower()
        successors: list[int] = []
        operands = str(last.get("operands") or "")
        target = re.search(r"0x([0-9a-fA-F]+)", operands)
        if mnemonic in _JUMP_MNEMONICS and target:
            successors.append(int(target.group(1), 16))
        if mnemonic not in ("jmp", "ret", "retn", "retf", "hlt"):
            idx = normalized.index(block[-1])
            if idx + 1 < len(normalized):
                successors.append(normalized[idx + 1]["address"])
        out.append({"start": block[0]["address"], "end": last["address"],
                    "instructions": block,
                    "terminator": mnemonic,
                    "successors": sorted(set(successors)),
                    "size": len(block)})
    return {"blocks": out, "total_blocks": len(out)}
