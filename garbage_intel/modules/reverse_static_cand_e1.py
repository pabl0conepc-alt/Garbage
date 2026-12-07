"""Análise estática de desmontagem: CFG, fingerprints e referências.

Trabalha sobre estruturas já extraídas por um desmontador (blocos básicos,
instruções e imports fornecidos pelo operador): constrói o grafo de fluxo
de controle, calcula complexidade ciclomática, detecta código morto e
thunks, recupera jump tables, resolve xrefs de strings e de APIs, gera
fingerprints de função por opcodes normalizados e compara cabeçalhos ELF.

Nada aqui desmonta bytes nem executa código; a entrada já é a
desmontagem. Fingerprints iguais indicam código semelhante, não identidade.
"""

from __future__ import annotations

import hashlib
import struct
from collections import Counter, deque
from typing import Any

from ..errors import ValidationError

__all__ = [
    "build_control_flow_graph",
    "cfg_cyclomatic_complexity",
    "detect_dead_code_regions",
    "detect_thunk_functions",
    "recover_jump_tables",
    "resolve_string_xrefs",
    "enumerate_api_call_sites",
    "function_fingerprint",
    "compare_function_fingerprints",
    "detect_inlined_library_code",
    "compare_elf_headers",
]

MAX_BLOCKS = 100_000
MAX_INSTRUCTIONS = 1_000_000


def _require_list(value: Any, name: str) -> list:
    """Valida que o valor é uma lista dentro do limite."""
    if not isinstance(value, (list, tuple)):
        raise ValidationError(f"{name} deve ser uma lista")
    if len(value) > MAX_BLOCKS:
        raise ValidationError(f"{name} excede {MAX_BLOCKS} itens")
    return list(value)


def _block_id(block: Any) -> str:
    """Identificador de um bloco: address, id ou name."""
    if isinstance(block, dict):
        for key in ("address", "id", "name"):
            if key in block:
                return str(block[key])
        raise ValidationError("bloco sem address/id/name")
    if isinstance(block, (str, int)):
        return str(block)
    raise ValidationError("bloco deve ser dicionário, string ou inteiro")


def _successors(block: dict) -> list[str]:
    """Sucessores declarados de um bloco."""
    raw = block.get("successors", block.get("next", block.get("targets", [])))
    if raw is None:
        return []
    if isinstance(raw, (str, int)):
        return [str(raw)]
    if isinstance(raw, (list, tuple)):
        return [str(item) for item in raw]
    raise ValidationError("successors deve ser lista, string ou inteiro")


def build_control_flow_graph(blocks: Any) -> dict[str, Any]:
    """Constrói o grafo de fluxo de controle a partir dos blocos básicos.

    Aceita lista de blocos ``{address/id, successors}`` ou dicionário
    ``{id: [sucessores]}``. Devolve nós, arestas, entrada (primeiro
    bloco) e saídas (nós sem sucessores conhecidos).
    """
    if isinstance(blocks, dict):
        items = [(str(key), list(value) if isinstance(value, (list, tuple)) else [value])
                 for key, value in blocks.items()]
        nodes = [key for key, _ in items]
        edges = [[src, str(dst)] for src, dests in items for dst in dests]
    else:
        blocks = _require_list(blocks, "blocks")
        nodes = []
        edges = []
        for block in blocks:
            if not isinstance(block, dict):
                raise ValidationError("cada bloco deve ser um dicionário")
            node = _block_id(block)
            nodes.append(node)
            for dest in _successors(block):
                edges.append([node, dest])
    known = set(nodes)
    exits = sorted({node for node in nodes
                    if not any(src == node for src, _ in edges)})
    return {"nodes": nodes, "edges": edges, "entry": nodes[0] if nodes else None,
            "exits": exits, "node_count": len(nodes), "edge_count": len(edges),
            "unknown_targets": sorted({dst for _, dst in edges if dst not in known})}


def cfg_cyclomatic_complexity(cfg: Any) -> dict[str, Any]:
    """Calcula a complexidade ciclomática por função a partir do CFG.

    Usa a fórmula de McCabe ``E - N + 2P`` (P = nº de componentes
    conexos, aproximado pelo nº de entradas). Aceita o dicionário
    devolvido por :func:`build_control_flow_graph` ou uma lista de
    blocos. Com ``functions`` no CFG, calcula por função.
    """
    if isinstance(cfg, (list, tuple, dict)) and not isinstance(cfg, dict):
        cfg = build_control_flow_graph(cfg)
    if not isinstance(cfg, dict):
        raise ValidationError("cfg deve ser um dicionário ou lista de blocos")
    nodes = cfg.get("nodes", [])
    edges = cfg.get("edges", [])
    if not isinstance(nodes, list) or not isinstance(edges, list):
        raise ValidationError("cfg precisa de nodes e edges como listas")
    entry = cfg.get("entry")
    components = 1 if nodes else 0
    complexity = len(edges) - len(nodes) + 2 * components
    result: dict[str, Any] = {"complexity": max(complexity, 1),
                              "edges": len(edges), "nodes": len(nodes),
                              "components": components}
    functions = cfg.get("functions")
    if isinstance(functions, dict):
        per_function: dict[str, int] = {}
        for name, sub in functions.items():
            if isinstance(sub, dict) and "nodes" in sub and "edges" in sub:
                sub_nodes = len(sub["nodes"])
                sub_edges = len(sub["edges"])
                per_function[str(name)] = max(sub_edges - sub_nodes + 2, 1)
        result["per_function"] = per_function
    elif entry is not None:
        result["entry"] = entry
    return result


def _reachable(cfg: dict) -> set[str]:
    """Nós alcançáveis a partir da entrada do CFG (busca em largura)."""
    nodes = cfg.get("nodes", [])
    edges = cfg.get("edges", [])
    adjacency: dict[str, list[str]] = {}
    for src, dst in edges:
        adjacency.setdefault(str(src), []).append(str(dst))
    entry = cfg.get("entry")
    if entry is None and nodes:
        entry = nodes[0]
    seen: set[str] = set()
    queue: deque[str] = deque([str(entry)]) if entry is not None else deque()
    while queue:
        node = queue.popleft()
        if node in seen:
            continue
        seen.add(node)
        queue.extend(adjacency.get(node, []))
    return seen


def detect_dead_code_regions(cfg: Any) -> dict[str, Any]:
    """Detecta regiões de código inalcançáveis no CFG.

    Nós que não são alcançáveis a partir da entrada são código morto
    (ou entradas de funções separadas, se o CFG cobrir várias funções).
    """
    if isinstance(cfg, (list, tuple)):
        cfg = build_control_flow_graph(cfg)
    if not isinstance(cfg, dict):
        raise ValidationError("cfg deve ser um dicionário ou lista de blocos")
    reachable = _reachable(cfg)
    dead = [node for node in cfg.get("nodes", []) if str(node) not in reachable]
    return {"dead": dead, "dead_count": len(dead),
            "reachable_count": len(reachable),
            "total": len(cfg.get("nodes", []))}


def detect_thunk_functions(functions: Any) -> dict[str, Any]:
    """Detecta funções thunk (apenas um salto para outra função).

    Uma função é thunk quando todas as suas instruções são no máximo
    um salto (``jmp``/``b``) — direto ou indireto — para outro endereço,
    possivelmente precedido de um ``endbr``/``nop``.
    """
    functions = _require_list(functions, "functions")
    thunks: list[dict[str, Any]] = []
    for func in functions:
        if not isinstance(func, dict):
            raise ValidationError("cada função deve ser um dicionário")
        instructions = func.get("instructions", func.get("code", []))
        if not isinstance(instructions, (list, tuple)):
            raise ValidationError("instructions deve ser uma lista")
        mnemonics: list[str] = []
        target: str | None = None
        for instr in instructions:
            if isinstance(instr, str):
                mnemonic = instr.split()[0].lower()
                operand = instr.split(None, 1)[1] if len(instr.split(None, 1)) > 1 else ""
            elif isinstance(instr, dict):
                mnemonic = str(instr.get("mnemonic", instr.get("op", ""))).lower()
                operand = str(instr.get("operands", instr.get("operand", "")))
            else:
                raise ValidationError("instrução deve ser string ou dicionário")
            mnemonics.append(mnemonic)
            if mnemonic in ("jmp", "b", "br", "tail"):
                target = operand
        meaningful = [m for m in mnemonics if m not in ("endbr64", "endbr32", "nop", "hint")]
        if len(meaningful) == 1 and meaningful[0] in ("jmp", "b", "br", "tail"):
            thunks.append({"name": str(func.get("name", func.get("address", ""))),
                           "address": str(func.get("address", "")),
                           "target": target})
    return {"thunks": thunks, "count": len(thunks), "total": len(functions)}


def recover_jump_tables(instructions: Any, tables: Any = None) -> dict[str, Any]:
    """Recupera jump tables de switch (endereços-alvo e casos).

    Procura saltos indiretos (``jmp [base + índice*escala]``) nas
    instruções e, quando ``tables`` mapeia endereço-base para a lista
    de alvos, devolve cada tabela com seus casos. Sem ``tables``,
    devolve só os saltos indiretos encontrados.
    """
    instructions = _require_list(instructions, "instructions")
    if tables is not None and not isinstance(tables, dict):
        raise ValidationError("tables deve ser um dicionário")
    tables = tables or {}
    indirect: list[dict[str, Any]] = []
    import re as _re
    pattern = _re.compile(r"\[\s*([^\]]+)\]")
    for instr in instructions:
        if not isinstance(instr, dict):
            raise ValidationError("cada instrução deve ser um dicionário")
        mnemonic = str(instr.get("mnemonic", instr.get("op", ""))).lower()
        operands = str(instr.get("operands", instr.get("operand", "")))
        if mnemonic not in ("jmp", "b", "br"):
            continue
        match = pattern.search(operands)
        if not match:
            continue
        base_expr = match.group(1)
        base = None
        for key in tables:
            if str(key) in base_expr:
                base = key
                break
        entry: dict[str, Any] = {
            "address": str(instr.get("address", "")),
            "mnemonic": mnemonic,
            "operands": operands,
            "table_base": str(base) if base is not None else None,
            "targets": list(tables[base]) if base is not None else [],
        }
        indirect.append(entry)
    return {"jump_tables": indirect, "count": len(indirect)}


def resolve_string_xrefs(instructions: Any, strings: Any) -> dict[str, Any]:
    """Resolve referências cruzadas de strings na desmontagem.

    ``strings`` mapeia endereço para o texto; devolve, para cada string,
    os endereços das instruções que a referenciam (operando contém o
    endereço da string ou o texto entre aspas).
    """
    instructions = _require_list(instructions, "instructions")
    if not isinstance(strings, dict):
        raise ValidationError("strings deve ser um dicionário")
    xrefs: dict[str, list[str]] = {str(addr): [] for addr in strings}
    for instr in instructions:
        if not isinstance(instr, dict):
            raise ValidationError("cada instrução deve ser um dicionário")
        operands = str(instr.get("operands", instr.get("operand", "")))
        address = str(instr.get("address", ""))
        for str_addr, text in strings.items():
            if str(str_addr) in operands or (text and str(text) in operands):
                xrefs[str(str_addr)].append(address)
    used = {addr: refs for addr, refs in xrefs.items() if refs}
    return {"xrefs": used, "total_refs": sum(len(v) for v in used.values()),
            "unreferenced": sorted(addr for addr, refs in xrefs.items() if not refs)}


def enumerate_api_call_sites(instructions: Any, imports: Any) -> dict[str, Any]:
    """Enumera os pontos de chamada de cada API importada.

    ``imports`` mapeia endereço (ou nome) para o nome da API; devolve,
    por API, os endereços das instruções ``call`` que a referenciam.
    """
    instructions = _require_list(instructions, "instructions")
    if not isinstance(imports, dict):
        raise ValidationError("imports deve ser um dicionário")
    sites: dict[str, list[str]] = {}
    for instr in instructions:
        if not isinstance(instr, dict):
            raise ValidationError("cada instrução deve ser um dicionário")
        mnemonic = str(instr.get("mnemonic", instr.get("op", ""))).lower()
        if mnemonic not in ("call", "bl", "jal"):
            continue
        operands = str(instr.get("operands", instr.get("operand", "")))
        address = str(instr.get("address", ""))
        for key, api in imports.items():
            if str(key) in operands or str(api) in operands:
                sites.setdefault(str(api), []).append(address)
    return {"call_sites": sites,
            "total": sum(len(v) for v in sites.values()),
            "apis_called": sorted(sites)}


def _normalize_mnemonic(mnemonic: str) -> str:
    """Normaliza um mnemônico: minúsculas, sem sufixos de tamanho."""
    mnemonic = mnemonic.strip().lower()
    for suffix in (".w", ".b", ".l", ".q"):
        if mnemonic.endswith(suffix):
            mnemonic = mnemonic[: -len(suffix)]
    return mnemonic


def function_fingerprint(instructions: Any) -> dict[str, Any]:
    """Gera fingerprint de função (hash de opcodes normalizados).

    Usa só os mnemônicos, sem operandos, para que a mesma função
    compilada em endereços diferentes tenha o mesmo fingerprint.
    Devolve SHA-256, nº de instruções e a lista normalizada.
    """
    if isinstance(instructions, dict):
        instructions = instructions.get("instructions", instructions.get("code", []))
    instructions = _require_list(instructions, "instructions")
    mnemonics: list[str] = []
    for instr in instructions:
        if isinstance(instr, str):
            mnemonics.append(_normalize_mnemonic(instr.split()[0]))
        elif isinstance(instr, dict):
            mnemonics.append(_normalize_mnemonic(
                str(instr.get("mnemonic", instr.get("op", "")))))
        else:
            raise ValidationError("instrução deve ser string ou dicionário")
    joined = "\n".join(mnemonics)
    digest = hashlib.sha256(joined.encode("utf-8")).hexdigest()
    return {"fingerprint": digest, "mnemonics": mnemonics,
            "instruction_count": len(mnemonics),
            "unique_mnemonics": len(set(mnemonics))}


def _fingerprint_parts(value: Any) -> tuple[str, list[str]]:
    """Extrai (hash, mnemônicos) de um fingerprint em vários formatos."""
    if isinstance(value, str):
        return value, []
    if isinstance(value, dict):
        return (str(value.get("fingerprint", value.get("hash", ""))),
                list(value.get("mnemonics", [])))
    if isinstance(value, (list, tuple)):
        fps = function_fingerprint(list(value))
        return fps["fingerprint"], fps["mnemonics"]
    raise ValidationError("fingerprint deve ser string, dicionário ou lista")


def _mnemonic_similarity(a: list[str], b: list[str]) -> float:
    """Similaridade de Jaccard entre multiconjuntos de mnemônicos."""
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    counter_a, counter_b = Counter(a), Counter(b)
    intersection = sum((counter_a & counter_b).values())
    union = sum((counter_a | counter_b).values())
    return intersection / union if union else 0.0


def compare_function_fingerprints(fingerprints_a: Any, fingerprints_b: Any) -> dict[str, Any]:
    """Compara fingerprints de funções entre duas amostras.

    Entradas mapeiam nome da função para fingerprint (hash, dicionário
    com ``fingerprint``/``mnemonics`` ou lista de instruções). Hash
    igual vale 1.0; senão, usa Jaccard dos mnemônicos quando disponível.
    Devolve pares ranqueados por similaridade.
    """
    if not isinstance(fingerprints_a, dict) or not isinstance(fingerprints_b, dict):
        raise ValidationError("fingerprints_a e fingerprints_b devem ser dicionários")
    pairs: list[dict[str, Any]] = []
    for name_a, value_a in fingerprints_a.items():
        hash_a, mnem_a = _fingerprint_parts(value_a)
        for name_b, value_b in fingerprints_b.items():
            hash_b, mnem_b = _fingerprint_parts(value_b)
            if hash_a and hash_a == hash_b:
                similarity = 1.0
            elif mnem_a and mnem_b:
                similarity = _mnemonic_similarity(mnem_a, mnem_b)
            else:
                similarity = 0.0
            pairs.append({"function_a": str(name_a), "function_b": str(name_b),
                          "similarity": round(similarity, 4),
                          "exact_match": similarity == 1.0})
    pairs.sort(key=lambda item: (-item["similarity"], item["function_a"], item["function_b"]))
    return {"pairs": pairs, "best": pairs[0] if pairs else None,
            "exact_matches": sum(1 for p in pairs if p["exact_match"])}


def detect_inlined_library_code(functions: Any, known_fingerprints: Any) -> dict[str, Any]:
    """Detecta código de biblioteca estática embutido por fingerprint.

    Compara cada função com fingerprints conhecidos de biblioteca
    (conceito FLIRT): hash igual é certeza; Jaccard >= 0.9 sobre os
    mnemônicos é provável. Devolve os casamentos com o nome da função
    de biblioteca.
    """
    if not isinstance(functions, dict) or not isinstance(known_fingerprints, dict):
        raise ValidationError("functions e known_fingerprints devem ser dicionários")
    matches: list[dict[str, Any]] = []
    for name, value in functions.items():
        hash_a, mnem_a = _fingerprint_parts(value)
        for lib_name, lib_value in known_fingerprints.items():
            hash_b, mnem_b = _fingerprint_parts(lib_value)
            if hash_a and hash_a == hash_b:
                similarity, confidence = 1.0, "exact"
            elif mnem_a and mnem_b:
                similarity = _mnemonic_similarity(mnem_a, mnem_b)
                confidence = "likely" if similarity >= 0.9 else "none"
            else:
                similarity, confidence = 0.0, "none"
            if confidence != "none":
                matches.append({"function": str(name), "library_function": str(lib_name),
                                "similarity": round(similarity, 4),
                                "confidence": confidence})
    matches.sort(key=lambda item: (-item["similarity"], item["function"]))
    return {"matches": matches, "count": len(matches)}


def _parse_elf_header(data: bytes) -> dict[str, Any]:
    """Parseia os 64 bytes do cabeçalho ELF (32 ou 64 bits)."""
    if len(data) < 16 or data[:4] != b"\x7fELF":
        raise ValidationError("não é um cabeçalho ELF")
    elf_class = data[4]
    elf_data = data[5]
    if elf_class not in (1, 2) or elf_data not in (1, 2):
        raise ValidationError("classe ou endianness ELF inválida")
    endian = "<" if elf_data == 1 else ">"
    if elf_class == 1:
        if len(data) < 52:
            raise ValidationError("cabeçalho ELF32 incompleto")
        fields = struct.unpack_from(endian + "HHIIIIIHHHHHH", data, 16)
        keys = ("e_type", "e_machine", "e_version", "e_entry", "e_phoff",
                "e_shoff", "e_flags", "e_ehsize", "e_phentsize", "e_phnum",
                "e_shentsize", "e_shnum", "e_shstrndx")
    else:
        if len(data) < 64:
            raise ValidationError("cabeçalho ELF64 incompleto")
        fields = struct.unpack_from(endian + "HHIQQQIHHHHHH", data, 16)
        keys = ("e_type", "e_machine", "e_version", "e_entry", "e_phoff",
                "e_shoff", "e_flags", "e_ehsize", "e_phentsize", "e_phnum",
                "e_shentsize", "e_shnum", "e_shstrndx")
    header = {"class": elf_class, "data": elf_data,
              "osabi": data[7], "abi_version": data[8]}
    header.update(dict(zip(keys, fields)))
    return header


def compare_elf_headers(elf_a: Any, elf_b: Any) -> dict[str, Any]:
    """Compara headers ELF entre amostras (fingerprint de toolchain).

    Aceita bytes do cabeçalho ELF ou dicionários já parseados. Devolve
    os campos que diferem, um fingerprint (hash dos campos estáveis de
    compilação) de cada lado e se a toolchain parece a mesma.
    """
    def _normalize(value: Any) -> dict[str, Any]:
        if isinstance(value, (bytes, bytearray)):
            return _parse_elf_header(bytes(value))
        if isinstance(value, dict):
            return dict(value)
        raise ValidationError("elf_a e elf_b devem ser bytes ou dicionários")
    header_a = _normalize(elf_a)
    header_b = _normalize(elf_b)
    differences: list[str] = []
    for key in sorted(set(header_a) | set(header_b)):
        if header_a.get(key) != header_b.get(key):
            differences.append(key)
    stable_keys = ("class", "data", "osabi", "e_machine", "e_flags",
                   "e_ehsize", "e_phentsize", "e_shentsize")
    def _fingerprint(header: dict) -> str:
        text = "|".join(f"{key}={header.get(key)}" for key in stable_keys)
        return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
    fingerprint_a, fingerprint_b = _fingerprint(header_a), _fingerprint(header_b)
    return {"same_toolchain": fingerprint_a == fingerprint_b,
            "fingerprint_a": fingerprint_a, "fingerprint_b": fingerprint_b,
            "differences": differences, "header_a": header_a, "header_b": header_b}
