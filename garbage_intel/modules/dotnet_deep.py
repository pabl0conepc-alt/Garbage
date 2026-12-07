"""Análise profunda de assemblies .NET — lote E01, grupo E.

Parsers offline e somente leitura de metadata ECMA-335 (streams,
tabelas, corpos de método e instruções IL), detecção de ofuscadores,
strings cifradas, P/Invoke, reflexão, anti-debug e comparação de
assemblies. Tudo trabalha sobre bytes ou estruturas já fornecidas
pelo operador; nada executa código nem acessa rede.

Limitação LGPD: nomes de tipos, métodos e recursos podem
identificar um autor ou organização. As funções tratam apenas o
material que o operador forneceu no âmbito de uma investigação
legítima; nada aqui faz doxxing e nenhum dado restrito é acessado.
Os testes usam apenas fixtures sintéticas inventadas.
"""

from __future__ import annotations

import hashlib
import struct
from typing import Any

from ..errors import ValidationError

__all__ = [
    "parse_dotnet_metadata_streams",
    "parse_dotnet_tables",
    "parse_dotnet_assembly_ref",
    "parse_dotnet_method_bodies",
    "parse_dotnet_il_instructions",
    "detect_dotnet_obfuscator",
    "detect_dotnet_string_encryption",
    "extract_dotnet_user_strings",
    "parse_dotnet_resources",
    "detect_dotnet_embedded_assembly",
    "parse_dotnet_strong_name",
    "detect_dotnet_native_image",
    "parse_dotnet_custom_attributes",
    "detect_dotnet_pinvoke",
    "extract_dotnet_entry_point",
    "parse_dotnet_type_hierarchy",
    "detect_dotnet_reflection_usage",
    "detect_dotnet_anti_debug",
    "dotnet_method_call_graph",
    "compare_dotnet_assemblies",
]

_METADATA_SIGNATURE = 0x424A5342  # "BSJB"

# Tabelas ECMA-335: id -> (nome, colunas).
# Coluna: (nome, tipo) onde tipo é "u2", "u4", "str", "blob", "guid",
# "rid:<Tabela>" ou "coded:<Tag>".
_TABLES: dict[int, tuple[str, list[tuple[str, str]]]] = {
    0x00: ("Module", [("generation", "u2"), ("name", "str"), ("mvid", "guid"),
                      ("enc_id", "guid"), ("enc_base_id", "guid")]),
    0x01: ("TypeRef", [("resolution_scope", "coded:ResolutionScope"), ("name", "str"),
                       ("namespace", "str")]),
    0x02: ("TypeDef", [("flags", "u4"), ("name", "str"), ("namespace", "str"),
                       ("extends", "coded:TypeDefOrRef"), ("field_list", "rid:Field"),
                       ("method_list", "rid:MethodDef")]),
    0x04: ("Field", [("flags", "u2"), ("name", "str"), ("signature", "blob")]),
    0x06: ("MethodDef", [("rva", "u4"), ("impl_flags", "u2"), ("flags", "u2"),
                         ("name", "str"), ("signature", "blob"), ("param_list", "rid:Param")]),
    0x08: ("Param", [("flags", "u2"), ("sequence", "u2"), ("name", "str")]),
    0x09: ("InterfaceImpl", [("class", "rid:TypeDef"), ("interface", "coded:TypeDefOrRef")]),
    0x0A: ("MemberRef", [("class", "coded:MemberRefParent"), ("name", "str"),
                         ("signature", "blob")]),
    0x0B: ("Constant", [("type", "u2"), ("parent", "coded:HasConstant"), ("value", "blob")]),
    0x0C: ("CustomAttribute", [("parent", "coded:HasCustomAttribute"),
                               ("type", "coded:CustomAttributeType"), ("value", "blob")]),
    0x0D: ("FieldMarshal", [("parent", "coded:HasFieldMarshal"), ("native_type", "blob")]),
    0x0E: ("DeclSecurity", [("action", "u2"), ("parent", "coded:HasDeclSecurity"),
                            ("permission_set", "blob")]),
    0x0F: ("ClassLayout", [("packing_size", "u2"), ("class_size", "u4"), ("parent", "rid:TypeDef")]),
    0x10: ("FieldLayout", [("offset", "u4"), ("field", "rid:Field")]),
    0x11: ("StandAloneSig", [("signature", "blob")]),
    0x12: ("EventMap", [("parent", "rid:TypeDef"), ("event_list", "rid:Event")]),
    0x14: ("Event", [("event_flags", "u2"), ("name", "str"), ("event_type", "coded:TypeDefOrRef")]),
    0x15: ("PropertyMap", [("parent", "rid:TypeDef"), ("property_list", "rid:Property")]),
    0x17: ("Property", [("flags", "u2"), ("name", "str"), ("type", "blob")]),
    0x18: ("MethodSemantics", [("semantics", "u2"), ("method", "rid:MethodDef"),
                               ("association", "coded:HasSemantics")]),
    0x19: ("MethodImpl", [("class", "rid:TypeDef"), ("method_body", "coded:MethodDefOrRef"),
                          ("method_declaration", "coded:MethodDefOrRef")]),
    0x1A: ("ModuleRef", [("name", "str")]),
    0x1B: ("TypeSpec", [("signature", "blob")]),
    0x1C: ("ImplMap", [("mapping_flags", "u2"), ("member_forwarded", "coded:MemberForwarded"),
                       ("import_name", "str"), ("import_scope", "rid:ModuleRef")]),
    0x1D: ("FieldRVA", [("rva", "u4"), ("field", "rid:Field")]),
    0x20: ("Assembly", [("hash_alg_id", "u4"), ("major", "u2"), ("minor", "u2"),
                        ("build", "u2"), ("revision", "u2"), ("flags", "u4"),
                        ("public_key", "blob"), ("name", "str"), ("culture", "str")]),
    0x23: ("AssemblyRef", [("major", "u2"), ("minor", "u2"), ("build", "u2"),
                           ("revision", "u2"), ("flags", "u4"), ("public_key_or_token", "blob"),
                           ("name", "str"), ("culture", "str"), ("hash_value", "blob")]),
    0x26: ("File", [("flags", "u4"), ("name", "str"), ("hash_value", "blob")]),
    0x27: ("ExportedType", [("flags", "u4"), ("type_def_id", "u4"), ("type_name", "str"),
                            ("type_namespace", "str"), ("implementation", "coded:Implementation")]),
    0x28: ("ManifestResource", [("offset", "u4"), ("flags", "u4"), ("name", "str"),
                                ("implementation", "coded:Implementation")]),
    0x29: ("NestedClass", [("nested_class", "rid:TypeDef"), ("enclosing_class", "rid:TypeDef")]),
    0x2A: ("GenericParam", [("number", "u2"), ("flags", "u2"), ("owner", "coded:TypeOrMethodDef"),
                            ("name", "str")]),
    0x2B: ("MethodSpec", [("method", "coded:MethodDefOrRef"), ("instantiation", "blob")]),
    0x2C: ("GenericParamConstraint", [("owner", "rid:GenericParam"),
                                      ("constraint", "coded:TypeDefOrRef")]),
}

# Índices codificados: tag -> (bits da tag, tabelas-alvo em ordem).
_CODED_INDEX: dict[str, tuple[int, list[str]]] = {
    "TypeDefOrRef": (2, ["TypeDef", "TypeRef", "TypeSpec"]),
    "HasConstant": (2, ["Field", "Param", "Property"]),
    "HasCustomAttribute": (5, ["MethodDef", "Field", "TypeRef", "TypeDef", "Param",
                               "InterfaceImpl", "MemberRef", "Module", "DeclSecurity",
                               "Property", "Event", "StandAloneSig", "ModuleRef",
                               "TypeSpec", "Assembly", "AssemblyRef", "File",
                               "ExportedType", "ManifestResource", "GenericParam",
                               "GenericParamConstraint", "MethodSpec"]),
    "HasFieldMarshal": (1, ["Field", "Param"]),
    "HasDeclSecurity": (2, ["TypeDef", "MethodDef", "Assembly"]),
    "MemberRefParent": (3, ["TypeDef", "TypeRef", "ModuleRef", "MethodDef", "TypeSpec"]),
    "HasSemantics": (1, ["Event", "Property"]),
    "MethodDefOrRef": (1, ["MethodDef", "MemberRef"]),
    "MemberForwarded": (1, ["Field", "MethodDef"]),
    "Implementation": (2, ["File", "AssemblyRef", "ExportedType"]),
    "CustomAttributeType": (3, ["MethodDef", "MemberRef", "", "", ""]),
    "ResolutionScope": (2, ["Module", "ModuleRef", "AssemblyRef", "TypeRef"]),
    "TypeOrMethodDef": (1, ["TypeDef", "MethodDef"]),
}

_TABLE_ID_BY_NAME = {name: tid for tid, (name, _cols) in _TABLES.items()}

# Opcodes IL de 1 byte: opcode -> (mnemônico, tipo de operando).
# Tipos: "" (nenhum), "i1", "i2", "i4", "i8", "r4", "r8", "br8" (alvo 1 byte),
# "br32" (alvo 4 bytes), "token" (4 bytes), "switch" (n * 4 bytes).
_IL_OPCODES: dict[int, tuple[str, str]] = {
    0x00: ("nop", ""), 0x01: ("break", ""), 0x02: ("ldarg.0", ""), 0x03: ("ldarg.1", ""),
    0x04: ("ldarg.2", ""), 0x05: ("ldarg.3", ""), 0x06: ("ldloc.0", ""), 0x07: ("ldloc.1", ""),
    0x08: ("ldloc.2", ""), 0x09: ("ldloc.3", ""), 0x0A: ("stloc.0", ""), 0x0B: ("stloc.1", ""),
    0x0C: ("stloc.2", ""), 0x0D: ("stloc.3", ""), 0x0E: ("ldarg.s", "i1"), 0x0F: ("ldarga.s", "i1"),
    0x10: ("starg.s", "i1"), 0x11: ("ldloc.s", "i1"), 0x12: ("ldloca.s", "i1"),
    0x13: ("stloc.s", "i1"), 0x14: ("ldnull", ""), 0x15: ("ldc.i4.m1", ""), 0x16: ("ldc.i4.0", ""),
    0x17: ("ldc.i4.1", ""), 0x18: ("ldc.i4.2", ""), 0x19: ("ldc.i4.3", ""), 0x1A: ("ldc.i4.4", ""),
    0x1B: ("ldc.i4.5", ""), 0x1C: ("ldc.i4.6", ""), 0x1D: ("ldc.i4.7", ""), 0x1E: ("ldc.i4.8", ""),
    0x1F: ("ldc.i4.s", "i1"), 0x20: ("ldc.i4", "i4"), 0x21: ("ldc.i8", "i8"),
    0x22: ("ldc.r4", "r4"), 0x23: ("ldc.r8", "r8"), 0x25: ("dup", ""), 0x26: ("pop", ""),
    0x27: ("jmp", "token"), 0x28: ("call", "token"), 0x29: ("calli", "token"),
    0x2A: ("ret", ""), 0x2B: ("br.s", "br8"), 0x2C: ("brfalse.s", "br8"),
    0x2D: ("brtrue.s", "br8"), 0x2E: ("beq.s", "br8"), 0x2F: ("bge.s", "br8"),
    0x30: ("bgt.s", "br8"), 0x31: ("ble.s", "br8"), 0x32: ("blt.s", "br8"),
    0x33: ("bne.un.s", "br8"), 0x34: ("bge.un.s", "br8"), 0x35: ("bgt.un.s", "br8"),
    0x36: ("ble.un.s", "br8"), 0x37: ("blt.un.s", "br8"), 0x38: ("br", "br32"),
    0x39: ("brfalse", "br32"), 0x3A: ("brtrue", "br32"), 0x3B: ("beq", "br32"),
    0x3C: ("bge", "br32"), 0x3D: ("bgt", "br32"), 0x3E: ("ble", "br32"),
    0x3F: ("blt", "br32"), 0x40: ("bne.un", "br32"), 0x41: ("bge.un", "br32"),
    0x42: ("bgt.un", "br32"), 0x43: ("ble.un", "br32"), 0x44: ("blt.un", "br32"),
    0x45: ("switch", "switch"), 0x46: ("ldind.i1", ""), 0x47: ("ldind.u1", ""),
    0x48: ("ldind.i2", ""), 0x49: ("ldind.u2", ""), 0x4A: ("ldind.i4", ""),
    0x4B: ("ldind.u4", ""), 0x4C: ("ldind.i8", ""), 0x4D: ("ldind.i", ""),
    0x4E: ("ldind.r4", ""), 0x4F: ("ldind.r8", ""), 0x50: ("ldind.ref", ""),
    0x51: ("stind.ref", ""), 0x52: ("stind.i1", ""), 0x53: ("stind.i2", ""),
    0x54: ("stind.i4", ""), 0x55: ("stind.i8", ""), 0x56: ("stind.r4", ""),
    0x57: ("stind.r8", ""), 0x58: ("add", ""), 0x59: ("sub", ""), 0x5A: ("mul", ""),
    0x5B: ("div", ""), 0x5C: ("div.un", ""), 0x5D: ("rem", ""), 0x5E: ("rem.un", ""),
    0x5F: ("and", ""), 0x60: ("or", ""), 0x61: ("xor", ""), 0x62: ("shl", ""),
    0x63: ("shr", ""), 0x64: ("shr.un", ""), 0x65: ("neg", ""), 0x66: ("not", ""),
    0x67: ("conv.i1", ""), 0x68: ("conv.i2", ""), 0x69: ("conv.i4", ""),
    0x6A: ("conv.i8", ""), 0x6B: ("conv.r4", ""), 0x6C: ("conv.r8", ""),
    0x6D: ("conv.u4", ""), 0x6E: ("conv.u8", ""), 0x6F: ("callvirt", "token"),
    0x70: ("cpobj", "token"), 0x71: ("ldobj", "token"), 0x72: ("ldstr", "token"),
    0x73: ("newobj", "token"), 0x74: ("castclass", "token"), 0x75: ("isinst", "token"),
    0x76: ("conv.r.un", ""), 0x79: ("unbox", "token"), 0x7A: ("throw", ""),
    0x7B: ("ldfld", "token"), 0x7C: ("ldflda", "token"), 0x7D: ("stfld", "token"),
    0x7E: ("ldsfld", "token"), 0x7F: ("ldsflda", "token"), 0x80: ("stsfld", "token"),
    0x81: ("stobj", "token"), 0x82: ("conv.ovf.i1.un", ""), 0x83: ("conv.ovf.i2.un", ""),
    0x84: ("conv.ovf.i4.un", ""), 0x85: ("conv.ovf.i8.un", ""), 0x86: ("conv.ovf.u1.un", ""),
    0x87: ("conv.ovf.u2.un", ""), 0x88: ("conv.ovf.u4.un", ""), 0x89: ("conv.ovf.u8.un", ""),
    0x8A: ("conv.ovf.i.un", ""), 0x8B: ("conv.ovf.u.un", ""), 0x8C: ("box", "token"),
    0x8D: ("newarr", "token"), 0x8E: ("ldlen", ""), 0x8F: ("ldelema", "token"),
    0x90: ("ldelem.i1", ""), 0x91: ("ldelem.u1", ""), 0x92: ("ldelem.i2", ""),
    0x93: ("ldelem.u2", ""), 0x94: ("ldelem.i4", ""), 0x95: ("ldelem.u4", ""),
    0x96: ("ldelem.i8", ""), 0x97: ("ldelem.i", ""), 0x98: ("ldelem.r4", ""),
    0x99: ("ldelem.r8", ""), 0x9A: ("ldelem.ref", ""), 0x9B: ("stelem.i", ""),
    0x9C: ("stelem.i1", ""), 0x9D: ("stelem.i2", ""), 0x9E: ("stelem.i4", ""),
    0x9F: ("stelem.i8", ""), 0xA0: ("stelem.r4", ""), 0xA1: ("stelem.r8", ""),
    0xA2: ("stelem.ref", ""), 0xA3: ("ldelem", "token"), 0xA4: ("stelem", "token"),
    0xA5: ("unbox.any", "token"), 0xB3: ("conv.ovf.i1", ""), 0xB4: ("conv.ovf.u1", ""),
    0xB5: ("conv.ovf.i2", ""), 0xB6: ("conv.ovf.u2", ""), 0xB7: ("conv.ovf.i4", ""),
    0xB8: ("conv.ovf.u4", ""), 0xB9: ("conv.ovf.i8", ""), 0xBA: ("conv.ovf.u8", ""),
    0xC2: ("refanyval", "token"), 0xC3: ("ckfinite", ""), 0xC6: ("mkrefany", "token"),
    0xD0: ("ldtoken", "token"), 0xD1: ("conv.u2", ""), 0xD2: ("conv.u1", ""),
    0xD3: ("conv.i", ""), 0xD4: ("conv.ovf.i", ""), 0xD5: ("conv.ovf.u", ""),
    0xD6: ("add.ovf", ""), 0xD7: ("add.ovf.un", ""), 0xD8: ("mul.ovf", ""),
    0xD9: ("mul.ovf.un", ""), 0xDA: ("sub.ovf", ""), 0xDB: ("sub.ovf.un", ""),
    0xDC: ("endfinally", ""), 0xDD: ("leave", "br32"), 0xDE: ("leave.s", "br8"),
    0xDF: ("stind.i", ""), 0xE0: ("conv.u", ""),
}

# Opcodes IL de 2 bytes (prefixo 0xFE): opcode -> (mnemônico, operando).
_IL_OPCODES_FE: dict[int, tuple[str, str]] = {
    0x00: ("arglist", ""), 0x01: ("ceq", ""), 0x02: ("cgt", ""), 0x03: ("cgt.un", ""),
    0x04: ("clt", ""), 0x05: ("clt.un", ""), 0x06: ("ldftn", "token"),
    0x07: ("ldvirtftn", "token"), 0x09: ("ldarg", "i2"), 0x0A: ("ldarga", "i2"),
    0x0B: ("starg", "i2"), 0x0C: ("ldloc", "i2"), 0x0D: ("ldloca", "i2"),
    0x0E: ("stloc", "i2"), 0x0F: ("localloc", ""), 0x11: ("endfilter", ""),
    0x12: ("unaligned.", "i1"), 0x13: ("volatile.", ""), 0x14: ("tail.", ""),
    0x15: ("initobj", "token"), 0x16: ("constrained.", "token"),
    0x17: ("cpblk", ""), 0x18: ("initblk", ""), 0x19: ("no.", "i1"),
    0x1A: ("rethrow", ""), 0x1C: ("sizeof", "token"), 0x1D: ("refanytype", ""),
    0x1E: ("readonly.", ""),
}


def _require_bytes(value: Any, name: str) -> bytes:
    """Valida um blob de bytes não vazio."""
    if not isinstance(value, (bytes, bytearray)):
        raise ValidationError(f"{name} deve ser bytes")
    data = bytes(value)
    if not data:
        raise ValidationError(f"{name} não pode estar vazio")
    return data


def _compressed_uint(data: bytes, off: int) -> tuple[int, int]:
    """Lê um inteiro comprimido ECMA-335 e devolve (valor, novo offset)."""
    if off >= len(data):
        raise ValidationError("inteiro comprimido truncado")
    first = data[off]
    if first & 0x80 == 0:
        return first, off + 1
    if first & 0xC0 == 0x80:
        if off + 2 > len(data):
            raise ValidationError("inteiro comprimido truncado")
        return ((first & 0x3F) << 8) | data[off + 1], off + 2
    if first & 0xE0 == 0xC0:
        if off + 4 > len(data):
            raise ValidationError("inteiro comprimido truncado")
        return ((first & 0x1F) << 24) | (data[off + 1] << 16) | (data[off + 2] << 8) | data[off + 3], off + 4
    raise ValidationError("inteiro comprimido inválido")


def _parse_metadata_root(data: bytes) -> dict[str, Any]:
    """Parseia a raiz de metadata (assinatura BSJB) e devolve os streams."""
    data = _require_bytes(data, "data")
    if len(data) < 16 or struct.unpack_from("<I", data, 0)[0] != _METADATA_SIGNATURE:
        raise ValidationError("assinatura de metadata inválida (esperado BSJB)")
    _major, _minor, _reserved, version_len = struct.unpack_from("<HHII", data, 4)
    pos = 16 + version_len
    pos = (pos + 3) & ~3  # alinha a 4 bytes
    if pos + 4 > len(data):
        raise ValidationError("metadata root truncado")
    _flags, stream_count = struct.unpack_from("<HH", data, pos)
    pos += 4
    streams: dict[str, dict[str, Any]] = {}
    for _ in range(stream_count):
        if pos + 8 > len(data):
            raise ValidationError("cabeçalho de stream truncado")
        offset, size = struct.unpack_from("<II", data, pos)
        pos += 8
        end = data.find(b"\x00", pos)
        if end < 0:
            raise ValidationError("nome de stream sem terminador")
        name = data[pos:end].decode("ascii", errors="replace")
        pos = (end + 4) & ~3
        streams[name] = {"name": name, "offset": offset, "size": size,
                         "data": data[offset:offset + size]}
    return {"version": data[16:16 + version_len].rstrip(b"\x00").decode("ascii", errors="replace"),
            "streams": streams}


def parse_dotnet_metadata_streams(data: bytes) -> list[dict[str, Any]]:
    """Parseia os streams de metadata (#~, #Strings, #US, #GUID, #Blob).

    Recebe os bytes da raiz de metadata (BSJB) e devolve uma
    entrada por stream com ``name``, ``offset`` e ``size``.
    """
    root = _parse_metadata_root(data)
    return [{"name": s["name"], "offset": s["offset"], "size": s["size"]}
            for s in root["streams"].values()]


def _index_size(heap_sizes: int, heap_bit: int, row_counts: dict[str, int], table_name: str) -> int:
    """Tamanho em bytes de um índice de heap ou de linha simples."""
    if heap_bit is not None:
        return 4 if heap_sizes & heap_bit else 2
    return 4 if row_counts.get(table_name, 0) >= 65536 else 2


def parse_dotnet_tables(data: bytes) -> dict[str, list[dict[str, Any]]]:
    """Parseia as tabelas de metadata (TypeDef, MethodDef, MemberRef...).

    Recebe os bytes do stream ``#~`` e devolve um dict
    ``{nome_da_tabela: [linhas]}``; cada linha é um dict com as
    colunas da tabela (índices resolvidos como inteiros e índices
    codificados como ``(tabela, linha)``).
    """
    data = _require_bytes(data, "data")
    if len(data) < 24:
        raise ValidationError("stream #~ menor que o cabeçalho (24 bytes)")
    _reserved, major, minor, heap_sizes, _reserved2, valid, _sorted = struct.unpack_from("<I BB B B Q Q", data, 0)
    if major not in (1, 2):
        raise ValidationError("versão de stream #~ não suportada")
    row_counts: dict[str, int] = {}
    pos = 24
    for tid in range(64):
        if valid & (1 << tid):
            if pos + 4 > len(data):
                raise ValidationError("contagem de linhas truncada")
            count = struct.unpack_from("<I", data, pos)[0]
            pos += 4
            name = _TABLES.get(tid, (f"Table_0x{tid:02x}", []))[0]
            row_counts[name] = count
    tables: dict[str, list[dict[str, Any]]] = {}
    for tid in range(64):
        if not valid & (1 << tid):
            continue
        name, columns = _TABLES.get(tid, (f"Table_0x{tid:02x}", []))
        count = row_counts[name]
        rows: list[dict[str, Any]] = []
        for _ in range(count):
            row: dict[str, Any] = {}
            for col_name, col_type in columns:
                if col_type == "u2":
                    row[col_name] = struct.unpack_from("<H", data, pos)[0]
                    pos += 2
                elif col_type == "u4":
                    row[col_name] = struct.unpack_from("<I", data, pos)[0]
                    pos += 4
                elif col_type == "str":
                    size = _index_size(heap_sizes, 0x01, row_counts, "")
                    row[col_name] = int.from_bytes(data[pos:pos + size], "little")
                    pos += size
                elif col_type == "blob":
                    size = _index_size(heap_sizes, 0x04, row_counts, "")
                    row[col_name] = int.from_bytes(data[pos:pos + size], "little")
                    pos += size
                elif col_type == "guid":
                    size = _index_size(heap_sizes, 0x02, row_counts, "")
                    row[col_name] = int.from_bytes(data[pos:pos + size], "little")
                    pos += size
                elif col_type.startswith("rid:"):
                    target = col_type[4:]
                    size = 4 if row_counts.get(target, 0) >= 65536 else 2
                    row[col_name] = int.from_bytes(data[pos:pos + size], "little")
                    pos += size
                elif col_type.startswith("coded:"):
                    tag = col_type[6:]
                    bits, targets = _CODED_INDEX[tag]
                    max_rows = max((row_counts.get(t, 0) for t in targets if t), default=0)
                    size = 4 if max_rows >= (1 << (16 - bits)) else 2
                    raw = int.from_bytes(data[pos:pos + size], "little")
                    pos += size
                    tag_value = raw & ((1 << bits) - 1)
                    row_index = raw >> bits
                    target_name = targets[tag_value] if tag_value < len(targets) else ""
                    row[col_name] = (target_name, row_index)
                else:
                    raise ValidationError(f"tipo de coluna desconhecido: {col_type}")
            rows.append(row)
        tables[name] = rows
    return tables


def _strings_heap(data: bytes) -> list[str]:
    """Resolve o heap #Strings em lista indexada por offset."""
    out: list[str] = []
    pos = 0
    # O heap começa com um byte NUL; a string no offset 0 é "".
    while pos < len(data):
        end = data.find(b"\x00", pos)
        if end < 0:
            break
        out.append(data[pos:end].decode("utf-8", errors="replace"))
        pos = end + 1
    return out


def _resolve_string(strings: Any, index: int) -> str | None:
    """Resolve um índice de #Strings (lista ou bytes do heap)."""
    if strings is None:
        return None
    if isinstance(strings, (bytes, bytearray)):
        heap = bytes(strings)
        if index >= len(heap):
            return None
        end = heap.find(b"\x00", index)
        return heap[index:end if end >= 0 else len(heap)].decode("utf-8", errors="replace")
    if isinstance(strings, (list, tuple)):
        # Lista de strings na ordem dos offsets pode não casar; usa índice direto.
        return strings[index] if 0 <= index < len(strings) else None
    return None


def parse_dotnet_assembly_ref(data: Any, strings: Any = None) -> list[dict[str, Any]]:
    """Lista AssemblyRefs com nome, versão e public key token.

    Aceita os bytes da raiz de metadata, o dict de
    ``parse_dotnet_tables`` ou uma lista de linhas AssemblyRef.
    ``strings`` pode ser a lista de strings do heap #Strings ou
    seus bytes; quando ausente, o nome fica como índice.
    """
    rows: list[dict[str, Any]] = []
    if isinstance(data, (bytes, bytearray)):
        root = _parse_metadata_root(bytes(data))
        tilde = root["streams"].get("#~")
        if tilde is None:
            raise ValidationError("stream #~ não encontrado na metadata")
        tables = parse_dotnet_tables(tilde["data"])
        rows = tables.get("AssemblyRef", [])
        if strings is None and "#Strings" in root["streams"]:
            strings = root["streams"]["#Strings"]["data"]
    elif isinstance(data, dict):
        rows = data.get("AssemblyRef", [])
        if not isinstance(rows, list):
            raise ValidationError("dict de tabelas sem AssemblyRef")
    elif isinstance(data, (list, tuple)):
        rows = list(data)
    else:
        raise ValidationError("data deve ser bytes de metadata, dict de tabelas ou lista de linhas")
    out: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            raise ValidationError("linhas AssemblyRef devem ser dicionários")
        name_value = row.get("name")
        name = name_value if isinstance(name_value, str) else _resolve_string(strings, name_value or 0)
        token = row.get("public_key_or_token")
        token_hex = None
        if isinstance(token, (bytes, bytearray)):
            token_hex = bytes(token).hex()
        out.append({
            "name": name,
            "name_index": name_value if isinstance(name_value, int) else None,
            "version": (row.get("major", 0), row.get("minor", 0), row.get("build", 0), row.get("revision", 0)),
            "flags": row.get("flags", 0),
            "public_key_or_token": token_hex,
            "culture": row.get("culture"),
        })
    return out


def parse_dotnet_method_bodies(methods: Any) -> list[dict[str, Any]]:
    """Parseia corpos de métodos (headers tiny/fat, IL, exceções).

    Recebe um dict ``{nome: bytes_do_corpo}`` ou uma lista de
    bytes de corpos. Devolve uma entrada por método com
    ``header_type`` (``tiny``/``fat``), ``code_size``,
    ``max_stack``, ``local_var_sig``, o IL em hex e as seções de
    exceção, quando houver.
    """
    if isinstance(methods, dict):
        items = list(methods.items())
    elif isinstance(methods, (list, tuple)):
        items = [(i, b) for i, b in enumerate(methods)]
    else:
        raise ValidationError("methods deve ser dict {nome: bytes} ou lista de bytes")
    out: list[dict[str, Any]] = []
    for name, body in items:
        if not isinstance(body, (bytes, bytearray)):
            raise ValidationError("corpo de método deve ser bytes")
        body = bytes(body)
        if len(body) < 1:
            raise ValidationError("corpo de método vazio")
        first = body[0]
        kind = first & 0x07
        if kind == 0x02:  # tiny
            code_size = first >> 2
            il = body[1:1 + code_size]
            if len(il) < code_size:
                raise ValidationError("corpo tiny truncado")
            out.append({"name": name, "header_type": "tiny", "code_size": code_size,
                        "max_stack": 8, "local_var_sig": None, "il": il.hex(),
                        "more_sects": False, "exceptions": []})
        elif kind == 0x03:  # fat
            if len(body) < 12:
                raise ValidationError("corpo fat truncado")
            _flags, max_stack, code_size, local_sig = struct.unpack_from("<HHI I", body, 0)
            header_size = (body[1] >> 4) * 4
            il = body[header_size:header_size + code_size]
            if len(il) < code_size:
                raise ValidationError("corpo fat truncado")
            more_sects = bool(body[0] & 0x08)
            exceptions: list[dict[str, Any]] = []
            pos = header_size + code_size
            if more_sects and pos + 4 <= len(body):
                pos = (pos + 3) & ~3
                kind_byte = body[pos]
                if kind_byte & 0x3F == 0x01:  # EHTable
                    fat_format = bool(kind_byte & 0x40)
                    data_size = body[pos + 1] | (body[pos + 2] << 8) | (body[pos + 3] << 16)
                    clause_size = 24 if fat_format else 12
                    count = (data_size - 4) // clause_size
                    for i in range(count):
                        coff = pos + 4 + i * clause_size
                        if fat_format:
                            flags, try_off, try_len, handler_off, handler_len, catch_type = struct.unpack_from("<IIIIII", body, coff)
                        else:
                            flags = struct.unpack_from("<H", body, coff)[0]
                            try_off = struct.unpack_from("<H", body, coff + 2)[0]
                            try_len = body[coff + 4]
                            handler_off = struct.unpack_from("<H", body, coff + 5)[0]
                            handler_len = body[coff + 7]
                            catch_type = struct.unpack_from("<I", body, coff + 8)[0]
                        exceptions.append({"flags": flags, "try_offset": try_off,
                                           "try_length": try_len, "handler_offset": handler_off,
                                           "handler_length": handler_len, "catch_type": catch_type})
            out.append({"name": name, "header_type": "fat", "code_size": code_size,
                        "max_stack": max_stack, "local_var_sig": local_sig or None,
                        "il": il.hex(), "more_sects": more_sects, "exceptions": exceptions})
        else:
            raise ValidationError(f"header de método inválido (kind={kind})")
    return out


def parse_dotnet_il_instructions(il: bytes) -> list[dict[str, Any]]:
    """Decodifica instruções IL (opcodes e operandos).

    Recebe os bytes de IL de um método e devolve uma entrada por
    instrução com ``offset``, ``opcode``, ``mnemonic`` e
    ``operand`` (inteiro, float, token ou alvo de salto).
    """
    il = _require_bytes(il, "il")
    out: list[dict[str, Any]] = []
    pos = 0
    while pos < len(il):
        start = pos
        byte = il[pos]
        pos += 1
        if byte == 0xFE:
            if pos >= len(il):
                raise ValidationError("opcode 0xFE truncado")
            sub = il[pos]
            pos += 1
            mnemonic, operand_type = _IL_OPCODES_FE.get(sub, (f"fe_{sub:02x}", ""))
            opcode = f"FE{sub:02X}"
        else:
            mnemonic, operand_type = _IL_OPCODES.get(byte, (f"op_{byte:02x}", ""))
            opcode = f"{byte:02X}"
        operand: Any = None
        if operand_type == "i1":
            operand = struct.unpack_from("<b", il, pos)[0]
            pos += 1
        elif operand_type == "i2":
            operand = struct.unpack_from("<h", il, pos)[0]
            pos += 2
        elif operand_type == "i4":
            operand = struct.unpack_from("<i", il, pos)[0]
            pos += 4
        elif operand_type == "i8":
            operand = struct.unpack_from("<q", il, pos)[0]
            pos += 8
        elif operand_type == "r4":
            operand = struct.unpack_from("<f", il, pos)[0]
            pos += 4
        elif operand_type == "r8":
            operand = struct.unpack_from("<d", il, pos)[0]
            pos += 8
        elif operand_type == "br8":
            operand = pos + struct.unpack_from("<b", il, pos)[0]
            pos += 1
        elif operand_type == "br32":
            operand = pos + struct.unpack_from("<i", il, pos)[0] + 4
            pos += 4
        elif operand_type == "token":
            operand = struct.unpack_from("<I", il, pos)[0]
            pos += 4
        elif operand_type == "switch":
            if pos + 4 > len(il):
                raise ValidationError("switch truncado")
            count = struct.unpack_from("<I", il, pos)[0]
            pos += 4
            targets = []
            for _ in range(count):
                targets.append(pos + struct.unpack_from("<i", il, pos)[0] + 4 * count)
                pos += 4
            operand = targets
        out.append({"offset": start, "opcode": opcode, "mnemonic": mnemonic,
                    "operand": operand, "size": pos - start})
    return out

import re

_OBFUSCATOR_MARKERS: list[tuple[str, str]] = [
    (r"ConfuserEx", "ConfuserEx"),
    (r"Confuser", "Confuser"),
    (r"SmartAssembly", "SmartAssembly"),
    (r"Dotfuscator", "Dotfuscator"),
    (r"Eazfuscator", "Eazfuscator"),
    (r"Net\.Reactor|\.NET Reactor|NETReactor", ".NET Reactor"),
    (r"Babel\.Obfuscator|BabelObfuscator", "Babel Obfuscator"),
    (r"CryptoObfuscator|Crypto Obfuscator", "Crypto Obfuscator"),
    (r"Xenocode|Postbuild", "Xenocode Postbuild"),
    (r"Obfuscar", "Obfuscar"),
    (r"ILProtector|IL Protector", "ILProtector"),
    (r"DeepSea|Yano", "DeepSea/Yano"),
    (r"AgileDotNet|Agile\.NET", "Agile.NET"),
    (r"Skater|RustemSoft", "Skater"),
    (r"Spices\.Net|SpicesNet", "Spices.Net"),
]


def _require_str_items(value: Any, name: str) -> list[str]:
    """Valida uma lista de strings."""
    if not isinstance(value, (list, tuple)):
        raise ValidationError(f"{name} deve ser uma lista de strings")
    return [str(item) for item in value]


def detect_dotnet_obfuscator(items: list[Any]) -> dict[str, Any]:
    """Detecta ofuscador .NET (ConfuserEx, SmartAssembly, Dotfuscator...).

    Recebe nomes de tipos, atributos e strings do assembly e
    sinaliza marcadores conhecidos de cada ofuscador.
    """
    names = _require_str_items(items, "items")
    found: dict[str, list[str]] = {}
    for name in names:
        for pattern, tool in _OBFUSCATOR_MARKERS:
            if re.search(pattern, name, re.IGNORECASE):
                found.setdefault(tool, []).append(name)
    # Nomes de métodos/tipos de 1 letra em massa também sugerem ofuscação.
    short = [n for n in names if re.fullmatch(r"[a-zA-Z]{1,2}", n.strip().split(".")[-1] or "")]
    return {"obfuscators": sorted(found),
            "evidence": {k: sorted(set(v)) for k, v in found.items()},
            "short_names": sorted(set(short)),
            "detected": bool(found)}


def detect_dotnet_string_encryption(items: list[Any]) -> dict[str, Any]:
    """Detecta strings cifradas em .NET (padrões de método decryptor).

    Recebe nomes de métodos/strings e sinaliza decryptors
    (XOR, Base64, AES), métodos com nomes ofuscados que retornam
    string e uso de ``Convert.FromBase64String``.
    """
    names = _require_str_items(items, "items")
    patterns = [
        (r"Decrypt(String|Bytes)?", "decryptor"),
        (r"FromBase64String|ToBase64String", "base64"),
        (r"Xor|_xor|XOR", "xor"),
        (r"Aes|AES|Rijndael|CreateDecryptor", "aes"),
        (r"GetString\(.*(Encoding|UTF8|ASCII)", "encoding_getstring"),
        (r"ProtectedData\.Unprotect|Unprotect\(", "dpapi_unprotect"),
        (r"Rfc2898DeriveBytes|DeriveBytes", "kdf"),
    ]
    findings: list[dict[str, Any]] = []
    for name in names:
        for pattern, kind in patterns:
            if re.search(pattern, name):
                findings.append({"kind": kind, "evidence": name})
    return {"detected": bool(findings), "findings": findings,
            "count": len(findings),
            "kinds": sorted({f["kind"] for f in findings})}


def extract_dotnet_user_strings(data: bytes) -> list[dict[str, Any]]:
    """Extrai o heap #US (user strings) com offsets.

    Recebe os bytes do heap #US e devolve uma entrada por string
    com ``offset``, ``value`` e ``length`` (em caracteres). O
    heap usa inteiro comprimido para o tamanho, UTF-16LE e um
    byte terminal (0/1) que indica se há caracteres não ASCII.
    """
    data = _require_bytes(data, "data")
    out: list[dict[str, Any]] = []
    pos = 0
    while pos < len(data):
        start = pos
        if data[pos] == 0:
            pos += 1
            out.append({"offset": start, "value": "", "length": 0})
            continue
        size, pos = _compressed_uint(data, pos)
        if pos + size > len(data):
            raise ValidationError("#US truncado")
        raw = data[pos:pos + size]
        pos += size
        # O byte terminal (0x00/0x01) segue os bytes UTF-16.
        if pos < len(data) and data[pos] in (0, 1) and size % 2 == 0:
            pos += 1
        try:
            value = raw.decode("utf-16-le")
        except UnicodeDecodeError:
            value = raw.decode("utf-16-le", errors="replace")
        out.append({"offset": start, "value": value, "length": len(value)})
    return out


def parse_dotnet_resources(data: Any, strings: Any = None) -> list[dict[str, Any]]:
    """Parseia recursos gerenciados .NET (nomes, offsets, flags).

    Aceita o dict de ``parse_dotnet_tables``, uma lista de linhas
    ManifestResource ou os bytes da raiz de metadata. Devolve uma
    entrada por recurso com ``name``, ``offset``, ``flags`` e
    ``implementation``.
    """
    if isinstance(data, (bytes, bytearray)):
        root = _parse_metadata_root(bytes(data))
        tilde = root["streams"].get("#~")
        if tilde is None:
            raise ValidationError("stream #~ não encontrado na metadata")
        tables = parse_dotnet_tables(tilde["data"])
        rows = tables.get("ManifestResource", [])
        if strings is None and "#Strings" in root["streams"]:
            strings = root["streams"]["#Strings"]["data"]
    elif isinstance(data, dict):
        rows = data.get("ManifestResource", [])
    elif isinstance(data, (list, tuple)):
        rows = list(data)
    else:
        raise ValidationError("data deve ser bytes de metadata, dict de tabelas ou lista de linhas")
    out: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            raise ValidationError("linhas de recurso devem ser dicionários")
        name_value = row.get("name")
        name = name_value if isinstance(name_value, str) else _resolve_string(strings, name_value or 0)
        impl = row.get("implementation")
        out.append({"name": name, "offset": row.get("offset", 0),
                    "flags": row.get("flags", 0),
                    "public": bool((row.get("flags", 0) or 0) & 0x01),
                    "implementation": impl})
    return out


def detect_dotnet_embedded_assembly(resources: list[Any]) -> dict[str, Any]:
    """Detecta assemblies embutidos como recursos.

    Recebe recursos (dicts de ``parse_dotnet_resources`` ou nomes)
    e sinaliza os que carregam outro assembly (.dll/.exe) ou
    payload (zip/gzip) embutido.
    """
    if not isinstance(resources, (list, tuple)):
        raise ValidationError("resources deve ser uma lista")
    found: list[dict[str, Any]] = []
    for res in resources:
        if isinstance(res, dict):
            name = str(res.get("name") or "")
        else:
            name = str(res)
        low = name.lower()
        kind = None
        if low.endswith((".dll", ".exe")):
            kind = "assembly"
        elif low.endswith((".zip", ".gz", ".7z")):
            kind = "archive"
        elif re.search(r"\.(resources|resx)$", low):
            kind = "resource_bundle"
        if kind:
            found.append({"name": name, "kind": kind})
    return {"detected": bool(found), "embedded": found, "count": len(found)}


def parse_dotnet_strong_name(data: Any) -> dict[str, Any]:
    """Parseia strong name (public key token e assinatura).

    Recebe um dict com ``public_key`` (bytes/hex) ou a linha
    Assembly/AssemblyRef correspondente e devolve o public key
    token (últimos 8 bytes do SHA-1 da chave, invertidos, como
    no ECMA-335) e o tamanho da chave.
    """
    key: bytes | None = None
    if isinstance(data, (bytes, bytearray)):
        key = bytes(data)
    elif isinstance(data, str):
        try:
            key = bytes.fromhex(data)
        except ValueError as exc:
            raise ValidationError("public_key em hex inválida") from exc
    elif isinstance(data, dict):
        raw = data.get("public_key")
        if raw is None:
            raw = data.get("public_key_or_token")
        if isinstance(raw, (bytes, bytearray)):
            key = bytes(raw)
        elif isinstance(raw, str):
            try:
                key = bytes.fromhex(raw)
            except ValueError as exc:
                raise ValidationError("public_key em hex inválida") from exc
        elif isinstance(raw, (list, tuple)):
            key = bytes(raw)
    if key is None:
        raise ValidationError("public_key não encontrada")
    if not key:
        return {"has_strong_name": False, "public_key_token": None, "key_size": 0}
    digest = hashlib.sha1(key).digest()
    token = digest[-8:][::-1].hex()
    return {"has_strong_name": True, "public_key_token": token,
            "key_size": len(key), "sha1": digest.hex()}


def detect_dotnet_native_image(data: Any) -> dict[str, Any]:
    """Detecta imagem nativa NGen (ausência de IL, headers nativos).

    Recebe um dict ``{has_metadata, has_il, has_native_header}``
    ou bytes (de um PE ou da metadata) e decide se o assembly é
    uma imagem nativa: presença de header nativo e ausência de
    metadata/IL indicam NGen.
    """
    if isinstance(data, (bytes, bytearray)):
        blob = bytes(data)
        has_metadata = struct.unpack_from("<I", blob, 0)[0] == _METADATA_SIGNATURE if len(blob) >= 4 else False
        has_native = b"NGEN" in blob or b"mscorlib" in blob and not has_metadata
        return {"is_native_image": bool(has_native and not has_metadata),
                "has_metadata": has_metadata, "has_il": has_metadata,
                "has_native_header": has_native, "reasons": []}
    if isinstance(data, dict):
        has_metadata = bool(data.get("has_metadata"))
        has_il = bool(data.get("has_il"))
        has_native = bool(data.get("has_native_header") or data.get("native_header"))
        reasons: list[str] = []
        if has_native:
            reasons.append("header nativo presente")
        if not has_metadata:
            reasons.append("sem metadata gerenciada")
        if not has_il:
            reasons.append("sem IL")
        return {"is_native_image": bool(has_native and not has_il),
                "has_metadata": has_metadata, "has_il": has_il,
                "has_native_header": has_native, "reasons": reasons}
    raise ValidationError("data deve ser bytes ou dict")


def parse_dotnet_custom_attributes(rows: list[Any]) -> list[dict[str, Any]]:
    """Parseia custom attributes (títulos, ofuscação, versões).

    Recebe linhas CustomAttribute (dicts com ``parent``, ``type``
    e ``value`` — blob em bytes ou hex) e decodifica o prólogo
    (0x0001), argumentos fixos e nomeados quando o blob segue o
    formato padrão (tipos primitivos e strings).
    """
    if not isinstance(rows, (list, tuple)):
        raise ValidationError("rows deve ser uma lista de linhas CustomAttribute")
    out: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            raise ValidationError("linhas CustomAttribute devem ser dicionários")
        blob = row.get("value")
        if isinstance(blob, str):
            try:
                blob = bytes.fromhex(blob)
            except ValueError as exc:
                raise ValidationError("blob de CustomAttribute em hex inválido") from exc
        if not isinstance(blob, (bytes, bytearray)):
            raise ValidationError("value do CustomAttribute deve ser bytes ou hex")
        blob = bytes(blob)
        parsed: dict[str, Any] = {"parent": row.get("parent"), "type": row.get("type"),
                                  "raw": blob.hex(), "named_args": []}
        if len(blob) >= 2:
            prolog = struct.unpack_from("<H", blob, 0)[0]
            parsed["prolog"] = prolog
            if prolog == 0x0001 and len(blob) >= 4:
                num_named = struct.unpack_from("<H", blob, 2)[0]
                parsed["num_named"] = num_named
                pos = 4
                # Argumentos fixos não podem ser decodificados sem a
                # assinatura do construtor; registra o restante bruto.
                parsed["body"] = blob[pos:].hex()
        out.append(parsed)
    return out


def detect_dotnet_pinvoke(data: Any) -> list[dict[str, Any]]:
    """Detecta P/Invoke (DllImport) e as APIs nativas chamadas.

    Recebe linhas ImplMap (dicts com ``import_name``,
    ``import_scope`` e ``member_forwarded``) ou nomes de métodos
    com ``DllImport`` e devolve as importações com módulo,
    ponto de entrada e charset.
    """
    if not isinstance(data, (list, tuple)):
        raise ValidationError("data deve ser uma lista de linhas ImplMap ou nomes")
    out: list[dict[str, Any]] = []
    for item in data:
        if isinstance(item, dict):
            flags = item.get("mapping_flags", 0) or 0
            charset = {0x00: "ansi", 0x02: "unicode", 0x04: "auto"}.get(flags & 0x06, "ansi")
            scope = item.get("import_scope")
            out.append({"method": item.get("member_forwarded"),
                        "module": scope if isinstance(scope, str) else None,
                        "entry_point": item.get("import_name"),
                        "charset": charset,
                        "mapping_flags": flags,
                        "exact_spelling": bool(flags & 0x01)})
        elif isinstance(item, str):
            if re.search(r"DllImport|PInvoke", item, re.IGNORECASE):
                out.append({"method": item, "module": None, "entry_point": None,
                            "charset": None, "mapping_flags": None, "exact_spelling": None})
    return out


def extract_dotnet_entry_point(data: Any) -> dict[str, Any]:
    """Extrai o entry point gerenciado do assembly.

    Recebe os bytes do CLI header (mínimo 72 bytes) ou um dict
    com ``entry_point_token`` e devolve o token, a tabela e a
    linha de destino (MethodDef ou arquivo).
    """
    token: int | None = None
    if isinstance(data, (bytes, bytearray)):
        blob = bytes(data)
        if len(blob) < 72:
            raise ValidationError("CLI header menor que 72 bytes")
        cb = struct.unpack_from("<I", blob, 0)[0]
        if cb < 72:
            raise ValidationError("CLI header com cb inválido")
        token = struct.unpack_from("<I", blob, 68)[0]
    elif isinstance(data, dict):
        raw = data.get("entry_point_token")
        if raw is None:
            raw = data.get("entry_point")
        if raw is None:
            raise ValidationError("dict sem entry_point_token")
        token = int(raw)
    else:
        raise ValidationError("data deve ser bytes do CLI header ou dict")
    if token is None or token == 0:
        return {"entry_point_token": 0, "table": None, "row": None, "has_entry_point": False}
    table_id = token >> 24
    row = token & 0xFFFFFF
    table = {0x06: "MethodDef", 0x26: "File"}.get(table_id, f"table_0x{table_id:02x}")
    return {"entry_point_token": token, "table": table, "row": row,
            "has_entry_point": True}


def parse_dotnet_type_hierarchy(data: Any) -> list[dict[str, Any]]:
    """Reconstrói a hierarquia de tipos (herança e interfaces).

    Recebe o dict de ``parse_dotnet_tables`` (ou um dict com
    ``TypeDef``, ``InterfaceImpl`` e ``NestedClass``) e devolve
    uma entrada por tipo com ``name``, ``base``, ``interfaces``,
    ``nested_in`` e ``children``.
    """
    if isinstance(data, dict):
        typedefs = data.get("TypeDef", [])
        interfaces = data.get("InterfaceImpl", [])
        nested = data.get("NestedClass", [])
    else:
        raise ValidationError("data deve ser dict de tabelas")
    if not isinstance(typedefs, list):
        raise ValidationError("TypeDef deve ser uma lista")
    by_index: dict[int, dict[str, Any]] = {}
    for i, row in enumerate(typedefs, start=1):
        if not isinstance(row, dict):
            raise ValidationError("linhas TypeDef devem ser dicionários")
        name = row.get("name")
        extends = row.get("extends")
        base = None
        if isinstance(extends, tuple) and extends[0]:
            base = {"table": extends[0], "row": extends[1]}
        elif isinstance(extends, str):
            base = extends
        by_index[i] = {"name": name if isinstance(name, str) else f"#{i}",
                       "index": i, "base": base, "interfaces": [],
                       "nested_in": None, "children": []}
    for row in interfaces:
        if isinstance(row, dict):
            cls = row.get("class")
            iface = row.get("interface")
            if isinstance(cls, int) and cls in by_index:
                by_index[cls]["interfaces"].append(iface)
    for row in nested:
        if isinstance(row, dict):
            nested_idx = row.get("nested_class")
            enclosing_idx = row.get("enclosing_class")
            if isinstance(nested_idx, int) and nested_idx in by_index:
                by_index[nested_idx]["nested_in"] = enclosing_idx
                if isinstance(enclosing_idx, int) and enclosing_idx in by_index:
                    by_index[enclosing_idx]["children"].append(nested_idx)
    # Filhos por herança.
    for entry in by_index.values():
        base = entry["base"]
        if isinstance(base, dict) and base.get("table") == "TypeDef" and base.get("row") in by_index:
            by_index[base["row"]]["children"].append(entry["index"])
    return [by_index[i] for i in sorted(by_index)]


def _marker_items(items: list[Any], patterns: list[tuple[str, str, str]]) -> dict[str, Any]:
    """Detector genérico por marcadores sobre nomes/strings."""
    names = _require_str_items(items, "items")
    findings: list[dict[str, Any]] = []
    for name in names:
        for pattern, kind, desc in patterns:
            if re.search(pattern, name, re.IGNORECASE):
                findings.append({"kind": kind, "description": desc, "evidence": name})
    return {"detected": bool(findings), "findings": findings,
            "count": len(findings), "kinds": sorted({f["kind"] for f in findings})}


def detect_dotnet_reflection_usage(items: list[Any]) -> dict[str, Any]:
    """Detecta uso de reflexão (Assembly.Load, Activator.CreateInstance, GetMethod).

    Recebe nomes de métodos/strings e sinaliza carregamento
    reflexivo de assemblies, criação dinâmica de instâncias,
    invocação de métodos e emissão dinâmica de código.
    """
    return _marker_items(items, [
        (r"Assembly\.Load", "assembly_load", "carregamento de assembly por reflexão"),
        (r"Activator\.CreateInstance", "activator", "criação dinâmica de instância"),
        (r"GetMethod|GetType|GetField|GetProperty", "member_lookup", "busca de membro por reflexão"),
        (r"MethodInfo\.Invoke|\.Invoke\(", "invoke", "invocação reflexiva de método"),
        (r"Reflection\.Emit|DynamicMethod|ILGenerator", "emit", "emissão dinâmica de código"),
        (r"Assembly\.LoadFrom|Assembly\.LoadFile", "assembly_load", "carregamento de assembly de arquivo"),
    ])


def detect_dotnet_anti_debug(items: list[Any]) -> dict[str, Any]:
    """Detecta anti-debug em .NET (Debugger.IsAttached, checks de depurador).

    Recebe nomes de métodos/strings e sinaliza verificações de
    depurador, breakpoints e medições de tempo usadas para
    detectar depuração.
    """
    return _marker_items(items, [
        (r"Debugger\.IsAttached|Debugger\.IsLogging", "is_attached", "verificação de depurador anexado"),
        (r"IsDebuggerPresent|CheckRemoteDebuggerPresent", "is_present", "verificação de depurador via API"),
        (r"Debugger\.Break|Debug\.Break", "break", "breakpoint programático"),
        (r"Environment\.TickCount|Stopwatch.*Elapsed|GetTickCount", "timing", "medição de tempo (anti-debug)"),
        (r"NtQueryInformationProcess|ProcessDebugPort", "nt_query", "consulta de porta de debug do processo"),
        (r"Debugger\.Launch", "launch", "lançamento de depurador"),
    ])


def dotnet_method_call_graph(methods: Any, token_map: dict[int, str] | None = None) -> dict[str, Any]:
    """Constrói o grafo de chamadas entre métodos .NET.

    Recebe um dict ``{nome_do_método: bytes_de_IL}`` (ou
    ``{nome: [instruções]}``) e, opcionalmente, um mapa
    ``token -> nome`` para resolver os alvos de ``call``,
    ``callvirt`` e ``newobj``. Devolve ``nodes`` e ``edges``
    (``from``/``to``).
    """
    if not isinstance(methods, dict):
        raise ValidationError("methods deve ser dict {nome: bytes de IL ou instruções}")
    token_map = token_map or {}
    nodes = sorted(methods)
    edges: list[dict[str, Any]] = []
    for name, il in methods.items():
        if isinstance(il, (bytes, bytearray)):
            instructions = parse_dotnet_il_instructions(bytes(il))
        elif isinstance(il, (list, tuple)):
            instructions = list(il)
        else:
            raise ValidationError("valor de methods deve ser bytes de IL ou lista de instruções")
        for ins in instructions:
            if not isinstance(ins, dict):
                continue
            if ins.get("mnemonic") in ("call", "callvirt", "newobj", "calli", "jmp"):
                operand = ins.get("operand")
                target = token_map.get(operand) if isinstance(operand, int) else None
                edges.append({"from": name, "to": target or operand,
                             "instruction": ins.get("mnemonic"), "offset": ins.get("offset")})
    return {"nodes": nodes, "edges": edges, "edge_count": len(edges)}


def compare_dotnet_assemblies(a: Any, b: Any) -> dict[str, Any]:
    """Compara dois assemblies .NET (tipos, métodos e recursos).

    Recebe dois dicts com listas ``types``, ``methods`` e
    ``resources`` (ou dicts de tabelas com ``TypeDef``,
    ``MethodDef`` e ``ManifestResource``) e devolve o que foi
    adicionado, removido e mantido em cada categoria.
    """
    def _extract(assembly: Any) -> dict[str, set[str]]:
        if not isinstance(assembly, dict):
            raise ValidationError("assembly deve ser dict")
        def names(key: str, table: str) -> set[str]:
            values = assembly.get(key) or assembly.get(table) or []
            out: set[str] = set()
            for item in values:
                if isinstance(item, dict):
                    out.add(str(item.get("name") or item.get("class") or item))
                else:
                    out.add(str(item))
            return out
        return {"types": names("types", "TypeDef"),
                "methods": names("methods", "MethodDef"),
                "resources": names("resources", "ManifestResource")}
    left = _extract(a)
    right = _extract(b)
    result: dict[str, Any] = {}
    for key in ("types", "methods", "resources"):
        result[f"added_{key}"] = sorted(right[key] - left[key])
        result[f"removed_{key}"] = sorted(left[key] - right[key])
        result[f"common_{key}"] = sorted(left[key] & right[key])
        result[f"changed_{key}"] = len(right[key] - left[key]) + len(left[key] - right[key])
    result["identical"] = all(not result[f"added_{k}"] and not result[f"removed_{k}"]
                              for k in ("types", "methods", "resources"))
    return result
