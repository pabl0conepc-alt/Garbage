"""Análise de DEX e APK — lote E01, grupo E (malware e engenharia reversa).

Parsers offline e somente leitura do formato DEX (Dalvik Executable),
do AndroidManifest.xml binário (AXML), de assinaturas de APK e de
saída smali do baksmali. Tudo trabalha sobre bytes ou textos já
fornecidos pelo operador; nada acessa rede, dispositivo ou conta.

Limitação LGPD: URLs, nomes de pacote e componentes podem
identificar um aplicativo ou seu autor. As funções tratam apenas
o material que o operador forneceu no âmbito de uma investigação
legítima; nada aqui faz doxxing e nenhum dado restrito é acessado.
Os testes usam apenas fixtures sintéticas inventadas.
"""

from __future__ import annotations

import io
import re
import struct
import zipfile
from typing import Any

from ..errors import ValidationError

__all__ = [
    "parse_dex_map_list",
    "parse_dex_string_ids",
    "parse_dex_type_ids",
    "parse_dex_method_ids",
    "parse_dex_field_ids",
    "parse_dex_proto_ids",
    "parse_dex_class_defs",
    "parse_dex_code_items",
    "parse_dex_annotations",
    "parse_dex_debug_info",
    "parse_apk_manifest_axml",
    "list_apk_permissions",
    "list_apk_components",
    "parse_apk_signatures",
    "detect_apk_obfuscation",
    "analyze_apk_native_libs",
    "detect_apk_dynamic_loading",
    "extract_apk_urls",
    "parse_smali_output",
    "detect_flutter_app",
]

_DEX_HEADER_SIZE = 112
_DEX_MAGICS = (b"dex\n035\x00", b"dex\n036\x00", b"dex\n037\x00", b"dex\n038\x00", b"dex\n039\x00")

_MAP_TYPE_NAMES = {
    0x0000: "header", 0x0001: "string_id", 0x0002: "type_id",
    0x0003: "proto_id", 0x0004: "field_id", 0x0005: "method_id",
    0x0006: "class_def", 0x0007: "call_site_id", 0x0008: "method_handle",
    0x1000: "map_list", 0x1001: "type_list", 0x1002: "annotation_set_ref_list",
    0x1003: "annotation_set", 0x1004: "class_data", 0x1005: "code",
    0x1006: "string_data", 0x1007: "debug_info", 0x1008: "annotation",
    0x1009: "encoded_array", 0x100A: "annotations_directory",
}

_ACCESS_FLAGS = {
    0x1: "public", 0x2: "private", 0x4: "protected", 0x8: "static",
    0x10: "final", 0x20: "synchronized", 0x40: "volatile",
    0x80: "transient", 0x100: "native", 0x200: "interface",
    0x400: "abstract", 0x800: "strict", 0x1000: "synthetic",
    0x4000: "enum", 0x8000: "constructor", 0x10000: "declared_synchronized",
}

_AXML_STRING_POOL = 0x0001
_AXML_RESOURCE_MAP = 0x0180
_AXML_START_NAMESPACE = 0x0100
_AXML_END_NAMESPACE = 0x0101
_AXML_START_ELEMENT = 0x0102
_AXML_END_ELEMENT = 0x0103
_AXML_CDATA = 0x0104


def _require_bytes(value: Any, name: str) -> bytes:
    """Valida um blob de bytes não vazio."""
    if not isinstance(value, (bytes, bytearray)):
        raise ValidationError(f"{name} deve ser bytes")
    data = bytes(value)
    if not data:
        raise ValidationError(f"{name} não pode estar vazio")
    return data


def _u32(data: bytes, off: int) -> int:
    if off + 4 > len(data):
        raise ValidationError(f"offset {off} fora do arquivo")
    return struct.unpack_from("<I", data, off)[0]


def _u16(data: bytes, off: int) -> int:
    if off + 2 > len(data):
        raise ValidationError(f"offset {off} fora do arquivo")
    return struct.unpack_from("<H", data, off)[0]


def _uleb128(data: bytes, off: int) -> tuple[int, int]:
    """Lê um ULEB128 e devolve (valor, novo offset)."""
    result = 0
    shift = 0
    pos = off
    while True:
        if pos >= len(data):
            raise ValidationError("ULEB128 truncado")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            break
        shift += 7
        if shift > 63:
            raise ValidationError("ULEB128 muito longo")
    return result, pos


def _read_mutf8(data: bytes, off: int) -> tuple[str, int]:
    """Lê uma string MUTF-8 terminada em NUL a partir de off."""
    end = data.find(b"\x00", off)
    if end < 0:
        raise ValidationError("string MUTF-8 sem terminador")
    raw = data[off:end]
    # MUTF-8 codifica NUL como 0xC0 0x80; o restante é UTF-8 válido.
    text = raw.replace(b"\xc0\x80", b"\x00").decode("utf-8", errors="replace")
    return text, end + 1


def _dex_header(data: bytes) -> dict[str, int]:
    """Valida o cabeçalho DEX e devolve seus campos."""
    data = _require_bytes(data, "data")
    if len(data) < _DEX_HEADER_SIZE:
        raise ValidationError("arquivo DEX menor que o cabeçalho (112 bytes)")
    if data[:8] not in _DEX_MAGICS:
        raise ValidationError("magic DEX inválido")
    fields = ("file_size", "header_size", "endian_tag", "link_size", "link_off",
              "map_off", "string_ids_size", "string_ids_off", "type_ids_size",
              "type_ids_off", "proto_ids_size", "proto_ids_off", "field_ids_size",
              "field_ids_off", "method_ids_size", "method_ids_off",
              "class_defs_size", "class_defs_off", "data_size", "data_off")
    header = dict(zip(fields, struct.unpack_from("<20I", data, 32)))
    header["version"] = data[4:7].decode("ascii", errors="replace")
    if header["endian_tag"] != 0x12345678:
        raise ValidationError("endian_tag DEX inválido")
    if header["file_size"] > len(data):
        raise ValidationError("file_size do cabeçalho maior que o arquivo")
    return header


def _dex_string_at(data: bytes, header: dict[str, int], index: int) -> str:
    """Resolve o índice de string_ids para o valor da string."""
    size = header["string_ids_size"]
    if index >= size:
        raise ValidationError(f"string_idx {index} fora do intervalo ({size})")
    str_off = _u32(data, header["string_ids_off"] + index * 4)
    _utf16_size, pos = _uleb128(data, str_off)
    text, _ = _read_mutf8(data, pos)
    return text


def _dex_string_table(data: bytes, header: dict[str, int]) -> list[str]:
    """Resolve todas as strings do DEX."""
    return [_dex_string_at(data, header, i) for i in range(header["string_ids_size"])]


def _dex_type_table(data: bytes, header: dict[str, int], strings: list[str]) -> list[str]:
    """Resolve todos os descritores de tipo do DEX."""
    out: list[str] = []
    for i in range(header["type_ids_size"]):
        idx = _u32(data, header["type_ids_off"] + i * 4)
        if idx >= len(strings):
            raise ValidationError(f"type_id {i} aponta para string inválida")
        out.append(strings[idx])
    return out


def parse_dex_map_list(data: bytes) -> list[dict[str, Any]]:
    """Parseia o map_list do DEX (tipos e offsets de cada seção).

    Devolve uma entrada por seção com ``type``, ``type_name``,
    ``size`` e ``offset``.
    """
    data = _require_bytes(data, "data")
    header = _dex_header(data)
    map_off = header["map_off"]
    if map_off == 0 or map_off + 4 > len(data):
        raise ValidationError("map_off ausente ou fora do arquivo")
    count = _u32(data, map_off)
    entries: list[dict[str, Any]] = []
    for i in range(count):
        off = map_off + 4 + i * 12
        if off + 12 > len(data):
            raise ValidationError("map_list truncado")
        type_id, _unused, size, section_off = struct.unpack_from("<HHII", data, off)
        entries.append({
            "type": type_id,
            "type_name": _MAP_TYPE_NAMES.get(type_id, f"unknown_0x{type_id:04x}"),
            "size": size,
            "offset": section_off,
        })
    return entries


def parse_dex_string_ids(data: bytes) -> list[dict[str, Any]]:
    """Parseia string_ids do DEX (todas as strings).

    Devolve uma entrada por string com ``index``, ``offset``,
    ``utf16_size`` e ``value``.
    """
    data = _require_bytes(data, "data")
    header = _dex_header(data)
    out: list[dict[str, Any]] = []
    for i in range(header["string_ids_size"]):
        str_off = _u32(data, header["string_ids_off"] + i * 4)
        utf16_size, pos = _uleb128(data, str_off)
        value, _ = _read_mutf8(data, pos)
        out.append({"index": i, "offset": str_off, "utf16_size": utf16_size, "value": value})
    return out


def parse_dex_type_ids(data: bytes) -> list[dict[str, Any]]:
    """Parseia type_ids do DEX (tipos referenciados).

    Devolve uma entrada por tipo com ``index``, ``descriptor`` e
    ``string_index``.
    """
    data = _require_bytes(data, "data")
    header = _dex_header(data)
    strings = _dex_string_table(data, header)
    types = _dex_type_table(data, header, strings)
    return [{"index": i, "descriptor": desc,
             "string_index": _u32(data, header["type_ids_off"] + i * 4)}
            for i, desc in enumerate(types)]


def parse_dex_proto_ids(data: bytes) -> list[dict[str, Any]]:
    """Parseia proto_ids do DEX (assinaturas de métodos).

    Devolve uma entrada por protótipo com ``index``, ``shorty``,
    ``return_type`` e ``parameters`` (lista de descritores).
    """
    data = _require_bytes(data, "data")
    header = _dex_header(data)
    strings = _dex_string_table(data, header)
    types = _dex_type_table(data, header, strings)
    out: list[dict[str, Any]] = []
    for i in range(header["proto_ids_size"]):
        off = header["proto_ids_off"] + i * 12
        shorty_idx, return_idx, params_off = struct.unpack_from("<III", data, off)
        params: list[str] = []
        if params_off:
            count = _u32(data, params_off)
            for j in range(count):
                type_idx = _u16(data, params_off + 4 + j * 2)
                if type_idx >= len(types):
                    raise ValidationError("proto com parâmetro de tipo inválido")
                params.append(types[type_idx])
        if shorty_idx >= len(strings) or return_idx >= len(types):
            raise ValidationError("proto com shorty ou retorno inválido")
        out.append({"index": i, "shorty": strings[shorty_idx],
                    "return_type": types[return_idx], "parameters": params})
    return out


def parse_dex_field_ids(data: bytes) -> list[dict[str, Any]]:
    """Parseia field_ids do DEX (classe, tipo, nome).

    Devolve uma entrada por campo com ``index``, ``class``,
    ``type`` e ``name`` (descritores resolvidos).
    """
    data = _require_bytes(data, "data")
    header = _dex_header(data)
    strings = _dex_string_table(data, header)
    types = _dex_type_table(data, header, strings)
    out: list[dict[str, Any]] = []
    for i in range(header["field_ids_size"]):
        off = header["field_ids_off"] + i * 8
        class_idx, type_idx, name_idx = struct.unpack_from("<HHI", data, off)
        if class_idx >= len(types) or type_idx >= len(types) or name_idx >= len(strings):
            raise ValidationError("field_id com índice inválido")
        out.append({"index": i, "class": types[class_idx], "type": types[type_idx],
                    "name": strings[name_idx]})
    return out


def parse_dex_method_ids(data: bytes) -> list[dict[str, Any]]:
    """Parseia method_ids do DEX (classe, nome, protótipo).

    Devolve uma entrada por método com ``index``, ``class``,
    ``name``, ``proto_index`` e a assinatura legível em
    ``signature``.
    """
    data = _require_bytes(data, "data")
    header = _dex_header(data)
    strings = _dex_string_table(data, header)
    types = _dex_type_table(data, header, strings)
    protos = parse_dex_proto_ids(data)
    out: list[dict[str, Any]] = []
    for i in range(header["method_ids_size"]):
        off = header["method_ids_off"] + i * 8
        class_idx, proto_idx, name_idx = struct.unpack_from("<HHI", data, off)
        if class_idx >= len(types) or proto_idx >= len(protos) or name_idx >= len(strings):
            raise ValidationError("method_id com índice inválido")
        proto = protos[proto_idx]
        signature = f"{proto['return_type']} {types[class_idx]}->{strings[name_idx]}({''.join(proto['parameters'])})"
        out.append({"index": i, "class": types[class_idx], "name": strings[name_idx],
                    "proto_index": proto_idx, "signature": signature})
    return out


def _decode_access_flags(flags: int) -> list[str]:
    """Decodifica access_flags em nomes legíveis."""
    return [name for bit, name in sorted(_ACCESS_FLAGS.items()) if flags & bit]


def parse_dex_class_defs(data: bytes) -> list[dict[str, Any]]:
    """Parseia class_defs do DEX (classes, interfaces, anotações).

    Devolve uma entrada por classe com ``index``, ``class``,
    ``superclass``, ``interfaces``, ``source_file``,
    ``access_flags`` e os offsets de anotações, class_data e
    valores estáticos.
    """
    data = _require_bytes(data, "data")
    header = _dex_header(data)
    strings = _dex_string_table(data, header)
    types = _dex_type_table(data, header, strings)
    out: list[dict[str, Any]] = []
    for i in range(header["class_defs_size"]):
        off = header["class_defs_off"] + i * 32
        (class_idx, access, super_idx, ifaces_off, source_idx,
         annot_off, class_data_off, static_off) = struct.unpack_from("<8I", data, off)
        if class_idx >= len(types):
            raise ValidationError("class_def com classe inválida")
        superclass = types[super_idx] if super_idx != 0xFFFFFFFF and super_idx < len(types) else None
        interfaces: list[str] = []
        if ifaces_off:
            count = _u32(data, ifaces_off)
            for j in range(count):
                type_idx = _u16(data, ifaces_off + 4 + j * 2)
                if type_idx < len(types):
                    interfaces.append(types[type_idx])
        source_file = strings[source_idx] if source_idx != 0xFFFFFFFF and source_idx < len(strings) else None
        out.append({
            "index": i, "class": types[class_idx], "superclass": superclass,
            "interfaces": interfaces, "source_file": source_file,
            "access_flags": access, "access": _decode_access_flags(access),
            "annotations_off": annot_off, "class_data_off": class_data_off,
            "static_values_off": static_off,
        })
    return out


def _parse_class_data(data: bytes, off: int) -> dict[str, Any]:
    """Parseia um class_data_item e devolve campos/métodos com code_off."""
    static_count, pos = _uleb128(data, off)
    instance_count, pos = _uleb128(data, pos)
    direct_count, pos = _uleb128(data, pos)
    virtual_count, pos = _uleb128(data, pos)

    def read_fields(count: int, pos: int) -> tuple[list[dict[str, Any]], int]:
        fields: list[dict[str, Any]] = []
        last_idx = 0
        for _ in range(count):
            diff, pos = _uleb128(data, pos)
            flags, pos = _uleb128(data, pos)
            last_idx += diff
            fields.append({"field_idx": last_idx, "access_flags": flags})
        return fields, pos

    def read_methods(count: int, pos: int) -> tuple[list[dict[str, Any]], int]:
        methods: list[dict[str, Any]] = []
        last_idx = 0
        for _ in range(count):
            diff, pos = _uleb128(data, pos)
            flags, pos = _uleb128(data, pos)
            code_off, pos = _uleb128(data, pos)
            last_idx += diff
            methods.append({"method_idx": last_idx, "access_flags": flags, "code_off": code_off})
        return methods, pos

    static_fields, pos = read_fields(static_count, pos)
    instance_fields, pos = read_fields(instance_count, pos)
    direct_methods, pos = read_methods(direct_count, pos)
    virtual_methods, pos = read_methods(virtual_count, pos)
    return {"static_fields": static_fields, "instance_fields": instance_fields,
            "direct_methods": direct_methods, "virtual_methods": virtual_methods}


def parse_dex_code_items(data: bytes, offsets: list[int] | None = None) -> list[dict[str, Any]]:
    """Parseia code_items do DEX (registradores, instruções, try/catch).

    Sem ``offsets``, descobre os code_off a partir das class_defs.
    Devolve uma entrada por item com ``offset``, ``registers_size``,
    ``ins_size``, ``outs_size``, ``tries_size``, ``debug_info_off``,
    ``insns_size`` e as instruções brutas (``insns``) em hex.
    """
    data = _require_bytes(data, "data")
    header = _dex_header(data)
    if offsets is None:
        offsets = []
        for cls in parse_dex_class_defs(data):
            if cls["class_data_off"]:
                cd = _parse_class_data(data, cls["class_data_off"])
                for m in cd["direct_methods"] + cd["virtual_methods"]:
                    if m["code_off"]:
                        offsets.append(m["code_off"])
    out: list[dict[str, Any]] = []
    for off in offsets:
        if off + 16 > len(data):
            raise ValidationError(f"code_off {off} fora do arquivo")
        reg, ins, outs, tries, debug_off, insns_size = struct.unpack_from("<HHHHII", data, off)
        insns_bytes = data[off + 16: off + 16 + insns_size * 2]
        if len(insns_bytes) < insns_size * 2:
            raise ValidationError("code_item com instruções truncadas")
        tries_list: list[dict[str, Any]] = []
        pos = off + 16 + insns_size * 2
        if insns_size % 2:
            pos += 2  # padding para alinhar os try_items
        for _ in range(tries):
            if pos + 8 > len(data):
                raise ValidationError("try_item truncado")
            start, count, handler_off = struct.unpack_from("<IHH", data, pos)
            tries_list.append({"start_addr": start, "insn_count": count, "handler_off": handler_off})
            pos += 8
        out.append({"offset": off, "registers_size": reg, "ins_size": ins,
                    "outs_size": outs, "tries_size": tries, "debug_info_off": debug_off,
                    "insns_size": insns_size, "insns": insns_bytes.hex(),
                    "tries": tries_list})
    return out


def _parse_encoded_value(data: bytes, pos: int) -> tuple[Any, int]:
    """Parseia um encoded_value do DEX e devolve (valor, novo offset)."""
    if pos >= len(data):
        raise ValidationError("encoded_value truncado")
    header_byte = data[pos]
    pos += 1
    value_type = header_byte & 0x1F
    value_arg = header_byte >> 5
    size = value_arg + 1
    if value_type == 0x00:  # byte
        return struct.unpack_from("<b", data, pos)[0], pos + 1
    if value_type == 0x02:  # short
        return int.from_bytes(data[pos:pos + size], "little", signed=True), pos + size
    if value_type == 0x03:  # char
        return chr(int.from_bytes(data[pos:pos + size], "little")), pos + size
    if value_type == 0x04:  # int
        return int.from_bytes(data[pos:pos + size], "little", signed=True), pos + size
    if value_type == 0x06:  # float
        raw = data[pos:pos + size] + b"\x00" * (4 - size)
        return struct.unpack("<f", raw)[0], pos + size
    if value_type in (0x04 + 1, 0x05):  # long (0x05)
        return int.from_bytes(data[pos:pos + size], "little", signed=True), pos + size
    if value_type in (0x10, 0x11):  # double
        raw = data[pos:pos + size] + b"\x00" * (8 - size)
        return struct.unpack("<d", raw)[0], pos + size
    if value_type in (0x17, 0x18, 0x19, 0x1A, 0x1B):  # string/type/field/method/enum
        return _uleb128(data, pos)
    if value_type == 0x1C:  # array
        count, pos = _uleb128(data, pos)
        items = []
        for _ in range(count):
            value, pos = _parse_encoded_value(data, pos)
            items.append(value)
        return items, pos
    if value_type == 0x1D:  # annotation
        type_idx, pos = _uleb128(data, pos)
        count, pos = _uleb128(data, pos)
        elements = []
        for _ in range(count):
            name_idx, pos = _uleb128(data, pos)
            value, pos = _parse_encoded_value(data, pos)
            elements.append({"name_idx": name_idx, "value": value})
        return {"type_idx": type_idx, "elements": elements}, pos
    if value_type == 0x1E:  # null
        return None, pos
    if value_type == 0x1F:  # boolean
        return bool(value_arg), pos
    raise ValidationError(f"encoded_value com tipo desconhecido 0x{value_type:02x}")


def _parse_annotation_item(data: bytes, off: int, strings: list[str], types: list[str]) -> dict[str, Any]:
    """Parseia um annotation_item em off."""
    _visibility = data[off] if off < len(data) else 0
    type_idx, pos = _uleb128(data, off + 1)
    size, pos = _uleb128(data, pos)
    elements: list[dict[str, Any]] = []
    for _ in range(size):
        name_idx, pos = _uleb128(data, pos)
        value, pos = _parse_encoded_value(data, pos)
        elements.append({"name": strings[name_idx] if name_idx < len(strings) else f"#{name_idx}",
                         "value": value})
    return {"visibility": _visibility,
            "type": types[type_idx] if type_idx < len(types) else f"#{type_idx}",
            "elements": elements}


def parse_dex_annotations(data: bytes, offsets: list[int] | None = None) -> list[dict[str, Any]]:
    """Parseia anotações do DEX (visíveis e invisíveis).

    Sem ``offsets``, descobre os annotations_off das class_defs.
    Devolve uma entrada por anotação com ``offset``, ``visibility``,
    ``type`` e ``elements``.
    """
    data = _require_bytes(data, "data")
    header = _dex_header(data)
    strings = _dex_string_table(data, header)
    types = _dex_type_table(data, header, strings)
    if offsets is None:
        offsets = []
        for cls in parse_dex_class_defs(data):
            if cls["annotations_off"]:
                # annotations_directory_item: class_annotations_off (u32) ...
                dir_off = cls["annotations_off"]
                class_ann_off = _u32(data, dir_off)
                if class_ann_off:
                    # annotation_set_item: size + offsets
                    count = _u32(data, class_ann_off)
                    for j in range(count):
                        offsets.append(_u32(data, class_ann_off + 4 + j * 4))
    out: list[dict[str, Any]] = []
    for off in offsets:
        if off + 1 > len(data):
            raise ValidationError(f"annotation_off {off} fora do arquivo")
        entry = _parse_annotation_item(data, off, strings, types)
        entry["offset"] = off
        out.append(entry)
    return out


def parse_dex_debug_info(data: bytes, offsets: list[int] | None = None) -> list[dict[str, Any]]:
    """Parseia debug_info do DEX (nomes de parâmetros e linhas).

    Sem ``offsets``, descobre os debug_info_off dos code_items.
    Devolve uma entrada por debug_info com ``offset``,
    ``line_start``, ``parameters`` e a lista de ``events``
    (opcodes de debug decodificados).
    """
    data = _require_bytes(data, "data")
    header = _dex_header(data)
    strings = _dex_string_table(data, header)
    if offsets is None:
        offsets = [c["debug_info_off"] for c in parse_dex_code_items(data)
                   if c["debug_info_off"]]
    out: list[dict[str, Any]] = []
    for off in offsets:
        if off >= len(data):
            raise ValidationError(f"debug_info_off {off} fora do arquivo")
        line_start, pos = _uleb128(data, off)
        params_size, pos = _uleb128(data, pos)
        parameters: list[str | None] = []
        for _ in range(params_size):
            name_idx, pos = _uleb128(data, pos)
            parameters.append(strings[name_idx - 1] if 0 < name_idx <= len(strings) else None)
        events: list[dict[str, Any]] = []
        line = line_start
        while pos < len(data):
            opcode = data[pos]
            pos += 1
            if opcode == 0x00:  # DBG_END_SEQUENCE
                events.append({"op": "end_sequence"})
                break
            if opcode == 0x01:  # DBG_ADVANCE_PC
                value, pos = _uleb128(data, pos)
                events.append({"op": "advance_pc", "value": value})
            elif opcode == 0x02:  # DBG_ADVANCE_LINE
                value, pos = _uleb128(data, pos)
                line += value
                events.append({"op": "advance_line", "line": line})
            elif opcode == 0x03:  # DBG_START_LOCAL
                reg, pos = _uleb128(data, pos)
                name_idx, pos = _uleb128(data, pos)
                type_idx, pos = _uleb128(data, pos)
                events.append({"op": "start_local", "register": reg,
                               "name": strings[name_idx - 1] if name_idx else None})
            elif opcode == 0x05:  # DBG_END_LOCAL
                reg, pos = _uleb128(data, pos)
                events.append({"op": "end_local", "register": reg})
            elif opcode == 0x07:
                events.append({"op": "set_prologue_end"})
            elif opcode == 0x08:
                events.append({"op": "set_epilogue_begin"})
            elif opcode == 0x09:  # DBG_SET_FILE
                name_idx, pos = _uleb128(data, pos)
                events.append({"op": "set_file",
                               "name": strings[name_idx - 1] if name_idx else None})
            elif 0x0A <= opcode <= 0xFF:  # opcodes especiais: line += (opcode-10)%15; addr += (opcode-10)//15
                delta = opcode - 0x0A
                line += delta % 15
                events.append({"op": "special", "line": line, "address_delta": delta // 15})
            else:
                events.append({"op": f"unknown_0x{opcode:02x}"})
        out.append({"offset": off, "line_start": line_start,
                    "parameters": parameters, "events": events})
    return out


def _parse_axml_string_pool(data: bytes, off: int) -> list[str]:
    """Parseia um chunk de string pool AXML e devolve as strings."""
    _type, _header_size, size = struct.unpack_from("<HHI", data, off)
    string_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from("<IIIII", data, off + 8)
    utf8 = bool(flags & 0x100)
    offsets = [struct.unpack_from("<I", data, off + 28 + i * 4)[0] for i in range(string_count)]
    strings: list[str] = []
    for rel in offsets:
        pos = off + strings_start + rel
        if utf8:
            _utf16_len, pos = _uleb128(data, pos)
            _utf8_len, pos = _uleb128(data, pos)
            end = data.find(b"\x00", pos)
            strings.append(data[pos:end].decode("utf-8", errors="replace"))
        else:
            length = _u16(data, pos)
            raw = data[pos + 2: pos + 2 + length * 2]
            strings.append(raw.decode("utf-16-le", errors="replace"))
    return strings


def _axml_typed_value(data: bytes, off: int, strings: list[str]) -> Any:
    """Decodifica um Res_value (8 bytes) do AXML."""
    _size, _zero, data_type, value = struct.unpack_from("<HBBI", data, off)
    if data_type == 0x03:  # TYPE_STRING
        return strings[value] if value < len(strings) else f"@{value}"
    if data_type == 0x10:  # TYPE_INT_DEC
        return struct.unpack("<i", struct.pack("<I", value))[0]
    if data_type == 0x11:  # TYPE_INT_HEX
        return value
    if data_type == 0x12:  # TYPE_INT_BOOLEAN
        return bool(value)
    if data_type == 0x04:  # TYPE_FLOAT
        return struct.unpack("<f", struct.pack("<I", value))[0]
    if data_type == 0x01:  # TYPE_REFERENCE
        return f"@{value:#x}"
    if data_type == 0x00:  # TYPE_NULL
        return None
    return value


def parse_apk_manifest_axml(data: bytes) -> dict[str, Any]:
    """Parseia o AndroidManifest.xml binário (AXML) do APK.

    Devolve ``package``, a lista de ``elements`` (cada um com
    ``name`` e ``attributes``) e a lista de ``namespaces``.
    """
    data = _require_bytes(data, "data")
    if len(data) < 8 or struct.unpack_from("<H", data, 0)[0] != 0x0003:
        raise ValidationError("arquivo AXML inválido (magic esperado 0x00080003)")
    total_size = _u32(data, 4)
    if total_size > len(data):
        raise ValidationError("tamanho AXML maior que o arquivo")
    strings: list[str] = []
    elements: list[dict[str, Any]] = []
    namespaces: list[str] = []
    pos = 8
    while pos + 8 <= len(data):
        chunk_type, _header_size, chunk_size = struct.unpack_from("<HHI", data, pos)
        if chunk_size < 8 or pos + chunk_size > len(data):
            break
        if chunk_type == _AXML_STRING_POOL:
            strings = _parse_axml_string_pool(data, pos)
        elif chunk_type == _AXML_START_NAMESPACE:
            _line, _comment, prefix_idx, uri_idx = struct.unpack_from("<IIII", data, pos + 8)
            if uri_idx != 0xFFFFFFFF and uri_idx < len(strings):
                namespaces.append(strings[uri_idx])
        elif chunk_type == _AXML_START_ELEMENT:
            _line, _comment, ns_idx, name_idx, attr_start, attr_size, attr_count, _id, _cls, _style = struct.unpack_from("<IIIIHHHHHH", data, pos + 8)
            name = strings[name_idx] if name_idx < len(strings) else f"#{name_idx}"
            attrs: dict[str, Any] = {}
            for j in range(attr_count):
                aoff = pos + 16 + attr_start + j * attr_size
                a_ns, a_name, _raw = struct.unpack_from("<III", data, aoff)
                value = _axml_typed_value(data, aoff + 12, strings)
                attr_name = strings[a_name] if a_name < len(strings) else f"#{a_name}"
                if a_ns != 0xFFFFFFFF and a_ns < len(strings):
                    attr_name = f"{strings[a_ns]}:{attr_name}"
                attrs[attr_name] = value
            elements.append({"name": name, "attributes": attrs})
        pos += chunk_size
    package = None
    for el in elements:
        if el["name"] == "manifest":
            package = el["attributes"].get("package")
            break
    return {"package": package, "elements": elements, "namespaces": namespaces,
            "string_count": len(strings)}


def _manifest_from(value: Any) -> dict[str, Any]:
    """Aceita bytes AXML ou dict já parseado e devolve o manifesto."""
    if isinstance(value, (bytes, bytearray)):
        return parse_apk_manifest_axml(bytes(value))
    if isinstance(value, dict) and "elements" in value:
        return value
    raise ValidationError("manifest deve ser bytes AXML ou dict de parse_apk_manifest_axml")


def _attr(attrs: dict[str, Any], local: str) -> Any:
    """Busca um atributo pelo nome local, com ou sem prefixo de namespace."""
    if local in attrs:
        return attrs[local]
    for key, value in attrs.items():
        if key.endswith(":" + local):
            return value
    return None


def list_apk_permissions(manifest: Any) -> dict[str, Any]:
    """Lista permissões declaradas e usadas no APK.

    Aceita bytes AXML ou o dict de ``parse_apk_manifest_axml``.
    Devolve ``declared`` (permission), ``uses`` (uses-permission),
    ``uses_sdk`` e o total.
    """
    parsed = _manifest_from(manifest)
    declared: list[str] = []
    uses: list[str] = []
    uses_sdk: list[str] = []
    for el in parsed["elements"]:
        attrs = el["attributes"]
        name = _attr(attrs, "android:name") or _attr(attrs, "name")
        if el["name"] == "permission" and name:
            declared.append(str(name))
        elif el["name"] in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m") and name:
            uses.append(str(name))
        elif el["name"] == "uses-sdk":
            uses_sdk.append(str(attrs))
    dangerous = [p for p in uses if any(k in p for k in
                 ("SEND_SMS", "READ_SMS", "RECEIVE_SMS", "CALL_PHONE", "READ_CONTACTS",
                  "ACCESS_FINE_LOCATION", "RECORD_AUDIO", "CAMERA", "READ_EXTERNAL_STORAGE",
                  "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "BIND_ACCESSIBILITY_SERVICE"))]
    return {"declared": sorted(set(declared)), "uses": sorted(set(uses)),
            "uses_sdk": uses_sdk, "dangerous_uses": sorted(set(dangerous)),
            "total": len(set(declared)) + len(set(uses))}


def list_apk_components(manifest: Any) -> dict[str, Any]:
    """Lista activities, services, receivers e providers do APK.

    Aceita bytes AXML ou o dict de ``parse_apk_manifest_axml``.
    Devolve cada componente com ``name``, ``exported`` e o
    elemento de origem.
    """
    parsed = _manifest_from(manifest)
    kinds = {"activity": [], "activity-alias": [], "service": [],
             "receiver": [], "provider": []}
    for el in parsed["elements"]:
        if el["name"] not in kinds:
            continue
        attrs = el["attributes"]
        kinds[el["name"]].append({
            "name": _attr(attrs, "android:name") or _attr(attrs, "name"),
            "exported": _attr(attrs, "android:exported"),
            "element": el["name"],
        })
    total = sum(len(v) for v in kinds.values())
    return {**kinds, "total": total}


def parse_apk_signatures(data: bytes) -> dict[str, Any]:
    """Parseia assinaturas do APK (esquemas v1, v2 e v3).

    Recebe os bytes do APK (ZIP) e detecta: v1 pelas entradas
    ``META-INF/*.RSA``/``*.SF``/``*.MF``; v2/v3 pelo APK Signing
    Block (magic ``APK Sig Block 42``) antes do diretório central.
    """
    data = _require_bytes(data, "data")
    result: dict[str, Any] = {"v1": False, "v2": False, "v3": False,
                              "v1_files": [], "signing_block": False, "signers": []}
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()
    except zipfile.BadZipFile as exc:
        raise ValidationError(f"APK inválido (não é ZIP): {exc}") from exc
    v1_files = [n for n in names if n.startswith("META-INF/") and
                n.upper().endswith((".RSA", ".DSA", ".EC", ".SF", ".MF"))]
    result["v1_files"] = v1_files
    result["v1"] = bool(v1_files)
    # EOCD: procura o registro de fim do diretório central.
    eocd = data.rfind(b"PK\x05\x06")
    if eocd >= 0:
        cd_offset = _u32(data, eocd + 16)
        magic = b"APK Sig Block 42"
        idx = data.rfind(magic, 0, cd_offset)
        if idx >= 0:
            result["signing_block"] = True
            block_size = struct.unpack_from("<Q", data, idx - 8)[0]
            block_start = idx + len(magic) - 8 - block_size
            pos = block_start + 8
            end = idx - 8
            while pos + 8 <= end:
                pair_len = struct.unpack_from("<Q", data, pos)[0]
                pair_id = struct.unpack_from("<I", data, pos + 8)[0]
                if pair_id == 0x7109871A:
                    result["v2"] = True
                    result["signers"].append({"scheme": "v2", "id": hex(pair_id)})
                elif pair_id == 0xF05368C0:
                    result["v3"] = True
                    result["signers"].append({"scheme": "v3", "id": hex(pair_id)})
                elif pair_id == 0x1B93AD61:
                    result["v3"] = True
                    result["signers"].append({"scheme": "v3.1", "id": hex(pair_id)})
                pos += 8 + pair_len
    return result


def _apk_entry_names(value: Any) -> list[str]:
    """Aceita bytes de APK/ZIP ou lista de nomes e devolve os nomes."""
    if isinstance(value, (bytes, bytearray)):
        try:
            with zipfile.ZipFile(io.BytesIO(bytes(value))) as zf:
                return zf.namelist()
        except zipfile.BadZipFile as exc:
            raise ValidationError(f"APK inválido (não é ZIP): {exc}") from exc
    if isinstance(value, (list, tuple)) and all(isinstance(n, str) for n in value):
        return list(value)
    raise ValidationError("entries deve ser bytes de APK ou lista de nomes de arquivo")


def detect_apk_obfuscation(items: list[Any]) -> dict[str, Any]:
    """Detecta ofuscação (ProGuard/R8, DexGuard) por nomes de classes.

    Recebe nomes de classes (ou strings do DEX) e sinaliza nomes
    de 1–2 letras, pacotes ofuscados (``a.a.a``) e marcadores de
    ferramentas de ofuscação.
    """
    if not isinstance(items, (list, tuple)):
        raise ValidationError("items deve ser uma lista de strings")
    names = [str(i) for i in items]
    short_names: list[str] = []
    obfuscated_packages: list[str] = []
    markers: list[str] = []
    for name in names:
        short = name.strip().strip("L;").split("/")[-1].split(".")[-1]
        if re.fullmatch(r"[a-zA-Z]{1,2}", short or ""):
            short_names.append(name)
        if re.search(r"(^|[/.])[a-z]([/.][a-z]){2,}", name):
            obfuscated_packages.append(name)
        if re.search(r"(proguard|r8|dexguard|allatori|guardSquare)", name, re.IGNORECASE):
            markers.append(name)
    total = len(names)
    score = 0.0
    if total:
        score = round((len(short_names) + len(obfuscated_packages)) / total, 3)
    obfuscated = bool(short_names or obfuscated_packages or markers) or score >= 0.3
    return {"obfuscated": obfuscated, "score": score,
            "short_class_names": sorted(set(short_names)),
            "obfuscated_packages": sorted(set(obfuscated_packages)),
            "markers": sorted(set(markers)), "total_classes": total}


def analyze_apk_native_libs(value: Any) -> dict[str, Any]:
    """Analisa bibliotecas .so nativas dentro do APK.

    Aceita bytes do APK ou lista de nomes de entradas do ZIP.
    Devolve as ``.so`` com arquitetura (pasta ``lib/<abi>/``),
    nome e tamanho quando disponível.
    """
    names = _apk_entry_names(value)
    libs: list[dict[str, Any]] = []
    sizes: dict[str, int] = {}
    if isinstance(value, (bytes, bytearray)):
        with zipfile.ZipFile(io.BytesIO(bytes(value))) as zf:
            for info in zf.infolist():
                sizes[info.filename] = info.file_size
    for name in names:
        if not name.lower().endswith(".so"):
            continue
        parts = name.split("/")
        arch = parts[1] if len(parts) >= 3 and parts[0] == "lib" else "unknown"
        libs.append({"path": name, "name": parts[-1], "arch": arch,
                     "size": sizes.get(name)})
    arches = sorted({lib["arch"] for lib in libs})
    return {"libraries": libs, "count": len(libs), "architectures": arches,
            "has_native_code": bool(libs)}


def detect_apk_dynamic_loading(items: list[Any]) -> dict[str, Any]:
    """Detecta carregamento dinâmico (DexClassLoader, System.loadLibrary).

    Recebe nomes de métodos/strings do DEX e sinaliza carregamento
    dinâmico de código, bibliotecas nativas e execução reflexiva.
    """
    if not isinstance(items, (list, tuple)):
        raise ValidationError("items deve ser uma lista de strings")
    rules = [
        (r"DexClassLoader|PathClassLoader|InMemoryDexClassLoader", "DexClassLoader", "carregamento dinâmico de DEX"),
        (r"System\.loadLibrary|System\.load\b", "System.loadLibrary", "carregamento de biblioteca nativa"),
        (r"Runtime\.getRuntime\(\)\.exec|ProcessBuilder", "Runtime.exec", "execução de processo"),
        (r"Class\.forName|Method\.invoke|getDeclaredMethod", "reflection", "carregamento reflexivo"),
        (r"loadDex|openDexFile|DexFile\.loadDex", "DexFile", "carregamento de DEX via DexFile"),
    ]
    findings: list[dict[str, Any]] = []
    for item in items:
        text = str(item)
        for pattern, kind, desc in rules:
            if re.search(pattern, text):
                findings.append({"kind": kind, "description": desc, "evidence": text})
    return {"detected": bool(findings), "findings": findings, "count": len(findings)}


def extract_apk_urls(items: Any) -> dict[str, Any]:
    """Extrai URLs e endpoints do DEX e dos recursos do APK.

    Recebe strings do DEX ou os bytes do DEX/APK e devolve as URLs
    encontradas, separadas por esquema, com contagem por domínio.
    """
    if isinstance(items, (bytes, bytearray)):
        text = bytes(items).decode("utf-8", errors="ignore")
        candidates = [text]
    elif isinstance(items, (list, tuple)):
        candidates = [str(i) for i in items]
    else:
        raise ValidationError("items deve ser bytes ou lista de strings")
    pattern = re.compile(r"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+", re.IGNORECASE)
    urls: list[str] = []
    for candidate in candidates:
        urls.extend(u.rstrip(".,;\"'") for u in pattern.findall(candidate))
    domains: dict[str, int] = {}
    for url in urls:
        host = re.sub(r"^https?://", "", url, flags=re.IGNORECASE).split("/")[0].split(":")[0].lower()
        domains[host] = domains.get(host, 0) + 1
    return {"urls": sorted(set(urls)), "count": len(set(urls)),
            "domains": dict(sorted(domains.items(), key=lambda kv: -kv[1]))}


def parse_smali_output(text: str) -> dict[str, Any]:
    """Importa saída smali do baksmali (classes e métodos).

    Recebe o texto de um ou mais arquivos ``.smali`` e devolve as
    classes com superclasse, interfaces, campos e métodos
    (nome, acesso e assinatura).
    """
    if not isinstance(text, str) or not text.strip():
        raise ValidationError("text deve ser uma string não vazia")
    classes: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    current_method: dict[str, Any] | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith(".class "):
            current = {"class": line.split()[-1], "super": None, "interfaces": [],
                       "source": None, "fields": [], "methods": []}
            classes.append(current)
            current_method = None
        elif current is None:
            continue
        elif line.startswith(".super "):
            current["super"] = line.split()[-1]
        elif line.startswith(".implements "):
            current["interfaces"].append(line.split()[-1])
        elif line.startswith(".source "):
            current["source"] = line.split(None, 1)[1].strip('"')
        elif line.startswith(".field "):
            parts = line.split()
            current["fields"].append({"declaration": line, "name": parts[-2] if len(parts) >= 3 else "",
                                      "type": parts[-1] if parts else ""})
        elif line.startswith(".method "):
            current_method = {"declaration": line, "instructions": 0}
            current["methods"].append(current_method)
        elif line.startswith(".end method"):
            current_method = None
        elif current_method is not None and line and not line.startswith("."):
            current_method["instructions"] += 1
    return {"classes": classes, "total_classes": len(classes),
            "total_methods": sum(len(c["methods"]) for c in classes)}


def detect_flutter_app(value: Any) -> dict[str, Any]:
    """Detecta app Flutter/Dart (libflutter.so, snapshot, isolados).

    Recebe nomes de entradas do APK, strings do DEX ou bytes do
    APK e sinaliza ``libflutter.so``, ``libapp.so``, snapshot
    Dart (``isolate_snapshot_data``) e pacotes ``io.flutter``.
    """
    if isinstance(value, (bytes, bytearray)):
        names = _apk_entry_names(value)
        haystack = names
    elif isinstance(value, (list, tuple)):
        haystack = [str(i) for i in value]
    else:
        raise ValidationError("value deve ser bytes de APK ou lista de strings")
    markers = {"libflutter.so": False, "libapp.so": False,
               "isolate_snapshot": False, "flutter_assets": False,
               "io.flutter": False, "dart": False}
    for name in haystack:
        low = name.lower()
        if "libflutter.so" in low:
            markers["libflutter.so"] = True
        if "libapp.so" in low:
            markers["libapp.so"] = True
        if "isolate_snapshot" in low or "snapshot" in low and "dart" in low:
            markers["isolate_snapshot"] = True
        if "flutter_assets" in low:
            markers["flutter_assets"] = True
        if "io.flutter" in low or "io/flutter" in low:
            markers["io.flutter"] = True
        if re.search(r"\bdart\b", low):
            markers["dart"] = True
    found = [k for k, v in markers.items() if v]
    return {"is_flutter": bool(markers["libflutter.so"] or markers["libapp.so"] or markers["flutter_assets"]),
            "markers": markers, "found_markers": found, "count": len(found)}
