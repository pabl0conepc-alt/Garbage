"""Protocolos industriais — lote I04 (grupo I).

Classificação offline de PDUs/quadros industriais a partir de capturas
exportadas (pcap, logs seriais e logs SocketCAN) fornecidas pelo
operador. Cada função recebe bytes (ou uma linha de log) e devolve um
dict com a classificação, os campos decodificados e sinalizações de
integridade (CRC, tamanho, ethertype). Nada aqui faz rede, nada executa
o conteúdo capturado e nada tenta autenticar em equipamento: é só
leitura de exportações do próprio ambiente do operador.

Protocolos cobertos: MMS (ISO 9506), IEC 61850 GOOSE e Sampled Values,
IEC 60870-5-104, EtherCAT, Ethernet POWERLINK, CC-Link IE, PROFINET
IO, S7comm Plus, Modbus RTU/ASCII, MQTT, CoAP, CAN (SocketCAN),
SAE J1939, CANopen, HART, Foundation Fieldbus HSE (FF-588 FDA) e
IEC 62351 (segurança para IEC 60870-5-104 / TLS).

Limitação LGPD: as capturas podem conter identificadores de
equipamentos e endereços de rede do próprio ambiente do operador;
nenhum dado pessoal de terceiros é coletado nem devolvido. Quadros
que contenham credenciais (ex.: HART com dados de configuração) têm
apenas a presença sinalizada, nunca o valor.
"""

from __future__ import annotations

import re
import struct
from typing import Any

from ..errors import ValidationError

__all__ = [
    "parse_mms",
    "parse_iec61850_goose",
    "parse_iec61850_sv",
    "parse_iec60870_104",
    "parse_ethercat",
    "parse_powerlink",
    "parse_cc_link_ie",
    "parse_profinet_io",
    "parse_s7comm_plus",
    "parse_modbus_rtu",
    "parse_modbus_ascii",
    "parse_mqtt",
    "parse_coap",
    "parse_can_bus",
    "parse_j1939",
    "parse_canopen",
    "parse_hart",
    "parse_foundation_fieldbus",
    "parse_wirelesshart",
    "parse_iec62351",
]

_MAX_FRAME = 8 * 1024 * 1024
_MAX_LINE = 64 * 1024


def _require_bytes(value: Any, what: str = "o quadro") -> bytes:
    """Valida que a entrada é bytes dentro do limite."""
    if isinstance(value, (bytearray, memoryview)):
        value = bytes(value)
    if not isinstance(value, bytes):
        raise ValidationError(f"{what} precisa ser bytes", field="frame")
    if len(value) > _MAX_FRAME:
        raise ValidationError(f"{what} excede o limite de {_MAX_FRAME} bytes",
                              field="frame")
    return value


def _require_text(value: Any, what: str = "a linha") -> str:
    """Valida que a entrada é texto dentro do limite."""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    if not isinstance(value, str):
        raise ValidationError(f"{what} precisa ser texto", field="line")
    if len(value) > _MAX_LINE:
        raise ValidationError(f"{what} excede o limite de {_MAX_LINE} bytes",
                              field="line")
    return value


def _ethernet(frame: bytes) -> dict[str, Any] | None:
    """Decodifica o cabeçalho Ethernet; ``None`` se curto demais."""
    if len(frame) < 14:
        return None
    dst = ":".join(f"{b:02x}" for b in frame[0:6])
    src = ":".join(f"{b:02x}" for b in frame[6:12])
    ethertype = struct.unpack(">H", frame[12:14])[0]
    return {"dst_mac": dst, "src_mac": src, "ethertype": ethertype,
            "ethertype_hex": f"0x{ethertype:04x}", "payload": frame[14:]}


def _ber_length(data: bytes, offset: int) -> tuple[int, int] | None:
    """Lê o campo de comprimento BER; ``None`` se truncado/inválido.

    Devolve ``(comprimento, próximo_offset)``. Comprimento indefinido
    (0x80) devolve ``(-1, próximo_offset)``.
    """
    if offset >= len(data):
        return None
    first = data[offset]
    if first < 0x80:
        return first, offset + 1
    nbytes = first & 0x7F
    if nbytes == 0:
        return -1, offset + 1
    if nbytes > 4 or offset + 1 + nbytes > len(data):
        return None
    length = int.from_bytes(data[offset + 1:offset + 1 + nbytes], "big")
    return length, offset + 1 + nbytes


def _ber_tag(data: bytes, offset: int) -> tuple[int, bool, int] | None:
    """Lê a tag BER; devolve ``(número, construído, próximo_offset)``."""
    if offset >= len(data):
        return None
    first = data[offset]
    constructed = bool(first & 0x20)
    number = first & 0x1F
    pos = offset + 1
    if number == 0x1F:  # forma longa
        number = 0
        while pos < len(data):
            byte = data[pos]
            pos += 1
            number = (number << 7) | (byte & 0x7F)
            if not byte & 0x80:
                break
        else:
            return None
    return number, constructed, pos


def _ber_tlv(data: bytes, offset: int) -> tuple[int, bool, int, int] | None:
    """Lê um TLV BER; devolve ``(tag, construído, início_valor, fim)``."""
    tag = _ber_tag(data, offset)
    if tag is None:
        return None
    number, constructed, pos = tag
    length = _ber_length(data, pos)
    if length is None:
        return None
    size, value_off = length
    if size < 0:  # indefinido: não suportado aqui
        return None
    if value_off + size > len(data):
        return None
    return number, constructed, value_off, value_off + size


def _ber_int(data: bytes) -> int | None:
    """Decodifica um INTEGER BER como int; ``None`` se vazio."""
    if not data:
        return None
    return int.from_bytes(data, "big", signed=True)


def _crc16_modbus(data: bytes) -> int:
    """CRC-16 Modbus (polinômio 0xA001, init 0xFFFF)."""
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc


def _crc16_ccitt(data: bytes, init: int = 0xFFFF) -> int:
    """CRC-16/CCITT-FALSE (polinômio 0x1021)."""
    crc = init
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


# ---------------------------------------------------------------------------
# MMS (ISO 9506) — TPKT/COTP + PDU ASN.1
# ---------------------------------------------------------------------------

_MMS_PDU_TYPES = {
    0: "confirmed_RequestPDU",
    1: "confirmed_ResponsePDU",
    2: "confirmed_ErrorPDU",
    3: "unconfirmed_PDU",
    4: "rejectPDU",
    5: "cancel_RequestPDU",
    6: "cancel_ResponsePDU",
    7: "cancel_ErrorPDU",
    8: "initiate_RequestPDU",
    9: "initiate_ResponsePDU",
    10: "initiate_ErrorPDU",
    11: "conclude_RequestPDU",
    12: "conclude_ResponsePDU",
    13: "conclude_ErrorPDU",
}

# Serviços confirmados MMS (ISO 9506): número do serviço -> nome.
_MMS_SERVICES = {
    0: "status",
    1: "getNameList",
    2: "identify",
    3: "rename",
    4: "read",
    5: "write",
    6: "getVariableAccessAttributes",
    7: "defineNamedVariable",
    8: "defineScatteredAccess",
    9: "getScatteredAccessAttributes",
    10: "deleteVariableAccess",
    11: "defineNamedVariableList",
    12: "getNamedVariableListAttributes",
    13: "deleteNamedVariableList",
    14: "defineNamedType",
    15: "getNamedTypeAttributes",
    16: "deleteNamedType",
    17: "input",
    18: "output",
    19: "takeControl",
    20: "relinquishControl",
    21: "defineSemaphore",
    22: "deleteSemaphore",
    23: "reportSemaphoreStatus",
    24: "reportPoolSemaphoreStatus",
    25: "reportSemaphoreEntryStatus",
    26: "initiateDownloadSequence",
    27: "downloadSegment",
    28: "terminateDownloadSequence",
    29: "initiateUploadSequence",
    30: "uploadSegment",
    31: "terminateUploadSequence",
    32: "requestDomainDownload",
    33: "requestDomainUpload",
    34: "loadDomainContent",
    35: "storeDomainContent",
    36: "deleteDomain",
    37: "getDomainAttributes",
    38: "createProgramInvocation",
    39: "deleteProgramInvocation",
    40: "start",
    41: "stop",
    42: "resume",
    43: "reset",
    44: "kill",
    45: "getProgramInvocationAttributes",
    46: "obtainFile",
    47: "defineEventCondition",
    48: "deleteEventCondition",
    49: "getEventConditionAttributes",
    50: "reportEventConditionStatus",
    51: "alterEventConditionMonitoring",
    52: "triggerEvent",
    53: "defineEventAction",
    54: "deleteEventAction",
    55: "getEventActionAttributes",
    56: "reportEventActionStatus",
    57: "defineEventEnrollment",
    58: "deleteEventEnrollment",
    59: "alterEventEnrollment",
    60: "reportEventEnrollmentStatus",
    61: "getEventEnrollmentAttributes",
    62: "acknowledgeEventNotification",
    63: "getAlarmSummary",
    64: "getAlarmEnrollmentSummary",
    65: "readJournal",
    66: "writeJournal",
    67: "initializeJournal",
    68: "reportJournalStatus",
    69: "createJournal",
    70: "deleteJournal",
    71: "getCapabilityList",
    72: "fileOpen",
    73: "fileRead",
    74: "fileClose",
    75: "fileRename",
    76: "fileDelete",
    77: "fileDirectory",
    78: "additionalService",
    79: "getDataExchange",
    80: "defineAccessControlList",
    81: "getAccessControlListAttributes",
    82: "reportAccessControlledObjects",
    83: "changeAccessControl",
}


def _parse_tpkt_cotp(frame: bytes) -> tuple[bytes, dict[str, Any]] | None:
    """Extrai o payload após TPKT (RFC 1006) e COTP DT; ``None`` se inválido.

    Aceita também quadros sem TPKT (payload direto) e COTP CR/CC.
    """
    info: dict[str, Any] = {"tpkt": False, "cotp": False}
    data = frame
    if len(data) >= 4 and data[0] == 0x03 and data[1] == 0x00:
        total = struct.unpack(">H", data[2:4])[0]
        if total < 4 or total > len(data):
            return None
        info["tpkt"] = True
        info["tpkt_length"] = total
        data = data[4:total]
    if len(data) >= 3:
        cotp_len = data[0]
        if 1 <= cotp_len <= len(data) - 1:
            pdu_type = data[1] >> 4
            info["cotp"] = True
            info["cotp_pdu_type"] = pdu_type
            info["cotp_pdu_name"] = {0xE: "CR", 0xD: "CC", 0xF: "DT",
                                     0x8: "DR", 0x4: "ED"}.get(pdu_type, "desconhecido")
            data = data[1 + cotp_len:]
    return data, info


def parse_mms(frame: Any) -> dict[str, Any]:
    """Classifica uma PDU MMS (ISO 9506) dentro de TPKT/COTP.

    Decodifica o envelope TPKT (RFC 1006) e COTP, a tag da PDU MMS
    (confirmed-Request/Response/Error, unconfirmed, initiate,
    conclude, reject, cancel) e, quando presente, o invokeID e o
    serviço confirmado (read, write, identify, download, fileOpen...).
    Devolve ``kind`` com o tipo da PDU e ``valid`` falso quando o
    quadro não é MMS.
    """
    data = _require_bytes(frame, "o quadro MMS")
    result: dict[str, Any] = {"protocol": "mms", "valid": False,
                              "kind": "nao_mms", "pdu_type": None,
                              "service": None, "invoke_id": None}
    parsed = _parse_tpkt_cotp(data)
    if parsed is None:
        result["note"] = "envelope TPKT/COTP inválido ou truncado"
        return result
    payload, envelope = parsed
    if not envelope.get("tpkt"):
        # MMS sobre TCP sempre viaja dentro de TPKT (RFC 1006).
        result["note"] = "envelope TPKT ausente (MMS exige RFC 1006)"
        return result
    result.update(envelope)
    if not payload:
        result["note"] = "sem payload MMS após o envelope"
        return result
    tlv = _ber_tlv(payload, 0)
    if tlv is None:
        result["note"] = "PDU ASN.1 truncada ou inválida"
        return result
    tag, _constructed, value_off, end = tlv
    pdu_name = _MMS_PDU_TYPES.get(tag)
    if pdu_name is None:
        result["note"] = f"tag MMS desconhecida: {tag}"
        return result
    result["valid"] = True
    result["kind"] = pdu_name
    result["pdu_type"] = pdu_name
    inner = payload[value_off:end]
    # invokeID é o primeiro INTEGER (tag 0x02) nas PDUs confirmadas.
    first = _ber_tlv(inner, 0)
    if first is not None:
        itag, _c, voff, iend = first
        if itag == 2:
            result["invoke_id"] = _ber_int(inner[voff:iend])
            second = _ber_tlv(inner, iend)
            if second is not None:
                stag, _sc, _sv, _se = second
                if tag in (0, 1, 2):  # confirmed-*
                    result["service"] = _MMS_SERVICES.get(stag)
                    result["service_id"] = stag
        elif tag in (8, 9, 10):
            # initiate-*: o conteúdo traz parâmetros, não invokeID.
            result["service"] = None
    return result


# ---------------------------------------------------------------------------
# IEC 61850 — GOOSE (0x88B8) e Sampled Values (0x88BA)
# ---------------------------------------------------------------------------

def _goose_sv_tlvs(apdu: bytes) -> dict[int, bytes]:
    """Decodifica os TLVs de contexto [n] de uma APDU GOOSE/SV.

    A chave é o byte completo da tag (0x80, 0x81, ..., 0xAB), não
    só o número, para preservar a distinção entre as tags.
    """
    out: dict[int, bytes] = {}
    pos = 0
    while pos < len(apdu):
        tlv = _ber_tlv(apdu, pos)
        if tlv is None:
            break
        _tag, _c, voff, end = tlv
        out[apdu[pos]] = apdu[voff:end]
        pos = end
    return out


def parse_iec61850_goose(frame: Any) -> dict[str, Any]:
    """Classifica uma mensagem GOOSE (IEC 61850-8-1) em quadro Ethernet.

    Espera Ethertype 0x88B8, APPID, comprimento, APDU com tag 0x61 e
    os campos gocbRef, timeAllowedtoLive, datSet, goID, t, stNum,
    sqNum, test, confRev, ndsCom e numDatSetEntries. Sinaliza
    ``test`` (mensagem de teste) e repetição (sqNum alto com stNum
    inalterado não é erro, só é registrado).
    """
    data = _require_bytes(frame, "o quadro GOOSE")
    result: dict[str, Any] = {"protocol": "iec61850_goose", "valid": False,
                              "kind": "nao_goose"}
    eth = _ethernet(data)
    if eth is None:
        result["note"] = "quadro Ethernet curto demais"
        return result
    result.update({k: eth[k] for k in ("dst_mac", "src_mac", "ethertype_hex")})
    if eth["ethertype"] != 0x88B8:
        result["note"] = "ethertype diferente de 0x88b8 (GOOSE)"
        return result
    payload = eth["payload"]
    if len(payload) < 8:
        result["note"] = "cabeçalho GOOSE truncado"
        return result
    result["appid"] = struct.unpack(">H", payload[0:2])[0]
    result["goose_length"] = struct.unpack(">H", payload[2:4])[0]
    if len(payload) < 9 or payload[8] != 0x61:
        result["note"] = "APDU GOOSE (tag 0x61) ausente"
        return result
    tlv = _ber_tlv(payload, 8)
    if tlv is None:
        result["note"] = "APDU GOOSE truncada"
        return result
    _tag, _c, voff, end = tlv
    fields = _goose_sv_tlvs(payload[voff:end])
    result["valid"] = True
    result["kind"] = "goose"
    if 0x80 in fields:
        result["gocb_ref"] = fields[0x80].decode("utf-8", "replace")
    if 0x81 in fields:
        result["time_allowed_to_live_ms"] = _ber_int(fields[0x81])
    if 0x82 in fields:
        result["dataset"] = fields[0x82].decode("utf-8", "replace")
    if 0x83 in fields:
        result["go_id"] = fields[0x83].decode("utf-8", "replace")
    if 0x85 in fields:
        result["st_num"] = _ber_int(fields[0x85])
    if 0x86 in fields:
        result["sq_num"] = _ber_int(fields[0x86])
    if 0x87 in fields:
        result["test"] = fields[0x87] not in (b"\x00", b"")
    if 0x88 in fields:
        result["conf_rev"] = _ber_int(fields[0x88])
    if 0x89 in fields:
        result["nds_com"] = fields[0x89] not in (b"\x00", b"")
    if 0x8A in fields:
        result["num_dataset_entries"] = _ber_int(fields[0x8A])
    if 0xAB in fields:
        result["has_all_data"] = True
    return result


def parse_iec61850_sv(frame: Any) -> dict[str, Any]:
    """Classifica uma mensagem Sampled Values (IEC 61850-9-2).

    Espera Ethertype 0x88BA, APPID e APDU com tag 0x60 contendo a
    sequência de ASDUs (svID, smpCnt, confRev, smpSynch e seqData).
    Devolve o número de ASDUs, o smpCnt e o svID da primeira ASDU.
    """
    data = _require_bytes(frame, "o quadro SV")
    result: dict[str, Any] = {"protocol": "iec61850_sv", "valid": False,
                              "kind": "nao_sv"}
    eth = _ethernet(data)
    if eth is None:
        result["note"] = "quadro Ethernet curto demais"
        return result
    result.update({k: eth[k] for k in ("dst_mac", "src_mac", "ethertype_hex")})
    if eth["ethertype"] != 0x88BA:
        result["note"] = "ethertype diferente de 0x88ba (Sampled Values)"
        return result
    payload = eth["payload"]
    if len(payload) < 8:
        result["note"] = "cabeçalho SV truncado"
        return result
    result["appid"] = struct.unpack(">H", payload[0:2])[0]
    result["sv_length"] = struct.unpack(">H", payload[2:4])[0]
    if len(payload) < 9 or payload[8] != 0x60:
        result["note"] = "APDU SV (tag 0x60) ausente"
        return result
    tlv = _ber_tlv(payload, 8)
    if tlv is None:
        result["note"] = "APDU SV truncada"
        return result
    _tag, _c, voff, end = tlv
    fields = _goose_sv_tlvs(payload[voff:end])
    result["valid"] = True
    result["kind"] = "sampled_values"
    if 0x80 in fields:
        result["no_asdu"] = _ber_int(fields[0x80])
    asdus: list[dict[str, Any]] = []
    if 0xAB in fields:
        seq = fields[0xAB]
        pos = 0
        while pos < len(seq):
            item = _ber_tlv(seq, pos)
            if item is None:
                break
            _itag, _ic, ivo, iend = item
            afields = _goose_sv_tlvs(seq[ivo:iend])
            asdu: dict[str, Any] = {}
            if 0x80 in afields:
                asdu["sv_id"] = afields[0x80].decode("utf-8", "replace")
            if 0x82 in afields:
                asdu["smp_cnt"] = _ber_int(afields[0x82])
            if 0x83 in afields:
                asdu["conf_rev"] = _ber_int(afields[0x83])
            if 0x85 in afields:
                asdu["smp_synch"] = _ber_int(afields[0x85])
            asdu["has_seq_data"] = 0x87 in afields
            asdus.append(asdu)
            pos = iend
    result["asdu_count"] = len(asdus)
    result["asdus"] = asdus
    if asdus:
        result["sv_id"] = asdus[0].get("sv_id")
        result["smp_cnt"] = asdus[0].get("smp_cnt")
    return result


# ---------------------------------------------------------------------------
# IEC 60870-5-104
# ---------------------------------------------------------------------------

_IEC104_TYPES = {
    1: "M_SP_NA_1", 2: "M_SP_TA_1", 3: "M_DP_NA_1", 4: "M_DP_TA_1",
    5: "M_ST_NA_1", 6: "M_ST_TA_1", 7: "M_BO_NA_1", 8: "M_BO_TA_1",
    9: "M_ME_NA_1", 10: "M_ME_TA_1", 11: "M_ME_NB_1", 12: "M_ME_TB_1",
    13: "M_ME_NC_1", 14: "M_ME_TC_1", 15: "M_IT_NA_1", 16: "M_IT_TA_1",
    17: "M_EP_TA_1", 18: "M_EP_TB_1", 19: "M_EP_TC_1", 20: "M_PS_NA_1",
    21: "M_ME_ND_1", 30: "M_SP_TB_1", 31: "M_DP_TB_1", 32: "M_ST_TB_1",
    33: "M_BO_TB_1", 34: "M_ME_TD_1", 35: "M_ME_TE_1", 36: "M_ME_TF_1",
    37: "M_IT_TB_1", 38: "M_EP_TD_1", 39: "M_EP_TE_1", 40: "M_EP_TF_1",
    45: "C_SC_NA_1", 46: "C_DC_NA_1", 47: "C_RC_NA_1", 48: "C_SE_NA_1",
    49: "C_SE_NB_1", 50: "C_SE_NC_1", 51: "C_BO_NA_1",
    58: "C_SC_TA_1", 59: "C_DC_TA_1", 60: "C_RC_TA_1", 61: "C_SE_TA_1",
    62: "C_SE_TB_1", 63: "C_SE_TC_1", 64: "C_BO_TA_1",
    70: "M_EI_NA_1", 100: "C_IC_NA_1", 101: "C_CI_NA_1", 102: "C_RD_NA_1",
    103: "C_CS_NA_1", 104: "C_TS_NA_1", 105: "C_RP_NA_1", 106: "C_CD_NA_1",
    107: "P_ME_NA_1", 110: "P_AC_NA_1", 111: "P_ME_NB_1", 112: "P_ME_NC_1",
    113: "P_AC_NA_1", 120: "F_FR_NA_1", 121: "F_SR_NA_1", 122: "F_SC_NA_1",
    123: "F_LS_NA_1", 124: "F_AF_NA_1", 125: "F_SG_NA_1", 126: "F_DR_TA_1",
    127: "F_SC_NB_1",
}

_IEC104_COT = {
    1: "periodic/cyclic", 2: "background scan", 3: "spontaneous",
    4: "initialized", 5: "request", 6: "activation", 7: "activation confirmation",
    8: "deactivation", 9: "deactivation confirmation", 10: "activation termination",
    11: "return information caused by remote command",
    12: "return information caused by local command", 13: "file transfer",
    14: "return information caused by interrogation",
    20: "interrogated by station interrogation",
    21: "interrogated by group 1 interrogation",
    22: "interrogated by group 2 interrogation",
    23: "interrogated by group 3 interrogation",
    24: "interrogated by group 4 interrogation",
    25: "interrogated by group 5 interrogation",
    26: "interrogated by group 6 interrogation",
    27: "interrogated by group 7 interrogation",
    28: "interrogated by group 8 interrogation",
    29: "interrogated by group 9 interrogation",
    30: "interrogated by group 10 interrogation",
    31: "interrogated by group 11 interrogation",
    32: "interrogated by group 12 interrogation",
    33: "interrogated by group 13 interrogation",
    34: "interrogated by group 14 interrogation",
    35: "interrogated by group 15 interrogation",
    36: "interrogated by group 16 interrogation",
    44: "unknown type identification", 45: "unknown cause of transmission",
    46: "unknown common address of ASDU", 47: "unknown information object address",
}

_IEC104_U_FUNC = {
    0x01: "STARTDT act", 0x02: "STARTDT con", 0x04: "STOPDT act",
    0x08: "STOPDT con", 0x10: "TESTFR act", 0x20: "TESTFR con",
}


def parse_iec60870_104(frame: Any) -> dict[str, Any]:
    """Classifica uma APDU IEC 60870-5-104 (telecontrole sobre TCP).

    Decodifica o APCI (início 0x68, comprimento, campo de controle:
    formato I, S ou U com STARTDT/STOPDT/TESTFR) e, no formato I, a
    ASDU (tipo, VSQ, causa de transmissão, endereço comum e primeiro
    endereço de objeto de informação). Usa causa de transmissão de
    1 byte e endereço comum de 2 bytes (perfil padrão do 104).
    """
    data = _require_bytes(frame, "a APDU IEC 60870-5-104")
    result: dict[str, Any] = {"protocol": "iec60870_104", "valid": False,
                              "kind": "nao_104"}
    if len(data) < 2:
        result["note"] = "APDU curta demais"
        return result
    if data[0] != 0x68:
        result["note"] = "byte inicial diferente de 0x68"
        return result
    apdu_len = data[1]
    if apdu_len < 4 or apdu_len > 253 or len(data) < apdu_len + 2:
        result["note"] = "comprimento da APDU inválido ou truncado"
        return result
    result["apdu_length"] = apdu_len
    ctrl = data[2:6]
    if ctrl[0] & 0x01 == 0:  # formato I
        result["valid"] = True
        result["kind"] = "I-format"
        result["apci_format"] = "I"
        result["send_seq"] = (ctrl[0] >> 1) | (ctrl[1] << 7)
        result["recv_seq"] = (ctrl[2] >> 1) | (ctrl[3] << 7)
        asdu = data[6:6 + apdu_len - 4]
        if len(asdu) < 6:
            result["note"] = "ASDU truncada"
            return result
        type_id = asdu[0]
        vsq = asdu[1]
        cot = asdu[2] & 0x3F
        result["asdu_type_id"] = type_id
        result["asdu_type"] = _IEC104_TYPES.get(type_id)
        result["asdu_type_known"] = type_id in _IEC104_TYPES
        result["sq"] = bool(vsq & 0x80)
        result["num_objects"] = vsq & 0x7F
        result["cot"] = cot
        result["cot_name"] = _IEC104_COT.get(cot)
        result["cot_test"] = bool(asdu[2] & 0x80)
        result["cot_negative"] = bool(asdu[2] & 0x40)
        result["common_address"] = struct.unpack("<H", asdu[3:5])[0]
        if len(asdu) >= 8:
            result["first_ioa"] = int.from_bytes(asdu[5:8], "little")
        return result
    if ctrl[0] & 0x03 == 0x01:  # formato S
        result["valid"] = True
        result["kind"] = "S-format"
        result["apci_format"] = "S"
        result["recv_seq"] = (ctrl[2] >> 1) | (ctrl[3] << 7)
        return result
    if ctrl[0] & 0x03 == 0x03:  # formato U
        result["valid"] = True
        func = ctrl[0] >> 2
        name = _IEC104_U_FUNC.get(func)
        result["apci_format"] = "U"
        result["u_function"] = func
        result["kind"] = name or "U-format desconhecido"
        result["u_function_known"] = name is not None
        return result
    result["note"] = "campo de controle APCI inválido"
    return result


# ---------------------------------------------------------------------------
# EtherCAT (0x88A4), POWERLINK (0x88AB), CC-Link IE (0x08CC), PROFINET (0x8892)
# ---------------------------------------------------------------------------

_ETHERCAT_CMDS = {
    0: "NOP", 1: "APRD", 2: "APWR", 3: "APRW", 4: "BRD", 5: "BWR",
    6: "BRW", 7: "LRD", 8: "LWR", 9: "LRW", 10: "ARMW", 11: "FRMW",
    12: "BRW", 13: "LRW",
}


def parse_ethercat(frame: Any) -> dict[str, Any]:
    """Classifica quadros EtherCAT (IEC 61158) em quadro Ethernet.

    Espera Ethertype 0x88A4, cabeçalho EtherCAT (comprimento e tipo
    1 = protocolo EtherCAT) e decodifica cada datagrama: comando
    (APRD, APWR, LRD, LWR, LRW, BRD, BWR, FRMW...), ADP, ADO,
    comprimento, IRQ e contador de trabalho (WKC).
    """
    data = _require_bytes(frame, "o quadro EtherCAT")
    result: dict[str, Any] = {"protocol": "ethercat", "valid": False,
                              "kind": "nao_ethercat"}
    eth = _ethernet(data)
    if eth is None:
        result["note"] = "quadro Ethernet curto demais"
        return result
    result.update({k: eth[k] for k in ("dst_mac", "src_mac", "ethertype_hex")})
    if eth["ethertype"] != 0x88A4:
        result["note"] = "ethertype diferente de 0x88a4 (EtherCAT)"
        return result
    payload = eth["payload"]
    if len(payload) < 2:
        result["note"] = "cabeçalho EtherCAT truncado"
        return result
    header = struct.unpack(">H", payload[0:2])[0]
    result["ethercat_length"] = header >> 5
    result["ethercat_type"] = header & 0x0F
    if result["ethercat_type"] != 1:
        result["note"] = "tipo EtherCAT diferente de 1 (protocolo)"
        return result
    datagrams: list[dict[str, Any]] = []
    pos = 2
    while pos + 10 <= len(payload):
        cmd = payload[pos]
        idx = payload[pos + 1]
        adp = struct.unpack("<H", payload[pos + 2:pos + 4])[0]
        ado = struct.unpack("<H", payload[pos + 4:pos + 6])[0]
        length_field = struct.unpack("<H", payload[pos + 6:pos + 8])[0]
        dlen = length_field & 0x07FF
        irq = (length_field >> 11) & 0x07
        more = bool(length_field & 0x8000)
        if pos + 10 + dlen > len(payload):
            result["note"] = "datagrama truncado"
            break
        wkc = struct.unpack("<H", payload[pos + 8 + dlen:pos + 10 + dlen])[0]
        datagrams.append({"command": cmd, "command_name": _ETHERCAT_CMDS.get(cmd),
                          "index": idx, "adp": adp, "ado": ado,
                          "data_length": dlen, "irq": irq,
                          "working_counter": wkc})
        pos += 10 + dlen
        if not more:
            break
    result["valid"] = True
    result["kind"] = "ethercat"
    result["datagram_count"] = len(datagrams)
    result["datagrams"] = datagrams
    result["commands"] = [d["command_name"] or "desconhecido" for d in datagrams]
    return result


_POWERLINK_MSGS = {
    0x01: "SoC", 0x03: "PReq", 0x04: "PRes", 0x05: "SoA", 0x06: "ASnd",
}

_POWERLINK_ASND = {
    0x01: "IdentResponse", 0x02: "StatusResponse", 0x03: "NMTRequest",
    0x05: "SDO", 0x06: "NMTCommand",
}


def parse_powerlink(frame: Any) -> dict[str, Any]:
    """Classifica quadros Ethernet POWERLINK (IEC 61158) em captura.

    Espera Ethertype 0x88AB e decodifica o tipo de mensagem (SoC,
    PReq, PRes, SoA, ASnd) com os nós de origem e destino; para
    ASnd, decodifica o serviço (IdentResponse, StatusResponse,
    NMTRequest, SDO, NMTCommand).
    """
    data = _require_bytes(frame, "o quadro POWERLINK")
    result: dict[str, Any] = {"protocol": "powerlink", "valid": False,
                              "kind": "nao_powerlink"}
    eth = _ethernet(data)
    if eth is None:
        result["note"] = "quadro Ethernet curto demais"
        return result
    result.update({k: eth[k] for k in ("dst_mac", "src_mac", "ethertype_hex")})
    if eth["ethertype"] != 0x88AB:
        result["note"] = "ethertype diferente de 0x88ab (POWERLINK)"
        return result
    payload = eth["payload"]
    if len(payload) < 3:
        result["note"] = "cabeçalho POWERLINK truncado"
        return result
    msg_type = payload[0]
    name = _POWERLINK_MSGS.get(msg_type)
    result["valid"] = name is not None
    result["kind"] = name or "desconhecido"
    result["message_type"] = msg_type
    result["destination_node"] = payload[1]
    result["source_node"] = payload[2]
    if msg_type == 0x06 and len(payload) >= 4:
        service = payload[3]
        result["asnd_service"] = service
        result["asnd_service_name"] = _POWERLINK_ASND.get(service)
    if msg_type == 0x05 and len(payload) >= 4:
        result["soa_requested_service"] = payload[3]
    return result


_CC_LINK_IE_TYPES = {1: "cyclic", 2: "transient"}


def parse_cc_link_ie(frame: Any) -> dict[str, Any]:
    """Classifica quadros CC-Link IE em quadro Ethernet.

    Espera Ethertype 0x08CC. O cabeçalho comum traz o tipo de quadro
    (1 = cíclico, 2 = transiente), o número da estação de destino e o
    da estação de origem. O layout segue o cabeçalho comum do
    CC-Link IE Field; tipos fora de 1/2 são reportados como
    desconhecidos, sem rejeitar o quadro.
    """
    data = _require_bytes(frame, "o quadro CC-Link IE")
    result: dict[str, Any] = {"protocol": "cc_link_ie", "valid": False,
                              "kind": "nao_cc_link_ie"}
    eth = _ethernet(data)
    if eth is None:
        result["note"] = "quadro Ethernet curto demais"
        return result
    result.update({k: eth[k] for k in ("dst_mac", "src_mac", "ethertype_hex")})
    if eth["ethertype"] != 0x08CC:
        result["note"] = "ethertype diferente de 0x08cc (CC-Link IE)"
        return result
    payload = eth["payload"]
    if len(payload) < 4:
        result["note"] = "cabeçalho CC-Link IE truncado"
        return result
    frame_type = struct.unpack(">H", payload[0:2])[0]
    name = _CC_LINK_IE_TYPES.get(frame_type)
    result["valid"] = True
    result["kind"] = name or "desconhecido"
    result["frame_type"] = frame_type
    result["destination_station"] = payload[2]
    result["source_station"] = payload[3]
    result["payload_length"] = len(payload) - 4
    return result


def _profinet_frame_class(frame_id: int) -> tuple[str, str]:
    """Classifica um FrameID PROFINET IO por faixa."""
    if frame_id == 0xFEFE:
        return "dcp", "DCP (Discovery and Configuration)"
    if frame_id == 0xFE01:
        return "rta", "RTA (Real-Time Acyclic)"
    if 0x8000 <= frame_id <= 0xBFFF:
        return "rtc", "RTC (Real-Time Cyclic)"
    if 0xC000 <= frame_id <= 0xDFFF:
        return "rta", "RTA (Real-Time Acyclic)"
    if 0xFE00 <= frame_id <= 0xFEFF:
        return "dcp_rta", "DCP/RTA"
    if 0xFF00 <= frame_id <= 0xFFFF:
        return "reservado", "FrameID reservado"
    return "desconhecido", "FrameID fora das faixas conhecidas"


def parse_profinet_io(frame: Any) -> dict[str, Any]:
    """Classifica PDUs PROFINET IO em quadro Ethernet.

    Espera Ethertype 0x8892 e classifica o FrameID: RTC (cíclico,
    0x8000–0xBFFF), RTA (acíclico), DCP (0xFEFE) e reservado. Para
    RTC, decodifica ainda o contador de ciclo e o status de dados.
    """
    data = _require_bytes(frame, "o quadro PROFINET IO")
    result: dict[str, Any] = {"protocol": "profinet_io", "valid": False,
                              "kind": "nao_profinet"}
    eth = _ethernet(data)
    if eth is None:
        result["note"] = "quadro Ethernet curto demais"
        return result
    result.update({k: eth[k] for k in ("dst_mac", "src_mac", "ethertype_hex")})
    if eth["ethertype"] != 0x8892:
        result["note"] = "ethertype diferente de 0x8892 (PROFINET)"
        return result
    payload = eth["payload"]
    if len(payload) < 2:
        result["note"] = "FrameID PROFINET ausente"
        return result
    frame_id = struct.unpack(">H", payload[0:2])[0]
    kind, description = _profinet_frame_class(frame_id)
    result["valid"] = True
    result["kind"] = kind
    result["frame_id"] = frame_id
    result["frame_id_hex"] = f"0x{frame_id:04x}"
    result["frame_description"] = description
    if kind == "rtc" and len(payload) >= 6:
        result["cycle_counter"] = struct.unpack(">H", payload[2:4])[0]
        result["data_status"] = payload[4]
        result["transfer_status"] = payload[5]
    return result


# ---------------------------------------------------------------------------
# S7comm Plus (Siemens S7-1200/1500) — TPKT/COTP + 0x72
# ---------------------------------------------------------------------------

_S7COMM_PLUS_OPCODES = {
    0x31: "request", 0x32: "response", 0x33: "notification", 0x02: "response2",
}

_S7COMM_PLUS_FUNCS = {
    0x04BB: "explore", 0x04CA: "createobject", 0x04D4: "deleteobject",
    0x04F2: "setvariable", 0x0524: "getlink", 0x0542: "setmultivar",
    0x054C: "getmultivar", 0x0556: "beginsequence", 0x0560: "endsequence",
    0x056B: "invoke", 0x0586: "getvarsubstr",
}


def parse_s7comm_plus(frame: Any) -> dict[str, Any]:
    """Classifica PDUs S7comm Plus (Siemens S7-1200/1500).

    Decodifica TPKT/COTP e o cabeçalho S7comm Plus: identificador de
    protocolo 0x72 (diferente do 0x32 do S7comm clássico), opcode
    (0x31 request, 0x32 response, 0x33 notification, 0x02
    response2) e código de função de 2 bytes (explore, createobject,
    setvariable, getmultivar, invoke...). Sessões protegidas mais
    novas são opacas além do cabeçalho — isso é registrado em
    ``note`` quando o payload não pode ser decodificado.
    """
    data = _require_bytes(frame, "a PDU S7comm Plus")
    result: dict[str, Any] = {"protocol": "s7comm_plus", "valid": False,
                              "kind": "nao_s7comm_plus"}
    parsed = _parse_tpkt_cotp(data)
    if parsed is None:
        result["note"] = "envelope TPKT/COTP inválido ou truncado"
        return result
    payload, envelope = parsed
    result.update(envelope)
    if not payload:
        result["note"] = "sem payload S7 após o envelope"
        return result
    if payload[0] == 0x32:
        result["note"] = "protocolo 0x32: S7comm clássico, não S7comm Plus"
        return result
    if payload[0] != 0x72:
        result["note"] = f"identificador de protocolo 0x{payload[0]:02x}, esperado 0x72"
        return result
    if len(payload) < 6:
        result["note"] = "cabeçalho S7comm Plus truncado"
        return result
    opcode = payload[1]
    function = struct.unpack(">H", payload[4:6])[0]
    result["valid"] = True
    result["kind"] = _S7COMM_PLUS_OPCODES.get(opcode, "desconhecido")
    result["opcode"] = opcode
    result["opcode_name"] = _S7COMM_PLUS_OPCODES.get(opcode)
    result["function"] = function
    result["function_hex"] = f"0x{function:04x}"
    result["function_name"] = _S7COMM_PLUS_FUNCS.get(function)
    result["is_write"] = function in (0x04F2, 0x0542, 0x04CA, 0x04D4)
    if len(payload) > 6:
        result["payload_length"] = len(payload) - 6
    return result


# ---------------------------------------------------------------------------
# Modbus RTU / ASCII
# ---------------------------------------------------------------------------

_MODBUS_FUNCS = {
    1: "read_coils", 2: "read_discrete_inputs",
    3: "read_holding_registers", 4: "read_input_registers",
    5: "write_single_coil", 6: "write_single_register",
    7: "read_exception_status", 8: "diagnostics",
    11: "get_comm_event_counter", 12: "get_comm_event_log",
    15: "write_multiple_coils", 16: "write_multiple_registers",
    17: "report_slave_id", 20: "read_file_record", 21: "write_file_record",
    22: "mask_write_register", 23: "read_write_multiple_registers",
    24: "read_fifo_queue", 43: "encapsulated_interface_transport",
}

_MODBUS_EXCEPTIONS = {
    1: "illegal_function", 2: "illegal_data_address", 3: "illegal_data_value",
    4: "slave_device_failure", 5: "acknowledge", 6: "slave_device_busy",
    8: "memory_parity_error", 10: "gateway_path_unavailable",
    11: "gateway_target_device_failed_to_respond",
}


def _classify_modbus_function(func: int) -> dict[str, Any]:
    """Classifica um código de função Modbus (com bit de exceção)."""
    out: dict[str, Any] = {"function_code": func}
    if func & 0x80:
        base = func & 0x7F
        out["is_exception"] = True
        out["function_name"] = _MODBUS_FUNCS.get(base)
        out["base_function"] = base
    else:
        out["is_exception"] = False
        out["function_name"] = _MODBUS_FUNCS.get(func)
        out["is_write"] = func in (5, 6, 15, 16, 21, 22, 23)
        out["is_read"] = func in (1, 2, 3, 4, 20, 24)
    return out


def parse_modbus_rtu(frame: Any) -> dict[str, Any]:
    """Classifica um quadro Modbus RTU de captura serial exportada.

    Decodifica endereço do escravo, código de função (com detecção
    de resposta de exceção), dados e valida o CRC-16 Modbus
    (little-endian). Para leituras/escritas comuns, extrai ainda o
    endereço inicial e a quantidade de registradores/coils.
    """
    data = _require_bytes(frame, "o quadro Modbus RTU")
    result: dict[str, Any] = {"protocol": "modbus_rtu", "valid": False,
                              "kind": "nao_modbus_rtu"}
    if len(data) < 4:
        result["note"] = "quadro curto demais para Modbus RTU"
        return result
    result["slave_address"] = data[0]
    func = data[1]
    result.update(_classify_modbus_function(func))
    body = data[2:-2]
    received_crc = struct.unpack("<H", data[-2:])[0]
    computed_crc = _crc16_modbus(data[:-2])
    result["crc_ok"] = received_crc == computed_crc
    result["crc_received"] = f"0x{received_crc:04x}"
    result["crc_computed"] = f"0x{computed_crc:04x}"
    if result["is_exception"] and len(body) >= 1:
        code = body[0]
        result["exception_code"] = code
        result["exception_name"] = _MODBUS_EXCEPTIONS.get(code)
    elif func in (1, 2, 3, 4) and len(body) >= 4:
        result["start_address"] = struct.unpack(">H", body[0:2])[0]
        result["quantity"] = struct.unpack(">H", body[2:4])[0]
    elif func in (5, 6) and len(body) >= 4:
        result["address"] = struct.unpack(">H", body[0:2])[0]
        result["value"] = struct.unpack(">H", body[2:4])[0]
    elif func in (15, 16) and len(body) >= 5:
        result["start_address"] = struct.unpack(">H", body[0:2])[0]
        result["quantity"] = struct.unpack(">H", body[2:4])[0]
        result["byte_count"] = body[4]
    result["valid"] = result["crc_ok"]
    result["kind"] = ("modbus_rtu" if result["crc_ok"]
                      else "modbus_rtu_crc_invalido")
    result["data_length"] = len(body)
    return result


def parse_modbus_ascii(frame: Any) -> dict[str, Any]:
    """Classifica um quadro Modbus ASCII de captura serial exportada.

    Espera ':' inicial, pares hexadecimais e CRLF final; valida o
    LRC (complemento de dois da soma dos bytes) e classifica a
    função como no RTU.
    """
    text = _require_text(frame, "o quadro Modbus ASCII")
    result: dict[str, Any] = {"protocol": "modbus_ascii", "valid": False,
                              "kind": "nao_modbus_ascii"}
    stripped = text.strip()
    if not stripped.startswith(":"):
        result["note"] = "quadro Modbus ASCII precisa começar com ':'"
        return result
    hexpart = stripped[1:]
    if len(hexpart) < 8 or len(hexpart) % 2:
        result["note"] = "parte hexadecimal curta ou ímpar"
        return result
    try:
        raw = bytes.fromhex(hexpart)
    except ValueError:
        result["note"] = "caracteres não hexadecimais no quadro"
        return result
    result["slave_address"] = raw[0]
    func = raw[1]
    result.update(_classify_modbus_function(func))
    body = raw[2:-1]
    received_lrc = raw[-1]
    computed_lrc = (-sum(raw[:-1])) & 0xFF
    result["lrc_ok"] = received_lrc == computed_lrc
    result["lrc_received"] = f"0x{received_lrc:02x}"
    result["lrc_computed"] = f"0x{computed_lrc:02x}"
    if result["is_exception"] and len(body) >= 1:
        code = body[0]
        result["exception_code"] = code
        result["exception_name"] = _MODBUS_EXCEPTIONS.get(code)
    elif func in (1, 2, 3, 4) and len(body) >= 4:
        result["start_address"] = struct.unpack(">H", body[0:2])[0]
        result["quantity"] = struct.unpack(">H", body[2:4])[0]
    result["valid"] = result["lrc_ok"]
    result["kind"] = ("modbus_ascii" if result["lrc_ok"]
                      else "modbus_ascii_lrc_invalido")
    result["data_length"] = len(body)
    return result


# ---------------------------------------------------------------------------
# MQTT e CoAP
# ---------------------------------------------------------------------------

_MQTT_TYPES = {
    1: "CONNECT", 2: "CONNACK", 3: "PUBLISH", 4: "PUBACK", 5: "PUBREC",
    6: "PUBREL", 7: "PUBCOMP", 8: "SUBSCRIBE", 9: "SUBACK",
    10: "UNSUBSCRIBE", 11: "UNSUBACK", 12: "PINGREQ", 13: "PINGRESP",
    14: "DISCONNECT", 15: "AUTH",
}


def _mqtt_remaining_length(data: bytes, offset: int) -> tuple[int, int] | None:
    """Lê o Remaining Length varint do MQTT; ``None`` se inválido."""
    multiplier = 1
    value = 0
    pos = offset
    for _ in range(4):
        if pos >= len(data):
            return None
        byte = data[pos]
        pos += 1
        value += (byte & 0x7F) * multiplier
        if not byte & 0x80:
            return value, pos
        multiplier *= 128
    return None


def parse_mqtt(frame: Any) -> dict[str, Any]:
    """Classifica um pacote MQTT (3.1.1/5.0) de captura de IoT.

    Decodifica o cabeçalho fixo (tipo de pacote, flags, Remaining
    Length) e, conforme o tipo: CONNECT (nome e versão do protocolo,
    flags, keep alive, client id), PUBLISH (tópico, QoS, retain,
    packet id) e SUBSCRIBE/UNSUBSCRIBE (tópicos e QoS). O conteúdo
    de payload de PUBLISH nunca é devolvido — só o seu tamanho.
    """
    data = _require_bytes(frame, "o pacote MQTT")
    result: dict[str, Any] = {"protocol": "mqtt", "valid": False,
                              "kind": "nao_mqtt"}
    if len(data) < 2:
        result["note"] = "pacote curto demais para MQTT"
        return result
    packet_type = data[0] >> 4
    flags = data[0] & 0x0F
    name = _MQTT_TYPES.get(packet_type)
    if name is None or packet_type == 0:
        result["note"] = f"tipo de pacote MQTT inválido: {packet_type}"
        return result
    remaining = _mqtt_remaining_length(data, 1)
    if remaining is None:
        result["note"] = "Remaining Length inválido ou truncado"
        return result
    rem_len, pos = remaining
    if pos + rem_len > len(data):
        result["note"] = "pacote truncado (Remaining Length além do fim)"
        return result
    result["valid"] = True
    result["kind"] = name
    result["packet_type"] = packet_type
    result["flags"] = flags
    result["remaining_length"] = rem_len
    body = data[pos:pos + rem_len]
    if packet_type == 3:  # PUBLISH
        result["qos"] = (flags >> 1) & 0x03
        result["retain"] = bool(flags & 0x01)
        result["dup"] = bool(flags & 0x08)
        if len(body) >= 2:
            topic_len = struct.unpack(">H", body[0:2])[0]
            topic = body[2:2 + topic_len].decode("utf-8", "replace")
            result["topic"] = topic
            rest = body[2 + topic_len:]
            if result["qos"] > 0 and len(rest) >= 2:
                result["packet_id"] = struct.unpack(">H", rest[0:2])[0]
                result["payload_length"] = len(rest) - 2
            else:
                result["payload_length"] = len(rest)
    elif packet_type == 1:  # CONNECT
        if len(body) >= 8:
            name_len = struct.unpack(">H", body[0:2])[0]
            result["protocol_name"] = body[2:2 + name_len].decode("utf-8", "replace")
            off = 2 + name_len
            if len(body) >= off + 4:
                result["protocol_level"] = body[off]
                connect_flags = body[off + 1]
                result["clean_session"] = bool(connect_flags & 0x02)
                result["will_flag"] = bool(connect_flags & 0x04)
                result["has_username"] = bool(connect_flags & 0x80)
                result["has_password"] = bool(connect_flags & 0x40)
                result["keep_alive"] = struct.unpack(">H", body[off + 2:off + 4])[0]
                rest = body[off + 4:]
                if len(rest) >= 2:
                    cid_len = struct.unpack(">H", rest[0:2])[0]
                    result["client_id_length"] = cid_len
    elif packet_type in (8, 10):  # SUBSCRIBE / UNSUBSCRIBE
        topics: list[dict[str, Any]] = []
        if len(body) >= 2:
            result["packet_id"] = struct.unpack(">H", body[0:2])[0]
            off = 2
            while off + 2 <= len(body):
                tlen = struct.unpack(">H", body[off:off + 2])[0]
                off += 2
                if off + tlen > len(body):
                    break
                topic = body[off:off + tlen].decode("utf-8", "replace")
                off += tlen
                entry: dict[str, Any] = {"topic": topic}
                if packet_type == 8 and off < len(body):
                    entry["qos"] = body[off]
                    off += 1
                topics.append(entry)
        result["topics"] = topics
    elif packet_type == 2:  # CONNACK
        if len(body) >= 2:
            result["session_present"] = bool(body[0] & 0x01)
            result["return_code"] = body[1]
    return result


_COAP_TYPES = {0: "CON", 1: "NON", 2: "ACK", 3: "RST"}

_COAP_CODES = {
    (0, 1): "GET", (0, 2): "POST", (0, 3): "PUT", (0, 4): "DELETE",
    (0, 5): "FETCH", (0, 6): "PATCH", (0, 7): "iPATCH",
    (2, 1): "Created", (2, 2): "Deleted", (2, 3): "Valid",
    (2, 4): "Changed", (2, 5): "Content", (2, 31): "Continue",
    (4, 0): "Bad Request", (4, 1): "Unauthorized", (4, 2): "Bad Option",
    (4, 3): "Forbidden", (4, 4): "Not Found", (4, 5): "Method Not Allowed",
    (4, 6): "Not Acceptable", (4, 8): "Request Entity Incomplete",
    (4, 12): "Precondition Failed", (4, 13): "Request Entity Too Large",
    (4, 15): "Unsupported Content-Format",
    (5, 0): "Internal Server Error", (5, 1): "Not Implemented",
    (5, 2): "Bad Gateway", (5, 3): "Service Unavailable",
    (5, 4): "Gateway Timeout", (5, 5): "Proxying Not Supported",
}

_COAP_OPTIONS = {
    1: "If-Match", 3: "Uri-Host", 4: "ETag", 5: "If-None-Match",
    7: "Uri-Port", 8: "Location-Path", 11: "Uri-Path", 12: "Content-Format",
    14: "Max-Age", 15: "Uri-Query", 17: "Accept", 20: "Size1",
    23: "Block2", 27: "Block1", 28: "Size2", 35: "Proxy-Uri",
    39: "Proxy-Scheme", 60: "Size1",
}


def _coap_option_value(data: bytes, offset: int, nibble: int) -> tuple[int, int] | None:
    """Decodifica um nibble de delta/comprimento CoAP (13/14 estendidos)."""
    if nibble < 13:
        return nibble, offset
    if nibble == 13:
        if offset >= len(data):
            return None
        return data[offset] + 13, offset + 1
    if nibble == 14:
        if offset + 2 > len(data):
            return None
        return struct.unpack(">H", data[offset:offset + 2])[0] + 269, offset + 2
    return None  # 15 = reservado


def parse_coap(frame: Any) -> dict[str, Any]:
    """Classifica uma mensagem CoAP (RFC 7252) de captura de IoT.

    Decodifica versão, tipo (CON/NON/ACK/RST), código (método ou
    resposta), message id, token, opções (Uri-Path, Content-Format,
    Block1/Block2...) e presença/tamanho de payload. O payload em si
    nunca é devolvido — só o seu tamanho.
    """
    data = _require_bytes(frame, "a mensagem CoAP")
    result: dict[str, Any] = {"protocol": "coap", "valid": False,
                              "kind": "nao_coap"}
    if len(data) < 4:
        result["note"] = "mensagem curta demais para CoAP"
        return result
    version = data[0] >> 6
    if version != 1:
        result["note"] = f"versão CoAP {version}, esperada 1"
        return result
    msg_type = (data[0] >> 4) & 0x03
    tkl = data[0] & 0x0F
    if tkl > 8:
        result["note"] = "comprimento de token CoAP inválido (>8)"
        return result
    code_class = data[1] >> 5
    code_detail = data[1] & 0x1F
    msg_id = struct.unpack(">H", data[2:4])[0]
    if len(data) < 4 + tkl:
        result["note"] = "token CoAP truncado"
        return result
    token = data[4:4 + tkl]
    result["valid"] = True
    result["kind"] = _COAP_CODES.get((code_class, code_detail),
                                     f"{code_class}.{code_detail:02d}")
    result["type"] = _COAP_TYPES[msg_type]
    result["type_code"] = msg_type
    result["code"] = f"{code_class}.{code_detail:02d}"
    result["code_name"] = _COAP_CODES.get((code_class, code_detail))
    result["message_id"] = msg_id
    result["token_hex"] = token.hex()
    options: list[dict[str, Any]] = []
    pos = 4 + tkl
    current_option = 0
    payload_length = 0
    while pos < len(data):
        if data[pos] == 0xFF:
            payload_length = len(data) - pos - 1
            break
        delta_nibble = data[pos] >> 4
        length_nibble = data[pos] & 0x0F
        pos += 1
        delta = _coap_option_value(data, pos, delta_nibble)
        if delta is None:
            result["note"] = "delta de opção CoAP inválido"
            result["valid"] = False
            return result
        delta_value, pos = delta
        length = _coap_option_value(data, pos, length_nibble)
        if length is None:
            result["note"] = "comprimento de opção CoAP inválido"
            result["valid"] = False
            return result
        length_value, pos = length
        current_option += delta_value
        if pos + length_value > len(data):
            result["note"] = "opção CoAP truncada"
            result["valid"] = False
            return result
        value = data[pos:pos + length_value]
        pos += length_value
        options.append({"number": current_option,
                        "name": _COAP_OPTIONS.get(current_option),
                        "length": length_value,
                        "value_hex": value.hex()})
    result["options"] = options
    result["payload_length"] = payload_length
    result["has_payload"] = payload_length > 0
    return result


# ---------------------------------------------------------------------------
# CAN (SocketCAN), SAE J1939 e CANopen
# ---------------------------------------------------------------------------

_CAN_LINE_RE = re.compile(
    r"^\s*(?:\((?P<ts>\d+\.\d+)\)\s*)?"
    r"(?P<iface>\S+)\s+"
    r"(?P<id>[0-9A-Fa-f]+)#"
    r"(?P<data>[0-9A-Fa-fRr]*)\s*$"
)

_CAN_FD_RE = re.compile(
    r"^\s*(?:\((?P<ts>\d+\.\d+)\)\s*)?"
    r"(?P<iface>\S+)\s+"
    r"(?P<id>[0-9A-Fa-f]+)##"
    r"(?P<flags>[0-9A-Fa-f])?"
    r"(?P<data>[0-9A-Fa-f]*)\s*$"
)


def parse_can_bus(line: Any) -> dict[str, Any]:
    """Classifica um quadro CAN a partir de uma linha de log SocketCAN.

    Aceita o formato do ``candump``/``canplayer``: ``(timestamp)
    interface id#dados`` (ex.: ``(000.123456) can0 123#DEADBEEF``),
    ``id#R`` para quadros remotos (RTR) e ``id##flags dados`` para
    CAN FD. Decodifica o identificador (11 bits padrão, 29 bits
    estendido), o DLC e os bytes de dados.
    """
    text = _require_text(line, "a linha SocketCAN")
    result: dict[str, Any] = {"protocol": "can_bus", "valid": False,
                              "kind": "nao_can"}
    match = _CAN_FD_RE.match(text)
    is_fd = False
    if match:
        is_fd = True
    else:
        match = _CAN_LINE_RE.match(text)
    if match is None:
        result["note"] = "linha fora do formato SocketCAN (iface id#dados)"
        return result
    can_id = int(match.group("id"), 16)
    raw_data = match.group("data") or ""
    result["valid"] = True
    result["kind"] = "can_fd" if is_fd else "can"
    result["interface"] = match.group("iface")
    if match.group("ts"):
        result["timestamp"] = float(match.group("ts"))
    result["can_id"] = can_id
    result["can_id_hex"] = f"{can_id:X}"
    result["extended"] = can_id > 0x7FF
    result["rtr"] = raw_data.upper() == "R"
    if result["rtr"]:
        result["dlc"] = 0
        result["data"] = b""
        result["data_hex"] = ""
    else:
        if len(raw_data) % 2:
            result["note"] = "dados hexadecimais com tamanho ímpar"
            result["valid"] = False
            return result
        try:
            data_bytes = bytes.fromhex(raw_data)
        except ValueError:
            result["note"] = "dados não hexadecimais"
            result["valid"] = False
            return result
        result["dlc"] = len(data_bytes)
        result["data"] = data_bytes
        result["data_hex"] = raw_data.upper()
    if is_fd and match.group("flags"):
        result["fd_flags"] = match.group("flags")
    return result


_J1939_PGNS = {
    59904: "Request", 60160: "Transport Protocol Data Transfer",
    60416: "Transport Protocol Connection Management",
    60928: "Address Claimed", 61184: "Proprietary A",
    61440: "Electronic Retarder Controller 1",
    61442: "Electronic Engine Controller 3",
    61443: "Electronic Engine Controller 2",
    61444: "Electronic Engine Controller 1",
    61445: "Electronic Transmission Controller 2",
    61448: "Electronic Transmission Controller 1",
    64932: "Tractor Facilities", 65226: "Diagnostic Message 1 (DM1)",
    65227: "Diagnostic Message 2 (DM2)", 65228: "Diagnostic Message 3 (DM3)",
    65229: "Diagnostic Message 4 (DM4)",
    65253: "Time/Date", 65260: "Vehicle Identification",
    65262: "Engine Temperature 1", 65263: "Engine Fluid Level/Pressure 1",
    65265: "Cruise Control/Vehicle Speed",
    65266: "Fuel Economy (Liquid)", 65269: "Ambient Conditions",
    65271: "Vehicle Electrical Power", 65272: "Transmission Fluids",
    65276: "Dash Display", 65279: "Auxiliary Water Pump Pressure",
    65301: "Electronic Engine Controller 4",
    65305: "Aftertreatment 1 Diesel Exhaust Fluid",
}


def parse_j1939(line: Any) -> dict[str, Any]:
    """Classifica uma mensagem SAE J1939 em linha de log CAN.

    Decodifica o identificador de 29 bits: prioridade (3 bits),
    PGN (18 bits, com grupo de extensão quando o formato PDU >=
    240), endereço de destino e endereço de origem. O PGN é
    nomeado quando conhecido (EEC1, DM1, CCVS, Request...).
    """
    base = parse_can_bus(line)
    result: dict[str, Any] = {"protocol": "j1939", "valid": False,
                              "kind": "nao_j1939"}
    if not base.get("valid"):
        result["note"] = base.get("note", "linha CAN inválida")
        return result
    can_id = base["can_id"]
    if not base["extended"]:
        result["note"] = "J1939 exige identificador estendido de 29 bits"
        return result
    priority = (can_id >> 26) & 0x07
    pgn_raw = (can_id >> 8) & 0x3FFFF
    pdu_format = (pgn_raw >> 8) & 0xFF
    source = can_id & 0xFF
    if pdu_format >= 240:
        pgn = pgn_raw
        destination = 255  # broadcast
    else:
        pgn = pgn_raw & 0x3FF00
        destination = pgn_raw & 0xFF
    result.update({k: base[k] for k in ("interface", "dlc", "data_hex")
                   if k in base})
    if "timestamp" in base:
        result["timestamp"] = base["timestamp"]
    result["valid"] = True
    result["kind"] = "j1939"
    result["can_id"] = can_id
    result["can_id_hex"] = f"{can_id:08X}"
    result["priority"] = priority
    result["pgn"] = pgn
    result["pgn_hex"] = f"0x{pgn:05X}"
    result["pgn_name"] = _J1939_PGNS.get(pgn)
    result["pdu_format"] = pdu_format
    result["destination_address"] = destination
    result["source_address"] = source
    result["data"] = base.get("data", b"")
    return result


# Códigos de função CANopen (CiA 301): COB-ID >> 7. O código 1 é SYNC
# quando o node-ID é 0 e EMCY quando é diferente de 0.
_CANOPEN_FUNCS = {
    0: "NMT", 1: "SYNC", 2: "TIME", 3: "TPDO1", 4: "RPDO1",
    5: "TPDO2", 6: "RPDO2", 7: "TPDO3", 8: "RPDO3", 9: "TPDO4",
    10: "RPDO4", 11: "SDO_TX", 12: "SDO_RX", 14: "NMT_ERROR_CONTROL",
}

_CANOPEN_NMT_CMDS = {
    1: "start_remote_node", 2: "stop_remote_node",
    0x80: "enter_pre_operational", 0x81: "reset_node",
    0x82: "reset_communication",
}

_CANOPEN_HEARTBEAT = {
    0: "bootup", 4: "stopped", 5: "operational", 127: "pre_operational",
}

_CANOPEN_SDO_CS = {
    0x40: "upload_request", 0x43: "upload_response_4_bytes",
    0x42: "upload_response_3_bytes", 0x41: "upload_response_2_bytes",
    0x4F: "upload_response_1_byte", 0x23: "download_request_4_bytes",
    0x22: "download_request_3_bytes", 0x21: "download_request_2_bytes",
    0x2F: "download_request_1_byte", 0x60: "download_response",
    0x80: "abort",
}


def parse_canopen(line: Any) -> dict[str, Any]:
    """Classifica uma mensagem CANopen em linha de log CAN.

    Decodifica o COB-ID: código de função (NMT, SYNC, TIME, EMCY,
    TPDO/RPDO 1–4, SDO, controle de erro NMT) e o node-ID. Para NMT
    decodifica o comando, para SDO o especificador de comando/índice/
    subíndice, para EMCY o código de erro e para heartbeat o estado
    do nó.
    """
    base = parse_can_bus(line)
    result: dict[str, Any] = {"protocol": "canopen", "valid": False,
                              "kind": "nao_canopen"}
    if not base.get("valid"):
        result["note"] = base.get("note", "linha CAN inválida")
        return result
    can_id = base["can_id"]
    if base["extended"]:
        result["note"] = "CANopen usa identificador padrão de 11 bits"
        return result
    func_code = (can_id >> 7) & 0x0F
    node_id = can_id & 0x7F
    name = _CANOPEN_FUNCS.get(func_code)
    if func_code == 1 and node_id != 0:
        name = "EMCY"
    data = base.get("data", b"")
    result.update({k: base[k] for k in ("interface", "dlc", "data_hex")
                   if k in base})
    if "timestamp" in base:
        result["timestamp"] = base["timestamp"]
    result["valid"] = True
    result["kind"] = name or "desconhecido"
    result["can_id"] = can_id
    result["can_id_hex"] = f"{can_id:03X}"
    result["function_code"] = func_code
    result["function_name"] = name
    result["node_id"] = node_id
    if func_code == 0 and len(data) >= 2:  # NMT
        cmd = data[0]
        result["nmt_command"] = cmd
        result["nmt_command_name"] = _CANOPEN_NMT_CMDS.get(cmd)
        result["nmt_target_node"] = data[1]
    elif func_code == 1 and node_id != 0 and len(data) >= 3:  # EMCY
        result["emergency_error_code"] = struct.unpack("<H", data[0:2])[0]
        result["error_register"] = data[2]
    elif func_code in (11, 12) and len(data) >= 4:  # SDO
        cs = data[0] & 0xE0
        result["sdo_command_specifier"] = data[0]
        result["sdo_command"] = _CANOPEN_SDO_CS.get(cs)
        result["sdo_index"] = struct.unpack("<H", data[1:3])[0]
        result["sdo_subindex"] = data[3]
    elif func_code == 14 and len(data) >= 1:  # heartbeat / bootup
        result["node_state"] = data[0]
        result["node_state_name"] = _CANOPEN_HEARTBEAT.get(data[0])
    return result


# ---------------------------------------------------------------------------
# HART, Foundation Fieldbus HSE, WirelessHART e IEC 62351
# ---------------------------------------------------------------------------

_HART_CMDS = {
    0: "read_primary_variable", 1: "read_pv_and_units",
    2: "read_loop_current_and_percent", 3: "read_dynamic_variables",
    6: "write_polling_address", 7: "read_loop_configuration",
    11: "read_unique_identifier", 12: "read_message",
    13: "read_tag_descriptor_date", 14: "read_pv_sensor_info",
    15: "read_device_info", 16: "read_final_assembly_number",
    17: "write_message", 18: "write_tag_descriptor_date",
    19: "write_final_assembly_number", 20: "read_long_tag",
    21: "read_long_tag", 33: "read_device_variables",
    38: "reset_configuration_changed_flag",
    48: "read_additional_device_status",
    50: "read_dynamic_variable_assignments",
}


def parse_hart(frame: Any) -> dict[str, Any]:
    """Classifica um quadro HART de captura serial exportada.

    Decodifica o preâmbulo (bytes 0xFF), o delimitador de início
    (0x02/0x06 mestre→campo, 0x82/0x86 campo→mestre, curto/longo),
    o endereço (curto de 1 byte ou longo de 5 bytes), o comando, a
    contagem de bytes e valida o checksum (XOR do delimitador até
    o último byte de dados). Valores de dados nunca são devolvidos
    além do tamanho — só o comando e a integridade.
    """
    data = _require_bytes(frame, "o quadro HART")
    result: dict[str, Any] = {"protocol": "hart", "valid": False,
                              "kind": "nao_hart"}
    if len(data) < 4:
        result["note"] = "quadro curto demais para HART"
        return result
    pos = 0
    preamble = 0
    while pos < len(data) and data[pos] == 0xFF:
        preamble += 1
        pos += 1
    if preamble == 0:
        result["note"] = "preâmbulo HART (0xFF) ausente"
        return result
    if pos >= len(data):
        result["note"] = "só preâmbulo, sem delimitador"
        return result
    delimiter = data[pos]
    if delimiter not in (0x02, 0x06, 0x82, 0x86):
        result["note"] = f"delimitador HART inválido: 0x{delimiter:02x}"
        return result
    result["preamble_bytes"] = preamble
    result["delimiter"] = f"0x{delimiter:02x}"
    result["direction"] = ("master_to_field" if delimiter in (0x02, 0x06)
                           else "field_to_master")
    result["long_address"] = delimiter in (0x06, 0x86)
    pos += 1
    if result["long_address"]:
        if len(data) < pos + 5 + 3:
            result["note"] = "endereço longo HART truncado"
            return result
        addr = data[pos:pos + 5]
        result["manufacturer_id"] = addr[0]
        result["device_type"] = addr[1]
        result["device_id"] = int.from_bytes(addr[2:5], "big")
        pos += 5
    else:
        if len(data) < pos + 1 + 3:
            result["note"] = "endereço curto HART truncado"
            return result
        addr_byte = data[pos]
        result["polling_address"] = addr_byte & 0x3F
        result["burst_mode"] = bool(addr_byte & 0x40)
        pos += 1
    command = data[pos]
    byte_count = data[pos + 1]
    pos += 2
    if pos + byte_count + 1 > len(data):
        result["note"] = "dados HART truncados (byte count além do fim)"
        return result
    payload = data[pos:pos + byte_count]
    checksum = data[pos + byte_count]
    computed = 0
    for byte in data[preamble:pos + byte_count]:
        computed ^= byte
    result["valid"] = True
    result["kind"] = "hart"
    result["command"] = command
    result["command_name"] = _HART_CMDS.get(command)
    result["byte_count"] = byte_count
    result["data_length"] = len(payload)
    result["checksum_ok"] = checksum == computed
    result["checksum"] = f"0x{checksum:02x}"
    result["checksum_computed"] = f"0x{computed:02x}"
    return result


_FF_PROTOCOLS = {0x04: "FDA", 0x08: "SM", 0x0C: "FMS", 0x10: "LAN"}

_FF_TYPES = {0: "request", 1: "response", 2: "error"}

_FF_SERVICES = {
    "FDA": {True: {1: "Open Session", 3: "Idle"}, False: {}},
    "SM": {True: {3: "Identify", 12: "Clear Address",
                  14: "Set Assignment Info", 15: "Clear Assignment Info"},
           False: {1: "Find Tag Query", 2: "Find Tag Reply",
                   16: "Device Annunciation"}},
    "FMS": {True: {0: "Status", 1: "Identify", 2: "Read", 3: "Write",
                   4: "Get OD", 7: "Define Variable List",
                   8: "Delete Variable List",
                   9: "Initiate Download Sequence",
                   10: "Download Segment", 11: "Terminate Download Sequence",
                   12: "Initiate Upload Sequence", 13: "Upload Segment",
                   14: "Terminate Upload Sequence",
                   15: "Request Domain Download",
                   16: "Request Domain Upload",
                   17: "Create Program Invocation",
                   18: "Delete Program Invocation", 19: "Start",
                   20: "Stop", 21: "Resume", 22: "Reset", 23: "Kill",
                   24: "Alter Event Condition Monitoring",
                   25: "Acknowledge Event Notification",
                   28: "Initiate Put OD", 29: "Put OD",
                   30: "Terminate Put OD",
                   31: "Generic Initiate Download Sequence",
                   32: "Generic Download Segment",
                   33: "Generic Terminate Download Sequence",
                   82: "Read with Subindex", 83: "Write with Subindex",
                   96: "Initiate"},
            False: {0: "Information Report", 1: "Unsolicited Status",
                    2: "Event Notification",
                    16: "Information Report with Subindex",
                    17: "Information Report On Change",
                    18: "Information Report On Change with Subindex",
                    112: "Abort"}},
    "LAN": {True: {1: "Get Information", 2: "Put Information",
                   3: "Get Statistics"},
            False: {1: "Diagnostic Message"}},
}


def parse_foundation_fieldbus(frame: Any) -> dict[str, Any]:
    """Classifica uma mensagem Foundation Fieldbus HSE (FF-588 FDA).

    Decodifica o cabeçalho de 12 bytes da mensagem FDA: versão,
    opções (número de mensagem, invoke id, timestamp, controle
    estendido e padding), protocolo (FDA, SM, FMS ou LAN
    Redundancy), tipo (request/response/error), serviço (Open
    Session, Identify, Read, Write, Find Tag, Diagnostic...),
    endereço FDA e comprimento da mensagem, com o trailer opcional
    conforme as opções. Quadros H1 (Manchester, 31,25 kbit/s) não
    são cobertos — só o HSE sobre TCP/UDP (portas 1089–1091, 3622).
    """
    data = _require_bytes(frame, "a mensagem Foundation Fieldbus")
    result: dict[str, Any] = {"protocol": "foundation_fieldbus",
                              "valid": False, "kind": "nao_ff"}
    if len(data) < 12:
        result["note"] = "mensagem curta demais para o cabeçalho FDA (12 bytes)"
        return result
    version = data[0]
    options = data[1]
    proto_type = data[2]
    service_byte = data[3]
    fda_address = struct.unpack(">I", data[4:8])[0]
    msg_length = struct.unpack(">I", data[8:12])[0]
    protocol_id = proto_type & 0xFC
    msg_type = proto_type & 0x03
    protocol = _FF_PROTOCOLS.get(protocol_id)
    if protocol is None:
        result["note"] = f"protocolo FF desconhecido: 0x{protocol_id:02x}"
        return result
    confirmed = bool(service_byte & 0x80)
    service_id = service_byte & 0x7F
    service_name = _FF_SERVICES.get(protocol, {}).get(confirmed, {}).get(service_id)
    trailer_len = 0
    if options & 0x80:
        trailer_len += 4
    if options & 0x40:
        trailer_len += 4
    if options & 0x20:
        trailer_len += 8
    if options & 0x08:
        trailer_len += 4
    result["valid"] = True
    result["kind"] = "ff_hse"
    result["version"] = version
    result["options"] = options
    result["has_message_number"] = bool(options & 0x80)
    result["has_invoke_id"] = bool(options & 0x40)
    result["has_timestamp"] = bool(options & 0x20)
    result["has_extended_control"] = bool(options & 0x08)
    result["pad_length"] = options & 0x07
    result["protocol"] = protocol
    result["message_type"] = _FF_TYPES.get(msg_type)
    result["message_type_code"] = msg_type
    result["confirmed"] = confirmed
    result["service_id"] = service_id
    result["service_name"] = service_name
    result["fda_address"] = fda_address
    result["fda_address_hex"] = f"0x{fda_address:08x}"
    result["message_length"] = msg_length
    result["length_matches"] = msg_length == len(data)
    result["trailer_length"] = trailer_len
    result["body_length"] = max(0, msg_length - 12 - trailer_len)
    return result


_WIRELESSHART_FRAME_TYPES = {
    0: "data", 1: "ack", 2: "advertise", 3: "keep_alive",
}


def parse_wirelesshart(frame: Any) -> dict[str, Any]:
    """Classifica um quadro WirelessHART (DLPDU, HCF Spec 75).

    Decodifica o frame control (tipo: data, ack, advertise ou
    keep-alive), o especificador de endereço (apelidos de 2 bytes
    e/ou EUI-64 de 8 bytes), o network ID de 2 bytes, os endereços
    de destino e origem e o MIC de 4 bytes no fim. O payload da
    camada de rede nunca é devolvido — só o seu tamanho.
    """
    data = _require_bytes(frame, "o quadro WirelessHART")
    result: dict[str, Any] = {"protocol": "wirelesshart", "valid": False,
                              "kind": "nao_wirelesshart"}
    if len(data) < 8:
        result["note"] = "quadro curto demais para WirelessHART"
        return result
    frame_control = data[0]
    frame_type = frame_control & 0x07
    if frame_type not in _WIRELESSHART_FRAME_TYPES:
        result["note"] = f"tipo de quadro WirelessHART inválido: {frame_type}"
        return result
    addr_spec = data[1]
    dest_long = bool(addr_spec & 0x01)
    src_long = bool(addr_spec & 0x02)
    pos = 2
    if len(data) < pos + 2:
        result["note"] = "network ID truncado"
        return result
    network_id = struct.unpack(">H", data[pos:pos + 2])[0]
    pos += 2
    dest_len = 8 if dest_long else 2
    src_len = 8 if src_long else 2
    if len(data) < pos + dest_len + src_len + 4:
        result["note"] = "endereços ou MIC truncados"
        return result
    dest = data[pos:pos + dest_len]
    pos += dest_len
    src = data[pos:pos + src_len]
    pos += src_len
    payload_len = len(data) - pos - 4
    mic = data[-4:]
    result["valid"] = True
    result["kind"] = _WIRELESSHART_FRAME_TYPES[frame_type]
    result["frame_type"] = frame_type
    result["frame_control"] = frame_control
    result["address_specifier"] = addr_spec
    result["destination_long"] = dest_long
    result["source_long"] = src_long
    result["network_id"] = network_id
    result["network_id_hex"] = f"0x{network_id:04x}"
    result["destination_address"] = dest.hex()
    result["source_address"] = src.hex()
    result["payload_length"] = payload_len
    result["mic_hex"] = mic.hex()
    result["has_mic"] = True
    return result


_IEC62351_SECURITY_TYPES = {
    107: "challenge (S_CH_NA_1)",
    108: "reply (S_RP_NA_1)",
    109: "aggressive_mode (S_AR_NA_1)",
    110: "session_key_status_request (S_KS_NA_1)",
    111: "session_key_change (S_KC_NA_1)",
    112: "session_key_status (S_SK_NA_1)",
    113: "error (S_ER_NA_1)",
}


def parse_iec62351(frame: Any) -> dict[str, Any]:
    """Classifica mensagens de segurança IEC 62351 em capturas ICS.

    Cobre dois casos: (a) APDUs IEC 60870-5-104 cujo tipo de ASDU
    é um dos tipos de segurança da IEC 62351-5 / TS 60870-5-7
    (107 challenge, 108 reply, 109 aggressive mode, 110/112
    session key status, 111 session key change, 113 error);
    (b) registros TLS (IEC 62351-3) — ClientHello/ServerHello e
    Application Data — identificados pelo tipo de registro e pela
    versão. Nenhum material de chave é devolvido: só a presença e
    o tipo da mensagem.
    """
    data = _require_bytes(frame, "o quadro IEC 62351")
    result: dict[str, Any] = {"protocol": "iec62351", "valid": False,
                              "kind": "nao_62351"}
    if len(data) < 5:
        result["note"] = "quadro curto demais para IEC 62351"
        return result
    # Caso (b): registro TLS (IEC 62351-3).
    if data[0] in (20, 21, 22, 23) and data[1] == 0x03 and data[2] in (1, 2, 3, 4):
        record_type = {20: "change_cipher_spec", 21: "alert",
                       22: "handshake", 23: "application_data"}[data[0]]
        record_len = struct.unpack(">H", data[3:5])[0]
        result["valid"] = True
        result["kind"] = "tls_record"
        result["security_layer"] = "iec62351_3_tls"
        result["tls_record_type"] = record_type
        result["tls_version"] = f"0x{data[1]:02x}{data[2]:02x}"
        result["tls_record_length"] = record_len
        result["length_matches"] = record_len == len(data) - 5
        if data[0] == 22 and len(data) >= 6:
            result["handshake_type"] = data[5]
            result["handshake_type_name"] = {1: "client_hello",
                                             2: "server_hello",
                                             11: "certificate",
                                             12: "server_key_exchange",
                                             14: "server_hello_done",
                                             16: "client_key_exchange"}.get(data[5])
        return result
    # Caso (a): APDU 104 com ASDU de segurança.
    parsed104 = parse_iec60870_104(data)
    if parsed104.get("valid") and parsed104.get("apci_format") == "I":
        type_id = parsed104.get("asdu_type_id")
        if type_id in _IEC62351_SECURITY_TYPES:
            result["valid"] = True
            result["kind"] = "security_asdu"
            result["security_layer"] = "iec62351_5"
            result["asdu_type_id"] = type_id
            result["asdu_type"] = _IEC62351_SECURITY_TYPES[type_id]
            result["common_address"] = parsed104.get("common_address")
            result["cot"] = parsed104.get("cot")
            result["cot_name"] = parsed104.get("cot_name")
            return result
        result["note"] = (f"ASDU 104 do tipo {type_id} não é de segurança "
                          "IEC 62351-5")
        return result
    result["note"] = "nem registro TLS nem ASDU 104 de segurança"
    return result
