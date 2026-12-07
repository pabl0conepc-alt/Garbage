"""Testes do lote I04 (grupo I — nuvem, containers, código e SBOM).

Fixtures sintéticas em memória, sem rede e sem acesso a disco.
"""

import hashlib
import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import (
    cloud_native_audit_cand_i1 as cloud,
    industrial_net_cand_i1 as inet,
    industrial_protocols_cand_i1 as proto,
    sbom_cand_i1 as sbom,
)


def _tlv(tag: int, value: bytes) -> bytes:
    """Monta um TLV BER curto (tag 1 byte, comprimento 1 byte)."""
    return bytes([tag, len(value)]) + value


def _ber_int(value: int) -> bytes:
    """Monta um INTEGER BER curto."""
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    return _tlv(0x02, raw)


def _eth(dst: bytes, src: bytes, ethertype: int, payload: bytes) -> bytes:
    """Monta um quadro Ethernet."""
    return dst + src + ethertype.to_bytes(2, "big") + payload


_DST = bytes.fromhex("010ccd010001")
_SRC = bytes.fromhex("001122334455")

# MMS: TPKT + COTP DT + confirmed-RequestPDU (invokeID 1, serviço read).
MMS_FRAME = bytes.fromhex("0300000e02f000") + bytes([0xA0, 0x05]) \
    + _ber_int(1) + _tlv(0xA4, b"")

# GOOSE: gocbRef GOOSE1, timeAllowedtoLive 1000, datSet DS1, goID GO1,
# stNum 1, sqNum 2, test false, confRev 1, ndsCom false, 2 entradas.
GOOSE_APDU = _tlv(0x61, b"".join([
    _tlv(0x80, b"GOOSE1"), _tlv(0x81, b"\x03\xe8"), _tlv(0x82, b"DS1"),
    _tlv(0x83, b"GO1"), _tlv(0x84, b"\x00" * 8),
    _tlv(0x85, b"\x01"), _tlv(0x86, b"\x02"), _tlv(0x87, b"\x00"),
    _tlv(0x88, b"\x01"), _tlv(0x89, b"\x00"), _tlv(0x8A, b"\x02"),
    _tlv(0xAB, _tlv(0x83, b"\x01")),
]))
GOOSE_FRAME = _eth(_DST, _SRC, 0x88B8,
                   b"\x00\x01" + (len(GOOSE_APDU) + 8).to_bytes(2, "big")
                   + b"\x00\x00\x00\x00" + GOOSE_APDU)

# Sampled Values: 1 ASDU (svID SV1, smpCnt 1, confRev 1, smpSynch 1).
_SV_ASDU = _tlv(0x30, b"".join([
    _tlv(0x80, b"SV1"), _tlv(0x82, b"\x00\x01"), _tlv(0x83, b"\x01"),
    _tlv(0x85, b"\x01"), _tlv(0x87, b"\x00\x01"),
]))
SV_APDU = _tlv(0x60, _tlv(0x80, b"\x01") + _tlv(0xAB, _SV_ASDU))
SV_FRAME = _eth(_DST, _SRC, 0x88BA,
                b"\x00\x01" + (len(SV_APDU) + 8).to_bytes(2, "big")
                + b"\x00\x00\x00\x00" + SV_APDU)

# IEC 60870-5-104: I-format, M_ME_NA_1, COT espontâneo, endereço comum 1.
IEC104_I = bytes.fromhex("680f000000000901030100010000000000")
IEC104_U = bytes.fromhex("680407000000")  # STARTDT act
IEC104_S = bytes.fromhex("680401000000")  # S-format

# EtherCAT: 1 datagrama LRW, ADP 0, ADO 0x1000, 4 bytes, WKC 1.
ETHERCAT_FRAME = _eth(_DST, _SRC, 0x88A4,
                      b"\x01\xc1" + bytes.fromhex("0900000000100400aabbccdd0100"))

POWERLINK_SOC = _eth(_DST, _SRC, 0x88AB, bytes.fromhex("01fff0"))
POWERLINK_ASND = _eth(_DST, _SRC, 0x88AB, bytes.fromhex("06010205"))

CC_LINK_IE = _eth(_DST, _SRC, 0x08CC, bytes.fromhex("00010203"))

PROFINET_RTC = _eth(_DST, _SRC, 0x8892, bytes.fromhex("800000010000"))
PROFINET_DCP = _eth(_DST, _SRC, 0x8892, bytes.fromhex("fefe"))

# S7comm Plus: TPKT + COTP DT + 0x72, opcode request, função setvariable.
S7PLUS_FRAME = bytes.fromhex("0300000d02f0007231000004f2")

# Modbus RTU: leitura de 10 holding registers (CRC conhecido C5CD).
MODBUS_RTU = bytes.fromhex("01030000000ac5cd")
MODBUS_RTU_BAD_CRC = bytes.fromhex("01030000000ac5ce")
MODBUS_ASCII = ":01030000000AF2\r\n"
MODBUS_ASCII_BAD_LRC = ":01030000000AF3\r\n"

MQTT_CONNECT = bytes.fromhex("101000044d5154540402003c000474657374")
MQTT_PUBLISH = bytes.fromhex("32090003612f6200016869")

COAP_GET = bytes.fromhex("40011234")
COAP_URI = bytes.fromhex("40011234b3612f62ff6869")

CAN_LINE = "(000.123456) can0 123#DEADBEEF"
CAN_RTR = "can0 456#R"
CAN_FD = "can0 123##1DEAD"
J1939_LINE = "can0 18F00400#FFFFFFFFFFFFFFFF"
CANOPEN_NMT = "can0 000#0100"
CANOPEN_SDO = "can0 601#40001000"
CANOPEN_HEARTBEAT = "can0 701#05"

HART_SHORT = bytes.fromhex("ffffffffff0200000002")
HART_LONG = bytes.fromhex("ffffffffff0601020000030b000d")
HART_BAD_CHECKSUM = bytes.fromhex("ffffffffff0200000003")

# FF-HSE: versão 1, sem opções, FDA request, Open Session, addr 1, len 12.
FF_HSE = bytes.fromhex("01000481000000010000000c")

WIRELESSHART = bytes.fromhex("0000123400010002aabb01020304")

# IEC 62351: registro TLS ClientHello e ASDU 104 de segurança (tipo 107).
TLS_CLIENT_HELLO = bytes.fromhex("16030100050100000000")
IEC62351_ASDU = bytes.fromhex("680d000000006b0103010001000000")


class TestIndustrialProtocols(unittest.TestCase):
    def test_parse_mms_confirmed_request_read(self):
        out = proto.parse_mms(MMS_FRAME)
        self.assertTrue(out["valid"])
        self.assertEqual(out["kind"], "confirmed_RequestPDU")
        self.assertEqual(out["invoke_id"], 1)
        self.assertEqual(out["service"], "read")

    def test_parse_mms_nao_mms(self):
        out = proto.parse_mms(b"\x00\x01\x02\x03")
        self.assertFalse(out["valid"])
        self.assertEqual(out["kind"], "nao_mms")

    def test_parse_mms_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            proto.parse_mms("não bytes")

    def test_parse_goose(self):
        out = proto.parse_iec61850_goose(GOOSE_FRAME)
        self.assertTrue(out["valid"])
        self.assertEqual(out["kind"], "goose")
        self.assertEqual(out["gocb_ref"], "GOOSE1")
        self.assertEqual(out["st_num"], 1)
        self.assertEqual(out["sq_num"], 2)
        self.assertFalse(out["test"])
        self.assertEqual(out["num_dataset_entries"], 2)
        self.assertEqual(out["appid"], 1)

    def test_parse_goose_ethertype_errado(self):
        out = proto.parse_iec61850_goose(_eth(_DST, _SRC, 0x0800, b"\x00" * 10))
        self.assertFalse(out["valid"])

    def test_parse_sv(self):
        out = proto.parse_iec61850_sv(SV_FRAME)
        self.assertTrue(out["valid"])
        self.assertEqual(out["kind"], "sampled_values")
        self.assertEqual(out["asdu_count"], 1)
        self.assertEqual(out["sv_id"], "SV1")
        self.assertEqual(out["smp_cnt"], 1)

    def test_parse_sv_curto(self):
        out = proto.parse_iec61850_sv(b"\x00\x01")
        self.assertFalse(out["valid"])

    def test_parse_iec104_i_format(self):
        out = proto.parse_iec60870_104(IEC104_I)
        self.assertTrue(out["valid"])
        self.assertEqual(out["kind"], "I-format")
        self.assertEqual(out["asdu_type"], "M_ME_NA_1")
        self.assertEqual(out["cot"], 3)
        self.assertEqual(out["common_address"], 1)
        self.assertEqual(out["first_ioa"], 1)

    def test_parse_iec104_u_format(self):
        out = proto.parse_iec60870_104(IEC104_U)
        self.assertTrue(out["valid"])
        self.assertEqual(out["kind"], "STARTDT act")

    def test_parse_iec104_s_format(self):
        out = proto.parse_iec60870_104(IEC104_S)
        self.assertTrue(out["valid"])
        self.assertEqual(out["kind"], "S-format")

    def test_parse_iec104_byte_inicial_errado(self):
        out = proto.parse_iec60870_104(bytes.fromhex("670400000000"))
        self.assertFalse(out["valid"])

    def test_parse_ethercat(self):
        out = proto.parse_ethercat(ETHERCAT_FRAME)
        self.assertTrue(out["valid"])
        self.assertEqual(out["datagram_count"], 1)
        self.assertEqual(out["commands"], ["LRW"])
        self.assertEqual(out["datagrams"][0]["working_counter"], 1)
        self.assertEqual(out["datagrams"][0]["ado"], 0x1000)

    def test_parse_ethercat_ethertype_errado(self):
        out = proto.parse_ethercat(_eth(_DST, _SRC, 0x0800, b"\x00" * 4))
        self.assertFalse(out["valid"])

    def test_parse_powerlink_soc(self):
        out = proto.parse_powerlink(POWERLINK_SOC)
        self.assertTrue(out["valid"])
        self.assertEqual(out["kind"], "SoC")
        self.assertEqual(out["source_node"], 0xF0)

    def test_parse_powerlink_asnd_sdo(self):
        out = proto.parse_powerlink(POWERLINK_ASND)
        self.assertEqual(out["kind"], "ASnd")
        self.assertEqual(out["asnd_service_name"], "SDO")

    def test_parse_cc_link_ie(self):
        out = proto.parse_cc_link_ie(CC_LINK_IE)
        self.assertTrue(out["valid"])
        self.assertEqual(out["kind"], "cyclic")
        self.assertEqual(out["destination_station"], 2)
        self.assertEqual(out["source_station"], 3)

    def test_parse_cc_link_ie_tipo_desconhecido(self):
        frame = _eth(_DST, _SRC, 0x08CC, bytes.fromhex("00990203"))
        out = proto.parse_cc_link_ie(frame)
        self.assertTrue(out["valid"])
        self.assertEqual(out["kind"], "desconhecido")

    def test_parse_profinet_rtc(self):
        out = proto.parse_profinet_io(PROFINET_RTC)
        self.assertTrue(out["valid"])
        self.assertEqual(out["kind"], "rtc")
        self.assertEqual(out["cycle_counter"], 1)

    def test_parse_profinet_dcp(self):
        out = proto.parse_profinet_io(PROFINET_DCP)
        self.assertEqual(out["kind"], "dcp")

    def test_parse_s7comm_plus(self):
        out = proto.parse_s7comm_plus(S7PLUS_FRAME)
        self.assertTrue(out["valid"])
        self.assertEqual(out["kind"], "request")
        self.assertEqual(out["function_name"], "setvariable")
        self.assertTrue(out["is_write"])

    def test_parse_s7comm_plus_classico(self):
        classic = bytes.fromhex("0300001602f000320100000000000e000004") \
            + bytes.fromhex("01120a100200010000")
        out = proto.parse_s7comm_plus(classic)
        self.assertFalse(out["valid"])
        self.assertIn("0x32", out["note"])

    def test_parse_modbus_rtu(self):
        out = proto.parse_modbus_rtu(MODBUS_RTU)
        self.assertTrue(out["valid"])
        self.assertTrue(out["crc_ok"])
        self.assertEqual(out["function_name"], "read_holding_registers")
        self.assertEqual(out["quantity"], 10)

    def test_parse_modbus_rtu_crc_invalido(self):
        out = proto.parse_modbus_rtu(MODBUS_RTU_BAD_CRC)
        self.assertFalse(out["crc_ok"])
        self.assertEqual(out["kind"], "modbus_rtu_crc_invalido")

    def test_parse_modbus_rtu_curto(self):
        out = proto.parse_modbus_rtu(b"\x01\x03")
        self.assertFalse(out["valid"])

    def test_parse_modbus_ascii(self):
        out = proto.parse_modbus_ascii(MODBUS_ASCII)
        self.assertTrue(out["valid"])
        self.assertTrue(out["lrc_ok"])
        self.assertEqual(out["function_name"], "read_holding_registers")

    def test_parse_modbus_ascii_lrc_invalido(self):
        out = proto.parse_modbus_ascii(MODBUS_ASCII_BAD_LRC)
        self.assertFalse(out["lrc_ok"])

    def test_parse_modbus_ascii_sem_dois_pontos(self):
        out = proto.parse_modbus_ascii("01030000000AF2\r\n")
        self.assertFalse(out["valid"])

    def test_parse_mqtt_connect(self):
        out = proto.parse_mqtt(MQTT_CONNECT)
        self.assertTrue(out["valid"])
        self.assertEqual(out["kind"], "CONNECT")
        self.assertEqual(out["protocol_name"], "MQTT")
        self.assertEqual(out["protocol_level"], 4)
        self.assertTrue(out["clean_session"])
        self.assertEqual(out["keep_alive"], 60)

    def test_parse_mqtt_publish(self):
        out = proto.parse_mqtt(MQTT_PUBLISH)
        self.assertEqual(out["kind"], "PUBLISH")
        self.assertEqual(out["topic"], "a/b")
        self.assertEqual(out["qos"], 1)
        self.assertEqual(out["packet_id"], 1)
        self.assertEqual(out["payload_length"], 2)

    def test_parse_mqtt_tipo_invalido(self):
        out = proto.parse_mqtt(bytes.fromhex("0000"))
        self.assertFalse(out["valid"])

    def test_parse_coap_get(self):
        out = proto.parse_coap(COAP_GET)
        self.assertTrue(out["valid"])
        self.assertEqual(out["kind"], "GET")
        self.assertEqual(out["type"], "CON")
        self.assertEqual(out["message_id"], 0x1234)

    def test_parse_coap_uri_payload(self):
        out = proto.parse_coap(COAP_URI)
        self.assertEqual(out["options"][0]["name"], "Uri-Path")
        self.assertTrue(out["has_payload"])
        self.assertEqual(out["payload_length"], 2)

    def test_parse_coap_versao_errada(self):
        out = proto.parse_coap(bytes.fromhex("80011234"))
        self.assertFalse(out["valid"])

    def test_parse_can_bus(self):
        out = proto.parse_can_bus(CAN_LINE)
        self.assertTrue(out["valid"])
        self.assertEqual(out["can_id"], 0x123)
        self.assertFalse(out["extended"])
        self.assertEqual(out["dlc"], 4)
        self.assertEqual(out["data_hex"], "DEADBEEF")
        self.assertEqual(out["timestamp"], 0.123456)

    def test_parse_can_bus_rtr(self):
        out = proto.parse_can_bus(CAN_RTR)
        self.assertTrue(out["rtr"])
        self.assertEqual(out["dlc"], 0)

    def test_parse_can_bus_fd(self):
        out = proto.parse_can_bus(CAN_FD)
        self.assertEqual(out["kind"], "can_fd")

    def test_parse_can_bus_linha_invalida(self):
        out = proto.parse_can_bus("isso não é CAN")
        self.assertFalse(out["valid"])

    def test_parse_j1939(self):
        out = proto.parse_j1939(J1939_LINE)
        self.assertTrue(out["valid"])
        self.assertEqual(out["pgn"], 61444)
        self.assertEqual(out["pgn_name"], "Electronic Engine Controller 1")
        self.assertEqual(out["priority"], 6)
        self.assertEqual(out["source_address"], 0)

    def test_parse_j1939_id_padrao(self):
        out = proto.parse_j1939(CAN_LINE)
        self.assertFalse(out["valid"])

    def test_parse_canopen_nmt(self):
        out = proto.parse_canopen(CANOPEN_NMT)
        self.assertTrue(out["valid"])
        self.assertEqual(out["kind"], "NMT")
        self.assertEqual(out["nmt_command_name"], "start_remote_node")
        self.assertEqual(out["nmt_target_node"], 0)

    def test_parse_canopen_sdo(self):
        out = proto.parse_canopen(CANOPEN_SDO)
        self.assertEqual(out["kind"], "SDO_RX")
        self.assertEqual(out["sdo_command"], "upload_request")
        self.assertEqual(out["sdo_index"], 0x1000)

    def test_parse_canopen_heartbeat(self):
        out = proto.parse_canopen(CANOPEN_HEARTBEAT)
        self.assertEqual(out["kind"], "NMT_ERROR_CONTROL")
        self.assertEqual(out["node_state_name"], "operational")

    def test_parse_hart_curto(self):
        out = proto.parse_hart(HART_SHORT)
        self.assertTrue(out["valid"])
        self.assertTrue(out["checksum_ok"])
        self.assertEqual(out["command_name"], "read_primary_variable")
        self.assertEqual(out["direction"], "master_to_field")
        self.assertFalse(out["long_address"])

    def test_parse_hart_longo(self):
        out = proto.parse_hart(HART_LONG)
        self.assertTrue(out["valid"])
        self.assertTrue(out["checksum_ok"])
        self.assertTrue(out["long_address"])
        self.assertEqual(out["command_name"], "read_unique_identifier")
        self.assertEqual(out["manufacturer_id"], 1)

    def test_parse_hart_checksum_invalido(self):
        out = proto.parse_hart(HART_BAD_CHECKSUM)
        self.assertFalse(out["checksum_ok"])

    def test_parse_hart_sem_preambulo(self):
        out = proto.parse_hart(bytes.fromhex("0200000002"))
        self.assertFalse(out["valid"])

    def test_parse_ff_hse(self):
        out = proto.parse_foundation_fieldbus(FF_HSE)
        self.assertTrue(out["valid"])
        self.assertEqual(out["kind"], "ff_hse")
        self.assertEqual(out["protocol"], "FDA")
        self.assertEqual(out["message_type"], "request")
        self.assertEqual(out["service_name"], "Open Session")
        self.assertTrue(out["length_matches"])

    def test_parse_ff_hse_curto(self):
        out = proto.parse_foundation_fieldbus(b"\x01\x00\x04")
        self.assertFalse(out["valid"])

    def test_parse_wirelesshart(self):
        out = proto.parse_wirelesshart(WIRELESSHART)
        self.assertTrue(out["valid"])
        self.assertEqual(out["kind"], "data")
        self.assertEqual(out["network_id"], 0x1234)
        self.assertEqual(out["destination_address"], "0001")
        self.assertEqual(out["payload_length"], 2)
        self.assertTrue(out["has_mic"])

    def test_parse_wirelesshart_curto(self):
        out = proto.parse_wirelesshart(b"\x00\x00\x12")
        self.assertFalse(out["valid"])

    def test_parse_iec62351_tls(self):
        out = proto.parse_iec62351(TLS_CLIENT_HELLO)
        self.assertTrue(out["valid"])
        self.assertEqual(out["kind"], "tls_record")
        self.assertEqual(out["security_layer"], "iec62351_3_tls")
        self.assertEqual(out["handshake_type_name"], "client_hello")

    def test_parse_iec62351_asdu_seguranca(self):
        out = proto.parse_iec62351(IEC62351_ASDU)
        self.assertTrue(out["valid"])
        self.assertEqual(out["kind"], "security_asdu")
        self.assertEqual(out["asdu_type_id"], 107)

    def test_parse_iec62351_nao_seguranca(self):
        out = proto.parse_iec62351(IEC104_I)
        self.assertFalse(out["valid"])

    def test_parse_iec62351_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            proto.parse_iec62351(12345)


# ---------------------------------------------------------------------------
# Fixtures — cloud native
# ---------------------------------------------------------------------------

NP_OK = {"kind": "NetworkPolicy",
         "metadata": {"name": "np-ok", "namespace": "prod"},
         "spec": {"policyTypes": ["Ingress", "Egress"],
                  "egress": [{"to": [{"podSelector": {"matchLabels": {"app": "api"}}}]}]}}
NP_SEM_EGRESS = {"kind": "NetworkPolicy",
                 "metadata": {"name": "np-sem", "namespace": "prod"},
                 "spec": {"policyTypes": ["Ingress"]}}
NP_PERMISSIVO = {"kind": "NetworkPolicy",
                 "metadata": {"name": "np-perm", "namespace": "prod"},
                 "spec": {"policyTypes": ["Ingress", "Egress"],
                          "egress": [{"to": []}]}}

PEER_STRICT = {"kind": "PeerAuthentication",
               "metadata": {"name": "default", "namespace": "prod"},
               "spec": {"mtls": {"mode": "STRICT"}}}
PEER_PERMISSIVE = {"kind": "PeerAuthentication",
                   "metadata": {"name": "default", "namespace": "dev"},
                   "spec": {"mtls": {"mode": "PERMISSIVE"}}}

NS_MESH = {"kind": "Namespace",
           "metadata": {"name": "prod",
                        "labels": {"istio-injection": "enabled"}}}
DEP_COM_SIDECAR = {"kind": "Deployment",
                   "metadata": {"name": "api", "namespace": "prod"},
                   "spec": {"template": {"spec": {"containers": [
                       {"name": "api"}, {"name": "istio-proxy"}]}}}}
DEP_SEM_SIDECAR = {"kind": "Deployment",
                   "metadata": {"name": "web", "namespace": "prod"},
                   "spec": {"template": {"spec": {"containers": [
                       {"name": "web"}]}}}}

CILIUM_OK = {"kind": "CiliumNetworkPolicy",
             "metadata": {"name": "cil-ok", "namespace": "prod"},
             "spec": {"endpointSelector": {"matchLabels": {"app": "api"}},
                      "egress": [{"toEndpoints": [{"matchLabels": {"app": "db"}}]}]}}
CILIUM_VAZIO = {"kind": "CiliumNetworkPolicy",
                "metadata": {"name": "cil-vazio", "namespace": "prod"},
                "spec": {"endpointSelector": {},
                         "egress": [{"toCIDR": ["10.0.0.0/8"]}]}}

CALICO_OK = {"kind": "GlobalNetworkPolicy",
             "metadata": {"name": "cal-ok"},
             "spec": {"order": 100, "selector": "app == 'api'",
                      "egress": [{"action": "Allow",
                                  "destination": {"nets": ["10.1.0.0/16"]}}]}}
CALICO_PERMISSIVO = {"kind": "GlobalNetworkPolicy",
                     "metadata": {"name": "cal-perm"},
                     "spec": {"selector": "",
                              "egress": [{"action": "Allow",
                                          "destination": {"nets": ["0.0.0.0/0"]}}]}}

FALCO_RULES = [
    {"rule": "Shell em container", "enabled": True,
     "condition": "evt.type=execve and container.id != host",
     "output": "shell spawnado"},
    {"rule": "Leitura sensível", "enabled": True,
     "condition": "evt.type=open and fd.name=/etc/shadow",
     "output": "leitura sensível"},
]
FALCO_SEM_EXEC = [
    {"rule": "Só rede", "enabled": True,
     "condition": "evt.type=connect and fd.name=/etc/passwd",
     "output": "conexão"},
]

TRIVY_REPORT = {
    "ArtifactName": "img:latest",
    "Results": [
        {"Target": "usr/local/bin/app",
         "Vulnerabilities": [
             {"VulnerabilityID": "CVE-2024-1234", "PkgName": "openssl",
              "InstalledVersion": "1.1.1", "FixedVersion": "1.1.2",
              "Severity": "HIGH"},
             {"VulnerabilityID": "CVE-2024-0001", "PkgName": "zlib",
              "InstalledVersion": "1.2.11", "FixedVersion": None,
              "Severity": "LOW"}]},
        {"Target": "etc/passwd", "Vulnerabilities": []},
    ],
}

GRYPE_REPORT = {
    "source": {"target": {"userInput": "img:latest"}},
    "matches": [
        {"vulnerability": {"id": "CVE-2024-5678", "severity": "Critical",
                           "fix": {"versions": ["2.0"]}},
         "artifact": {"name": "libfoo", "version": "1.0", "type": "deb"}},
        {"vulnerability": {"id": "CVE-2024-9999", "severity": "Medium",
                           "fix": {"versions": []}},
         "artifact": {"name": "libbar", "version": "0.9", "type": "deb"}},
    ],
}

COSIGN_OK = {
    "image": "img:latest", "digest": "sha256:abc",
    "signatures": [{"algorithm": "ECDSA", "signature": "deadbeef",
                    "digest": "sha256:abc"}],
}
COSIGN_PAYLOAD = {"image": "img:latest",
                  "signatures": [{"algorithm": "sha256", "value": "abc",
                                  "payload": "hello",
                                  "payloadDigest": "sha256:" + hashlib.sha256(
                                      b"hello").hexdigest()}]}

SLSA_MANIFEST = {
    "images": [{"name": "img:latest", "digest": "sha256:deadbeef"},
               {"name": "img2:latest", "digest": "sha256:beefdead"}],
    "attestations": [
        {"predicateType": "https://slsa.dev/provenance/v1",
         "subject": [{"digest": {"sha256": "deadbeef"}}],
         "predicate": {
             "builder": {"id": "builder-x"},
             "buildDefinition": {"resolvedDependencies": [
                 {"uri": "git+https://example.com/repo",
                  "digest": {"sha1": "abc"}}]}}}],
}


class TestCloudNativeAudit(unittest.TestCase):
    def test_network_policy_ok(self):
        out = cloud.audit_network_policy_egress([NP_OK])
        self.assertEqual(out["finding_count"], 0)

    def test_network_policy_sem_egress(self):
        out = cloud.audit_network_policy_egress([NP_SEM_EGRESS])
        self.assertEqual(out["finding_count"], 1)
        self.assertEqual(out["findings"][0]["rule"], "network_policy_sem_egress")

    def test_network_policy_permissivo(self):
        out = cloud.audit_network_policy_egress([NP_PERMISSIVO])
        self.assertEqual(out["findings"][0]["rule"],
                         "network_policy_egress_permissivo")

    def test_network_policy_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            cloud.audit_network_policy_egress("não é lista")

    def test_mesh_mtls_strict_ok(self):
        out = cloud.audit_service_mesh_mtls([PEER_STRICT])
        self.assertEqual(out["finding_count"], 0)

    def test_mesh_mtls_permissive(self):
        out = cloud.audit_service_mesh_mtls([PEER_PERMISSIVE])
        self.assertTrue(any(
            f["rule"] == "mesh_mtls_nao_estrito" for f in out["findings"]))

    def test_mesh_namespace_sem_peer_auth(self):
        out = cloud.audit_service_mesh_mtls(
            [PEER_STRICT, {"kind": "Deployment",
                           "metadata": {"name": "x", "namespace": "outro"}}])
        self.assertTrue(any(
            f["rule"] == "mesh_namespace_sem_peer_auth"
            for f in out["findings"]))

    def test_istio_sidecar_ok(self):
        out = cloud.audit_istio_sidecars([NS_MESH, DEP_COM_SIDECAR])
        self.assertEqual(out["finding_count"], 0)

    def test_istio_sidecar_ausente(self):
        out = cloud.audit_istio_sidecars([NS_MESH, DEP_SEM_SIDECAR])
        self.assertEqual(out["finding_count"], 1)
        self.assertEqual(out["workloads_checked"], 1)

    def test_cilium_ok(self):
        out = cloud.audit_cilium_policies([CILIUM_OK])
        self.assertEqual(out["finding_count"], 0)

    def test_cilium_vazio(self):
        out = cloud.audit_cilium_policies([CILIUM_VAZIO])
        rules = {f["rule"] for f in out["findings"]}
        self.assertIn("cilium_endpoint_selector_vazio", rules)
        self.assertIn("cilium_egress_so_cidr", rules)

    def test_calico_ok(self):
        out = cloud.audit_calico_policies([CALICO_OK])
        self.assertEqual(out["finding_count"], 0)

    def test_calico_permissivo(self):
        out = cloud.audit_calico_policies([CALICO_PERMISSIVO])
        rules = {f["rule"] for f in out["findings"]}
        self.assertIn("calico_selector_vazio", rules)
        self.assertIn("calico_egress_allow_all", rules)

    def test_falco_com_exec(self):
        out = cloud.audit_falco_rules(FALCO_RULES)
        self.assertTrue(out["has_exec_coverage"])
        self.assertEqual(out["finding_count"], 0)

    def test_falco_sem_exec(self):
        out = cloud.audit_falco_rules(FALCO_SEM_EXEC)
        self.assertFalse(out["has_exec_coverage"])
        self.assertEqual(out["findings"][0]["rule"],
                         "falco_sem_cobertura_execucao")

    def test_falco_tudo_desabilitado(self):
        out = cloud.audit_falco_rules(
            [{"rule": "x", "enabled": False, "condition": "evt.type=execve"}])
        self.assertEqual(out["rules_enabled"], 0)
        self.assertTrue(any(
            f["rule"] == "falco_nenhuma_regra_habilitada"
            for f in out["findings"]))

    def test_trivy(self):
        out = cloud.audit_trivy_image_reports(TRIVY_REPORT)
        self.assertEqual(out["artifact"], "img:latest")
        self.assertEqual(out["vulnerability_count"], 2)
        self.assertEqual(out["by_severity"]["HIGH"], 1)
        self.assertEqual(out["findings"][0]["id"], "CVE-2024-1234")
        self.assertEqual(out["findings"][0]["fixed_version"], "1.1.2")

    def test_trivy_json_string(self):
        out = cloud.audit_trivy_image_reports(json.dumps(TRIVY_REPORT))
        self.assertEqual(out["vulnerability_count"], 2)

    def test_trivy_json_invalido(self):
        with self.assertRaises(ValidationError):
            cloud.audit_trivy_image_reports("{não json")

    def test_grype(self):
        out = cloud.audit_grype_image_reports(GRYPE_REPORT)
        self.assertEqual(out["vulnerability_count"], 2)
        self.assertEqual(out["by_severity"]["CRITICAL"], 1)
        self.assertEqual(out["findings"][0]["package"], "libfoo")
        self.assertEqual(out["findings"][0]["fixed_version"], "2.0")

    def test_cosign_estrutural(self):
        out = cloud.audit_cosign_verification(COSIGN_OK)
        self.assertEqual(out["signatures_checked"], 1)
        self.assertEqual(out["signatures_verified"], 1)

    def test_cosign_digest(self):
        out = cloud.audit_cosign_verification(COSIGN_PAYLOAD)
        self.assertEqual(out["signatures_verified"], 1)
        self.assertEqual(out["finding_count"], 0)

    def test_cosign_sem_assinaturas(self):
        out = cloud.audit_cosign_verification({"image": "img:x"})
        self.assertEqual(out["findings"][0]["rule"], "cosign_sem_assinaturas")

    def test_cosign_digest_divergente(self):
        bad = {"image": "img:x", "signatures": [
            {"algorithm": "sha256", "value": "abc", "payload": "hello",
             "payloadDigest": "sha256:" + "0" * 64}]}
        out = cloud.audit_cosign_verification(bad)
        self.assertEqual(out["findings"][0]["rule"],
                         "cosign_digest_divergente")

    def test_proveniencia_correlacionada(self):
        out = cloud.audit_image_provenance(SLSA_MANIFEST)
        self.assertEqual(len(out["correlated"]), 1)
        self.assertEqual(out["correlated"][0]["builder"], "builder-x")
        self.assertEqual(out["correlated"][0]["materials_count"], 1)
        self.assertTrue(any(
            f["rule"] == "proveniencia_ausente" for f in out["findings"]))

    def test_proveniencia_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            cloud.audit_image_provenance("não é dict")


# ---------------------------------------------------------------------------
# Fixtures — rede industrial
# ---------------------------------------------------------------------------

PLC_INVENTORY = [
    {"type": "plc", "name": "CLP-1", "vendor": "Siemens", "model": "S7-1200",
     "firmware": "4.5.0"},
    {"type": "plc", "name": "CLP-2", "vendor": "Siemens", "model": "S7-1200",
     "firmware": "4.2.0"},
    {"type": "plc", "name": "CLP-3", "vendor": "Rockwell", "model": "ControlLogix",
     "firmware": None},
    {"type": "hmi", "name": "HMI-1", "firmware": "1.0"},
]
PLC_REFERENCE = {"S7-1200": {"version": "4.5.0", "minimum": "4.4.0"}}

PLC_PROJECT_V1 = [
    {"name": "OB1", "type": "organization_block", "rungs": ["A I0.0", "= Q0.0"]},
    {"name": "DB1", "type": "data_block", "values": [1, 2, 3]},
]
PLC_PROJECT_V2 = [
    {"name": "OB1", "type": "organization_block", "rungs": ["A I0.0", "= Q0.0"]},
    {"name": "DB1", "type": "data_block", "values": [1, 2, 4]},
    {"name": "FC1", "type": "function", "rungs": []},
]

HISTORIAN_ROWS = [
    {"tag": "TT-101", "value": 85.0, "timestamp": 1700000000},
    {"tag": "TT-101", "value": 250.0, "timestamp": 1700000060},
    {"tag": "PT-202", "value": 5.0, "timestamp": 1700000000},
]
HISTORIAN_EXPECTED = {
    "TT-101": {"min": 0, "max": 200, "max_age_seconds": 10 ** 9},
    "PT-202": {"min": 0, "max": 10, "max_age_seconds": 10 ** 9},
}

ICS_INVENTORY = [
    {"type": "plc", "name": "CLP-1", "purdue_level": 1},
    {"type": "plc", "name": "CLP-2", "purdue_level": 4},
    {"type": "hmi", "name": "HMI-1", "purdue_level": 2},
    {"type": "workstation", "name": "WS-1", "purdue_level": 1},
    {"type": "plc", "name": "CLP-3"},
]

NET_EXPORTS = [
    {"ip": "10.0.0.10", "mac": "aa:bb:cc:00:00:01", "vendor": "Siemens",
     "type": "plc", "hostname": "clp-1", "source": "arp"},
    {"ip": "10.0.0.11", "mac": "aa:bb:cc:00:00:01", "vendor": "Siemens",
     "type": "plc", "source": "dhcp"},
    {"ip": "10.0.0.10", "mac": "aa:bb:cc:00:00:02", "vendor": "Rockwell",
     "type": "plc", "source": "scan"},
    {"ip": "10.0.0.12", "mac": "", "vendor": "Desconhecido", "source": "scan"},
]

REMOTE_LOGS = [
    {"source": "ext:203.0.113.5", "destination": "10.0.0.10",
     "via_jump_host": False, "protocol": "rdp", "port": 3389,
     "user": "operador", "external": True},
    {"source": "10.0.1.5", "destination": "10.0.0.11",
     "via_jump_host": True, "protocol": "ssh", "port": 22, "user": "admin"},
]

BACKUP_INVENTORY = [
    {"type": "plc", "name": "CLP-1", "backup_present": True,
     "last_backup": "2026-12-01T00:00:00+00:00"},
    {"type": "plc", "name": "CLP-2", "backup_present": False},
    {"type": "hmi", "name": "HMI-1", "backup_present": True,
     "last_backup": "2020-01-01T00:00:00+00:00"},
]

DIODE_RULES = [
    {"name": "d1", "source": "OT", "destination": "IT",
     "direction": "outbound", "action": "allow"},
    {"name": "d2", "source": "IT", "destination": "OT",
     "direction": "outbound", "action": "allow"},
    {"name": "d3", "source": "OT", "destination": "IT",
     "direction": "both", "action": "allow"},
]

FW_RULES = [
    {"name": "fw1", "action": "allow", "source": "any", "destination": "any",
     "ports": [502], "log": True},
    {"name": "fw2", "action": "allow", "source": "10.1.0.0/16",
     "destination": "10.0.0.0/24", "ports": [502], "log": False},
    {"name": "fw3", "action": "deny", "source": "any", "destination": "any",
     "ports": [102]},
]

HMI_PROJECTS = [
    {"name": "HMI-1", "screens": [{"name": "main"}],
     "comm": {"driver": "modbus", "password": "não-devolver"}},
    {"name": "HMI-2", "screens": [], "comm": {"driver": "s7", "host": "10.0.0.10"}},
]


class TestIndustrialNet(unittest.TestCase):
    def test_plc_firmware_ok(self):
        out = inet.audit_plc_firmware_versions(
            [PLC_INVENTORY[0]], PLC_REFERENCE)
        self.assertEqual(out["finding_count"], 0)

    def test_plc_firmware_abaixo_minimo(self):
        out = inet.audit_plc_firmware_versions(
            [PLC_INVENTORY[1]], PLC_REFERENCE)
        self.assertEqual(out["findings"][0]["rule"],
                         "plc_firmware_abaixo_minimo")

    def test_plc_firmware_ausente(self):
        out = inet.audit_plc_firmware_versions(
            [PLC_INVENTORY[2]], PLC_REFERENCE)
        rules = {f["rule"] for f in out["findings"]}
        self.assertIn("plc_sem_referencia_firmware", rules)

    def test_plc_firmware_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            inet.audit_plc_firmware_versions("não é lista", {})

    def test_plc_program_changes(self):
        out = inet.audit_plc_program_changes(PLC_PROJECT_V1, PLC_PROJECT_V2)
        self.assertTrue(out["changed"])
        changes = {c["block"]: c["change"] for c in out["changes"]}
        self.assertEqual(changes["DB1"], "modificado")
        self.assertEqual(changes["FC1"], "adicionado")

    def test_plc_program_sem_mudanca(self):
        out = inet.audit_plc_program_changes(PLC_PROJECT_V1, PLC_PROJECT_V1)
        self.assertFalse(out["changed"])
        self.assertEqual(out["change_count"], 0)

    def test_historian_fora_faixa(self):
        out = inet.audit_scada_historian_exports(
            HISTORIAN_ROWS, HISTORIAN_EXPECTED)
        self.assertTrue(any(
            f["rule"] == "historian_valor_acima_faixa"
            for f in out["findings"]))

    def test_historian_tag_sem_faixa(self):
        out = inet.audit_scada_historian_exports(
            [{"tag": "XX-1", "value": 1, "timestamp": 1700000000}], {})
        self.assertEqual(out["findings"][0]["rule"], "historian_tag_sem_faixa")

    def test_purdue_segmentacao(self):
        out = inet.audit_purdue_model_segmentation(ICS_INVENTORY)
        rules = [f["rule"] for f in out["findings"]]
        self.assertEqual(rules.count("purdue_nivel_inesperado"), 2)
        self.assertIn("purdue_nivel_ausente", rules)

    def test_purdue_ok(self):
        out = inet.audit_purdue_model_segmentation(
            [{"type": "plc", "name": "CLP-1", "purdue_level": 1}])
        self.assertEqual(out["finding_count"], 0)

    def test_ics_asset_inventory(self):
        out = inet.audit_ics_asset_inventory(NET_EXPORTS)
        self.assertEqual(out["asset_count"], 3)
        self.assertEqual(out["conflict_count"], 2)
        kinds = {c["kind"] for c in out["conflicts"]}
        self.assertEqual(kinds, {"ip_compartilhado", "mac_multi_ip"})

    def test_ics_remote_access(self):
        out = inet.audit_ics_remote_access(REMOTE_LOGS)
        rules = {f["rule"] for f in out["findings"]}
        self.assertIn("ics_acesso_remoto_sem_jump_host", rules)
        self.assertIn("ics_acesso_externo_direto", rules)
        self.assertIn("ics_acesso_protocolo_inseguro", rules)
        # Nenhum nome de usuário volta na saída.
        self.assertNotIn("operador", json.dumps(out))
        self.assertNotIn("admin", json.dumps(out))

    def test_ics_backup_coverage(self):
        out = inet.audit_ics_backup_coverage(BACKUP_INVENTORY)
        rules = {f["rule"] for f in out["findings"]}
        self.assertIn("ics_backup_ausente", rules)
        self.assertIn("ics_backup_vencido", rules)
        self.assertEqual(out["assets_with_backup"], 1)

    def test_data_diode_rules(self):
        out = inet.audit_data_diode_rules(DIODE_RULES)
        rules = {f["rule"] for f in out["findings"]}
        self.assertIn("diodo_bidirecional", rules)
        self.assertIn("diodo_regras_espelhadas", rules)

    def test_data_diode_ok(self):
        out = inet.audit_data_diode_rules([DIODE_RULES[0]])
        self.assertEqual(out["finding_count"], 0)

    def test_ics_firewall_rules(self):
        out = inet.audit_ics_firewall_rules(FW_RULES)
        rules = {f["rule"] for f in out["findings"]}
        self.assertIn("ics_firewall_any_any", rules)
        self.assertIn("ics_firewall_sem_log", rules)

    def test_hmi_exports(self):
        out = inet.audit_hmi_exports(HMI_PROJECTS)
        self.assertEqual(out["finding_count"], 1)
        self.assertEqual(out["findings"][0]["rule"], "hmi_credencial_embutida")
        # O valor da credencial nunca volta na saída.
        self.assertNotIn("não-devolver", json.dumps(out))

    def test_hmi_exports_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            inet.audit_hmi_exports("não é lista")


# ---------------------------------------------------------------------------
# Fixtures — SBOM
# ---------------------------------------------------------------------------

CYCLONEDX_SBOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "metadata": {
        "timestamp": "2026-12-01T00:00:00Z",
        "component": {"bom-ref": "root", "name": "app", "version": "1.0",
                      "supplier": {"name": "ACME Corp"}},
    },
    "components": [
        {"bom-ref": "pkg:openssl@1.1.1", "name": "openssl", "version": "1.1.1",
         "supplier": {"name": "OpenSSL"}, "hashes": [{"alg": "SHA-256",
         "content": "a" * 64}], "licenses": [{"license": {"id": "Apache-2.0"}}],
         "purl": "pkg:generic/openssl@1.1.1",
         "cpe": "cpe:2.3:a:openssl:openssl:1.1.1:*:*:*:*:*:*:*"},
        {"bom-ref": "pkg:zlib@1.2.11", "name": "zlib", "version": "1.2.11",
         "purl": "pkg:generic/zlib@1.2.11"},
        {"bom-ref": "pkg:openssl@1.1.1", "name": "openssl-dup",
         "version": "1.1.1", "supplier": {"name": "OpenSSL"},
         "hashes": [{"alg": "SHA-256", "content": "b" * 64}]},
    ],
    "dependencies": [
        {"ref": "root", "dependsOn": ["pkg:openssl@1.1.1", "pkg:zlib@1.2.11"]},
        {"ref": "pkg:inexistente", "dependsOn": []},
    ],
    "vulnerabilities": [
        {"id": "CVE-2024-1234",
         "affects": [{"ref": "pkg:openssl@1.1.1"},
                     {"ref": "pkg:fantasma"}]},
    ],
}

SPDX_JSON = {
    "spdxVersion": "SPDX-2.3",
    "SPDXID": "SPDXRef-DOCUMENT",
    "creationInfo": {"created": "2026-12-01T00:00:00Z"},
    "packages": [
        {"SPDXID": "SPDXRef-Package-app", "name": "app", "versionInfo": "1.0",
         "supplier": "Organization: ACME", "checksums": [{"algorithm": "SHA256",
          "checksumValue": "a" * 64}], "licenseDeclared": "Apache-2.0",
         "externalRefs": [{"referenceType": "purl",
                           "referenceLocator": "pkg:generic/app@1.0"}]},
    ],
    "relationships": [
        {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
         "relatedSpdxElement": "SPDXRef-Package-app"},
    ],
}

SPDX_TAG_VALUE = """SPDXVersion: SPDX-2.3
DocumentName: app
PackageName: app
SPDXID: SPDXRef-Package-app
Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-Package-app
Relationship: SPDXRef-Package-app CONTAINS SPDXRef-Package-fantasma
"""

SWID_XML = """<?xml version="1.0" encoding="UTF-8"?>
<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd"
    tagId="acme-app-1.0" name="app" version="1.0">
  <Entity name="ACME Corp" regid="acme.example" role="tagCreator"/>
</SoftwareIdentity>
"""

SWID_XML_DUP = """<?xml version="1.0" encoding="UTF-8"?>
<SoftwareIdentities>
<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd"
    tagId="dup" name="app" version="1.0">
  <Entity name="ACME" regid="acme.example" role="tagCreator"/>
</SoftwareIdentity>
<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd"
    tagId="dup" name="app2" version="2.0">
  <Entity name="ACME" regid="acme.example" role="tagCreator"/>
</SoftwareIdentity>
</SoftwareIdentities>
"""


class TestSbom(unittest.TestCase):
    def test_verify_signatures_sem_digest(self):
        payload = {k: v for k, v in CYCLONEDX_SBOM.items()}
        digest = hashlib.sha256(json.dumps(
            payload, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False).encode("utf-8")).hexdigest()
        out = sbom.verify_sbom_signatures(CYCLONEDX_SBOM, [
            {"algorithm": "sha256", "value": "abc123",
             "payloadDigest": "sha256:" + digest}])
        self.assertEqual(out["signatures_valid"], 1)
        self.assertEqual(out["finding_count"], 0)

    def test_verify_signatures_divergente(self):
        out = sbom.verify_sbom_signatures(CYCLONEDX_SBOM, [
            {"algorithm": "sha256", "value": "abc",
             "payloadDigest": "sha256:" + "0" * 64}])
        self.assertEqual(out["findings"][0]["rule"],
                         "sbom_assinatura_digest_divergente")

    def test_verify_signatures_sem_assinaturas(self):
        out = sbom.verify_sbom_signatures(CYCLONEDX_SBOM)
        self.assertEqual(out["findings"][0]["rule"], "sbom_sem_assinaturas")

    def test_verify_signatures_sem_valor(self):
        out = sbom.verify_sbom_signatures(CYCLONEDX_SBOM, [
            {"algorithm": "sha256"}])
        self.assertEqual(out["findings"][0]["rule"], "sbom_assinatura_sem_valor")

    def test_sbom_completeness(self):
        out = sbom.audit_sbom_completeness(CYCLONEDX_SBOM)
        self.assertEqual(out["format"], "cyclonedx")
        self.assertEqual(out["components_checked"], 3)
        self.assertEqual(out["completeness"]["name"], 1.0)
        rules = {f["rule"] for f in out["findings"]}
        self.assertIn("sbom_componente_sem_fornecedor", rules)
        self.assertIn("sbom_componente_sem_hash", rules)

    def test_sbom_completeness_formato_desconhecido(self):
        out = sbom.audit_sbom_completeness({"foo": "bar"})
        self.assertEqual(out["findings"][0]["rule"],
                         "sbom_formato_desconhecido")

    def test_cyclonedx_bom_refs(self):
        out = sbom.audit_cyclonedx_bom_refs(CYCLONEDX_SBOM)
        rules = {f["rule"] for f in out["findings"]}
        self.assertIn("cyclonedx_bom_ref_duplicado", rules)
        self.assertIn("cyclonedx_bom_ref_quebrado", rules)
        self.assertEqual(out["broken_references"], 2)

    def test_cyclonedx_bom_refs_ok(self):
        clean = {"bomFormat": "CycloneDX",
                 "metadata": {"component": {"bom-ref": "root", "name": "app"}},
                 "components": [{"bom-ref": "c1", "name": "x"}],
                 "dependencies": [{"ref": "root", "dependsOn": ["c1"]}]}
        out = sbom.audit_cyclonedx_bom_refs(clean)
        self.assertEqual(out["finding_count"], 0)

    def test_spdx_relationships_json(self):
        out = sbom.audit_spdx_relationships(SPDX_JSON)
        self.assertTrue(out["has_describes"])
        self.assertEqual(out["finding_count"], 0)

    def test_spdx_relationships_tag_value(self):
        out = sbom.audit_spdx_relationships(SPDX_TAG_VALUE)
        self.assertTrue(out["has_describes"])
        self.assertTrue(any(
            f["rule"] == "spdx_relacao_orfa" for f in out["findings"]))

    def test_spdx_sem_describes(self):
        out = sbom.audit_spdx_relationships(
            {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT",
             "packages": [], "relationships": []})
        self.assertFalse(out["has_describes"])

    def test_swid_tags_ok(self):
        out = sbom.audit_swid_tags(SWID_XML)
        self.assertEqual(out["tags_checked"], 1)
        self.assertEqual(out["finding_count"], 0)

    def test_swid_tags_duplicado(self):
        out = sbom.audit_swid_tags(SWID_XML_DUP)
        self.assertEqual(out["tags_checked"], 2)
        self.assertTrue(any(
            f["rule"] == "swid_tag_id_duplicado" for f in out["findings"]))

    def test_swid_xml_invalido(self):
        with self.assertRaises(ValidationError):
            sbom.audit_swid_tags("<SoftwareIdentity><oops>")

    def test_purl_validity(self):
        out = sbom.audit_purl_validity(CYCLONEDX_SBOM)
        self.assertEqual(out["purls_checked"], 2)
        self.assertEqual(out["purls_valid"], 2)

    def test_purl_malformado_e_sem_versao(self):
        data = {"bomFormat": "CycloneDX", "components": [
            {"name": "a", "purl": "não é purl"},
            {"name": "b", "purl": "pkg:generic/b"},
        ]}
        out = sbom.audit_purl_validity(data)
        rules = {f["rule"] for f in out["findings"]}
        self.assertIn("purl_malformado", rules)
        self.assertIn("purl_sem_versao", rules)

    def test_purl_ausente(self):
        out = sbom.audit_purl_validity(
            {"bomFormat": "CycloneDX", "components": [{"name": "a"}]})
        self.assertEqual(out["findings"][0]["rule"], "purl_ausente")

    def test_cpe_identifiers(self):
        out = sbom.audit_cpe_identifiers(CYCLONEDX_SBOM)
        self.assertEqual(out["cpes_checked"], 1)
        self.assertEqual(out["cpes_valid"], 1)

    def test_cpe_invalido_e_desatualizado(self):
        data = {"bomFormat": "CycloneDX", "components": [
            {"name": "a", "cpe": "cpe:2.3:a:foo:bar:1.0:*:*:*:*:*:*:*"},
            {"name": "b", "cpe": "cpe:/a:foo:bar:1.0"},
            {"name": "c", "cpe": "cpe:2.3:x:foo:bar"},
        ]}
        out = sbom.audit_cpe_identifiers(data)
        rules = {f["rule"] for f in out["findings"]}
        self.assertIn("cpe_2_2_desatualizado", rules)
        self.assertIn("cpe_invalido", rules)

    def test_cpe_ausente(self):
        out = sbom.audit_cpe_identifiers(
            {"bomFormat": "CycloneDX", "components": [{"name": "a"}]})
        self.assertEqual(out["findings"][0]["rule"], "cpe_ausente")


if __name__ == "__main__":
    unittest.main()
