"""Regression tests for the W10 gap-closing pass on G-0551..G-0575.

Only synthetic bytes assembled in memory are used.  The tests cover the four
behavioural gaps found during the audit, the per-ID docstring tags, nominal
cases whose original coverage was indirect, and the offline/non-duplication
boundaries of the three modules that own this block.
"""

from __future__ import annotations

import ast
import inspect
import struct
import unittest

from garbage_intel import corporate_protocols as cp
from garbage_intel import industrial_protocols as ip
from garbage_intel import smb_parser as sp


ID_TAGS = {
    sp: {
        "parse_smb2": ("G-0551",),
        "group_sessions": ("G-0552",),
        "operation_counts": ("G-0553",),
    },
    cp: {
        "parse_nfs3": ("G-0554",),
        "parse_nfs4": ("G-0555",),
        "parse_kerberos": ("G-0556",),
        "parse_ldap": ("G-0557", "G-0558"),
        "group_ldap_transactions": ("G-0557",),
        "classify_ldap_operations": ("G-0558",),
        "parse_rdp_negotiation": ("G-0559",),
        "parse_ssh_banner": ("G-0560",),
        "parse_ssh_algorithms": ("G-0560",),
        "inventory_ftp": ("G-0561",),
        "detect_ftps": ("G-0562",),
        "parse_smtp_ehlo": ("G-0563",),
        "parse_starttls": ("G-0564",),
        "detect_legacy_plaintext": ("G-0565",),
    },
    ip: {
        "parse_modbus_tcp": ("G-0566",),
        "catalog_modbus_functions": ("G-0567",),
        "summarize_modbus_units": ("G-0568",),
        "parse_dnp3": ("G-0569",),
        "find_dnp3_gaps": ("G-0570",),
        "parse_opcua": ("G-0571",),
        "group_opcua_sessions": ("G-0571",),
        "describe_opcua_security": ("G-0572",),
        "parse_bacnet": ("G-0573",),
        "list_bacnet_services": ("G-0574",),
        "parse_s7comm": ("G-0575",),
    },
}


def ber(tag, content):
    if len(content) < 128:
        length = bytes([len(content)])
    else:
        raw = len(content).to_bytes((len(content).bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + content


def ldap_message(message_id, op_tag, op_content):
    return ber(0x30, ber(0x02, bytes([message_id])) + ber(op_tag | 0x20, op_content))


def rpc_reply(xid, verifier=b"", body=b""):
    message = struct.pack(">III", xid, 1, 0)
    message += struct.pack(">II", 1, len(verifier)) + verifier
    message += struct.pack(">I", 0) + body
    return message


def opcua_opn(policy, certificate=b"", thumbprint=b"", sequence=7, request=99):
    body = struct.pack("<I", 42)
    body += struct.pack("<i", len(policy)) + policy
    body += struct.pack("<i", len(certificate)) + certificate
    body += struct.pack("<i", len(thumbprint)) + thumbprint
    body += struct.pack("<II", sequence, request)
    return b"OPNF" + struct.pack("<I", 8 + len(body)) + body


def bacnet_frame(npdu):
    return b"\x81\x0a" + struct.pack(">H", 4 + len(npdu)) + npdu


class DocstringTagTests(unittest.TestCase):
    def test_public_decoders_cite_their_catalogue_id(self):
        for module, functions in ID_TAGS.items():
            for name, ids in functions.items():
                doc = inspect.getdoc(getattr(module, name)) or ""
                for item in ids:
                    self.assertIn(item, doc, f"{module.__name__}.{name} misses {item}")

    def test_all_25_ids_are_represented_in_docstring_tags(self):
        covered = {item for mapping in ID_TAGS.values() for ids in mapping.values()
                   for item in ids}
        expected = {f"G-{number:04d}" for number in range(551, 576)}
        self.assertEqual(covered, expected)


class BehaviourRegressionTests(unittest.TestCase):
    def test_g0559_rdp4_request_zero_bitmask_is_named(self):
        packet = struct.pack("<BBHI", 1, 0, 8, 0)
        self.assertEqual(cp.parse_rdp_negotiation(packet)["requested_protocols"], ["RDP4"])

    def test_g0559_rdp5_request_keeps_its_named_protocol(self):
        packet = struct.pack("<BBHI", 1, 0, 8, 1)
        self.assertEqual(cp.parse_rdp_negotiation(packet)["requested_protocols"], ["RDP5"])

    def test_g0554_nfs3_reply_with_long_verifier_is_parsed(self):
        reply = rpc_reply(7, verifier=b"\x00" * 41, body=b"\x00" * 8)
        result = cp.parse_nfs3(reply)
        self.assertIsNotNone(result)
        self.assertEqual(result["role"], "reply")
        self.assertTrue(result["complete"])
        self.assertTrue(result["success"])

    def test_g0555_nfs4_reply_with_long_verifier_reports_status(self):
        reply = rpc_reply(8, verifier=b"\x00" * 41, body=struct.pack(">I", 17))
        result = cp.parse_nfs4({"payload": reply, "procedure": 1})
        self.assertIsNotNone(result)
        self.assertEqual(result["status_label"], "NFS4ERR_NOENT")
        self.assertFalse(result["success"])

    def test_g0565_http10_status_line_is_detected(self):
        found = cp.detect_legacy_plaintext(b"HTTP/1.0 200 OK\r\n")
        self.assertEqual([item["protocol"] for item in found], ["HTTP/1.0"])
        self.assertEqual(found[0]["offset"], 0)

    def test_g0565_http10_request_line_is_reported_once(self):
        found = cp.detect_legacy_plaintext(b"GET / HTTP/1.0\r\n")
        http = [item for item in found if item["protocol"] == "HTTP/1.0"]
        self.assertEqual(len(http), 1)
        self.assertEqual(http[0]["offset"], 0)

    def test_g0571_opn_sequence_and_request_survive_certificate_and_thumbprint(self):
        policy = b"http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"
        frame = opcua_opn(policy, certificate=b"MIIC" + b"\x01" * 20,
                          thumbprint=b"\x02" * 10, sequence=7, request=99)
        result = ip.parse_opcua(frame)
        self.assertTrue(result["certificate_present"])
        self.assertEqual((result["sequence_number"], result["request_id"]), (7, 99))
        self.assertEqual(result["security_policy"], policy.decode())

    def test_g0571_opn_without_certificate_keeps_sequence_and_request(self):
        frame = opcua_opn(b"http://opcfoundation.org/UA/SecurityPolicy#None")
        result = ip.parse_opcua(frame)
        self.assertFalse(result["certificate_present"])
        self.assertEqual((result["sequence_number"], result["request_id"]), (7, 99))


class NominalCoverageTests(unittest.TestCase):
    def test_g0557_parse_ldap_directly_from_ber_bytes(self):
        search = ldap_message(
            3, 0x43,
            ber(0x04, b"dc=example,dc=com") + ber(0x0A, b"\x02") + ber(0x0A, b"\x03")
            + ber(0x02, b"\x00") + ber(0x02, b"\x00") + ber(0x01, b"\x00")
            + ber(0xA3, b"\x04\x03uid") + ber(0x30, b""),
        )
        result = cp.parse_ldap(search)
        self.assertEqual(result["message_id"], 3)
        self.assertEqual(result["operation"], "SEARCH_REQUEST")
        self.assertEqual(result["filter_type"], "EQUALITY")
        self.assertNotIn("example", repr(result))

    def test_g0558_classify_ldap_counts_auth_query_and_modify(self):
        bind = ldap_message(1, 0x60, ber(0x02, b"\x00") + ber(0x04, b"x"))
        search = ldap_message(2, 0x43, ber(0x30, b""))
        modify = ldap_message(4, 0x46, ber(0x30, b""))
        counts = cp.classify_ldap_operations([bind, search, modify])["counts"]
        self.assertEqual(counts, {"auth": 1, "modify": 1, "query": 1})

    def test_g0571_group_opcua_sessions_from_raw_frames(self):
        message = (b"MSGF" + struct.pack("<I", 24) + struct.pack("<I", 42)
                   + struct.pack("<III", 7, 5, 99))
        groups = ip.group_opcua_sessions([message])
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["secure_channel_id"], 42)
        self.assertEqual(groups[0]["message_types"], ["MSG"])

    def test_g0573_bacnet_source_network_and_hop_count(self):
        npdu = (bytes([1, 0x08]) + struct.pack(">H", 200) + bytes([1, 0xAA])
                + bytes([0x50, 0x08]))
        result = ip.parse_bacnet(bacnet_frame(npdu))
        self.assertEqual(result["source_network"], 200)
        self.assertEqual(result["service"], "WHO_IS")
        self.assertFalse(result["network_layer_message"])

    def test_g0574_bacnet_services_are_counted_without_discovery(self):
        npdu = bytes([1, 0x00, 0x50, 0x08])
        services = ip.list_bacnet_services([bacnet_frame(npdu), bacnet_frame(npdu)])
        self.assertEqual(services, [{"service": "WHO_IS", "apdu_type": "UNCONFIRMED_SERVICE_REQUEST",
                                     "observations": 2, "active_discovery": False}])

    def test_g0575_s7comm_raw_ack_data_reports_return_codes_without_values(self):
        s7 = b"\x32\x03" + struct.pack(">HHHH", 0, 1, 0, 4) + b"\x00\x04\x01\x00"
        cotp = b"\x02\x01"
        frame = b"\x03\x00" + struct.pack(">H", 4 + len(cotp) + len(s7)) + cotp + s7
        result = ip.parse_s7comm(frame)
        self.assertEqual(result["message_type"], "ACK_DATA")
        self.assertEqual(result["return_codes"], [0, 4, 1, 0])
        self.assertFalse(result["values_recorded"])

    def test_unknown_labels_stay_deterministic_and_offline(self):
        nfs = cp.parse_nfs3({"operation": "999"})
        self.assertEqual(nfs["operation"], "PROC_999")
        modbus = ip.catalog_modbus_functions([999])[0]
        self.assertEqual(modbus["name"], "FUNCTION_999")
        self.assertFalse(modbus["generates_commands"])


class BoundaryTests(unittest.TestCase):
    def test_modules_import_only_stdlib_and_open_no_network_or_process(self):
        allowed = {"__future__", "re", "struct", "collections", "typing"}
        forbidden_calls = {"open", "exec", "eval", "connect", "urlopen",
                           "Popen", "run", "call", "check_output"}
        for module in (sp, cp, ip):
            tree = ast.parse(inspect.getsource(module))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertIn(alias.name.split(".")[0], allowed)
                elif isinstance(node, ast.ImportFrom) and node.level == 0:
                    self.assertIn((node.module or "").split(".")[0], allowed)
                elif isinstance(node, ast.Call):
                    name = node.func.id if isinstance(node.func, ast.Name) else \
                        node.func.attr if isinstance(node.func, ast.Attribute) else ""
                    self.assertNotIn(name, forbidden_calls)

    def test_block_functions_are_not_duplicated_across_modules(self):
        names = [name for mapping in ID_TAGS.values() for name in mapping]
        self.assertEqual(len(names), len(set(names)))
        for module, functions in ID_TAGS.items():
            for name in functions:
                self.assertTrue(callable(getattr(module, name)))


if __name__ == "__main__":
    unittest.main()
