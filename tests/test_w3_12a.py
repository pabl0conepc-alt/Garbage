"""Tests for the area-12 passive protocol decoders (W3-12A).

All inputs are synthetic and built in memory; no network, device or external
tool is involved.  The SMB2/SMB3 items G-0551..G-0553 already have coverage in
``test_smb_parser.py`` and are intentionally not repeated here.
"""

import inspect
import struct
import unittest

from garbage_intel import corporate_protocols as cp
from garbage_intel import industrial_protocols as ip


def rpc_call(xid, program, version, procedure, body=b"", fragment=False):
    message = struct.pack(">IIIIII", xid, 0, 2, program, version, procedure)
    message += struct.pack(">II", 1, 0) * 2 + body
    if fragment:
        return struct.pack(">I", 0x80000000 | len(message)) + message
    return message


def rpc_reply(xid, accept=0, body=b"", fragment=False):
    message = struct.pack(">III", xid, 1, 0)
    message += struct.pack(">II", 1, 0) + struct.pack(">I", accept) + body
    if fragment:
        return struct.pack(">I", 0x80000000 | len(message)) + message
    return message


def der_length(size):
    if size < 128:
        return bytes([size])
    raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def der(tag, content):
    return bytes([tag]) + der_length(len(content)) + content


def der_integer(value):
    raw = value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big", signed=True)
    return der(0x02, raw)


def context(number, content, constructed=True):
    return der((0xA0 if constructed else 0x80) | number, content)


def kerberos_message(message_type, realm=b"EXAMPLE.COM", principal=b"alice", nonce=12345):
    """Minimal KDC-REQ/KDC-REP with public fields only (no encrypted parts)."""
    if message_type in (10, 12):  # AS-REQ / TGS-REQ
        body = (
            context(1, realm, constructed=False)
            + context(2, der(0x30, context(0, der_integer(1))
                              + context(1, der(0x30, der(0x1C, principal)))))
            + context(6, der_integer(nonce))
        )
        inner = context(1, der_integer(5)) + context(2, der_integer(message_type))
        inner += context(3, der(0x30, context(1, der_integer(18))))
        inner += context(4, der(0x30, body))
        return der(0x6A if message_type == 10 else 0x6C, der(0x30, inner))
    inner = context(0, der_integer(5)) + context(1, der_integer(message_type))
    inner += context(2, der(0x30, context(1, der_integer(18))))
    inner += context(3, realm, constructed=False)
    inner += context(4, der(0x30, context(0, der_integer(1))
                            + context(1, der(0x30, der(0x1C, principal)))))
    return der(0x6B if message_type == 11 else 0x6D, der(0x30, inner))


def ber(tag, content):
    return der(tag, content)


def ldap_message(message_id, op_tag, op_content):
    # LDAP application protocolOps are constructed; Unbind/Abandon are not used here.
    return ber(0x30, ber(0x02, bytes([message_id])) + ber(op_tag | 0x20, op_content))


def ssh_string(value):
    return struct.pack(">I", len(value)) + value


def modbus_frame(unit, pdu, transaction=1):
    return struct.pack(">HHHB", transaction, 0, 1 + len(pdu), unit) + pdu


def dnp3_frame(control, destination, source, user):
    length = 7 + len(user)
    return (b"\x05\x64" + bytes([length, control])
            + struct.pack("<HH", destination, source) + b"\x00\x00" + user)


def opcua_frame(kind, body):
    return kind.encode("ascii") + b"F" + struct.pack("<I", 8 + len(body)) + body


def bacnet_unicast(control, apdu, extra=b""):
    npdu = bytes([1, control]) + extra + apdu
    return b"\x81\x0a" + struct.pack(">H", 4 + len(npdu)) + npdu


def s7_read_job():
    item = (bytes([0x10, 0x02]) + struct.pack(">HH", 4, 10)
            + bytes([0x84]) + bytes([0x00, 0x50, 0x03]))
    parameter = bytes([0x04, 0x01]) + item
    s7 = b"\x32\x01" + struct.pack(">HHHH", 0, 1, len(parameter), 0) + parameter
    cotp = b"\x02\x01"
    return b"\x03\x00" + struct.pack(">H", 4 + len(cotp) + len(s7)) + cotp + s7


class NfsTests(unittest.TestCase):
    def test_nfs3_call_from_tcp_record_marking(self):
        raw = rpc_call(0x1234, 100003, 3, 6,
                       struct.pack(">II", 0x100, 4096) + b"TOP_SECRET_BODY", fragment=True)
        result = cp.parse_nfs3(raw)
        self.assertIsNotNone(result)
        self.assertEqual(result["protocol"], "NFSv3")
        self.assertEqual(result["xid"], 0x1234)
        self.assertEqual(result["role"], "call")
        self.assertEqual(result["operation"], "READ")
        self.assertEqual(result["operation_class"], "read")
        self.assertEqual(result["fragments"], 1)
        self.assertTrue(result["complete"])
        self.assertNotIn("TOP_SECRET", repr(result))

    def test_nfs3_reply_and_non_nfs_records(self):
        reply = cp.parse_nfs3(rpc_reply(9, 0, b"\x00" * 8))
        self.assertEqual(reply["role"], "reply")
        self.assertTrue(reply["success"])
        self.assertIsNone(cp.parse_nfs3(rpc_call(1, 100005, 3, 1)))
        self.assertIsNone(cp.parse_nfs3(b"\x00\x01\x02"))
        self.assertIsNone(cp.parse_nfs3(struct.pack(">I", 0x80000050) + b"short"))

    def test_nfs3_mapping_is_normalised(self):
        result = cp.parse_nfs3({"operation": "7", "role": "call"})
        self.assertEqual(result["operation"], "WRITE")
        self.assertEqual(result["operation_class"], "write")

    def test_nfs4_compound_operations_and_status(self):
        tag = b"tag1"
        body = (struct.pack(">i", len(tag)) + tag + struct.pack(">II", 0, 3)
                + struct.pack(">III", 19, 6, 34))
        result = cp.parse_nfs4(rpc_call(77, 100003, 4, 1, body, fragment=True))
        self.assertEqual(result["operation"], "COMPOUND")
        self.assertEqual(result["tag"], "tag1")
        self.assertEqual(result["minorversion"], 0)
        self.assertEqual(result["operations"], ["PUTFH", "GETATTR", "WRITE"])
        self.assertEqual(result["operations_source"], "enumerated_record")
        reply = cp.parse_nfs4(rpc_reply(77, 0, struct.pack(">I", 17)))
        self.assertEqual(reply["status_label"], "NFS4ERR_NOENT")
        self.assertFalse(reply["success"])

    def test_nfs4_supplied_operations_and_unobservable_compound(self):
        supplied = cp.parse_nfs4({"operations": [19, "GETATTR", 0x22], "status": 0})
        self.assertEqual(supplied["operations"], ["PUTFH", "GETATTR", "WRITE"])
        self.assertEqual(supplied["operations_source"], "supplied")
        opaque = cp.parse_nfs4(rpc_call(1, 100003, 4, 1, struct.pack(">i", -1) + b"\xff" * 36))
        self.assertEqual(opaque["operations"], [])
        self.assertEqual(opaque["operations_source"], "not_observable")


class KerberosLdapTests(unittest.TestCase):
    def test_kerberos_as_req_metadata(self):
        request = cp.parse_kerberos(kerberos_message(10))
        self.assertEqual(request["message"], "AS-REQ")
        self.assertEqual(request["message_code"], 10)
        self.assertEqual(request["pvno"], 5)
        self.assertEqual(request["realm"], "EXAMPLE.COM")
        self.assertIn("alice", request["client_principal"])
        self.assertEqual(request["pa_data_types"], [18])
        self.assertFalse(request["encrypted"])

    def test_kerberos_tgs_reply_over_tcp_length_prefix(self):
        raw = kerberos_message(13)
        framed = struct.pack(">I", len(raw)) + raw
        result = cp.parse_kerberos(framed)
        self.assertEqual(result["message"], "TGS-REP")
        self.assertTrue(result["encrypted"])
        self.assertIsNone(cp.parse_kerberos(b"\x30\x03\x02\x01\x05"))

    def test_ldap_search_request_classification(self):
        search = ldap_message(
            7, 0x43,
            ber(0x04, b"dc=example,dc=com") + ber(0x0A, b"\x02") + ber(0x0A, b"\x03")
            + ber(0x02, b"\x00") + ber(0x02, b"\x00") + ber(0x01, b"\x00")
            + ber(0xA3, b"\x04\x03uid") + ber(0x30, b""),
        )
        result = cp.parse_ldap(search)
        self.assertEqual(result["message_id"], 7)
        self.assertEqual(result["operation"], "SEARCH_REQUEST")
        self.assertEqual(result["category"], "query")
        self.assertEqual(result["filter_type"], "EQUALITY")
        self.assertNotIn("example", repr(result))
        done = ldap_message(7, 0x45, ber(0x0A, b"\x00"))
        transactions = cp.group_ldap_transactions([search, done, b"noise"])
        self.assertEqual(len(transactions), 1)
        self.assertEqual(transactions[0]["operations"], ["SEARCH_REQUEST", "SEARCH_RESULT_DONE"])
        self.assertTrue(transactions[0]["complete"])
        self.assertEqual(transactions[0]["messages"][1]["result_label"], "success")

    def test_ldap_modify_vs_query_counts(self):
        modify = ldap_message(8, 0x46, ber(0x30, b""))
        query = ldap_message(9, 0x43, ber(0x30, b""))
        classified = cp.classify_ldap_operations([modify, query, "not ldap"])
        self.assertEqual(classified["counts"], {"modify": 1, "query": 1})
        self.assertEqual([item["category"] for item in classified["messages"]],
                         ["modify", "query"])


class RemoteAccessTests(unittest.TestCase):
    def test_rdp_negotiation_request_response_failure(self):
        request = struct.pack("<BBHI", 1, 0, 8, 0x00000002 | 0x00000008)
        with_cookie = b"Cookie: mstshash=operator\r\n" + request + b"\x16\x03\x03\x00\x02xx"
        result = cp.parse_rdp_negotiation(with_cookie)
        self.assertEqual(result["stage"], "request")
        self.assertEqual(result["requested_protocols"], ["SSL", "HYBRID"])
        self.assertTrue(result["cookie_present"])
        self.assertEqual(result["tls_record_version"], "0x0303")
        self.assertFalse(result["decrypted"])
        self.assertNotIn("operator", repr(result))
        response = cp.parse_rdp_negotiation(struct.pack("<BBHI", 2, 0, 8, 2))
        self.assertEqual(response["stage"], "response")
        self.assertEqual(response["selected_protocols"], ["SSL"])
        failure = cp.parse_rdp_negotiation(struct.pack("<BBHI", 3, 0, 8, 5))
        self.assertEqual(failure["failure_code"], 5)
        self.assertIsNone(cp.parse_rdp_negotiation(b"\x00" * 8))

    def test_ssh_banner_and_kexinit_algorithms(self):
        banner = cp.parse_ssh_banner(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu0.1\r\n")
        self.assertEqual(banner["protocol_version"], "2.0")
        self.assertEqual(banner["software"], "OpenSSH_9.6p1")
        self.assertTrue(banner["comment_present"])
        self.assertIsNone(cp.parse_ssh_banner(b"GET / HTTP/1.1\r\n"))
        names = [b"curve25519-sha256", b"ssh-ed25519", b"aes128-ctr,aes256-ctr", b"aes256-ctr",
                 b"hmac-sha2-256", b"hmac-sha2-512", b"none", b"none", b"", b""]
        inner = bytes([0, 20]) + b"\x00" * 16
        inner += b"".join(ssh_string(name) for name in names) + b"\x00"
        packet = struct.pack(">I", len(inner)) + inner
        kex = cp.parse_ssh_algorithms(packet)
        self.assertEqual(kex["message"], "KEXINIT")
        self.assertEqual(kex["algorithm_lists"]["kex_algorithms"], ["curve25519-sha256"])
        self.assertEqual(kex["counts"]["encryption_client_to_server"], 2)
        self.assertFalse(kex["first_kex_packet_follows"])
        self.assertIsNone(cp.parse_ssh_algorithms(b"\x00" * 16))


class MailTests(unittest.TestCase):
    def test_ftp_command_inventory_hides_arguments(self):
        lines = ["220 (vsFTPd 3.0.3)", "USER alice", "PASS hunter2",
                 "CWD /incoming", "RETR report.txt", "QUIT"]
        result = cp.inventory_ftp(lines)
        self.assertEqual(result["commands"],
                         {"CWD": 1, "PASS": 1, "QUIT": 1, "RETR": 1, "USER": 1})
        self.assertEqual(result["servers"], ["Vsftpd 3.0.3"])
        self.assertEqual(result["credential_lines_ignored"], 2)
        self.assertFalse(result["arguments_recorded"])
        self.assertNotIn("hunter2", repr(result))
        self.assertIsNone(cp.inventory_ftp(["nothing here"]))

    def test_ftps_explicit_and_implicit(self):
        explicit = cp.detect_ftps(["220 ready", "AUTH TLS", "PBSZ 0", "PROT P"])
        self.assertEqual(explicit["mode"], "explicit")
        self.assertEqual(explicit["auth_commands"], ["TLS"])
        self.assertEqual(explicit["protection_commands"], ["PBSZ", "PROT"])
        self.assertTrue(explicit["cleartext_greeting_seen"])
        implicit = cp.detect_ftps([b"\x16\x03\x01\x00\x02xx"])
        self.assertEqual(implicit["mode"], "implicit")
        self.assertFalse(implicit["decrypted"])
        self.assertIsNone(cp.detect_ftps(["220 plain server", "LIST"]))

    def test_smtp_ehlo_capabilities(self):
        lines = ["EHLO client.example", "250-mail.example", "250-STARTTLS",
                 "250-AUTH PLAIN LOGIN", "250 SIZE 10485760"]
        result = cp.parse_smtp_ehlo(lines)
        self.assertEqual(result["hello"], "EHLO")
        self.assertEqual(result["capabilities"], ["STARTTLS"])
        self.assertEqual(result["auth_mechanisms"], ["LOGIN", "PLAIN"])
        self.assertEqual(result["size_limit"], 10485760)
        self.assertTrue(result["multiline_complete"])
        self.assertIsNone(cp.parse_smtp_ehlo(["garbage"]))

    def test_starttls_negotiations(self):
        smtp = cp.parse_starttls(["STARTTLS", "220 2.0.0 Ready to start TLS"])
        self.assertEqual((smtp["protocol"], smtp["result"]), ("SMTP", "ready"))
        pop3 = cp.parse_starttls(["STLS", "+OK Begin TLS negotiation now"])
        self.assertEqual((pop3["protocol"], pop3["result"]), ("POP3", "ready"))
        imap = cp.parse_starttls(["a001 STARTTLS", "a001 OK Begin TLS"])
        self.assertEqual((imap["protocol"], imap["result"]), ("IMAP", "ready"))
        refused = cp.parse_starttls({"protocol": "SMTP", "response": "454 TLS unavailable"})
        self.assertEqual(refused["result"], "refused_or_unknown")
        self.assertIsNone(cp.parse_starttls(["NOOP"]))

    def test_legacy_plaintext_signatures(self):
        telnet = cp.detect_legacy_plaintext(b"\xff\xfd\x18")
        banners = cp.detect_legacy_plaintext(
            b"220 Example FTP service ready\r\n* OK IMAP4rev1\r\n")
        protocols = {item["protocol"] for item in telnet + banners}
        self.assertIn("Telnet", protocols)
        self.assertIn("FTP", protocols)
        self.assertIn("IMAP4", protocols)
        self.assertEqual(telnet[0]["offset"], 0)


class ModbusTests(unittest.TestCase):
    def test_modbus_tcp_read_request(self):
        result = ip.parse_modbus_tcp(modbus_frame(3, bytes([3]) + struct.pack(">HH", 0x100, 10)))
        self.assertEqual(result["protocol"], "Modbus TCP")
        self.assertEqual(result["unit_id"], 3)
        self.assertEqual(result["function"], "READ_HOLDING_REGISTERS")
        self.assertEqual(result["category"], "read")
        self.assertEqual(result["start_address"], 0x100)
        self.assertEqual(result["quantity"], 10)
        self.assertEqual(result["role"], "request")
        self.assertTrue(result["values_recorded"] is False)

    def test_modbus_write_hides_values_and_exception_labels(self):
        write = ip.parse_modbus_tcp(modbus_frame(7, bytes([6]) + struct.pack(">HH", 0x20, 0xABCD)))
        self.assertEqual(write["function"], "WRITE_SINGLE_REGISTER")
        self.assertEqual(write["start_address"], 0x20)
        self.assertTrue(write["value_withheld"])
        self.assertNotIn("abcd", repr(write).lower())
        exception = ip.parse_modbus_tcp(modbus_frame(7, bytes([0x83, 2])))
        self.assertEqual(exception["category"], "exception")
        self.assertEqual(exception["exception_code"], 2)
        self.assertIsNone(ip.parse_modbus_tcp(b"\x00\x01\x00\x01\x00\x06\x01"))

    def test_modbus_catalog_and_unit_summary(self):
        catalog = ip.catalog_modbus_functions()
        self.assertIn({"code": 3, "name": "READ_HOLDING_REGISTERS", "category": "read",
                       "read": True, "write": False, "generates_commands": False}, catalog)
        self.assertEqual([item["code"] for item in ip.catalog_modbus_functions([16, 3])], [3, 16])
        read = ip.parse_modbus_tcp(modbus_frame(3, bytes([3]) + struct.pack(">HH", 0x100, 10)))
        write = ip.parse_modbus_tcp(modbus_frame(3, bytes([6]) + struct.pack(">HH", 0x20, 1)))
        summary = ip.summarize_modbus_units([read, write])
        self.assertEqual(len(summary), 1)
        self.assertEqual(summary[0]["unit_id"], 3)
        self.assertEqual(summary[0]["address_min"], 0x20)
        self.assertEqual(summary[0]["address_max"], 0x100)
        self.assertEqual(len(summary[0]["functions"]), 2)


class Dnp3Tests(unittest.TestCase):
    def test_dnp3_link_and_application_metadata(self):
        user = bytes([0xC1, 0x00, 0x01, 0x3C, 0x02, 0x06, 0x00, 0x00])
        parsed = ip.parse_dnp3(dnp3_frame(0x44, 4, 2, user))
        self.assertEqual(parsed["link_function"], "UNCONFIRMED_USER_DATA")
        self.assertEqual(parsed["primary"], True)
        self.assertEqual((parsed["source"], parsed["destination"]), (2, 4))
        self.assertEqual(parsed["transport_seq"], 1)
        self.assertTrue(parsed["fir"] and parsed["fin"])
        self.assertEqual(parsed["application_function"], "READ")
        self.assertFalse(parsed["is_response"])
        self.assertTrue(parsed["complete"])
        response_user = user[:2] + bytes([0x81]) + user[3:]  # response bit set on function code
        repeated = ip.parse_dnp3(dnp3_frame(0x24, 2, 4, response_user))
        self.assertTrue(repeated["is_response"])
        self.assertEqual(repeated["application_function"], "RESPONSE")

    def test_dnp3_gaps_and_incomplete_fragments(self):
        def frame(seq, fir, fin, timestamp, complete=True):
            return {"protocol": "DNP3", "link_function": "UNCONFIRMED_USER_DATA",
                    "source": 2, "destination": 4, "transport_seq": seq,
                    "fir": fir, "fin": fin, "timestamp": timestamp, "complete": complete}

        report = ip.find_dnp3_gaps([
            frame(1, True, False, 0.0), frame(3, False, True, 2.0),
            frame(4, True, False, 2.1, False),
        ], max_gap_seconds=1.0)
        self.assertEqual(report["frame_count"], 3)
        self.assertEqual(report["missing_sequences"][0]["expected"], 2)
        self.assertEqual(report["missing_sequences"][0]["observed"], 3)
        reasons = [item["reason"] for item in report["incomplete_fragments"]]
        self.assertIn("fir_without_fin", reasons)
        self.assertIn("fin_without_fir", reasons)
        self.assertIn("timestamp_gap", [item["reason"] for item in report["capture_gaps"]])
        self.assertIn("truncated_frame", [item["reason"] for item in report["capture_gaps"]])
        with self.assertRaises(ValueError):
            ip.find_dnp3_gaps([], max_gap_seconds=0)


class OpcUaTests(unittest.TestCase):
    def test_hel_and_opn_headers(self):
        url = b"opc.tcp://localhost:4840"
        hel_body = struct.pack("<IIIII", 1, 65536, 65536, 4194304, 100)
        hel_body += struct.pack("<i", len(url)) + url  # OPC UA strings are little-endian
        hel = ip.parse_opcua(opcua_frame("HEL", hel_body))
        self.assertEqual(hel["message_type"], "HEL")
        self.assertEqual(hel["protocol_version"], 1)
        self.assertEqual(hel["endpoint_url"], url.decode())
        policy = b"http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"
        opn_body = (struct.pack("<I", 42) + struct.pack("<i", len(policy)) + policy
                    + struct.pack("<i", -1) + struct.pack("<II", 7, 99))
        opn = ip.parse_opcua(opcua_frame("OPN", opn_body))
        self.assertEqual(opn["secure_channel_id"], 42)
        self.assertEqual(opn["security_policy"], policy.decode())
        self.assertFalse(opn["certificate_present"])
        self.assertEqual((opn["sequence_number"], opn["request_id"]), (7, 99))
        self.assertIsNone(ip.parse_opcua(b"XXXXF" + b"\x00" * 8))

    def test_security_modes_and_session_groups(self):
        observations = [
            {"protocol": "OPC UA", "message_type": "OPN", "secure_channel_id": 42,
             "security_mode": 3, "security_policy": "http://opcfoundation.org/UA/SecurityPolicy#None"},
            {"protocol": "OPC UA", "message_type": "MSG", "secure_channel_id": 42,
             "session_id": 9, "security_mode": "SIGN"},
        ]
        security = ip.describe_opcua_security(observations)
        self.assertEqual(security[0]["security_mode"], "SIGN")
        self.assertEqual(security[1]["security_mode"], "SIGN_AND_ENCRYPT")
        self.assertEqual(security[1]["security_policy"], "None")
        self.assertFalse(security[0]["decrypted"])
        groups = ip.group_opcua_sessions(observations)
        self.assertEqual(len(groups), 2)
        session_group = next(group for group in groups if group["session_id"] == 9)
        self.assertEqual(session_group["message_types"], ["MSG"])


class BacnetS7Tests(unittest.TestCase):
    def test_bacnet_bvlc_npdu_and_services(self):
        who_is = ip.parse_bacnet(bacnet_unicast(0x00, bytes([0x50, 0x08])))
        self.assertEqual(who_is["bvlc_function"], "ORIGINAL_UNICAST_NPDU")
        self.assertEqual(who_is["npdu_version"], 1)
        self.assertEqual(who_is["apdu_type"], "UNCONFIRMED_SERVICE_REQUEST")
        self.assertEqual(who_is["service"], "WHO_IS")
        i_am = ip.parse_bacnet(bacnet_unicast(0x00, bytes([0x50, 0x00])))
        self.assertEqual(i_am["service"], "I_AM")
        services = ip.list_bacnet_services([who_is, i_am, b"not bacnet"])
        self.assertEqual([item["service"] for item in services], ["I_AM", "WHO_IS"])
        self.assertTrue(all(not item["active_discovery"] for item in services))
        routed = ip.parse_bacnet(bacnet_unicast(
            0x20, bytes([0x60, 0x0C, 0x00]), extra=struct.pack(">H", 100) + bytes([1, 0x01, 5])))
        self.assertEqual(routed["destination_network"], 100)
        self.assertEqual(routed["hop_count"], 5)
        self.assertEqual(routed["apdu_type"], "CONFIRMED_SERVICE_REQUEST")
        self.assertEqual(routed["service"], "READ_PROPERTY")
        self.assertIsNone(ip.parse_bacnet(b"\x00\x0a\x00\x04"))

    def test_s7comm_read_job_metadata(self):
        frame = s7_read_job()
        result = ip.parse_s7comm(frame)
        self.assertEqual(result["protocol"], "S7comm")
        self.assertEqual(result["message_type"], "JOB")
        self.assertEqual(result["function"], "READ")
        self.assertEqual(result["pdu_reference"], 1)
        self.assertEqual(len(result["items"]), 1)
        item = result["items"][0]
        self.assertEqual(item["area"], "DATA_BLOCK")
        self.assertEqual(item["db_number"], 10)
        self.assertEqual(item["start_address"], 10)
        self.assertEqual(item["bit_offset"], 3)
        self.assertEqual(item["quantity"], 4)
        self.assertFalse(result["values_recorded"])
        ack = ip.parse_s7comm({"protocol": "S7comm", "message_type": "ACK_DATA",
                               "function": "READ", "items": []})
        self.assertEqual(ack["message_type"], "ACK_DATA")
        self.assertIsNone(ip.parse_s7comm(b"\x03\x00\x00\x0a\x02\x01"))


class OfflineTests(unittest.TestCase):
    def test_decoders_import_only_stdlib_and_never_open_network(self):
        for module in (cp, ip):
            source = inspect.getsource(module)
            for forbidden in ("import socket", "import http.client", "import subprocess",
                              "requests", "urlopen", "connect("):
                self.assertNotIn(forbidden, source)


if __name__ == "__main__":
    unittest.main()
