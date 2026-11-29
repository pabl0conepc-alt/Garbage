"""Tests for the SMB2 header parser, using synthetic messages only."""

import socket
import struct
import unittest
from unittest import mock

from garbage_intel.smb_parser import group_sessions, operation_counts, parse_smb2


def smb2_message(
    command=0x05,
    status=0x00000000,
    session_id=1,
    tree_id=2,
    message_id=10,
    *,
    magic=b"\xfeSMB",
    flags=0,
    next_command=0,
    credit_charge=2,
    signature=None,
    body=b"",
):
    """Build a 64-byte SMB2 header (plus optional body) with struct."""
    header = magic + struct.pack(
        "<HHIHHIIQIIQ",
        64,
        credit_charge,
        status,
        command,
        1,
        flags,
        next_command,
        message_id,
        0x1234ABCD,
        tree_id,
        session_id,
    )
    signature = signature if signature is not None else b"\x00" * 16
    return header + signature + body


class ParseSmb2Tests(unittest.TestCase):
    def test_reads_all_header_fields_without_reading_the_body(self):
        message = smb2_message(
            command=0x05,
            status=0xC0000022,
            session_id=0x1122334455667788,
            tree_id=0xABCD,
            message_id=900,
            flags=0x00000008,
            next_command=88,
            credit_charge=3,
            signature=b"\x42" * 16,
            body=b"CONFIDENTIAL FILE CONTENT",
        )

        result = parse_smb2(message)

        self.assertIsNotNone(result)
        self.assertEqual(result["protocol"], "SMB2")
        self.assertEqual(result["magic"], "fe534d42")
        self.assertEqual(result["structure_size"], 64)
        self.assertEqual(result["command"], "CREATE")
        self.assertEqual(result["command_code"], 5)
        self.assertEqual(result["command_id"], 5)
        self.assertEqual(result["status"], "STATUS_ACCESS_DENIED")
        self.assertEqual(result["status_code"], 0xC0000022)
        self.assertEqual(result["status_id"], 0xC0000022)
        self.assertEqual(result["status_class"], "error")
        self.assertFalse(result["success"])
        self.assertEqual(result["session_id"], 0x1122334455667788)
        self.assertEqual(result["tree_id"], 0xABCD)
        self.assertEqual(result["message_id"], 900)
        self.assertEqual(result["flags"], 8)
        self.assertEqual(result["next_command"], 88)
        self.assertEqual(result["credit_charge"], 3)
        self.assertEqual(result["credit_response"], 1)
        self.assertEqual(result["process_id"], 0x1234ABCD)
        self.assertTrue(result["signature_present"])
        self.assertEqual(result["header_size"], 64)
        self.assertEqual(result["body_size"], len(b"CONFIDENTIAL FILE CONTENT"))
        self.assertNotIn("CONFIDENTIAL", repr(result))

    def test_success_status_and_unsigned_header(self):
        result = parse_smb2(smb2_message(command=0x00, status=0))

        self.assertEqual(result["command"], "NEGOTIATE")
        self.assertEqual(result["status"], "STATUS_SUCCESS")
        self.assertTrue(result["success"])
        self.assertEqual(result["status_class"], "success")
        self.assertFalse(result["signature_present"])
        self.assertEqual(result["body_size"], 0)

    def test_skips_non_smb2_short_and_transform_headers(self):
        cases = (
            None,
            123,
            b"not a capture",
            smb2_message()[:63],
            smb2_message(magic=b"\xffSMB"),  # SMB1
            smb2_message(magic=b"\xfdSMB"),  # SMB3 encrypted transform
            smb2_message(magic=b"\xfcSMB"),  # SMB3 compressed transform
        )
        for case in cases:
            with self.subTest(case=repr(case)[:40]):
                self.assertIsNone(parse_smb2(case))

    def test_literal_magic_and_unknown_codes(self):
        result = parse_smb2(
            smb2_message(command=0x1234, status=0xC000DEAD, magic=b"SMB2")
        )

        self.assertEqual(result["protocol"], "SMB2")
        self.assertEqual(result["command"], "UNKNOWN_0x1234")
        self.assertEqual(result["status"], "STATUS_0xC000DEAD")
        self.assertEqual(result["status_class"], "error")

    def test_accepts_bytes_like_packet_wrappers_and_parsed_messages(self):
        raw = smb2_message(command=0x08, status=0xC0000034, session_id=7, tree_id=3)
        self.assertEqual(parse_smb2(bytearray(raw))["command"], "READ")
        self.assertEqual(parse_smb2(memoryview(raw))["status"], "STATUS_OBJECT_NAME_NOT_FOUND")
        self.assertEqual(parse_smb2({"payload": raw})["tree_id"], 3)
        self.assertEqual(parse_smb2({"frame": raw})["session_id"], 7)

        already_parsed = parse_smb2({"payload": raw})
        again = parse_smb2(already_parsed)
        self.assertEqual(again["command"], "READ")
        self.assertEqual(again["status"], "STATUS_OBJECT_NAME_NOT_FOUND")
        self.assertEqual(again["session_id"], 7)
        self.assertEqual(again["tree_id"], 3)

        names = parse_smb2(
            {"command": "write", "status": "STATUS_ACCESS_DENIED", "session_id": 9}
        )
        self.assertEqual(names["command_code"], 0x09)
        self.assertEqual(names["status_code"], 0xC0000022)
        self.assertIsNone(parse_smb2({"source": "pcap"}))

    def test_parsed_unknown_labels_round_trip_without_losing_codes(self):
        raw = smb2_message(command=0x1234, status=0xC000DEAD, session_id=7)
        first = parse_smb2(raw)
        again = parse_smb2(first)

        self.assertEqual(first["command"], again["command"])
        self.assertEqual(first["status"], again["status"])
        self.assertEqual(first["command_code"], again["command_code"])
        self.assertEqual(first["status_code"], again["status_code"])
        self.assertEqual(again["command_code"], 0x1234)
        self.assertEqual(again["status_code"], 0xC000DEAD)
        self.assertEqual(
            operation_counts([first, again]), {"UNKNOWN_0x1234": {"STATUS_0xC000DEAD": 2}}
        )


class GroupSessionsTests(unittest.TestCase):
    def test_groups_by_session_and_tree_in_sorted_order(self):
        messages = [
            smb2_message(command=0x05, session_id=9, tree_id=1, message_id=3),
            smb2_message(command=0x08, session_id=4, tree_id=2, message_id=1),
            smb2_message(command=0x09, session_id=9, tree_id=1, message_id=4),
            smb2_message(command=0x01, session_id=4, tree_id=1, message_id=2),
            b"unrelated bytes",
        ]

        groups = group_sessions(messages)

        self.assertEqual(
            [(group["session_id"], group["tree_id"]) for group in groups],
            [(4, 1), (4, 2), (9, 1)],
        )
        self.assertEqual([group["message_count"] for group in groups], [1, 1, 2])
        self.assertEqual(
            [item["message_id"] for item in groups[2]["messages"]], [3, 4]
        )
        self.assertEqual([item["command"] for item in groups[2]["messages"]], ["CREATE", "WRITE"])

    def test_accepts_wrappers_parsed_messages_and_empty_inputs(self):
        raw = smb2_message(session_id=2, tree_id=0)
        groups = group_sessions([{"payload": raw}, parse_smb2(raw), None, "noise"])
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["session_id"], 2)
        self.assertEqual(groups[0]["tree_id"], 0)
        self.assertEqual(groups[0]["message_count"], 2)
        self.assertEqual(group_sessions(None), [])
        self.assertEqual(group_sessions([]), [])
        self.assertEqual(group_sessions(raw)[0]["message_count"], 1)


class OperationCountsTests(unittest.TestCase):
    def test_counts_by_command_and_status(self):
        messages = [
            smb2_message(command=0x05, status=0),
            smb2_message(command=0x05, status=0),
            smb2_message(command=0x05, status=0xC0000022),
            smb2_message(command=0x08, status=0),
            smb2_message(command=0x1234, status=0xC000DEAD),
            {"payload": smb2_message(command=0x09, status=0)},
            b"not SMB2",
        ]

        counts = operation_counts(messages)

        self.assertEqual(
            counts,
            {
                "CREATE": {"STATUS_ACCESS_DENIED": 1, "STATUS_SUCCESS": 2},
                "READ": {"STATUS_SUCCESS": 1},
                "UNKNOWN_0x1234": {"STATUS_0xC000DEAD": 1},
                "WRITE": {"STATUS_SUCCESS": 1},
            },
        )
        self.assertEqual(list(counts), ["CREATE", "READ", "UNKNOWN_0x1234", "WRITE"])
        self.assertEqual(
            list(counts["CREATE"]), ["STATUS_ACCESS_DENIED", "STATUS_SUCCESS"]
        )

    def test_identical_headers_with_different_bodies_count_the_same(self):
        first = smb2_message(command=0x08, body=b"file A contents")
        second = smb2_message(command=0x08, body=b"totally different file B contents")

        first_header, second_header = parse_smb2(first), parse_smb2(second)
        first_header.pop("body_size")
        second_header.pop("body_size")
        self.assertEqual(first_header, second_header)
        self.assertEqual(operation_counts([first, second]), {"READ": {"STATUS_SUCCESS": 2}})
        self.assertEqual(operation_counts(None), {})
        self.assertEqual(operation_counts([b"noise"]), {})


class OfflineTests(unittest.TestCase):
    def test_no_socket_is_opened(self):
        messages = [smb2_message(command=0x05), smb2_message(command=0x08)]
        with mock.patch.object(socket, "socket", side_effect=AssertionError("network")):
            parsed = [parse_smb2(message) for message in messages]
            self.assertEqual(len(group_sessions(parsed)), 1)
            self.assertEqual(len(operation_counts(parsed)), 2)


if __name__ == "__main__":
    unittest.main()
