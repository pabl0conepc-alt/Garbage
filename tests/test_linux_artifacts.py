"""Synthetic, in-memory tests for garbage_intel.linux_artifacts.

No log file, device or command is touched here: every fixture is built with
struct.pack or plain text so the binary layouts are checked independently of
the implementation.
"""

import ipaddress
import struct
import unittest
from pathlib import Path

from garbage_intel import linux_artifacts as la

# Independent declarations of the glibc x86-64 layouts (no import from the
# module under test) so a layout regression is actually caught.
UTMP = struct.Struct("<h2xi32s4s32s256s2hiii16s20s")
LASTLOG = struct.Struct("<i32s256s")

BOOT_A = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
BOOT_B = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
T0 = 1_700_000_000  # 2023-11-14T22:13:20Z


def cfield(text, size):
    return text.encode("utf-8")[:size].ljust(size, b"\0")


def utmp_record(kind, *, user="", line="", ident="", host="", pid=0,
                tv_sec=0, tv_usec=0, session=0, address=None):
    addr = ipaddress.IPv6Address(address).packed if address else b"\0" * 16
    return UTMP.pack(
        kind, pid, cfield(line, 32), cfield(ident, 4), cfield(user, 32),
        cfield(host, 256), 0, 0, session, tv_sec, tv_usec, addr, b"\0" * 20,
    )


def lastlog_record(seconds, *, line="", host=""):
    return LASTLOG.pack(seconds, cfield(line, 32), cfield(host, 256))


class JournalExportTests(unittest.TestCase):
    def test_parses_entries_fields_escapes_and_timestamps(self):
        export = (
            f"__CURSOR=s=1;i=1\n"
            f"__REALTIME_TIMESTAMP={T0 * 1_000_000}\n"
            f"__MONOTONIC_TIMESTAMP=1234567\n"
            f"_BOOT_ID={BOOT_A}\n"
            f"PRIORITY=6\n"
            f"_SYSTEMD_UNIT=ssh.service\n"
            f"_COMM=sshd\n"
            f"MESSAGE=Accepted publickey for root\n"
            f"\n"
            f"__REALTIME_TIMESTAMP={(T0 + 60) * 1_000_000}\n"
            f"_BOOT_ID={BOOT_A}\n"
            f"MESSAGE=second\\x20message\n"
            f"MESSAGE=continued\n"
            f"\n"
        )
        result = la.parse_journal_export(export)
        self.assertEqual(result.notes, [])
        self.assertEqual(len(result.entries), 2)
        first, second = result.entries

        self.assertEqual(first["boot_id"], BOOT_A.lower())
        self.assertEqual(first["realtime_us"], T0 * 1_000_000)
        self.assertEqual(first["monotonic_us"], 1_234_567)
        self.assertEqual(first["timestamp"], "2023-11-14T22:13:20.000000Z")
        self.assertEqual(first["unit"], "ssh.service")
        self.assertEqual(first["message"], "Accepted publickey for root")
        self.assertEqual(first["fields"]["PRIORITY"], "6")

        self.assertEqual(second["message"], "second message\ncontinued")
        self.assertEqual(second["timestamp"], "2023-11-14T22:14:20.000000Z")

    def test_bytes_crlf_noise_and_bad_numbers_are_tolerated(self):
        export = (
            "-- logs begin atTue 2023-11-14 --\r\n"
            f"__REALTIME_TIMESTAMP=not-a-number\r\n"
            f"_BOOT_ID={BOOT_B.upper()}\r\n"
            f"MESSAGE=kept\r\n"
            f"\r\n"
        ).encode("utf-8")
        result = la.parse_journal_export(export)
        self.assertEqual(len(result.entries), 1)
        entry = result.entries[0]
        self.assertIsNone(entry["realtime_us"])
        self.assertIsNone(entry["timestamp"])
        self.assertEqual(entry["boot_id"], BOOT_B.lower())
        self.assertEqual(entry["message"], "kept")
        self.assertIn("invalid realtime timestamp", entry["notes"])
        self.assertTrue(any("unrecognised line" in note for note in result.notes))

    def test_group_by_boot_and_summary(self):
        result = la.parse_journal_export(
            f"__REALTIME_TIMESTAMP={T0 * 1_000_000}\n_BOOT_ID={BOOT_A.upper()}\n"
            f"_SYSTEMD_UNIT=ssh.service\nMESSAGE=one\n\n"
            f"__REALTIME_TIMESTAMP={(T0 + 10) * 1_000_000}\n_BOOT_ID={BOOT_A}\nMESSAGE=two\n\n"
            f"_BOOT_ID={BOOT_B}\nMESSAGE=three\n\n"
            f"MESSAGE=no boot id\n"
        )
        grouped = la.group_by_boot(result.entries)
        self.assertEqual(list(grouped), [BOOT_A.lower(), BOOT_B, la.UNASSIGNED_BOOT])
        self.assertEqual(len(grouped[BOOT_A.lower()]), 2)
        self.assertEqual(len(grouped[la.UNASSIGNED_BOOT]), 1)
        self.assertNotIn(la.UNASSIGNED_BOOT, la.group_by_boot(result.entries, include_unassigned=False))

        summary = la.summarize_boot(grouped[BOOT_A.lower()])
        self.assertEqual(summary["event_count"], 2)
        self.assertEqual(summary["units"], {"ssh.service": 1})
        self.assertEqual(summary["sample_messages"], ["one", "two"])
        self.assertEqual(summary["first"], "2023-11-14T22:13:20.000000Z")


class BinaryReaderTests(unittest.TestCase):
    def test_utmp_layout_is_decoded(self):
        self.assertEqual(UTMP.size, 384)
        data = utmp_record(
            7, user="alice", line="pts/0", ident="ts/0", host="192.0.2.5",
            pid=1234, tv_sec=T0, tv_usec=500_000, session=42,
            address="::ffff:192.0.2.5",
        )
        result = la.parse_wtmp(data)
        self.assertEqual(result.record_size, 384)
        self.assertEqual(result.notes, [])
        self.assertEqual(len(result.records), 1)
        record = result.records[0]
        self.assertEqual(record["type_name"], "USER_PROCESS")
        self.assertEqual(record["user"], "alice")
        self.assertEqual(record["line"], "pts/0")
        self.assertEqual(record["id"], "ts/0")
        self.assertEqual(record["host"], "192.0.2.5")
        self.assertEqual(record["pid"], 1234)
        self.assertEqual(record["session"], 42)
        self.assertEqual(record["address"], "192.0.2.5")
        self.assertEqual(record["epoch_us"], T0 * 1_000_000 + 500_000)
        self.assertEqual(record["timestamp"], "2023-11-14T22:13:20.500000Z")
        self.assertEqual(record["offset"], 0)
        self.assertEqual(la.utmp_type_name(8), "DEAD_PROCESS")
        self.assertEqual(la.utmp_type_name(99), "TYPE_99")

    def test_truncated_tail_does_not_raise(self):
        data = utmp_record(2, tv_sec=T0) + utmp_record(7, user="bob", tv_sec=T0 + 1)
        data += b"\x07" * 100  # partially flushed record
        result = la.read_utmp_records(data, kind="wtmp")
        self.assertEqual(len(result.records), 2)
        self.assertEqual([item["user"] for item in result.records], ["", "bob"])
        self.assertTrue(any("100 trailing bytes" in note for note in result.notes))

        btmp = la.parse_btmp(utmp_record(7, user="mallory", tv_sec=T0) + b"\0" * 5)
        self.assertEqual(len(btmp.records), 1)
        self.assertEqual(btmp.notes[0], "5 trailing bytes are not a complete 384-byte record")
        self.assertEqual(la.parse_btmp(b"").records, [])

    def test_non_glibc_record_size_never_decodes_across_record_boundaries(self):
        raw = utmp_record(7, user="alice", tv_sec=T0)
        for size in (16, 400):
            with self.subTest(size=size):
                result = la.read_utmp_records(raw, record_size=size)
                self.assertEqual(result.records, [])
                self.assertTrue(
                    any("non-default record size" in note for note in result.notes)
                )

    def test_lastlog_uid_indexing_and_sparse_skipping(self):
        self.assertEqual(LASTLOG.size, 292)
        data = b"".join([
            lastlog_record(T0, line="tty1"),
            lastlog_record(0),
            lastlog_record(T0 + 100, line="pts/0", host="192.0.2.9"),
        ])
        result = la.parse_lastlog(data)
        self.assertEqual([item["uid"] for item in result.records], [0, 2])
        self.assertEqual(result.records[0]["tty"], "tty1")
        self.assertEqual(result.records[1]["host"], "192.0.2.9")
        self.assertEqual(result.records[1]["timestamp"], "2023-11-14T22:15:00.000000Z")
        self.assertEqual(len(la.parse_lastlog(data, include_never=True).records), 3)
        self.assertEqual(len(la.parse_lastlog(data, first_uid=100).records), 2)

        single = la.parse_lastlog(data[2 * 292:], uid=1002)
        self.assertEqual(single.records[0]["uid"], 1002)
        self.assertEqual(single.records[0]["user"], None)

        short = la.parse_lastlog(b"\x01" * 10)
        self.assertEqual(short.records, [])
        self.assertTrue(short.notes)


class ReconstructionTests(unittest.TestCase):
    def test_combines_journal_wtmp_btmp_and_lastlog(self):
        journal = (
            f"__REALTIME_TIMESTAMP={T0 * 1_000_000}\n_BOOT_ID={BOOT_A}\nMESSAGE=boot a\n\n"
            f"__REALTIME_TIMESTAMP={(T0 + 60) * 1_000_000}\n_BOOT_ID={BOOT_A}\nMESSAGE=sshd\n\n"
            f"__REALTIME_TIMESTAMP={(T0 + 3600) * 1_000_000}\n_BOOT_ID={BOOT_B}\nMESSAGE=boot b\n\n"
        )
        wtmp = b"".join([
            utmp_record(2, tv_sec=T0),
            utmp_record(7, user="alice", line="pts/0", tv_sec=T0 + 30),
            utmp_record(8, line="pts/0", tv_sec=T0 + 120),
            utmp_record(2, tv_sec=T0 + 3600),
            utmp_record(7, user="bob", line="pts/1", tv_sec=T0 + 3700),
        ])
        btmp = utmp_record(7, user="mallory", line="pts/9", host="198.51.100.7", tv_sec=T0 + 50)
        lastlog = b"".join([
            lastlog_record(T0 + 30, line="pts/0", host="192.0.2.9"),
            lastlog_record(T0 + 3700, line="pts/1", host="198.51.100.4"),
        ])

        boots = la.reconstruct_boots(
            journal, wtmp, btmp, lastlog, uid_map={0: "root"}
        )
        self.assertEqual([boot["boot_id"] for boot in boots], [BOOT_A.lower(), BOOT_B])
        first, second = boots

        self.assertEqual(first["source"], "journal")
        self.assertEqual(first["start"], "2023-11-14T22:13:20.000000Z")
        self.assertEqual(first["journal"]["event_count"], 2)
        self.assertEqual(len(first["sessions"]), 1)
        session = first["sessions"][0]
        self.assertEqual(session["user"], "alice")
        self.assertEqual(session["login_us"], (T0 + 30) * 1_000_000)
        self.assertEqual(session["logout_us"], (T0 + 120) * 1_000_000)
        self.assertEqual(len(first["failed_logins"]), 1)
        self.assertEqual(first["failed_logins"][0]["user"], "mallory")
        self.assertEqual(first["last_logins"][0]["host"], "192.0.2.9")

        self.assertEqual(len(second["sessions"]), 1)
        self.assertEqual(second["sessions"][0]["user"], "bob")
        self.assertEqual(second["failed_logins"], [])
        self.assertEqual(second["last_logins"][0]["host"], "198.51.100.4")
        self.assertTrue(all(boot["source"] != "unmatched" for boot in boots))

    def test_works_without_journal_and_reports_unmatched_records(self):
        wtmp = b"".join([
            utmp_record(2, tv_sec=T0),
            utmp_record(7, user="alice", line="pts/0", tv_sec=T0 + 60),
        ])
        boots = la.reconstruct_boots(
            wtmp_records=wtmp, btmp_records=utmp_record(7, user="mallory", tv_sec=T0 + 30)
        )
        self.assertEqual(len(boots), 1)
        self.assertEqual(boots[0]["source"], "wtmp")
        self.assertIsNone(boots[0]["boot_id"])
        self.assertEqual(boots[0]["sessions"][0]["user"], "alice")
        self.assertEqual(boots[0]["failed_logins"][0]["user"], "mallory")

        late = la.reconstruct_boots(
            journal_entries=f"__REALTIME_TIMESTAMP={T0 * 1_000_000}\n_BOOT_ID={BOOT_A}\n\n",
            wtmp_records=utmp_record(7, user="drifter", tv_sec=1_800_000_000),
        )
        self.assertEqual(late[-1]["source"], "unmatched")
        self.assertEqual(len(late[-1]["unmatched"]["wtmp"]), 1)

    def test_untimed_boot_ids_do_not_capture_timed_records(self):
        journal = (
            f"_BOOT_ID={'A' * 32}\nMESSAGE=first\n\n"
            f"_BOOT_ID={'B' * 32}\nMESSAGE=second\n"
        )
        boots = la.reconstruct_boots(
            journal_entries=journal,
            wtmp_records=utmp_record(7, user="alice", line="pts/0", tv_sec=T0),
        )
        self.assertEqual([boot["boot_id"] for boot in boots[:2]], ["a" * 32, "b" * 32])
        self.assertTrue(all(boot["sessions"] == [] for boot in boots[:2]))
        self.assertEqual(boots[-1]["source"], "unmatched")
        self.assertEqual(boots[-1]["unmatched"]["wtmp"][0]["user"], "alice")

    def test_accepts_parsed_results_and_refuses_paths(self):
        parsed_journal = la.parse_journal_export(
            f"__REALTIME_TIMESTAMP={T0 * 1_000_000}\n_BOOT_ID={BOOT_A}\nMESSAGE=ok\n"
        )
        parsed_wtmp = la.parse_wtmp(utmp_record(7, user="alice", tv_sec=T0 + 5))
        boots = la.reconstruct_boots(parsed_journal, parsed_wtmp)
        self.assertEqual(len(boots), 1)
        self.assertEqual(boots[0]["boot_id"], BOOT_A.lower())

        with self.assertRaises(TypeError):
            la.reconstruct_boots(journal_entries=Path("journal.export"))
        with self.assertRaises(TypeError):
            la.read_utmp_records("not bytes")
        with self.assertRaises(TypeError):
            la.parse_lastlog(Path("lastlog"))


if __name__ == "__main__":
    unittest.main()
