"""Edge cases of the offline Linux artifact readers (G-0151/0152/0153).

Complements ``test_linux_artifacts.py`` with limits, non-default ABI, timestamp
overflow, escape decoding and reconstruction windows that the happy-path tests
do not exercise. Fixtures are built independently with struct, in memory only.
"""

import struct
import unittest
from pathlib import Path

from garbage_intel import linux_artifacts as la

UTMP = struct.Struct("<h2xi32s4s32s256s2hiii16s20s")
LASTLOG = struct.Struct("<i32s256s")
BOOT_ID = "a" * 32
T0 = 1_700_000_000


def cfield(text, size):
    return text.encode("utf-8")[:size].ljust(size, b"\0")


def utmp(kind, *, user="", line="", ident="", host="", tv_sec=0, tv_usec=0):
    return UTMP.pack(
        kind, 0, cfield(line, 32), cfield(ident, 4), cfield(user, 32),
        cfield(host, 256), 0, 0, 0, tv_sec, tv_usec, b"\0" * 16, b"\0" * 20,
    )


def lastlog(seconds, *, line="", host=""):
    return LASTLOG.pack(seconds, cfield(line, 32), cfield(host, 256))


class JournalEdgeTests(unittest.TestCase):
    def test_timestamp_overflow_and_negative_epoch(self):
        huge = la.parse_journal_export(f"__REALTIME_TIMESTAMP={10 ** 30}\nMESSAGE=big\n\n")
        self.assertEqual(huge.entries[0]["realtime_us"], 10 ** 30)
        self.assertIsNone(huge.entries[0]["timestamp"])  # out of datetime range
        self.assertEqual(huge.notes, [])

        negative = la.parse_journal_export("__REALTIME_TIMESTAMP=-1\nMESSAGE=old\n\n")
        self.assertEqual(negative.entries[0]["timestamp"], "1969-12-31T23:59:59.999999Z")

    def test_source_realtime_fallback_and_escape_decoding(self):
        result = la.parse_journal_export(
            "_SOURCE_REALTIME_TIMESTAMP=1700000000000000\n"
            r"MESSAGE=a\101b\x4a c\q d\n"  # octal, hex, unknown, newline
            "\n"
        )
        entry = result.entries[0]
        self.assertEqual(entry["realtime_us"], T0 * 1_000_000)
        self.assertEqual(entry["message"], "aAbJ c\\q d\n")
        self.assertEqual(result.notes, [])

    def test_entry_limit_is_noted_once_and_empty_blocks_are_ignored(self):
        blocks = "".join(
            f"MESSAGE=entry-{index}\n\n" for index in range(4)
        )
        result = la.parse_journal_export("\n\n" + blocks, max_entries=1)
        self.assertEqual(len(result.entries), 1)
        self.assertEqual(result.entries[0]["message"], "entry-0")
        self.assertEqual(result.notes, ["entry limit of 1 reached"])

        only_blanks = la.parse_journal_export("\n \n\t\n\n")
        self.assertEqual(only_blanks.entries, [])
        self.assertEqual(only_blanks.notes, [])


class BinaryReaderEdgeTests(unittest.TestCase):
    def test_non_default_record_size_and_limits(self):
        padded = utmp(2, tv_sec=T0) + b"\0" * 16 + b"x" * 7
        result = la.read_utmp_records(padded, record_size=400)
        self.assertEqual(result.record_size, 400)
        self.assertEqual(len(result.records), 1)
        self.assertEqual(result.total_bytes, len(padded))
        self.assertTrue(any("non-default record size 400" in note for note in result.notes))
        self.assertTrue(any("7 trailing bytes" in note for note in result.notes))

        limited = la.read_utmp_records(utmp(2) * 3, max_records=1)
        self.assertEqual(len(limited.records), 1)
        self.assertTrue(any("record limit of 1 reached" in note for note in limited.notes))

        for size in (0, -1):
            with self.subTest(size=size), self.assertRaises(ValueError):
                la.read_utmp_records(b"", record_size=size)
        for bad in ("not bytes", Path("wtmp")):
            with self.subTest(bad=bad), self.assertRaises(TypeError):
                la.read_utmp_records(bad)

    def test_bytes_like_inputs_and_out_of_range_microseconds(self):
        raw = utmp(7, user="alice", tv_sec=T0, tv_usec=2_000_000)
        self.assertEqual(la.parse_wtmp(bytearray(raw)).records[0]["user"], "alice")
        record = la.parse_wtmp(memoryview(raw)).records[0]
        # Out-of-range fractions fall back to zero instead of shifting the date.
        self.assertEqual(record["epoch_us"], T0 * 1_000_000)
        self.assertEqual(record["timestamp"], "2023-11-14T22:13:20.000000Z")

    def test_lastlog_single_uid_and_limit_edges(self):
        for bad in (-1, -100):
            with self.subTest(uid=bad), self.assertRaises(ValueError):
                la.parse_lastlog(b"\0" * 292, uid=bad)

        short = la.parse_lastlog(b"\x01" * 10, uid=7, include_never=True)
        self.assertEqual(short.records, [])
        self.assertTrue(any("shorter than one 292-byte" in note for note in short.notes))

        extra = la.parse_lastlog(lastlog(0) + b"x" * 5, uid=7, include_never=True)
        self.assertEqual(len(extra.records), 1)
        self.assertEqual(extra.records[0]["offset"], 0)
        self.assertTrue(any("5 extra bytes ignored" in note for note in extra.notes))
        self.assertEqual(la.parse_lastlog(lastlog(0), uid=7).records, [])

        tail = la.parse_lastlog(lastlog(T0) + b"x" * 9)
        self.assertTrue(any("9 trailing bytes" in note for note in tail.notes))
        limited = la.parse_lastlog(lastlog(T0) * 3, max_records=2)
        self.assertEqual(len(limited.records), 2)
        self.assertTrue(any("record limit of 2 reached" in note for note in limited.notes))

    def test_negative_lastlog_seconds_have_no_timestamp(self):
        # Current behaviour: a negative time is truthy, so it is kept even
        # without include_never, but no UTC timestamp can be rendered for it.
        for include_never in (False, True):
            with self.subTest(include_never=include_never):
                result = la.parse_lastlog(
                    lastlog(-5, line="tty1"), include_never=include_never
                )
                self.assertEqual(len(result.records), 1)
                self.assertIsNone(result.records[0]["epoch_us"])
                self.assertIsNone(result.records[0]["timestamp"])


class ReconstructionEdgeTests(unittest.TestCase):
    def test_negative_windows_are_rejected_before_any_parsing(self):
        for kwargs in ({"match_window_us": -1}, {"tail_grace_us": -1}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                la.reconstruct_boots(**kwargs)

    def test_tail_grace_keeps_sessions_after_the_last_journal_event(self):
        journal = f"__REALTIME_TIMESTAMP={T0 * 1_000_000}\n_BOOT_ID={BOOT_ID}\nMESSAGE=only\n\n"
        late = utmp(7, user="late", tv_sec=T0 + 600)
        boots = la.reconstruct_boots(journal, btmp_records=late, max_samples=1)
        self.assertEqual(len(boots), 1)
        self.assertEqual([item["user"] for item in boots[0]["failed_logins"]], ["late"])
        self.assertEqual(boots[0]["journal"]["sample_messages"], ["only"])

    def test_runlevel_clock_changes_and_tty_based_user_enrichment(self):
        wtmp = b"".join((
            utmp(2, tv_sec=T0),
            utmp(1, ident="5", tv_sec=T0 + 10),
            utmp(3, tv_sec=T0 + 20),
            utmp(4, tv_sec=T0 + 30),
            utmp(7, user="carol", line="pts/7", tv_sec=T0 + 40),
        ))
        boots = la.reconstruct_boots(
            wtmp_records=wtmp, lastlog_records=lastlog(T0 + 50, line="pts/7")
        )
        boot = boots[0]
        self.assertEqual(boot["runlevel_changes"][0]["runlevel"], "5")
        self.assertEqual(
            [item["type"] for item in boot["clock_changes"]], ["NEW_TIME", "OLD_TIME"]
        )
        self.assertEqual(boot["last_logins"][0]["user"], "carol")

    def test_records_beyond_tail_grace_are_reported_as_unmatched(self):
        journal = f"__REALTIME_TIMESTAMP={T0 * 1_000_000}\n_BOOT_ID={BOOT_ID}\n\n"
        boots = la.reconstruct_boots(
            journal,
            btmp_records=utmp(7, user="drifter", tv_sec=T0 + 100_000_000),
            lastlog_records=lastlog(T0 + 200_000_000),
            tail_grace_us=1_000_000,
        )
        self.assertEqual(boots[-1]["source"], "unmatched")
        self.assertEqual(list(boots[-1]["unmatched"]), ["btmp", "lastlog"])
        self.assertEqual(len(boots[-1]["unmatched"]["btmp"]), 1)
        self.assertEqual(len(boots[-1]["unmatched"]["lastlog"]), 1)


if __name__ == "__main__":
    unittest.main()
