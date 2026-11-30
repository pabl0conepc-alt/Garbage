"""Tests for read-only PDF revision and incremental-update inspection."""

import unittest
import zlib

from garbage_intel.pdf_revisions import diff_revisions, list_revisions


def add_objects(out, parts):
    """Append ``(number, body)`` objects and return their offsets."""
    offsets = {}
    for number, body in parts:
        offsets[number] = len(out)
        out.extend(f"{number} 0 obj\n".encode("ascii"))
        out.extend(body)
        out.extend(b"\nendobj\n")
    return offsets


def xref_table(offsets, size, prev=None, *, header_count=None, wrong_offset=None,
               prev_width=0):
    """Build a classic xref table plus trailer."""
    declared = size if header_count is None else header_count
    out = bytearray(b"xref\n")
    out.extend(f"0 {declared}\n".encode("ascii"))
    for number in range(size):
        if number == 0:
            out.extend(b"0000000000 65535 f \n")
        elif number in offsets:
            offset = offsets[number]
            if wrong_offset == number:
                offset += 5
            out.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
        else:
            out.extend(b"0000000000 00000 f \n")
    out.extend(f"trailer\n<</Size {size} /Root 1 0 R".encode("ascii"))
    if prev is not None:
        out.extend(f" /Prev {prev}".encode("ascii"))
    elif prev_width:
        out.extend(b" /Prev " + b"0" * prev_width)
    out.extend(b">>\n")
    return bytes(out)


def xref_overlay(offsets, size, prev=None, *, prev_width=0):
    """Build an incremental xref table that mentions only changed objects."""
    out = bytearray(b"xref\n0 1\n0000000000 65535 f \n")
    if offsets:
        start, stop = min(offsets), max(offsets)
        out.extend(f"{start} {stop - start + 1}\n".encode("ascii"))
        for number in range(start, stop + 1):
            if number in offsets:
                out.extend(
                    f"{offsets[number]:010d} 00000 n \n".encode("ascii")
                )
            else:
                out.extend(b"0000000000 00000 f \n")
    out.extend(f"trailer\n<</Size {size} /Root 1 0 R".encode("ascii"))
    if prev is not None:
        out.extend(f" /Prev {prev}".encode("ascii"))
    elif prev_width:
        out.extend(b" /Prev " + b"0" * prev_width)
    out.extend(b">>\n")
    return bytes(out)


def xref_stream(entries, size, *, prev=None, flate=True, predictor=False,
                filter_name=None):
    """Build an xref stream object with /W [1 2 2]."""
    rows = []
    for kind, field2, field3 in entries:
        rows.append(bytes([kind]) + field2.to_bytes(2, "big") + field3.to_bytes(2, "big"))
    raw = b"".join(rows)
    dictionary = (
        f"<</Type /XRef /Size {size} /W [1 2 2] /Index [0 {len(entries)}] "
    ).encode("ascii")
    if predictor:
        row_length = 5
        previous = bytes(row_length)
        encoded = bytearray()
        for row in rows:
            encoded.append(2)
            encoded.extend(
                bytes((row[i] - previous[i]) & 0xFF for i in range(row_length))
            )
            previous = row
        raw = bytes(encoded)
        dictionary += b"/DecodeParms <</Predictor 12 /Columns 5>> "
    if flate:
        stream = zlib.compress(raw)
        dictionary += b"/Filter /FlateDecode "
    else:
        stream = raw
    if filter_name is not None:
        dictionary += f"/Filter /{filter_name} ".encode("ascii")
    dictionary += f"/Length {len(stream)} /Root 1 0 R".encode("ascii")
    if prev is not None:
        dictionary += f" /Prev {prev}".encode("ascii")
    return (
        b"9 0 obj\n"
        + dictionary
        + b">>\nstream\n"
        + stream
        + b"\nendstream\nendobj\n"
    )


def finish(out, xref_offset):
    out.extend(f"startxref\n{xref_offset}\n%%EOF\n".encode("ascii"))
    return bytes(out)


def simple_pdf():
    out = bytearray(b"%PDF-1.7\n")
    offsets = add_objects(
        out,
        [
            (1, b"<< /Type /Catalog >>"),
            (2, b"<< /Type /Pages >>"),
            (3, b"<< /Type /Page >>"),
        ],
    )
    xref = len(out)
    out.extend(xref_table(offsets, 4))
    return finish(out, xref)


class PdfRevisionTests(unittest.TestCase):
    def test_single_classic_revision(self):
        revisions = list_revisions(simple_pdf())

        self.assertEqual(len(revisions), 1)
        first = revisions[0]
        self.assertEqual(first["revision"], 1)
        self.assertEqual(first["xref_type"], "table")
        self.assertEqual(first["object_count"], 3)
        self.assertEqual(first["object_ids"], [1, 2, 3])
        self.assertEqual(first["root"], "1 0 R")
        self.assertEqual(first["chain"], [first["xref_offset"]])
        self.assertEqual(first["size"], 4)
        self.assertEqual(first["issues"], [])
        self.assertTrue(first["valid"])

    def test_input_bytes_are_not_modified(self):
        data = simple_pdf()
        snapshot = bytes(data)

        list_revisions(data)
        diff_revisions(data)

        self.assertEqual(data, snapshot)

    def test_incremental_update_keeps_chain_and_lists_changed_object(self):
        out = bytearray(simple_pdf())
        first_xref = int(out.split(b"startxref\n")[1].split(b"\n")[0])
        offset = len(out)
        add_objects(out, [(3, b"<< /Type /Page /Note (edited) >>")])
        second_xref = len(out)
        out.extend(xref_overlay({3: offset}, 4, prev=first_xref))
        data = finish(out, second_xref)

        revisions = list_revisions(data)
        self.assertEqual(len(revisions), 2)
        self.assertEqual(
            [item["xref_offset"] for item in revisions],
            [first_xref, second_xref],
        )
        self.assertEqual(revisions[0]["prev"], None)
        self.assertEqual(revisions[1]["prev"], first_xref)
        self.assertEqual(revisions[1]["chain"], [second_xref, first_xref])
        self.assertEqual(revisions[1]["object_count"], 3)
        self.assertTrue(all(item["valid"] for item in revisions))

        diff = diff_revisions(data)
        self.assertEqual(diff["revision_count"], 2)
        self.assertEqual(len(diff["steps"]), 1)
        self.assertEqual(diff["steps"][0]["from"], 1)
        self.assertEqual(diff["steps"][0]["to"], 2)
        self.assertEqual(diff["steps"][0]["changed"], [3])
        self.assertEqual(diff["steps"][0]["added"], [])
        self.assertEqual(diff["steps"][0]["removed"], [])
        self.assertEqual(diff["steps"][0]["unchanged_count"], 2)
        self.assertEqual(diff["changed"], [3])

    def test_three_revisions_report_added_removed_and_changed(self):
        out = bytearray(simple_pdf())
        first_xref = int(out.split(b"startxref\n")[1].split(b"\n")[0])
        offset = len(out)
        add_objects(out, [(3, b"<< /Type /Page /Note (edited) >>")])
        object_three_offset = offset
        second_xref = len(out)
        out.extend(xref_overlay({3: offset}, 4, prev=first_xref))
        out.extend(f"startxref\n{second_xref}\n%%EOF\n".encode("ascii"))
        offset = len(out)
        add_objects(out, [(4, b"<< /Note (new) >>")])
        third = bytearray(
            b"xref\n0 1\n0000000000 65535 f \n2 1\n0000000000 00000 f \n3 2\n"
        )
        third.extend(f"{object_three_offset:010d} 00000 n \n".encode("ascii"))
        third.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
        third.extend(
            f"trailer\n<</Size 5 /Root 1 0 R /Prev {second_xref}>>\n".encode("ascii")
        )
        third_xref = len(out)
        out.extend(third)
        data = finish(out, third_xref)

        diff = diff_revisions(data)
        self.assertEqual(diff["revision_count"], 3)
        self.assertEqual(len(diff["steps"]), 2)
        self.assertEqual(diff["steps"][0]["changed"], [3])
        self.assertEqual(diff["steps"][1]["added"], [4])
        self.assertEqual(diff["steps"][1]["removed"], [2])
        self.assertEqual(diff["added"], [4])
        self.assertEqual(diff["removed"], [2])
        self.assertEqual(diff["changed"], [3])
        revisions = list_revisions(data)
        self.assertEqual(revisions[-1]["object_count"], 3)
        self.assertEqual(len(revisions[-1]["chain"]), 3)

    def test_wrong_object_offset_is_reported(self):
        out = bytearray(b"%PDF-1.7\n")
        offsets = add_objects(out, [(1, b"<< /Type /Catalog >>"), (2, b"<< /X >>")])
        xref_offset = len(out)
        out.extend(xref_table(offsets, 3, wrong_offset=2))
        data = finish(out, xref_offset)

        revision = list_revisions(data)[0]
        self.assertFalse(revision["valid"])
        self.assertEqual(
            [error["object"] for error in revision["offset_errors"]], [2]
        )

    def test_wrong_entry_count_is_reported(self):
        out = bytearray(b"%PDF-1.7\n")
        offsets = add_objects(out, [(1, b"<< /Type /Catalog >>")])
        xref_offset = len(out)
        out.extend(xref_table(offsets, 2, header_count=3))
        data = finish(out, xref_offset)

        revision = list_revisions(data)[0]
        self.assertFalse(revision["valid"])
        self.assertEqual(len(revision["count_errors"]), 1)
        self.assertEqual(revision["count_errors"][0]["declared_count"], 3)
        self.assertEqual(revision["count_errors"][0]["parsed_count"], 2)

    def test_small_startxref_error_is_corrected_and_flagged(self):
        out = bytearray(b"%PDF-1.7\n")
        offsets = add_objects(out, [(1, b"<< /Type /Catalog >>")])
        xref_offset = len(out)
        out.extend(xref_table(offsets, 2))
        out.extend(
            f"startxref\n{xref_offset + 2}\n%%EOF\n".encode("ascii")
        )

        revision = list_revisions(bytes(out))[0]
        self.assertTrue(revision["offset_corrected"])
        self.assertEqual(revision["xref_offset"], xref_offset)
        self.assertEqual(revision["startxref"], xref_offset + 2)
        self.assertIn("corrected", revision["issues"][0])
        self.assertFalse(revision["valid"])
        self.assertEqual(revision["object_count"], 1)

    def test_linearized_like_chain_is_one_revision(self):
        out = bytearray(b"%PDF-1.7\n")
        first_xref = len(out)
        out.extend(xref_overlay({}, 3, prev_width=10))
        offsets = add_objects(
            out, [(1, b"<< /Type /Catalog >>"), (2, b"<< /X >>")]
        )
        main_xref = len(out)
        out.extend(xref_table(offsets, 3))
        placeholder = b"/Prev 0000000000"
        position = out.find(placeholder, first_xref)
        self.assertNotEqual(position, -1)
        out[position : position + len(placeholder)] = (
            f"/Prev {main_xref:010d}".encode("ascii")
        )
        data = finish(out, first_xref)

        revisions = list_revisions(data)
        self.assertEqual(len(revisions), 1)
        self.assertEqual(revisions[0]["chain"], [first_xref, main_xref])
        self.assertEqual(revisions[0]["object_count"], 2)
        self.assertTrue(revisions[0]["valid"])

    def test_hybrid_xref_stm_is_part_of_the_same_revision(self):
        out = bytearray(b"%PDF-1.7\n")
        offsets = add_objects(out, [(1, b"<< /Type /Catalog >>"), (2, b"<< /X >>")])
        stream_offset = len(out)
        out.extend(
            xref_stream(
                [
                    (0, 0, 65535),
                    (1, offsets[1], 0),
                    (1, offsets[2], 0),
                    (2, 9, 0),
                ],
                4,
            )
        )
        xref_offset = len(out)
        table = bytearray(xref_table(offsets, 4))
        position = table.find(b"/Root 1 0 R")
        table[position:position] = f" /XRefStm {stream_offset}".encode("ascii")
        out.extend(table)
        data = finish(out, xref_offset)

        revisions = list_revisions(data)
        self.assertEqual(len(revisions), 1)
        self.assertEqual(revisions[0]["xref_type"], "table")
        self.assertEqual(revisions[0]["chain"], [xref_offset])
        self.assertEqual(revisions[0]["object_count"], 3)
        self.assertEqual(revisions[0]["offset_errors"], [])
        self.assertTrue(revisions[0]["valid"])

    def test_compressed_xref_stream_and_predictor(self):
        for predictor in (False, True):
            with self.subTest(predictor=predictor):
                out = bytearray(b"%PDF-1.7\n")
                offsets = add_objects(
                    out, [(1, b"<< /Type /Catalog >>"), (2, b"<< /X >>")]
                )
                stream_offset = len(out)
                out.extend(
                    xref_stream(
                        [
                            (0, 0, 65535),
                            (1, offsets[1], 0),
                            (1, offsets[2], 0),
                            (0, 0, 0),
                        ],
                        4,
                        predictor=predictor,
                    )
                )
                data = finish(out, stream_offset)

                revision = list_revisions(data)[0]
                self.assertEqual(revision["xref_type"], "stream")
                self.assertEqual(revision["object_count"], 2)
                self.assertEqual(revision["offset_errors"], [])
                self.assertTrue(revision["valid"], revision["issues"])

    def test_xref_stream_incremental_update(self):
        out = bytearray(b"%PDF-1.7\n")
        offsets = add_objects(out, [(1, b"<< /Type /Catalog >>"), (2, b"<< /X >>")])
        first_xref = len(out)
        entries = [(0, 0, 65535), (1, offsets[1], 0), (1, offsets[2], 0)]
        out.extend(xref_stream(entries, 3))
        out.extend(f"startxref\n{first_xref}\n%%EOF\n".encode("ascii"))
        offset = len(out)
        add_objects(out, [(2, b"<< /X /Changed >>")])
        entries = [(0, 0, 65535), (1, offsets[1], 0), (1, offset, 0)]
        second_xref = len(out)
        out.extend(xref_stream(entries, 3, prev=first_xref))
        data = finish(out, second_xref)

        revisions = list_revisions(data)
        self.assertEqual(len(revisions), 2)
        self.assertEqual(revisions[1]["chain"], [second_xref, first_xref])
        self.assertEqual(revisions[1]["object_count"], 2)
        self.assertTrue(all(item["valid"] for item in revisions))
        self.assertEqual(diff_revisions(data)["changed"], [2])

    def test_tiff_predictor_is_reported_instead_of_silently_misdecoded(self):
        # /Predictor 2 uses TIFF horizontal differencing (no per-row filter
        # byte). Decoding it with the PNG algorithm silently shifts rows and
        # used to produce an empty xref flagged as valid.
        out = bytearray(b"%PDF-1.7\n")
        out.extend(b"1 0 obj\n<< /Type /Catalog >>\nendobj\n")
        row1 = bytes([0]) + (9).to_bytes(2, "big") + (0).to_bytes(2, "big")
        row2 = bytes([0]) + (0).to_bytes(2, "big") + (65535).to_bytes(2, "big")

        def tiff(row, previous):
            return bytes(
                (row[i] - (previous[i] if previous else 0)) & 0xFF for i in range(5)
            )

        raw = zlib.compress(tiff(row1, None) + tiff(row2, row1))
        stream_offset = len(out)
        out.extend(b"2 0 obj\n")
        out.extend(
            b"<</Type /XRef /Size 2 /W [1 2 2] /Index [0 2] /Filter /FlateDecode "
            b"/DecodeParms <</Predictor 2 /Columns 5 /Colors 1 /BitsPerComponent 8>> "
            + f"/Length {len(raw)} /Root 1 0 R>>\nstream\n".encode("ascii")
        )
        out.extend(raw)
        out.extend(b"\nendstream\nendobj\n")
        out.extend(f"startxref\n{stream_offset}\n%%EOF\n".encode("ascii"))

        revision = list_revisions(bytes(out))[0]
        self.assertFalse(revision["valid"])
        self.assertIn("unsupported xref stream predictor", revision["issues"])

    def test_unsupported_filter_is_reported_without_crashing(self):
        out = bytearray(b"%PDF-1.7\n")
        offsets = add_objects(out, [(1, b"<< /Type /Catalog >>")])
        stream_offset = len(out)
        stream = xref_stream(
            [(0, 0, 65535), (1, offsets[1], 0)],
            2,
            flate=False,
            filter_name="LZWDecode",
        )
        out.extend(stream)
        data = finish(out, stream_offset)

        revision = list_revisions(data)[0]
        self.assertFalse(revision["valid"])
        self.assertTrue(
            any("unsupported xref stream filter" in item for item in revision["issues"])
        )
        self.assertEqual(diff_revisions(data)["revision_count"], 1)

    def test_empty_and_malformed_input(self):
        self.assertEqual(list_revisions(b""), [])
        self.assertEqual(list_revisions(b"not a pdf"), [])
        malformed = list_revisions(b"startxref\n999\n%%EOF")
        self.assertEqual(len(malformed), 1)
        self.assertEqual(malformed[0]["xref_type"], "unknown")
        result = diff_revisions(b"")
        self.assertEqual(result["revision_count"], 0)
        self.assertEqual(result["steps"], [])
        self.assertEqual(result["added"], [])
        self.assertIn("limitations", result)

    def test_rejects_non_bytes_input(self):
        with self.assertRaises(ValueError):
            list_revisions("not bytes")
        with self.assertRaises(ValueError):
            diff_revisions(None)


if __name__ == "__main__":
    unittest.main()
