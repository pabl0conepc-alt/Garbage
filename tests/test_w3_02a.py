"""Synthetic-bytes tests for the read-only area-02 module (W3-02A).

Covers G-0054 through G-0075. Every image is built in memory with ``struct``
and ``zlib``; no file, device, mount point or external tool is used.
"""

from __future__ import annotations

import struct
import unittest
import zlib

from garbage_intel import filesystem_layout as fl


# ---------------------------------------------------------------------------
# Synthetic image builders


def guid_bytes(value: str) -> bytes:
    raw = bytes.fromhex(value.replace("-", ""))
    return raw[0:4][::-1] + raw[4:6][::-1] + raw[6:8][::-1] + raw[8:]


def make_ext_image() -> bytes:
    block = 4096
    image = bytearray(block * 40)
    sb = 1024
    struct.pack_into("<I", image, sb + 0, 32)               # inodes_count
    struct.pack_into("<I", image, sb + 4, 40)               # blocks_count
    struct.pack_into("<I", image, sb + 12, 30)              # free blocks
    struct.pack_into("<I", image, sb + 20, 0)               # first data block
    struct.pack_into("<I", image, sb + 24, 2)               # 1024 << 2 = 4096
    struct.pack_into("<I", image, sb + 32, 32)              # blocks per group
    struct.pack_into("<I", image, sb + 40, 16)              # inodes per group
    struct.pack_into("<H", image, sb + 56, 0xEF53)
    struct.pack_into("<H", image, sb + 58, 1)               # clean state
    struct.pack_into("<I", image, sb + 76, 1)               # revision 1
    struct.pack_into("<I", image, sb + 84, 11)              # first inode
    struct.pack_into("<H", image, sb + 88, 256)             # inode size
    struct.pack_into("<H", image, sb + 254, 32)             # descriptor size
    struct.pack_into("<I", image, sb + 92, 0x00000004)
    struct.pack_into("<I", image, sb + 96, 0x00000040 | 0x00000080)
    image[sb + 104 : sb + 120] = bytes(range(16))
    image[sb + 120 : sb + 128] = b"evidence\x00"

    table = block  # (first_data_block + 1) * block_size
    struct.pack_into("<III", image, table + 0, 3, 4, 5)     # group 0 bitmaps / table
    struct.pack_into("<III", image, table + 32, 8, 9, 10)   # group 1
    inode_table = 5 * block
    inode2 = inode_table + 1 * 256
    struct.pack_into("<H", image, inode2 + 0, 0x81A4)       # regular file
    struct.pack_into("<I", image, inode2 + 4, 16384)        # size
    struct.pack_into("<H", image, inode2 + 24, 2)           # gid
    struct.pack_into("<H", image, inode2 + 26, 2)           # links
    struct.pack_into("<I", image, inode2 + 32, fl.EXT4_EXTENTS_FL)
    struct.pack_into("<IIII", image, inode2 + 8, 1_600_000_000, 1_600_000_001,
                     1_600_000_002, 0)
    area = inode2 + 40
    struct.pack_into("<HHHHI", image, area, 0xF30A, 2, 4, 0, 0)
    struct.pack_into("<IHHI", image, area + 12, 0, 2, 0, 20)
    struct.pack_into("<IHHI", image, area + 24, 2, 2, 0, 30)
    inode3 = inode_table + 2 * 256
    struct.pack_into("<H", image, inode3 + 0, 0x81A4)
    struct.pack_into("<I", image, inode3 + 4, 4096)
    struct.pack_into("<H", image, inode3 + 26, 0)           # deleted: no links
    struct.pack_into("<I", image, inode3 + 20, 1_600_000_100)
    return bytes(image)


def make_journal() -> bytes:
    block = 4096
    image = bytearray(block * 3)
    struct.pack_into("<I", image, 0, fl.JBD2_MAGIC)
    struct.pack_into("<I", image, 4, 7)         # sequence
    struct.pack_into("<I", image, 8, 4)         # superblock block type
    struct.pack_into("<I", image, 12, block)
    struct.pack_into("<I", image, 16, 3)        # maxlen
    struct.pack_into("<I", image, 20, 1)
    struct.pack_into("<I", image, 24, 1)
    descriptor = block
    struct.pack_into("<I", image, descriptor, fl.JBD2_MAGIC)
    struct.pack_into("<I", image, descriptor + 4, 1)
    struct.pack_into("<I", image, descriptor + 8, 7)
    struct.pack_into("<Q", image, descriptor + 16, 20)
    struct.pack_into("<I", image, descriptor + 24, 0x0003)  # SAME_UUID|LAST_TAG
    commit = 2 * block
    struct.pack_into("<I", image, commit, fl.JBD2_MAGIC)
    struct.pack_into("<I", image, commit + 4, 2)
    struct.pack_into("<I", image, commit + 8, 7)
    struct.pack_into("<I", image, commit + 12, 0xDEADBEEF)
    return bytes(image)


def make_mft_record(number: int, *, reparse: bool = False) -> bytes:
    raw = bytearray(1024)
    raw[0:4] = b"FILE"
    struct.pack_into("<H", raw, 4, 0x30)   # USA offset
    struct.pack_into("<H", raw, 6, 3)      # USA count (two 512-byte sectors)
    struct.pack_into("<Q", raw, 8, 100 + number)
    struct.pack_into("<H", raw, 16, 2)     # sequence
    struct.pack_into("<H", raw, 18, 2)     # links
    struct.pack_into("<H", raw, 20, 0x38)  # attributes offset
    struct.pack_into("<H", raw, 22, 1)     # in use
    struct.pack_into("<I", raw, 24, 0x400)
    struct.pack_into("<I", raw, 28, 1024)
    struct.pack_into("<I", raw, 44, number)

    def add_resident(at: int, attr_type: int, value: bytes, *, name: str | None = None) -> int:
        name_bytes = name.encode("utf-16-le") if name else b""
        name_offset = 0x18 if name else 0
        value_offset = 0x18 + len(name_bytes)
        value_offset += (-value_offset) % 8
        total = value_offset + len(value)
        total += (-total) % 8
        struct.pack_into("<II", raw, at, attr_type, total)
        raw[at + 8] = 0
        raw[at + 9] = len(name) if name else 0
        struct.pack_into("<H", raw, at + 10, name_offset)
        struct.pack_into("<I", raw, at + 16, len(value))
        struct.pack_into("<H", raw, at + 20, value_offset)
        raw[at + name_offset : at + name_offset + len(name_bytes)] = name_bytes
        raw[at + value_offset : at + value_offset + len(value)] = value
        return total

    cursor = 0x38
    if not reparse:
        si = bytearray(48)
        for offset, value in enumerate((132_000_000_000_000_000, 132_000_000_100_000_000,
                                        132_000_000_200_000_000, 132_000_000_300_000_000)):
            struct.pack_into("<Q", si, offset * 8, value)
        struct.pack_into("<I", si, 32, 0x20)
        cursor += add_resident(cursor, 0x10, bytes(si))
        for parent, name in ((5, "alpha.txt"), (6, "zeta.txt")):
            fn = bytearray(68 + len(name) * 2)
            struct.pack_into("<Q", fn, 0, parent)
            for offset, value in enumerate((132_000_000_000_000_000, 132_000_000_100_000_000,
                                            132_000_000_200_000_000, 132_000_000_300_000_000)):
                struct.pack_into("<Q", fn, 8 + offset * 8, value)
            struct.pack_into("<Q", fn, 40, 20 * 4096)
            struct.pack_into("<Q", fn, 48, 20 * 4096)
            fn[64] = len(name)
            fn[65] = 1
            fn[68:] = name.encode("utf-16-le")
            cursor += add_resident(cursor, 0x30, bytes(fn))
        # Non-resident $DATA with a sparse run in the middle.
        at = cursor
        length = 0x80
        struct.pack_into("<II", raw, at, 0x80, length)
        raw[at + 8] = 1
        struct.pack_into("<Q", raw, at + 16, 0)
        struct.pack_into("<Q", raw, at + 24, 4)
        struct.pack_into("<H", raw, at + 32, 0x40)
        struct.pack_into("<Q", raw, at + 40, 5 * 4096)
        struct.pack_into("<Q", raw, at + 48, 5 * 4096)
        struct.pack_into("<Q", raw, at + 56, 5 * 4096)
        runs = bytes((0x21, 0x02, 0x10, 0x00, 0x01, 0x01, 0x11, 0x02, 0x02, 0x00, 0x00))
        raw[at + 0x40 : at + 0x40 + len(runs)] = runs
        cursor += length
        cursor += add_resident(cursor, 0x80, b"alternate", name="ads")
    else:
        value = bytearray(16 + 2 * len("\\??\\C:\\target"))
        struct.pack_into("<I", value, 0, fl._REPARSE_SYMLINK)
        struct.pack_into("<H", value, 4, len(value) - 8)
        target = "\\??\\C:\\target".encode("utf-16-le")
        struct.pack_into("<HHHH", value, 8, 0, len(target), 0, 0)
        value[16 : 16 + len(target)] = target
        cursor += add_resident(cursor, 0xC0, bytes(value))
    struct.pack_into("<I", raw, 24, cursor + 4)
    return bytes(raw)


def make_ntfs_image() -> bytes:
    image = bytearray(60_000)
    boot = memoryview(image)[0:512]
    boot[0:3] = b"\xeb\x52\x90"
    boot[3:11] = b"NTFS    "
    struct.pack_into("<H", boot, 11, 512)
    boot[13] = 8
    struct.pack_into("<H", boot, 14, 0)
    struct.pack_into("<Q", boot, 32, 100)     # total sectors
    struct.pack_into("<Q", boot, 48, 8)       # MFT LCN
    struct.pack_into("<Q", boot, 56, 16)      # mirror LCN
    struct.pack_into("<i", boot, 64, -10)     # 1024-byte MFT records
    struct.pack_into("<Q", boot, 72, 0x12345678)
    image[510:512] = b"\x55\xaa"
    boot.release()
    image[8 * 4096 : 8 * 4096 + 1024] = make_mft_record(0)
    image[8 * 4096 + 1024 : 8 * 4096 + 2048] = make_mft_record(1, reparse=True)

    usn = 40_000
    for seq, name in ((1, "alpha.txt"), (2, "beta.txt")):
        encoded = name.encode("utf-16-le")
        length = 64 + len(encoded)
        struct.pack_into("<I", image, usn, length)
        struct.pack_into("<HH", image, usn + 4, 2, 0)
        struct.pack_into("<QQQ", image, usn + 8, 10, 5, seq)
        struct.pack_into("<Q", image, usn + 32, 132_000_000_400_000_000)
        struct.pack_into("<II", image, usn + 40, 0x100, 0)
        struct.pack_into("<I", image, usn + 52, 0x20)
        struct.pack_into("<HH", image, usn + 56, len(encoded), 64)
        image[usn + 64 : usn + length] = encoded
        usn += length
    log = 45_000
    image[log : log + 4] = b"RSTR"
    image[log + 4 : log + 8] = b"LFCK"
    struct.pack_into("<Q", image, log + 8, 900)
    struct.pack_into("<II", image, log + 0x10, 4096, 4096)
    struct.pack_into("<H", image, log + 0x18, 0x30)  # restart area offset
    struct.pack_into("<HH", image, log + 0x1A, 0xFFFF, 1)
    area = log + 0x30
    struct.pack_into("<Q", image, area, 950)
    struct.pack_into("<HH", image, area + 0x0E, 0x0002, 0x30)
    struct.pack_into("<Q", image, area + 0x18, 4 * 4096)
    struct.pack_into("<H", image, area + 0x24, 0x30)
    struct.pack_into("<H", image, area + 0x26, 0x28)
    page = log + 4096
    image[page : page + 4] = b"RCRD"
    struct.pack_into("<Q", image, page + 8, 950)
    struct.pack_into("<I", image, page + 0x10, 1)
    struct.pack_into("<HH", image, page + 0x14, 1, 1)
    struct.pack_into("<H", image, page + 0x18, 0x80)
    struct.pack_into("<Q", image, page + 0x20, 950)
    record = page + 0x28
    struct.pack_into("<QQ", image, record, 950, 900)
    struct.pack_into("<Q", image, record + 16, 900)
    struct.pack_into("<I", image, record + 0x18, 8)
    struct.pack_into("<II", image, record + 0x20, 1, 5)
    struct.pack_into("<HH", image, record + 0x30, 5, 6)  # CreateAttribute / DeleteAttribute
    return bytes(image)


def make_usn_image() -> bytes:
    image = bytearray(1024)
    encoded = "report.txt".encode("utf-16-le")
    length = 64 + len(encoded)
    struct.pack_into("<I", image, 0, length)
    struct.pack_into("<HH", image, 4, 2, 0)
    struct.pack_into("<QQQ", image, 8, 12, 5, 77)
    struct.pack_into("<Q", image, 32, 132_000_000_400_000_000)
    struct.pack_into("<II", image, 40, 0x00000100 | 0x00000200, 0)
    struct.pack_into("<I", image, 52, 0x20)
    struct.pack_into("<HH", image, 56, len(encoded), 64)
    image[64:length] = encoded
    return bytes(image)


def make_logfile_image() -> bytes:
    image = bytearray(8192)
    image[0:4] = b"RSTR"
    image[4:8] = b"LFCK"
    struct.pack_into("<Q", image, 8, 500)
    struct.pack_into("<II", image, 0x10, 4096, 4096)
    struct.pack_into("<H", image, 0x18, 0x30)
    area = 0x30
    struct.pack_into("<Q", image, area, 700)
    struct.pack_into("<H", image, area + 0x0E, 0x0002)
    struct.pack_into("<Q", image, area + 0x18, 8192)
    page = 4096
    image[page : page + 4] = b"RCRD"
    struct.pack_into("<Q", image, page + 8, 700)
    struct.pack_into("<H", image, page + 0x18, 0x80)
    record = page + 0x28
    struct.pack_into("<QQQ", image, record, 700, 690, 680)
    struct.pack_into("<I", image, record + 0x18, 8)
    struct.pack_into("<II", image, record + 0x20, 1, 9)
    struct.pack_into("<HH", image, record + 0x30, 0x1A, 0x1B)
    return bytes(image)


def make_md_image() -> bytes:
    image = bytearray(8192 + 512)
    at = 8192
    struct.pack_into("<I", image, at, fl.MD_MAGIC)
    struct.pack_into("<I", image, at + 4, 1)
    struct.pack_into("<I", image, at + 8, 2)
    image[at + 16 : at + 32] = bytes(range(16))
    image[at + 32 : at + 50] = b"array0"
    struct.pack_into("<Q", image, at + 64, 1_600_000_000 << 8)
    struct.pack_into("<I", image, at + 72, 6)       # RAID5
    struct.pack_into("<I", image, at + 76, 0)
    struct.pack_into("<Q", image, at + 80, 100_000)  # device size
    struct.pack_into("<I", image, at + 88, 128)      # chunk sectors
    struct.pack_into("<I", image, at + 92, 3)        # raid disks
    struct.pack_into("<HHH", image, at + 256, 0, 1, 2)
    return bytes(image)


def make_lvm_image() -> bytes:
    image = bytearray(8192)
    image[0:8] = b"LVM2 001"
    struct.pack_into("<I", image, 8, 0)
    struct.pack_into("<I", image, 16, 32)  # label header is 32 bytes
    image[32 : 32 + 10] = fl._PV_MAGIC
    image[32 + 10 : 32 + 42] = bytes(range(32))
    struct.pack_into("<Q", image, 32 + 42, 1_000_000)
    struct.pack_into("<II", image, 32 + 50, 2048, 256)
    metadata = (
        'volume_groups { vg0 { id = "abc123" extent_size = "4 MiB" '
        'logical_volumes { data { id = "lv001" size = "8 MiB" '
        'segments { seg0 { type = "linear" start_extent = 0 extent_count = 2 '
        'stripes = [ "pv0", 0 ] } } } } '
        'physical_volumes { pv0 { id = "pv001" device = "/dev/sda1" '
        'pe_start = "1 MiB" pe_count = 2 } } } }'
    )
    encoded = metadata.replace('"', '\\"').encode("ascii")
    image[4096 : 4096 + len(encoded) + 12] = b'contents = "' + encoded + b'"'
    struct.pack_into("<I", image, 12, zlib.crc32(bytes(image[32:512])) & 0xFFFFFFFF)
    return bytes(image)


def make_refs_image() -> bytes:
    image = bytearray(64 * 512)
    image[3:11] = b"ReFS\x00\x00\x00\x00"
    struct.pack_into("<H", image, 0x14, 0x80)
    struct.pack_into("<Q", image, 0x18, 64)
    struct.pack_into("<I", image, 0x20, 512)
    struct.pack_into("<I", image, 0x24, 1)
    checksum = fl._refs_vbr_checksum(bytes(image), 0x80)
    struct.pack_into("<H", image, 0x16, checksum)
    image[30 * 512 : 30 * 512 + 4] = b"SUPB"
    struct.pack_into("<I", image, 30 * 512 + 8, 3)
    image[62 * 512 : 62 * 512 + 4] = b"CHKP"
    image[61 * 512 : 61 * 512 + 4] = b"CHKP"
    return bytes(image)


def make_fat12_image() -> bytes:
    image = bytearray(100 * 512)
    boot = memoryview(image)[0:512]
    boot[0:3] = b"\xeb\x3c\x90"
    boot[3:11] = b"FAT12   "
    struct.pack_into("<H", boot, 11, 512)
    boot[13] = 1
    struct.pack_into("<H", boot, 14, 1)
    boot[16] = 1
    struct.pack_into("<H", boot, 17, 16)
    struct.pack_into("<H", boot, 19, 100)
    boot[21] = 0xF8
    struct.pack_into("<H", boot, 22, 4)
    boot[82:90] = b"FAT12   "
    boot[510:512] = b"\x55\xaa"
    boot.release()
    fat = 512

    def set_fat12(cluster: int, value: int) -> None:
        at = cluster + cluster // 2
        pair = int.from_bytes(image[fat + at : fat + at + 2], "little")
        if cluster % 2 == 0:
            pair = (pair & 0xF000) | (value & 0x0FFF)
        else:
            pair = (pair & 0x000F) | ((value & 0x0FFF) << 4)
        struct.pack_into("<H", image, fat + at, pair & 0xFFFF)

    set_fat12(2, 3)
    set_fat12(3, 0xFFF)
    set_fat12(4, 0xFFF)  # orphaned chain head
    set_fat12(5, 0xFFF7)
    root = (1 + 4) * 512
    short_name = b"README  TXT"
    checksum = fl._vfat_checksum(short_name)
    for index, (order, text) in enumerate(
        ((0x01, "Long Name"), (0x42, ".txt"))
    ):
        at = root + index * 32
        encoded = text.encode("utf-16-le")
        image[at] = order
        image[at + 12] = checksum
        image[at + 11] = 0x0F
        for position, offset in enumerate((1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28)):
            chunk = encoded[position * 2 : position * 2 + 2]
            if chunk:
                image[at + offset : at + offset + 2] = chunk
    entry = root + 2 * 32
    image[entry : entry + 11] = short_name
    image[entry + 11] = 0x20
    struct.pack_into("<H", image, entry + 14, 0x5820)
    struct.pack_into("<H", image, entry + 16, 0x4A21)
    struct.pack_into("<H", image, entry + 22, 0x6040)
    struct.pack_into("<H", image, entry + 24, 0x4A21)
    struct.pack_into("<H", image, entry + 26, 2)
    struct.pack_into("<I", image, entry + 28, 100)
    return bytes(image)


def make_exfat_image() -> bytes:
    image = bytearray(128 * 512)
    boot = memoryview(image)[0:512]
    boot[0:3] = b"\xeb\x76\x90"
    boot[3:11] = b"EXFAT   "
    struct.pack_into("<Q", boot, 0x28, 128)
    struct.pack_into("<I", boot, 0x30, 4)
    struct.pack_into("<I", boot, 0x34, 8)
    struct.pack_into("<I", boot, 0x38, 16)
    struct.pack_into("<I", boot, 0x3C, 64)
    struct.pack_into("<I", boot, 0x40, 4)
    struct.pack_into("<I", boot, 0x44, 0xCAFEBABE)
    struct.pack_into("<H", boot, 0x48, 0x0100)
    boot[0x4C] = 9
    boot[0x4D] = 9
    boot[0x4E] = 1
    boot[510:512] = b"\x55\xaa"
    boot.release()
    root = 16 * 512 + (4 - 2) * 512
    image[root] = 0x85
    struct.pack_into("<H", image, root + 4, 0x20)
    struct.pack_into("<H", image, root + 8, 0x5820)
    struct.pack_into("<H", image, root + 10, 0x4A21)
    image[root + 32] = 0xC0
    struct.pack_into("<Q", image, root + 32 + 8, 100)
    struct.pack_into("<I", image, root + 32 + 16, 6)
    struct.pack_into("<Q", image, root + 32 + 24, 100)
    image[root + 64] = 0x81
    encoded_name = "FILE.TXT".encode("utf-16-le")
    image[root + 66 : root + 66 + len(encoded_name)] = encoded_name
    image[root + 96] = 0xC0
    struct.pack_into("<I", image, root + 96 + 4, 8)
    struct.pack_into("<Q", image, root + 96 + 8, 8)
    image[root + 128] = 0x00
    bitmap = 16 * 512 + (8 - 2) * 512
    for cluster in range(2, 20):
        bit = cluster - 2  # bit 0 represents cluster 2
        image[bitmap + bit // 8] |= 1 << (bit % 8)
    return bytes(image)


# ---------------------------------------------------------------------------
# G-0054 / G-0055


class RegionTests(unittest.TestCase):
    def test_g0054_unclassified_regions(self):
        partitions = [
            {"index": 1, "start_byte": 0, "size": 4096, "type": "0xee",
             "type_guid": fl.EFI_SYSTEM_GUID},
            {"index": 2, "start_byte": 4096, "size": 4096, "type": "0x83"},
        ]
        data = make_fat12_image()[:8192]
        report = fl.classify_regions(partitions, data=data)
        self.assertEqual(report["scheme"], "regions")
        self.assertEqual(report["signatures"]["fat"], 1)
        self.assertEqual(len(report["efi_partitions"]), 1)
        self.assertEqual(len(report["unclassified"]), 1)
        self.assertEqual(report["unclassified"][0]["index"], 2)

    def test_g0055_efi_content_identified_by_magic(self):
        pe = bytearray(512)
        pe[0:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3C, 0x80)
        pe[0x80:0x84] = b"PE\x00\x00"
        struct.pack_into("<H", pe, 0x84, 0x8664)
        struct.pack_into("<H", pe, 0x98, 0x20B)
        efi = fl.identify_efi_content(bytes(pe), names=["BOOTX64.EFI"])
        kinds = [item["kind"] for item in efi["content_types"]]
        self.assertIn("portable_executable", kinds)
        self.assertIn("efi_application_name", kinds)
        self.assertTrue(efi["recognized"])
        self.assertEqual(len(efi["sha256_prefix"]), 64)

    def test_sniff_filesystem(self):
        self.assertEqual(fl.sniff_filesystem(make_ext_image())["family"], "ext")
        self.assertEqual(fl.sniff_filesystem(make_ntfs_image())["family"], "ntfs")
        self.assertEqual(fl.sniff_filesystem(make_exfat_image())["family"], "exfat")
        self.assertEqual(fl.sniff_filesystem(make_md_image())["family"], "linux_md")
        self.assertEqual(fl.sniff_filesystem(make_lvm_image())["family"], "lvm2")
        self.assertIsNone(fl.sniff_filesystem(b"\x00" * 1024)["family"])


# ---------------------------------------------------------------------------
# G-0056 / G-0057


class VolumeManagerTests(unittest.TestCase):
    def test_g0056_lvm2_metadata(self):
        report = fl.parse_lvm2(make_lvm_image())
        self.assertEqual(report["label"]["id"], "LVM2 001")
        self.assertTrue(report["label"]["crc32_valid"])
        vg = report["volume_groups"][0]
        self.assertEqual(vg["name"], "vg0")
        self.assertEqual(vg["extent_size"], "4 MiB")
        self.assertEqual(len(vg["physical_volumes"]), 1)
        lv = vg["logical_volumes"][0]
        self.assertEqual(lv["name"], "data")
        self.assertEqual(lv["segments"][0]["type"], "linear")
        self.assertEqual(lv["segments"][0]["extent_count"], "2")

    def test_g0057_md_raid5_topology(self):
        report = fl.parse_md_superblock(make_md_image())
        self.assertEqual(report["version"]["name"], "1.2")
        self.assertEqual(report["topology"]["level_name"], "raid5")
        self.assertEqual(report["topology"]["raid_disks"], 3)
        self.assertEqual(report["topology"]["chunk_bytes"], 128 * 512)
        self.assertEqual(report["topology"]["device_size_sectors"], 100_000)
        self.assertEqual(len(report["member"]["role_slots"]), 3)

    def test_md_rejects_missing_superblock(self):
        report = fl.parse_md_superblock(b"\x00" * 16_384)
        self.assertFalse(report["valid"])
        self.assertIsNone(report["superblock_offset"])


# ---------------------------------------------------------------------------
# G-0058 to G-0062


class ExtTests(unittest.TestCase):
    def setUp(self):
        self.image = make_ext_image()

    def test_g0058_superblock_and_groups(self):
        report = fl.parse_ext(self.image)
        self.assertEqual(report["superblock"]["magic"], "EF53")
        self.assertEqual(report["superblock"]["block_size"], 4096)
        self.assertEqual(report["superblock"]["block_group_count"], 2)
        self.assertTrue(report["superblock"]["features"]["extents"])
        self.assertEqual(len(report["block_groups"]), 2)
        self.assertEqual(report["block_groups"][0]["inode_table"], 5)

    def test_g0059_inode_timestamps_and_flags(self):
        report = fl.parse_ext(self.image, inode_numbers=[2])
        inode = report["inodes"][0]
        self.assertEqual(inode["file_type"], "regular")
        self.assertEqual(inode["size"], 16384)
        self.assertEqual(inode["links_count"], 2)
        self.assertIsNotNone(inode["timestamps"]["modify"])
        self.assertFalse(inode["deleted"])

    def test_g0060_journal_transactions(self):
        journal = fl.parse_ext_journal(make_journal())
        self.assertEqual(journal["superblock"]["sequence"], 7)
        self.assertEqual(len(journal["transactions"]), 1)
        transaction = journal["transactions"][0]
        self.assertTrue(transaction["committed"])
        self.assertEqual(transaction["metadata_blocks"][0]["block"], 20)

    def test_g0061_extent_tree(self):
        report = fl.parse_ext(self.image, inode_numbers=[2])
        extents = report["inodes"][0]["extents"]
        self.assertEqual(len(extents), 2)
        self.assertEqual([item["physical_block"] for item in extents], [20, 30])
        self.assertEqual(report["inodes"][0]["extent_summary"]["depth"], 0)
        area = bytes.fromhex("0af302000400000000000000" + "000000000200000014000000" + "02000000020000001e000000")
        tree = fl.parse_extent_tree(self.image, area=area, block_size=4096)
        self.assertEqual(tree["summary"]["extent_count"], 2)

    def test_g0062_deleted_inode_detected(self):
        report = fl.parse_ext(self.image, inode_numbers=[3])
        inode = report["inodes"][0]
        self.assertTrue(inode["deleted"])
        self.assertEqual(report["deleted"][0]["number"], 3)


# ---------------------------------------------------------------------------
# G-0063 to G-0069


class NTFSTests(unittest.TestCase):
    def setUp(self):
        self.image = make_ntfs_image()

    def test_g0063_mft_records(self):
        report = fl.parse_ntfs(self.image, record_numbers=[0])
        self.assertEqual(report["boot"]["mft_record_size"], 1024)
        record = report["records"][0]
        self.assertTrue(record["in_use"])
        self.assertEqual(record["sequence"], 2)
        self.assertEqual([item["type_name"] for item in record["attributes"][:3]],
                         ["$STANDARD_INFORMATION", "$FILE_NAME", "$FILE_NAME"])

    def test_g0064_resident_and_nonresident_attributes(self):
        record = fl.parse_ntfs(self.image, record_numbers=[0])["records"][0]
        resident = record["attributes"][0]
        nonresident = next(item for item in record["attributes"] if item["non_resident"])
        self.assertFalse(resident["non_resident"])
        self.assertIn("creation", resident["timestamps"])
        self.assertEqual(nonresident["real_size"], 5 * 4096)
        self.assertEqual(nonresident["runs"][0]["lcn"], 16)

    def test_g0065_alternate_data_streams(self):
        report = fl.parse_ntfs(self.image, record_numbers=[0])
        self.assertEqual(report["alternate_data_streams"],
                         [{"record": 0, "name": "ads", "size": 9}])

    def test_g0066_usn_journal(self):
        report = fl.parse_usn_journal(make_usn_image())
        self.assertEqual(len(report["records"]), 1)
        entry = report["records"][0]
        self.assertEqual(entry["name"], "report.txt")
        self.assertEqual(entry["usn"], 77)
        self.assertIn("FILE_CREATE", entry["reason_codes"])
        self.assertIsNotNone(entry["timestamp"])

    def test_g0067_logfile_transactions(self):
        report = fl.parse_ntfs_logfile(make_logfile_image())
        self.assertEqual(len(report["restart_pages"]), 1)
        self.assertEqual(report["restart_pages"][0]["flags"], ["CleanDismount"])
        self.assertEqual(len(report["records"]), 1)
        self.assertEqual(report["records"][0]["redo_operation"], "CommitTransaction")
        self.assertEqual(report["records"][0]["transaction_id"], 9)

    def test_g0068_hard_links(self):
        report = fl.parse_ntfs(self.image, record_numbers=[0])
        self.assertEqual(len(report["hard_links"]), 1)
        self.assertEqual(report["hard_links"][0]["names"], ["alpha.txt", "zeta.txt"])
        self.assertEqual(report["hard_links"][0]["parent_records"], [5, 6])

    def test_g0069_reparse_points(self):
        report = fl.parse_ntfs(self.image, record_numbers=[1])
        self.assertEqual(len(report["reparse_points"]), 1)
        point = report["reparse_points"][0]
        self.assertEqual(point["kind"], "symbolic_link")
        self.assertIn("\\??\\C:\\target", point["targets"])

    def test_ntfs_with_usn_and_logfile(self):
        report = fl.parse_ntfs(self.image, record_numbers=[], usn_offset=40_000, logfile_offset=45_000)
        self.assertEqual(len(report["usn"]["records"]), 2)
        self.assertEqual(len(report["logfile"]["records"]), 1)


# ---------------------------------------------------------------------------
# G-0070 to G-0075


class OtherFilesystemTests(unittest.TestCase):
    def test_g0070_refs_readonly_metadata(self):
        report = fl.parse_refs(make_refs_image())
        self.assertTrue(report["partial"])
        self.assertEqual(report["boot"]["signature"], "ReFS")
        self.assertEqual(report["boot"]["cluster_size"], 512)
        self.assertEqual([item["lcn"] for item in report["superblocks"]], [30])
        self.assertEqual([item["lcn"] for item in report["checkpoints"]], [62, 61])

    def test_g0071_fat_geometry_and_chain(self):
        report = fl.parse_fat(make_fat12_image())
        self.assertEqual(report["boot"]["type"], "FAT12")
        self.assertEqual(report["boot"]["bytes_per_sector"], 512)
        self.assertTrue(report["cluster_chains"])
        chain = report["cluster_chains"][0]
        self.assertEqual(chain["clusters"], [2, 3])

    def test_g0072_vfat_long_names(self):
        report = fl.parse_fat(make_fat12_image())
        entry = next(item for item in report["directories"] if item["short_name"] == "README.TXT")
        self.assertEqual(entry["long_name"], "Long Name.txt")
        self.assertEqual(entry["size"], 100)
        self.assertIsNotNone(entry["modified"])

    def test_g0073_fat_orphan_chain(self):
        report = fl.parse_fat(make_fat12_image())
        self.assertEqual(len(report["orphan_chains"]), 1)
        self.assertEqual(report["orphan_chains"][0]["start_cluster"], 4)

    def test_g0074_exfat_directories_and_bitmap(self):
        report = fl.parse_exfat(make_exfat_image())
        self.assertEqual(report["boot"]["cluster_size"], 512)
        self.assertEqual(len(report["directories"]), 1)
        entry = report["directories"][0]
        self.assertEqual(entry["name"], "FILE.TXT")
        self.assertEqual(entry["data_length"], 100)
        bitmap = report["allocation_bitmaps"][0]
        self.assertEqual(bitmap["first_cluster"], 8)
        self.assertEqual(bitmap["allocated_count"], 18)
        self.assertTrue(20 in bitmap["free_clusters"])

    def test_g0075_sparse_and_unallocated_ranges(self):
        extents = [
            {"logical_block": 0, "blocks": 2, "uninitialized": False},
            {"logical_block": 4, "blocks": 2, "uninitialized": True},
        ]
        report = fl.find_sparse_and_unallocated(
            extents=extents, block_size=512, file_size=4 * 512
        )
        self.assertEqual(report["sparse"], [{"source": "ext4_extents",
                                             "start_byte": 1024, "length_bytes": 1024}])
        runs = [
            {"start_vcn": 0, "length_clusters": 2, "lcn": 16, "sparse": False},
            {"start_vcn": 2, "length_clusters": 1, "lcn": None, "sparse": True},
            {"start_vcn": 3, "length_clusters": 2, "lcn": 18, "sparse": False},
        ]
        ntfs = fl.find_sparse_and_unallocated(
            runs=runs, cluster_size=4096, file_size=5 * 4096
        )
        self.assertEqual(ntfs["sparse"], [
            {"source": "ntfs_runs", "start_byte": 8192, "length_bytes": 4096}
        ])
        free = fl.find_sparse_and_unallocated(
            fat_free_clusters=[2, 3, 5], cluster_size=512, volume_size=8 * 512
        )
        self.assertEqual([(item["start_byte"], item["length_bytes"])
                          for item in free["unallocated"]],
                         [(0, 1024), (2048, 512), (3072, 1024)])


# ---------------------------------------------------------------------------
# Argument validation and catalogue coverage


class GuardTests(unittest.TestCase):
    def test_invalid_arguments_raise(self):
        with self.assertRaises(TypeError):
            fl.parse_ext("not bytes")
        with self.assertRaises(ValueError):
            fl.parse_ext(b"", offset=-1)
        with self.assertRaises(ValueError):
            fl.parse_fat(b"", max_entries=0)
        with self.assertRaises(TypeError):
            fl.classify_regions("not a list")
        with self.assertRaises(ValueError):
            fl.find_sparse_and_unallocated(block_size=7)

    def test_catalogue_ids(self):
        self.assertEqual(len(fl.CATALOG_IDS), 22)
        self.assertEqual(fl.CATALOG_IDS[0], "G-0054")
        self.assertEqual(fl.CATALOG_IDS[-1], "G-0075")


if __name__ == "__main__":
    unittest.main()
