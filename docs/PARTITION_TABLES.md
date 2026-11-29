# Partition table interpretation (G-0051, G-0052, G-0053)

`garbage_intel/partition_tables.py` is a self-contained, standard-library-only,
**read-only** module for interpreting partition tables in bytes already held by
the caller. It covers catalogue area 02:

| ID | Scope |
| --- | --- |
| G-0051 | Interpret MBR entries and validate overlapping ranges. |
| G-0052 | Interpret GPT primary and secondary headers; validate both header CRC32 and partition-entry-array CRC32; compare the two copies. |
| G-0053 | Detect divergence between GPT-declared limits and the real image size. |

Nothing in this module mounts a filesystem, opens a device, writes to an
image, or executes boot code or any other content. Type GUIDs are translated
to informational names only; no filesystem structure is parsed.

## API

### `parse_mbr(data, *, image_size=None, block_size=512) -> dict`

Reads the four primary 16-byte entries at offset 446 and the `55 AA`
signature at offset 510. `data` may be a single sector or a whole image.

- Each non-empty entry in `partitions` reports `index`, `status`/`bootable`,
  `type`, CHS start/end bytes, `start_lba`, `sector_count`, `end_lba`,
  `exclusive_end_lba`, byte offsets and `extended` (types `0x05`, `0x0F`,
  `0x85`).
- `overlaps` lists every intersecting pair of entries with the shared LBA
  range and sector count. Overlaps are detected independently of bounds.
- Bounds are checked when `image_size` is given or when `data` is longer than
  one sector; `bounds_checked` records whether that check was possible. A
  bare 512-byte sector does not imply the disk had only one sector.
- `signature_ok`, `disk_signature`, `total_sectors`, `issues` and `valid`
  complete the report.

### `parse_gpt(data, image_size, *, block_size=None) -> dict`

`image_size` is authoritative for declared-vs-real comparisons (G-0053) and
may be larger than `len(data)` when only selected sectors were supplied.
`block_size` defaults to the sector size detected from the `EFI PART`
signature (512, 1024, 2048, 4096 or 8192), falling back to 512.

- `primary` / `secondary` describe each header: offset, revision, header
  size, stored and calculated CRC32 (header and partition array), current and
  backup LBA, usable LBA range, disk GUID, entry-array location/count/size,
  decoded entries, per-header `issues` and `valid`.
- Header CRC32 is calculated over `header_size` bytes with the CRC field
  zeroed; array CRC32 is calculated over exactly `count * size` entry bytes.
  Both are checked independently for each header.
- `headers_match`, `header_mismatches` and `partitions_match` compare the two
  copies. Header comparison covers revision, header size, disk GUID, usable
  range, entry count/size and stored array CRC; current/backup LBA values are
  checked for the expected mutual pointing. Arrays are compared byte for byte.
- `declared_size` is `(backup_lba + 1) * block_size` and `size_delta` is
  `image_size - declared_size`. Negative deltas are reported as a truncated
  image, positive deltas as an image larger than the declared geometry
  (G-0053). Usable-range, entry-array and partition bounds are checked against
  `image_size` as well.
- `partitions` prefers the copy whose array CRC32 validates; `overlaps` uses
  inclusive GPT LBAs. `protective_mbr` reports the presence, signature and
  coverage of the `0xEE` entry in LBA 0.

### `partition_report(data, *, image_size=None, block_size=None) -> dict`

Detects the scheme (`"gpt"`, `"mbr"` or `"unknown"`) and consolidates the
matching parse result into `scheme`, `image_size`, `block_size`, `valid`,
`issues`, `partitions`, `overlaps`, `mbr`, `gpt` and a short `summary`.
GPT presence is decided by the `EFI PART` signature; otherwise a valid MBR
signature or a non-empty primary entry selects MBR.

Malformed *data* never raises: issues are collected in `issues` and `valid`
becomes `False`. Invalid argument types, negative sizes or a non-positive
`block_size` raise `TypeError`/`ValueError`.

## Example

```python
from pathlib import Path
from garbage_intel.partition_tables import partition_report

data = Path("image.dd").read_bytes()
report = partition_report(data)  # image_size defaults to len(data)
print(report["scheme"], report["valid"], report["issues"])
```

For an image read in pieces, pass the recorded full size explicitly and supply
bytes covering both GPT headers to `parse_gpt(data, image_size)`. When the
supplied bytes do not cover the declared image, the module adds an issue
stating that structures outside the supplied region could not be verified.

## Safety and limits

- No writes, no mounts, no device access, no subprocesses, no network.
- Only primary MBR entries are read; EBR logical drives inside an extended
  partition are outside this module's scope.
- GPT entry names are decoded as UTF-16-LE; unknown type GUIDs are kept as
  strings. At most 4096 entries are decoded as a safety bound.
- A 4096-byte sector image is supported through block-size detection, but
  hybrid MBR/GPT layouts are reported as GPT only.
- The module makes no claim about filesystem contents, bootability in practice
  or whether a reported partition can be mounted.

## Tests

`tests/test_partition_tables.py` uses only synthetic bytes (hand-built MBR
sectors and GPT images with computed CRC32s) to cover entry parsing, all
overlap cases, each CRC failure, header/array divergence between copies,
truncated and oversized images, missing secondary header and scheme detection.
Run only this module:

```bash
python3 -m unittest -v tests.test_partition_tables
```
