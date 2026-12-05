# Firmware partitions and strings (offline image scan)

`garbage_intel/firmware_offline.py` maps the partitions of a firmware image
the analyst supplies and extracts its strings. It covers the twelve verbs of
the "Firmware" backlog area (stage 008). Nothing is decompressed, mounted,
emulated or executed. The module imports no decompressor at all.

## Partitions

The image is scanned for these signatures. Each one is checked for a
plausible header, which cuts false hits in compressed data:

| Kind | Magic | Declared extent | Checks |
|---|---|---|---|
| `uimage` | `27 05 19 56` | 64-byte header + `ih_size` | header CRC32 and data CRC32 recomputed |
| `trx` | `HDR0` | `len` field | CRC32 over bytes 12..len (initial `0xffffffff`, no final XOR) |
| `squashfs` | `hsqs` / `sqsh` | `bytes_used` | version 2-4, `block_size == 1 << block_log` |
| `cramfs` | `45 3d cd 28` | `size` | `Compressed ROMFS` signature |
| `fdt` | `d0 0d fe ed` | `totalsize` | version 1-17 |
| `android-boot` | `ANDROID!` | page-aligned kernel + ramdisk + second | page size |
| `jffs2`, `ubi`, `ubifs`, `ext`, `elf`, `gzip`, `xz`, `zstd`, `bzip2` | usual magic | none: runs to the next signature | header bytes plausible |

A signature that falls inside a declared extent is listed in that
partition's `nested` list and does not split it. For example, the gzip
kernel inside a uImage, or the text `hsqs` inside a filesystem. The bytes
between partitions become `padding` (one repeated byte, usually `0xff`) or
`unknown`. Partitions are keyed `kind#n` in offset order, carry SHA-256 and
Shannon entropy (first 4 MiB of large regions), and have a provenance like
`offset 0x1000`.

## Strings

ASCII and UTF-16LE runs of six or more printable characters, cut at 512
characters, with offset, encoding and partition. Categories, first match wins:

| Category | Rule | Value kept |
|---|---|---|
| `private-key-marker` | `-----BEGIN ... PRIVATE KEY-----` | the header line only |
| (dropped) | e-mail address | nothing; counted in `emails_omitted` |
| `credential-marker` | `password=`, `passwd:`, `token=`, `secret=`, `api_key=` ... | key and separator, value as `****` |
| `url` | `http`, `https`, `ftp`, `tftp` URL | the URL |
| `ipv4` | dotted quad | the string |
| `version` | `1.2` or `v1.2.3` with letters around | the string |
| `path` | absolute Unix path | the string |
| `text` | anything else | the string |

## Verbs

| Verb | Function | Output |
|---|---|---|
| inventariar | `inventory_firmware` | image summary, partitions, strings |
| validar | `validate_firmware` | `TRUNCATED`, CRC mismatches, invalid SquashFS block size |
| classificar | `classify_firmware` | role (kernel image, filesystem, device tree, high-entropy blob, ...) with reasons, including `CREDENTIAL_MARKER` and `PRIVATE_KEY_MARKER` |
| comparar | `compare_firmware` | partitions matched by `kind#n`; offset, size, hash and header changes; strings and version strings added or removed. Padding is not compared |
| detectar alterações | `detect_firmware_changes` | one verdict per change |
| correlacionar | `correlate_firmware` | strings linked to their partition; nested signatures linked to their parent |
| explicar | `explain_firmware` | one sentence per partition with its CRC results |
| exportar | `export_firmware` | JSON/JSON Lines (full) or CSV/Markdown/HTML (summary rows) |
| gerar relatório | `report_firmware` | chosen sections plus the method |
| indexar | `index_firmware` | lookup by kind and string category, plus all version strings |
| acompanhar | `track_firmware` | `changed`/`unchanged` against the previous image |
| verificar integridade | `verify_firmware_integrity` | embedded CRC results, image SHA-256, `head` and `item_digests` over the partitions |

## Limits and safety

- Bytes or a `pathlib.Path`; a text argument is refused, so no caller can
  name a file. Up to 64 MiB locally. Over HTTP the image travels as base64
  in a 6 MiB body, about 4.4 MiB of image, and the screen refuses larger
  files before sending them.
- At most 10,000 signatures and 200,000 strings; past that an issue is
  recorded and the scan stops.
- HTTP: twelve read-only `POST /api/firmware/*` routes taking `image_b64`
  (or `left_b64` and `right_b64`), gated on `file-intelligence`, unknown
  fields refused. Screen: `web/views-firmware.js` ("Firmware" under
  Registros), built by `web/views-offline-domain.js` in binary mode.

Not covered yet: unpacking filesystems to list files, UBI volume tables,
vendor-specific headers (Seama, TP-Link, D-Link), and LZMA streams without
a container header.

## Verification

```
python3 -m unittest tests.test_firmware_offline -v
node --check web/views-firmware.js web/views-offline-domain.js
python3 tools/check_feature_status.py
```
