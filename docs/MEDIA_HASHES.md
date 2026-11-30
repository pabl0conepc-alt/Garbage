# Media hashes, structural image facts and EXIF limits

This document describes the bounded, read-only media helpers in
`garbage_intel/modules/`:

| Module | What it provides | Engine |
| --- | --- | --- |
| `fuzzy_hash.py` | TLSH and ssdeep similarity digests and scores | optional C engine + Python reference |
| `imaging.py` | container format and pixel dimensions | Python only |
| `exif.py` | camera, software, timestamps, orientation, GPS claims | Python only |

All three are stdlib-only. They parse bytes already in memory: no file open,
process, network access or download happens inside them. Nothing here performs
facial recognition, detects people, geolocates where a file actually came from,
or claims a file is authentic. Similar bytes share structure, not authorship or
verdict; GPS coordinates are what the device wrote and may be stale, coarse or
edited.

## Size ceilings

Every ceiling is a module-level constant so tests and callers can see it.
Exceeding a ceiling never produces a partial digest from the slow engine and
never raises out of the public *inspection* entry points.

| Constant | Default | Breach behaviour |
| --- | --- | --- |
| `fuzzy_hash.MAX_INPUT_BYTES` | 64 MiB | `similarity_digests` returns `engine="unavailable"`, `reason="input-too-large"`; `python_tlsh`/`python_ssdeep` raise `ValueError` |
| `fuzzy_hash.PYTHON_FALLBACK_LIMIT` | 1 MiB | without the native engine, digests are unavailable (`reason="native-engine-required"`) |
| `fuzzy_hash.MAX_DIGEST_CHARS` | 256 chars | digest comparison functions raise `ValueError` before any engine runs |
| `exif.MAX_INPUT_BYTES` | 16 MiB | `parse_exif` returns `None` |
| `exif.MAX_EXIF_BLOCK_BYTES` | 1 MiB | `parse_exif` returns `None` |
| `exif.MAX_SEGMENTS` | 4096 | JPEG marker / PNG chunk / WebP chunk scan stops with `None` |
| `exif.MAX_ENTRIES` | 512 per IFD | extra entries ignored |
| `exif.MAX_IFDS` | 8 walked IFDs; each visited once | deeper/self-referencing pointers ignored |
| `exif.MAX_VALUE_COUNT` | 4096 components per tag | tag skipped |
| `exif.MAX_TEXT_CHARS` | 120 chars per string | text truncated before it reaches a result |
| `exif.MAX_DATE_CHARS` | 32 chars | only strict `YYYY:MM:DD` with 00-59 clock values is emitted |
| `imaging.MAX_INPUT_BYTES` | 16 MiB | `inspect_image` returns `None` |
| `imaging.MAX_JPEG_SEGMENTS` | 4096 | marker scan stops with `None` |
| `imaging.MAX_DIMENSION` | 100 000 px | implausible width/height returns `None` |

`sha256_hex` has no internal ceiling: it hashes exactly the bytes supplied.
Its callers (`evidence.py`, `file_intel.py`) enforce their own 4 MiB input cap.

## Native engine versus Python fallback

Python is the reference implementation for TLSH and ssdeep. The optional C
library (`native/c/garbage_fuzzy.c`, loaded by `garbage_intel/native.py`) is an
accelerator that mirrors it; recorded reference digests and scores are checked
against both implementations. The library is only loaded from
`GARBAGE_NATIVE_DIR` or `native/build`. A missing library, wrong ABI version or
missing symbol silently disables it; nothing is downloaded and a path from an
analyst-supplied file is never used to load code.

`similarity_digests(data)` chooses as follows; the returned `engine` field
always names what actually ran:

| Condition | Result |
| --- | --- |
| input > `MAX_INPUT_BYTES` | `tlsh=None`, `ssdeep=None`, `engine="unavailable"`, `reason="input-too-large"`; no engine runs |
| native engine available | native digests, `engine="c-native"` |
| native unavailable or failed, input <= `PYTHON_FALLBACK_LIMIT` | Python reference digests, `engine="python-fallback"` |
| native unavailable, input > `PYTHON_FALLBACK_LIMIT` | `tlsh=None`, `ssdeep=None`, `engine="unavailable"`, `reason="native-engine-required"` |

The Python fallback takes roughly two seconds per MiB, which is why it is
limited to 1 MiB rather than the 64 MiB hard ceiling. `unavailable` is a normal
analysis result, not an exception: analyses keep their other facts and
similar-file ranking skips entries without digests.

`tlsh_compare` and `ssdeep_score` use native comparison when the native engine
accepts both digests and fall back to `tlsh_distance` / `ssdeep_compare`
otherwise. Malformed digests raise `ValueError`, and digests over
`MAX_DIGEST_CHARS` are rejected *before* being handed to C (the C parser calls
`strlen` on its arguments). Direct `python_tlsh`, `python_ssdeep`,
`tlsh_distance` and `ssdeep_compare` are always pure Python and are useful for
reproducing a recorded digest without the native library.

`imaging` and `exif` have no native variant: their Python implementation is the
only one, so there is no engine switch or `engine` field in their results.

## Corrupt images and hostile EXIF

`inspect_image` reports only a format, a media type and two dimensions. A
truncated header, an unsupported BMP DIB size, a PNG IHDR with a bad CRC, a
zero/oversized dimension or a marker scan that finds SOS before SOF returns
`None`. Forgiveness is deliberate: a corrupt file is not a reason to invent
facts or raise an exception. Truncated and randomly mutated inputs are
fuzzed in the tests to keep that guarantee.

`parse_exif` bounds-checks every TIFF offset, caps container scans and IFD
walks, and validates declared segment/chunk lengths before slicing. Every IFD
is visited at most once, so a pointer that points back to IFD0 cannot loop.
Tag values are limited to `MAX_VALUE_COUNT` components and strings to
`MAX_TEXT_CHARS` characters before decoding. GPS output is sanitized: latitude
and longitude must be finite and in range (nonzero), clock values must be
00-59, the date must be a 10-character `YYYY:MM:DD`, and altitude/error values
must be finite numbers. Malformed container, header or tag data yields `None`
or a smaller dict with the facts that were safely read.

`parse_exif` raises `TypeError` for a non-bytes-like argument, while
`inspect_image` returns `None`; for a `bytes`, `bytearray` or `memoryview` of a
hostile file, neither entry point raises.

## Tests

```sh
python3 -m unittest tests.test_media_hashes
```

The module builds every payload in memory and patches the ceilings to small
values when testing them, so no multi-megabyte buffer is allocated. It covers
recorded TLSH/ssdeep digests, all four engine paths, corrupted structures,
self-referencing IFDs, hostile strings/dates, and round-trips against the
Pillow-generated EXIF fixtures in `tests/fixtures/exif/`.
