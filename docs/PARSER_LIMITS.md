# Parser limits

`garbage_intel/parser_limits.py` holds the shared, allocation-aware bounds
used by byte-oriented parsers. It addresses G-1182 (separate depth and item
limits), G-1183 (cumulative expansion budget against decompression bombs) and
G-1185 (validate string/array/number sizes before native allocation).

The module is pure Python, has no external dependencies and never writes to
disk, executes input or resolves a URL. It only measures and counts.

## API

| Symbol | Purpose |
| --- | --- |
| `Limits` | Frozen dataclass with `max_depth`, `max_items`, `max_string_bytes`, `max_number_digits`, `max_expansion_bytes`. Every value must be a non-negative integer. |
| `Budget` | Holds a `Limits` plus `expanded_bytes`. `remaining` reports the unused allowance; `consume(n)` charges bytes produced elsewhere. |
| `LimitExceeded` | `ValueError` subclass with `kind`, `value` and `limit` attributes so a caller can downgrade a breach to a structural note. |
| `check_depth(depth, limits=None)` | Rejects nesting deeper than `max_depth`. |
| `check_item(count, limits=None)` | Rejects item number `count` above `max_items`; call before appending/reserving. |
| `check_string(value, limits=None)` | Measures `str` as UTF-8 **without encoding a copy**, or bytes-like by length; returns the byte count. |
| `check_number(value, limits=None)` | Counts decimal digits in an int or numeric token without converting a huge int to `str`; returns the digit count. Counts every base-10^18 chunk plus the most-significant chunk, so values at/above `10**18` are not undercounted. |
| `read_bounded(stream, budget, chunk_size=65536)` | Reads a binary stream in bounded chunks, charging every produced byte to the shared budget. Extra bytes past an exhausted budget raise `LimitExceeded`. |

Depth and items are independent on purpose: a deep, narrow structure and a
shallow, very wide one fail for different reasons and need different ceilings.
The expansion budget is cumulative across all reads that share a `Budget`, so
splitting a payload into many small compressed members does not reset it.

## Defaults

| Limit | Default | Rationale |
| --- | --- | --- |
| `max_depth` | 64 | Above any nesting a supported container parser follows. |
| `max_items` | 100 000 | Above the file-intel archive listing cap of 500. |
| `max_string_bytes` | 8 MiB | Above the 4 MiB input cap and the 1 MiB decompression preview. |
| `max_number_digits` | 10 000 | Generous for headers; stops multi-megabyte digit strings before conversion. |
| `max_expansion_bytes` | 64 MiB | Ceiling for a whole multi-member parsing operation. |

A caller can opt into tighter bounds by constructing `Limits(...)` and passing
it to a check or a `Budget`. Existing public parser signatures are unchanged.

## Integration with `file_intel`

- `analyze_bytes()` still enforces its own 4 MiB input cap.
- Archive member parsing calls `check_depth`/`check_item` with the permissive
  module default; a breach becomes the structural note
  `archive entry limit reached` rather than a new exception.
- GZIP preview uses `_GzipPreviewStream` plus `read_bounded` with a budget set
  to the existing 1 MiB `MAX_DECOMPRESSED_PREVIEW`, retaining the current
  preview size and `decompression limit reached; possible compression bomb`
  flag while charging expansion through the shared budget.
- Extracted strings are measured with `check_string` before being retained.

## Non-goals

- No loop/reference detection for structured formats (G-1184).
- No CPU-time budget, subprocess isolation, fuzzing corpus or native
  sanitizer builds (G-1153, G-1180, G-1186, G-1188, G-1189).
- No behaviour change for well-formed inputs; permissive defaults keep
  existing analyses byte-for-byte comparable.

Tests live in `tests/test_parser_limits.py`. They build all payloads in
memory and never write a large file to disk.
