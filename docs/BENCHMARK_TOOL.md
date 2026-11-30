# Parser benchmark tool

`tools/benchmark.py` is an opt-in developer CLI that measures elapsed time and
peak traced memory of local parsers against controlled synthetic datasets. It
addresses G-1151 (repeatable local parser measurement) and G-1152 (peak traced
memory in controlled datasets plus native backend versus Python fallback
comparison). It is standard library only.

The tool never reads a user file as input, resolves a URL, starts a process,
executes input bytes or writes anywhere except the single `--output` path. Every
payload is generated in memory from a fixed seed and a fixed printable ASCII
alphabet, so the same command is reproducible and contains no real-world or
suspicious sample.

## Usage

```bash
python3 tools/benchmark.py --list-parsers
python3 tools/benchmark.py --format json
python3 tools/benchmark.py --parser entropy --parser fuzzy-digests \
    --sizes 1024,8192 --repeat 5 --format csv --output /tmp/bench.csv
```

Exit code is `0` on success and `2` for invalid or over-limit requests (argparse
errors also use `2`). Reports go to stdout by default; diagnostics go to stderr.

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `--parser NAME` | all | Parser to run; repeat the flag for several. |
| `--sizes N,...` | `1024,8192` | Requested byte sizes; duplicates are removed, order preserved. |
| `--repeat N` | `3` | Measured runs per engine and size, 1-10. |
| `--max-input-bytes N` | `262144` | Ceiling for every requested size; cannot exceed the hard ceiling. |
| `--seed N` | `1151` | Deterministic generator seed, 0-2147483647. |
| `--format {json,csv}` | `json` | Report format. |
| `--output PATH` | `-` | Report destination, or `-` for stdout. |
| `--list-parsers` | off | Print parser names, dataset kinds and summaries, then exit. |

## Parsers

| Name | Dataset | Native entry point | Python fallback |
| --- | --- | --- | --- |
| `entropy` | bounded synthetic byte buffer | `native.entropy` (C) | same computation as `file_intel._entropy` |
| `fuzzy-digests` | bounded synthetic byte buffer | `native.fuzzy_digests` (C) | `fuzzy_hash.python_tlsh` + `python_ssdeep` |
| `domain-similarity` | one synthetic target and up to 600 synthetic `.example` candidates | `native.domain_distance` (Rust) | `native.python_domain_distance` |

Native callables use the real production entry points. A `None` result marks
that engine as unavailable (library missing or ABI mismatch); the tool records
`native-engine-unavailable` instead of guessing. Fallbacks call the same Python
routines the production modules use.

## Size and resource limits

Validation happens before any dataset is generated.

| Bound | Value | Effect |
| --- | --- | --- |
| Hard input ceiling | 4 MiB | `--max-input-bytes` and any `--sizes` value above it are refused. |
| Default input ceiling | 256 KiB | Keeps the pure-Python fuzzy fallback (about 2 s/MiB) practical. |
| Dataset count | 16 | More entries in `--sizes` are refused. |
| Total requested bytes | 4 MiB | Sum of all sizes is capped to bound total generation. |
| Repetitions | 1-10 | Caps measurement work. |
| Domain candidates | 600 | Mirrors the lookalikes module's own scan cap. |

For a larger run raise `--max-input-bytes` up to the hard ceiling and keep the
fuzzy target's sizes small, or select only `entropy` / `domain-similarity`.

## Method and output

Each measurement does one untimed warm-up call, then `repeat` timed calls. Time
is `time.perf_counter()`; memory is `tracemalloc.get_traced_memory()` peak
inside the call. The report gives per-sample values, median/min/max time and the
maximum peak. `tracemalloc` sees Python allocations only: memory allocated
inside a compiled native engine is not counted. These are local measurements,
not a production throughput guarantee.

JSON report (top level): `tool`, `schema_version`, `seed`, `repeat`, `limits`,
`native_engines` (from `native.native_status()`), `results`. Each result has
`parser`, `dataset` (`kind`, `requested_bytes`, `size_bytes`, `items`),
`engines` (`fallback`, plus `native` when available) and `comparison` (or
`null`). Each engine entry has `engine`, `available`, `median_seconds`,
`min_seconds`, `max_seconds`, `peak_bytes`, `samples`.

`comparison` fields:

| Field | Meaning |
| --- | --- |
| `parity` | Native and fallback returned equivalent results on the same payload. |
| `speedup` | `fallback median / native median`; above 1 means native was faster. |
| `peak_ratio` | `native peak / fallback peak`; below 1 means native traced less Python memory. |

CSV flattens one row per engine and dataset. Comparison columns are filled only
on the native row; an unavailable native engine still gets a row with
`available=False` and empty measurements. Column order is defined by
`CSV_FIELDS` in the tool.

## Tests

```bash
python3 -m unittest discover -s tests -p 'test_benchmark_tool.py' -v
```

The tests cover argument limits, deterministic synthetic datasets, fallback
parity with the production routines, report and CSV shape, and CLI output. They
use tiny payloads and force native engines off where a stable result is needed.
They never touch the network or a real sample.

## Non-goals

- No CI performance gate, load test or claimed speedup (G-1151/G-1152).
- No fuzzing, sanitizer builds, native build step or subprocess isolation.
- No real or user-supplied samples, no URL or file input, no person-related data.
- No change to parser behaviour or to the production native/fallback selection.
- No charts, storage backend or historical trend database.
