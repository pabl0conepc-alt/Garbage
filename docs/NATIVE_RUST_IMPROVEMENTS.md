# Native Rust helper improvements

The optional Rust helpers in `native/rust/src/` accelerate three pure-Python
references: bounded domain edit distance / skeleton (`lib.rs`), the embedded
signature scan (`signatures.rs`) and typosquatting candidate generation
(`typosquat.rs`). This note records the size limits, error contract and parity
rules those helpers follow. Python remains the reference implementation; a
rejected native input always means "use the fallback", never "the answer is
empty".

## Size limits

| Helper | Limit | Constant | Behaviour above the limit |
| --- | --- | --- | --- |
| `gi_domain_distance` | 253 bytes per input | `MAX_DOMAIN_BYTES` | `-1` |
| `gi_domain_skeleton` | 253 bytes of input, 256-byte caller buffer | `MAX_DOMAIN_BYTES` | `-1` (input) / `-2` (output) |
| `gi_signature_scan` | 64 MiB of input; at most 65 536 hits | `MAX_SCAN_BYTES`, `SCAN_CAP` | `-1` (input) / status `1` + cap (hits) |
| `gi_typosquat` | 63-byte DNS label | `MAX_LABEL_BYTES` | `-1` |

The limits are unchanged from the previous release; they are now named,
exported from the Rust crate where a caller needs them, and covered by tests.
`gi_domain_distance` clamps an oversized `max_distance` to `MAX_DOMAIN_BYTES`,
which is equivalent for every accepted input because no distance can exceed
the longest accepted name.

## Error contract

No function writes to a caller buffer before it knows the operation will
succeed. A `-2` reports the required size through `written`/`count` and leaves
the output untouched, so the caller's resize-and-retry loop is safe.

| Function | Return | Meaning |
| --- | --- | --- |
| `gi_domain_distance` | `>= 0` | Distance, or `max_distance + 1` when the bound is exceeded |
| | `-1` | Null pointer with a non-empty input, input over 253 bytes, or a non-ASCII byte |
| `gi_domain_skeleton` | `>= 0` | Skeleton length written |
| | `-1` | Null pointer, input over 253 bytes, or a non-ASCII byte |
| | `-2` | Buffer too small; nothing written |
| `gi_signature_scan` | `0` | Complete scan |
| | `1` | Scan stopped at `SCAN_CAP`; `count` still reports the accepted hits |
| | `-1` | Null `out`/`count`, null `data` with non-empty length, or input over 64 MiB |
| | `-2` | `capacity` too small; nothing written, `count` has the needed size |
| `gi_typosquat` | `0` | Records written; `written` has the byte count |
| | `-1` | Null `label`/`written`, empty or over-63-byte label, or null `out` with positive capacity |
| | `-2` | `capacity` too small; nothing written, `written` has the needed size |
| | `-3` | Bytes are not a DNS letter-digit-hyphen label (`STATUS_INVALID_LABEL`) |

The exported ABI version stays at `1`: no structure layout, argument list or
success value changed. `-3` is an additional status for an input that used to
produce an empty buffer; `garbage_intel.native.typosquat_variants` maps it back
to `[]`, so existing callers see the same result.

## Changes

### Edit distance and skeleton (`lib.rs`)

- A single `ascii_at()` helper validates the length, the pointer and the ASCII
  contract before any byte is read. Non-ASCII bytes are rejected instead of
  being folded one by one: folding UTF-8 bytes cannot reproduce Python's
  Unicode `lower()`, so the two engines used to disagree for such input.
- `gi_domain_skeleton` computes the required size first (hyphens are the only
  removed character) and returns `-2` without writing a partial skeleton.
- Boundary tests pin the OSA comparison against the vectors of
  `native.python_domain_distance`, including empty strings, case folding and
  transpositions.

### Signature scan (`signatures.rs`)

- All header reads go through `fits(d, position, needed)`, which uses a checked
  addition. This replaces twenty-two `p + N <= length` expressions with one
  bounds rule, so a truncated or adversarial buffer cannot index past its end.
  The PE optional-header offset is checked with the same helper.
- The PEM label scan now consumes at most 40 bytes, matching the Python regex
  `[A-Z0-9 ]{1,40}` exactly and making the bound explicit.
- Tests feed every magic at every truncation point, check all argument errors,
  verify the 40/41-byte PEM boundary and assert deterministic truncation at
  `SCAN_CAP`.

### Typosquatting (`typosquat.rs`)

- Normalisation (ASCII lowercase plus DNS-label validation) is shared by the
  generator and the C entry point. A malformed label is reported as
  `-3`/`STATUS_INVALID_LABEL` instead of an empty success, so a direct native
  caller can distinguish "invalid input" from "no candidates".
- The 63-byte label limit is exported as `MAX_LABEL_BYTES`.
- Tests cover the limit, invalid and non-ASCII labels, and the atomic
  capacity-too-small path.

### Python bridge (`garbage_intel/native.py`)

- `domain_distance`, `domain_skeleton` and `typosquat_variants` no longer use
  lossy ASCII/UTF-8 encoding. A non-ASCII string now returns `None`, which
  makes callers use the Unicode-aware Python reference. Previously
  `"páypal"` reached Rust as a different string: the skeleton came back with
  replacement characters and typosquatting returned candidates for a label
  Python rejects.
- `-3` maps to `[]`, preserving the observable parity contract for invalid
  DNS labels (`tests/test_typosquat.py` compares native and Python directly).

## Verification

```sh
(cd native/rust && cargo test)
make -C native
GARBAGE_NATIVE_DIR="$PWD/native/build" python3 -m unittest \
    tests.test_native.RustInputValidationTests \
    tests.test_typosquat.GeneratorTests \
    tests.test_embedded_scan.NativeParityTests -v
```

At the time of writing, `cargo test` passes 15 tests and the three Python
classes above pass with only the Rust library built. Randomised comparisons
against all four Python references still produce identical results for
accepted ASCII inputs.

## Non-goals

- No new signature kinds, candidate techniques or distance algorithm changes.
- No change to well-formed results, ABI version, struct layout or output
  ordering.
- No network, file access, subprocess execution or unsafe allocator crossing
  the C boundary.
