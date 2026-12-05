# Native loading, ABI checks and Python fallbacks

`garbage_intel/native.py` loads optional shared libraries from a local build
only. Nothing is downloaded, and no path supplied by a submitted file is ever
used. Python is the reference implementation: if an engine is missing or
incompatible, callers transparently use the Python path and the result names
the engine that actually ran (`c-native`, `cpp-native`, `rust-native` or
`python-fallback`).

## Load order

1. If `GARBAGE_NATIVE_DIR` is set (non-empty), only that directory is used. It
   is never merged with the repository default.
2. Otherwise the loader uses `native/build/` next to the package.
3. Within a directory the host's native suffix is tried first: `lib<stem>.so`
   on Linux/POSIX, `lib<stem>.dylib` on macOS, `<stem>.dll` on Windows. A
   compatible library with the other POSIX suffix is still accepted.

Stems are `garbage_c`, `garbage_cpp` and `garbage_rust`. Loading happens once at
import time and can be repeated with `native.reload_native()` (for example
after changing `GARBAGE_NATIVE_DIR`, or in tests that inject fake libraries).

## Platform and architecture detection

`native.native_platform()` reports the detected host using only the standard
library:

| Key | Meaning |
| --- | --- |
| `system` / `os` | `sys.platform` / `os.name` |
| `platform` | `linux`, `posix`, `macos`, `windows` or `unknown` |
| `machine` / `architecture` | raw and normalised `platform.machine()` |
| `pointer_bits` | `struct.calcsize("P") * 8` |
| `library_suffix` | preferred shared-library suffix |

Before calling `ctypes.CDLL`, the loader reads the first 4 KiB of each candidate
and checks its ELF, Mach-O or PE header. A library is skipped when the binary
format, CPU architecture or pointer width cannot run on this host. The header
check is deliberately conservative: an unrecognised header is still handed to
`ctypes.CDLL`, which is the final authority (a failing load is recorded as
`load-error`).

## ABI verification

Every engine exports a version function returning the integer its loader
expects: `NATIVE_ABI_VERSION` (currently `2`) for the C file-intelligence
engine, and `GRAPH_ABI_VERSION` / `RUST_ABI_VERSION` (both `1`) for the C++ and
Rust engines. The C ABI moved to `2` when `gi_pcap_summary` gained the fragment
tallies: a build from before that change would report `fragments` as zero, so
the loader rejects it and the Python reference takes over. The C++ and Rust
layouts did not change, which is why their versions stay at `1`.

| Engine | ABI symbol | Required symbols |
| --- | --- | --- |
| `c_file_intelligence` | `gi_native_abi_version` | `gi_entropy`, `gi_hardening_scan` |
| `cpp_graph_metrics` | `gi_graph_abi_version` | `gi_graph_metrics_calculate` |
| `rust_similarity` | `gi_rust_abi_version` | `gi_domain_distance`, `gi_domain_skeleton` |

Optional features share the base library's ABI; if their symbols are absent,
only the feature is disabled and the base engine keeps working:

| Optional engine | Symbols |
| --- | --- |
| `cpp_graph_analytics` | `gi_graph_centrality`, `gi_graph_communities`, `gi_graph_shortest_path` |
| `c_similarity_digests` | `gi_tlsh`, `gi_ssdeep`, `gi_tlsh_distance`, `gi_ssdeep_compare` |
| `rust_signature_scan` | `gi_signature_scan` |
| `rust_typosquat` | `gi_typosquat` |

Optional symbols are bound from the base library object that already passed
its version check, so an ABI mismatch disables them as well (they are
reported as `base-unavailable`) and they can never bind a build the loader
rejected: a stale C library cannot keep serving TLSH/ssdeep, and a stale C++
library cannot keep serving graph analytics.

The loader sets `argtypes`/`restype` for every symbol it uses. A missing ABI
symbol, an uncallable ABI symbol, a version mismatch or a missing required
symbol disables that engine; it does not raise into analysis code.

## Diagnostics and clear messages

Each engine has at most one diagnostic record: `engine`, `reason`, `message`,
`path` and `severity`. Records are also emitted at DEBUG level on the
`garbage_intel.native` logger.

```python
from garbage_intel import native

status = native.native_status()      # engines, platform, diagnostics, directory
for item in native.native_diagnostics():
    print(item["engine"], item["reason"], item["message"])

native.is_available("rust_similarity")   # bool, current state
native.fallback_message("rust_similarity")  # caller-facing explanation
native.reload_native()                   # retry after changing the environment
```

Reason codes:

| Reason | Meaning |
| --- | --- |
| `loaded` | compatible library loaded (informational) |
| `missing-library` | no candidate file; message names the paths and how to build |
| `wrong-platform` | ELF/Mach-O/PE does not match the host OS |
| `wrong-architecture` | binary CPU differs from the host CPU |
| `wrong-pointer-width` | 32/64-bit binary cannot run in this Python |
| `load-error` | `ctypes.CDLL` rejected the file (message includes the OS error) |
| `missing-abi-symbol` / `invalid-abi-symbol` | version function absent or uncallable |
| `abi-mismatch` | version function reported something other than `1` |
| `missing-symbol` | a required function is absent |
| `optional-symbols-absent` | optional feature absent; base engine still active |
| `base-unavailable` | optional feature disabled because its base engine did not load |

`fallback_notice(engine)` returns and DEBUG-logs the same explanation at the
point where a module switches to Python. Engine labels and existing payload
shapes are unchanged; the notice is only for logs and callers that ask for it.

## Transparent fallbacks

- `entropy`, `hardening_raw`, `graph_metrics`, `graph_analytics`, `shortest_path`,
  `domain_distance`, `domain_skeleton`, `fuzzy_digests`, `fuzzy_compare`,
  `signature_scan` and `typosquat_variants` return `None` when their engine is
  unavailable. Their callers in `garbage_intel/modules/` and `entities.py`
  already use a Python implementation instead.
- Modules call `native.fallback_notice(...)` so the reason is visible without
  changing analysis results. `lookalikes.find_domain_lookalikes` tries the Rust
  engine for each candidate and downgrades the engine label only if a call
  actually falls back, so a mid-run engine loss cannot mislabel the result.

## Tests

`tests/test_native_fallbacks.py` exercises the loader with fake `ctypes`
libraries and crafted binary headers; it needs no compiler and makes no
network calls:

```sh
python3 -m unittest tests.test_native_fallbacks -v
```

The parity tests in `tests/test_native.py` remain optional and skip when a real
build is absent.

## Security notes

- Only `GARBAGE_NATIVE_DIR` or the fixed repository build directory are read.
- No library is fetched, extracted or executed beyond `ctypes.CDLL`.
- Header inspection is bounded (4 KiB) and validates offsets before unpacking.
- Architecture checks are a compatibility filter, not a trust boundary; a
  native build must still come from a trusted local build process.
