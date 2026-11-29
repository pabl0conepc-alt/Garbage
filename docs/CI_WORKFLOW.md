# CI workflow

`.github/workflows/ci.yml` replaces the old `python-tests.yml` so there is a
single workflow per push/PR. It uses only GitHub-hosted runners and the
standard library; no external service, secret or credential is required.
`permissions.contents` is `read` and concurrent runs for the same ref cancel
each other.

## Jobs

### `python` — matrix

| Axis | Values |
| --- | --- |
| OS | `ubuntu-latest`, `windows-latest`, `macos-15-intel` |
| Python | `3.10` (minimum), `3.12`, `3.14` |

`fail-fast: false` keeps all nine combinations running so platform-only
failures are visible. Each job runs:

1. `python -m compileall -q garbage_intel tests` — byte-compile every source.
2. `python -m unittest discover -s tests -v` — the whole standard-library
   suite (end-to-end HTTP case, interface/API contract, parsers, fixtures).
3. `node --check` for every `web/*.js` and `tools/*.js` script (via `bash`).
4. `python tools/check_fixtures.py` — read-only audit for real-looking
   identifiers in test fixtures; exits 1 when a line needs review.
5. `python -m unittest tests.test_plugins tests.test_oci_inventory -v` —
   focused manifest validation: plugin `plugin.json` shape, permissions and
   SHA-256 approval, plus OCI image-manifest validation.
6. `python tools/build_zipapp.py --output dist/garbage.pyz` followed by
   `python tools/build_zipapp.py --check dist/garbage.pyz` — build the
   dependency-free archive, then verify its structure, CRC and every entry of
   an embedded `MANIFEST.sha256` (when present).
7. Launcher smoke test (`scripts/run.sh doctor` or `scripts/run.ps1 doctor`,
   according to the OS).

### `native` — Linux only

- `make -C native check` builds the C, C++ and Rust helpers and compares each
  one against its Python fallback (`GARBAGE_NATIVE_DIR` set by the Makefile).
- `cargo test --release --manifest-path native/rust/Cargo.toml` runs the Rust
  unit tests independently.

### `docs` — Linux only

- `python tools/check_test_count_docs.py` guards the *current result* claims
  in `README.md` and `docs/TESTING.md`. Both must contain exactly one
  `**N tests run, OK (N skipped)**` claim, the numbers must agree across the
  two files, `skipped <= run` and, where stated, `passed + skipped == run`.
  Any missing, ambiguous, contradictory or arithmetically inconsistent claim
  fails the job with a clear message.

Dated baselines in `docs/AUDITORIA_PLATAFORMA.md` and `docs/ROADMAP.md` are
historical snapshots and are deliberately not compared: they describe the
suite at audit time, not today's result. The exact number of executed tests
also varies with platform and optional native libraries, so the guard checks
documentation consistency rather than pinning a brittle count; the real
`Ran N tests` line is visible in every matrix job's log. Update both current
claims together when the published result changes.

## Caches

- `actions/cache@v4` stores `garbage_intel/**/__pycache__` and
  `tests/**/__pycache__`, keyed by OS, Python version and the hashes of all
  Python sources. Stale bytecode is impossible: changing a source changes the
  key.
- `actions/cache@v4` stores `~/.cargo/registry`, `~/.cargo/git` and
  `native/rust/target`, keyed by OS and `native/rust/Cargo.lock`, with an
  OS-level `restore-keys` fallback.

## Local reproduction

```sh
python3 -m compileall -q garbage_intel tests
python3 -m unittest discover -s tests -v
for f in web/*.js tools/*.js; do node --check "$f"; done
python3 tools/check_fixtures.py
python3 -m unittest tests.test_plugins tests.test_oci_inventory -v
python3 tools/build_zipapp.py --output dist/garbage.pyz
python3 tools/build_zipapp.py --check dist/garbage.pyz
make -C native check
cargo test --release --manifest-path native/rust/Cargo.toml
python3 tools/check_test_count_docs.py
```

`dist/`, `native/build/` and `native/rust/target/` are gitignored; none of the
commands writes a tracked file.
