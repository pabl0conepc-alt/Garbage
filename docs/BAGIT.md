# BagIt evidence transfer (G-0021 / G-0022)

`garbage_intel/bagit.py` is a self-contained, standard-library-only
implementation of the BagIt packaging format (RFC 8493) for moving evidence
between environments and validating received packages. It does not touch the
case database, the HTTP layer or the network. Integration into the API and UI
is a separate step.

## What is produced

`create_bag(source_dir, output_dir, *, algorithms=("sha256",), bag_info=None,
fetch=None, version="1.0")` copies every regular file under `source_dir` into
`output_dir/data/` and writes:

- `bagit.txt` — `BagIt-Version: 1.0` and
  `Tag-File-Character-Encoding: UTF-8`.
- `manifest-sha256.txt` and/or `manifest-sha512.txt` — one
  `<hex digest>  data/<path>` line per payload file, sorted by path.
- `bag-info.txt` — supplied labels plus generated `Bagging-Date`,
  `Payload-Oxum` and `Bag-Size`.
- `fetch.txt` — only when `fetch` is supplied.

The source tree is only read. `output_dir` must be outside the source and
either nonexistent or empty; symbolic links in the source are refused. Filenames
containing `%` are written as `%25` in manifests, as RFC 8493 requires.

`fetch` declares remote payload files as `{path: url}` or as an iterable of
`(url, path)` / `(url, path, size)` triples (mappings with `url`, `path` and
optional `size` are also accepted). No URL is contacted. Such a bag is
incomplete until the file is placed under `data/` and its hash is added to the
manifest.

The `valid` flag in the `create_bag` result means "the bag was written"; only
the `valid` flag from `verify_bag` decides whether a received bag may be
accepted into a case.

`BagItError` (a `ValueError`) is raised for invalid creation requests and
unsafe paths. Callers integrating this into an HTTP layer can map it to
`ValidationError`.

## What is verified

`verify_bag(bag_dir)` returns a JSON-serialisable report. It never raises for
problems in the bag itself and never downloads anything. Main keys:

| Key | Meaning |
| --- | --- |
| `valid` | The only flag to use before accepting the bag into a case. |
| `bagit_version`, `encoding`, `bag_info`, `algorithms`, `manifest_files` | Parsed declaration and tag files. |
| `files` | One entry per payload file with `path`, `size`, per-algorithm `digests` and `verified`. |
| `missing`, `unmanifested`, `mismatched` | Listed-but-absent, present-but-unlisted, and hash mismatches (with expected/actual digests). |
| `fetch` | Each `fetch.txt` entry with `present`/`pending`. |
| `errors`, `warnings` | Structured findings: `code`, `message`, optional `path`, `file`, `line`, `algorithm`. |
| `counts` | `verified`, `mismatched`, `missing`, `unmanifested`, `fetch_pending`, `errors`, `files`. |

A bag is `valid` only when all of the following hold:

1. `bagit.txt` declares a supported version (0.97 or 1.0) and UTF-8.
2. At least one supported payload manifest exists; digests match the bytes.
3. Every payload file is listed in every manifest, with no duplicates.
4. No extra file exists under `data/`.
5. No `fetch.txt` entry is still pending, and present fetched files match the
   declared size.
6. No error was found in any tag file.

## Path safety

Manifest and `fetch.txt` paths are validated before any file is opened. The
checks reject `..` components, absolute paths (including Windows drive and UNC
forms), backslash separators, empty/`.` components, control characters
(including tab, CR and LF, which would break the one-path-per-line manifest
format) and percent-encoded traversal (`%2e`, `%2f`, `%5c`, `%00`). Payload
paths must start with `data/`. Symbolic directories and symbolic files inside a bag are refused.
If any unsafe path is found, verification returns immediately with
`valid=False` and `errors` containing `UNSAFE_PATH`, without hashing payload
files.

## Non-goals

No networking, no fetches, no signature verification, no timestamp tokens, no
tag manifests, and no modification of the original evidence. BagIt checksums
detect corruption, not an active attacker; provenance/signature requirements
(G-0023 onwards) remain separate.

## Tests

`python3 -m unittest tests.test_bagit` covers a valid round trip with SHA-256
and SHA-512, corrupted hashes, missing and extra files, path traversal and
absolute paths, SHA-512-only bags, `fetch.txt` pending/valid states, source
immutability, and percent-encoded filenames.
