# Evidence export tool (`tools/evidence_export.py`)

A standard-library-only CLI that exports the evidence of one case into a
verifiable BagIt package. It reuses `garbage_intel/bagit.py` for packaging and
verification, and `garbage_intel/redaction.py` for masking. There is no network
code, no `fetch.txt` and no upload: the package is written to a local directory
only.

## Usage

```
python3 tools/evidence_export.py --case CASE_ID --output BAG_DIR \
    [--database DB] [--manifest sha256|sha512|both] \
    [--mask-sensitive] [--verify]
```

| Flag | Meaning |
| --- | --- |
| `--case` | Investigation id to export (required). |
| `--output` | New or empty output directory for the bag (required). Must be outside the source evidence directory. |
| `--database` | SQLite path; defaults to `GARBAGE_DATABASE` or `.garbage/intelligence.sqlite3`. |
| `--manifest` | `sha256` (default), `sha512` or `both`. |
| `--mask-sensitive` | Mask credential-shaped text in exported metadata. |
| `--verify` | Verify the newly written bag with `bagit.verify_bag` and include the report in the JSON output. |

The tool prints one JSON report on stdout. Exit codes: `0` success, `1`
`--verify` found an invalid bag, `2` invalid request or I/O error (details on
stderr, sanitized with `redaction.sanitize_log`).

## Package layout

The bag is created by `bagit.create_bag` from a temporary staging directory:

```
BAG_DIR/
  bagit.txt                    BagIt 1.0, UTF-8
  bag-info.txt                 case id/name, generator, counts, options
  manifest-sha256.txt          one line per payload file (also sha512 if chosen)
  data/
    export.json                case metadata, evidence records, custody, notes
    evidence/
      0001.txt                 evidence file bytes, copied verbatim
```

`data/export.json` carries the case fields, per-evidence metadata (title,
description, source reference, original name, recorded and actual SHA-256,
custody events, notes), `counts`, `skipped_restricted` and `problems`. Because
it is payload, its bytes are covered by every BagIt manifest. A missing stored
file does not stop the export: the record is kept as metadata only and a problem
is listed. A payload whose digest differs from the recorded SHA-256 is likewise
listed in `problems`.

## Masking

With `--mask-sensitive`, every string in `data/export.json` is passed through
`redaction.mask_secrets` (credential-shaped headers, fields, query parameters
and bearer tokens become `***`). Payload files are never rewritten: masking
applies to metadata only, and file bytes remain byte-for-byte identical to the
source. Each custody event also carries `detail_sha256`, the digest of the
original, unmasked detail, so the text can still be checked out of band. The
`custody_intact` flag is computed from the original events before masking.

`bag-info.txt` values are always passed through `redaction.sanitize_log` because
BagIt requires single-line tag values.

## Restricted classification

The shared `cti_export.is_restricted` check (fail-closed for TLP:RED) is applied
to the case, each evidence row and each custody/note record. Classification
columns are detected by name (`classification`, `classificacao`, `tlp`,
`sensitivity`, `sensibilidade`, `handling`, `collection_basis`, `metadata`,
`analysis_json`); JSON-in-a-column labels are decoded before the check. Empty
labels are treated as absent; any other unrecognised non-empty value fails
closed as restricted.

- A restricted case refuses the whole export (exit 2).
- Restricted evidence, custody events and notes are skipped. The skip list
  records only an opaque id and a reason, never the restricted title or body.

`--mask-sensitive` is not an authorisation to export restricted records;
classification is enforced independently of that flag.

## Source immutability

SQLite is opened with `mode=ro`; no `exported` custody event, activity row or
schema change is written. Stored evidence files are opened only for reading and
copied byte-for-byte. The output must be absent or empty and must not be the
evidence storage directory (or a parent of it), so the export never writes into
the source tree.

## Non-goals

No network access, no remote fetch, no signatures or trusted timestamps, no
re-import, no bulk export of all cases, no rewriting of binary evidence, and no
automatic redaction of people or identifiers. BagIt checksums detect corruption,
not an active attacker; provenance/signature requirements stay separate.

## Tests

`python3 -m unittest tests.test_evidence_export_tool` covers the valid round
trip and source immutability, masking, SHA-256/SHA-512 manifest choices,
restricted case and evidence handling, refusal to overwrite or write into the
source tree, missing files, verification failure exit codes, and detection of
tampering after export.
