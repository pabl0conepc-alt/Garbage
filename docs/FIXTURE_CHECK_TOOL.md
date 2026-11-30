# Fixture check tool

`tools/check_fixtures.py` is a local, read-only hygiene check for test
fixtures (G-1045). It flags values that look like they were copied from a
real document or a live credential before the fixtures are shared. The logic
lives in `garbage_intel.fixture_audit`; the CLI is a thin wrapper.

```sh
python3 tools/check_fixtures.py                 # scans tests/fixtures
python3 tools/check_fixtures.py path/to/fixtures file.json
```

Exit code `0` means clean, `1` means at least one line needs review. Nothing
is written to disk and no network request is made.

## What is scanned

| Input | Behaviour |
| --- | --- |
| UTF-8 text files | Scanned line by line. |
| `.gz` files | Decompressed in bounded chunks, then scanned as text. Concatenated members share one expansion budget. |
| Binary files (invalid UTF-8 or containing NUL) | Skipped: certificates, workbooks and images are not text fixtures. |
| Files larger than `MAX_FIXTURE_BYTES` (8 MiB) | Skipped without being read into memory. |
| Gzip output larger than `MAX_EXPANDED_BYTES` (8 MiB) | Skipped without being fully expanded. A corrupt/truncated gzip member is skipped too. |

A small gzip file can expand to gigabytes, so decompression is capped on the
**produced** bytes, not just on the compressed size. The reader asks the gzip
stream for at most 64 KiB at a time; once the ceiling is reached it probes one
extra byte and rejects the whole member instead of scanning a truncated
prefix. `MAX_DECOMPRESSED_BYTES` is an alias of `MAX_EXPANDED_BYTES` and the
lower of the two is used, so a caller can tighten either bound.

## What is reported

Two families of findings are reported, with a path and a 1-based line number:

- **Documents**: a `cpf`/`cnpj` key whose value has valid check digits. Known
  synthetic Brazilian examples (`000.000.000/0001-91`, `111.444.777-35`,
  `11.444.777/0001-61`, `529.982.24725`) are allowlisted.
- **Credentials**: fixed-format tokens from AWS (access key id and labelled
  secret), GitHub (classic tokens and `github_pat_` fine-grained PATs),
  GitLab, Slack (`xox*` and `xapp-*`), Stripe live keys, OpenAI/Anthropic
  (`sk-proj-`, `sk-ant-`), Google API keys and OAuth tokens, npm, PyPI,
  DigitalOcean, SendGrid, Telegram, Discord, PEM private-key headers and JWTs.
  Publishable keys and `*_test` keys are intentionally not reported.

AWS access keys and document findings keep their historical reason strings
(`possible live credential`, `valid-looking cpf`/`valid-looking cnpj`). Other
credential formats are reported with the same reason plus a fixed provider
label in the finding's `detail` field. **No matched value is ever stored in a
finding, printed in the report or used as a report label**, so the output can
be pasted into a ticket or CI log safely.

## False-positive controls

- Credentials must be standalone tokens: a prefix such as `my_github_pat_`
  or a suffix on an AWS key is not a match.
- Documentation placeholders are ignored when they appear **inside the
  matched token** (`AKIAIOSFODNN7EXAMPLE`, `ghp_xxxx…`, an all-zero
  `xoxb-0000-…`), not when the surrounding prose merely mentions "example".
  A real key in a line about examples is still reported.
- Document labels must be standalone keys (`meucpf:` does not match) and the
  value must end at a token boundary, so a longer numeric string is not
  truncated into a valid 11- or 14-digit document.
- Invalid check digits, repeated-digit documents and the synthetic values
  above are ignored.

## API

| Symbol | Purpose |
| --- | --- |
| `scan_file(path)` | Findings for one file. |
| `scan_paths(paths)` | Findings for files and directories, scan order is deterministic. |
| `FixtureFinding` | `path`, `line`, `kind`, optional fixed `detail`; `category` combines them for reports. |
| `format_findings(findings)` | One `path:line: kind` line per finding (unchanged historical format). |
| `summarize_findings(findings)` | Counts per `category`. |
| `format_summary(findings)` | Renders `By type:` counts, or `By type: none`. |
| `format_report(findings)` | Finding lines followed by the counts block; used by the CLI. |
| `is_valid_cpf`, `is_valid_cnpj` | Check-digit helpers. |

Example report:

```text
fixtures/sample.json:1: valid-looking cpf
fixtures/sample.json:2: possible live credential
By type:
  possible live credential (aws access key): 1
  valid-looking cpf: 1
2 fixture line(s) need review; values are not printed.
```

## Non-goals

- No identity resolution, leaked-database lookup, geolocation or enrichment:
  a valid check digit says nothing about a person.
- No automatic redaction or editing of fixtures — the analyst decides what to
  replace, and the tool only points at the line.
- No entropy scoring or generic "long string" heuristics; they flood reports
  with false positives. New credential formats should be added as explicit,
  testable patterns with a fixed label.
- No scanning of binary fixtures, no CPU-time budget and no subprocess
  isolation. Bounds are byte ceilings only.

Tests: `python3 -m unittest tests.test_fixture_check_tool`.
