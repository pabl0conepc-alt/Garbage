# Security tooling

`tools/security_scan.py` is a local, read-only audit of this repository. It is
standard-library only and performs **no network I/O**: it never imports a
network client, never runs the code it inspects and never resolves a host. It
complements the manual controls in `docs/SECURITY.md` and the fixture check in
`tools/check_fixtures.py`; it is a review aid, not a substitute for testing or
for code review.

## Usage

```bash
python3 tools/security_scan.py                       # whole repository
python3 tools/security_scan.py garbage_intel web     # selected paths
python3 tools/security_scan.py --min-severity HIGH   # gate on high findings
python3 tools/security_scan.py --json                # machine-readable report
```

The exit status is `1` when at least one finding meets `--min-severity` (`LOW`
by default) and `0` otherwise. A clean scan prints `No findings.` Text output
is one finding per line:

```
path/to/file.py:42: [HIGH] XXE_001: XML parser without a DTD/entity guard
```

Each finding has a severity, a path, a 1-based line number, a stable rule id and
a fixed explanation. **The matched source text is never stored or printed**, in
either text or JSON output. A finding is a prompt to look at that line, not
proof of a vulnerability.

## Rules

| Rule | Severity | What it looks for |
| --- | --- | --- |
| `SECRET_001` | HIGH | Well-known live credential prefixes (AWS, GitHub, Slack, OpenAI, Google). |
| `SECRET_002` | HIGH | A PEM private-key header committed as text. |
| `SECRET_003` | MEDIUM | A hardcoded secret in a quoted assignment; documented placeholders are ignored. |
| `XXE_001` | HIGH | An `xml`/`lxml` parser call in a file with no DTD/entity guard. |
| `XXE_002` | HIGH | Entity resolution or DTD loading explicitly enabled on an XML parser. |
| `EVAL_001` | HIGH | `eval`/`exec` or an HTML injection sink fed by externally named data. |
| `EVAL_002` | MEDIUM | The same sinks without an external-data indicator; still needs review. |
| `PATH_001` | HIGH / MEDIUM | A path composed from externally named data; downgraded to MEDIUM when the file contains a containment helper. |
| `PATH_002` | HIGH | A literal parent-directory segment in a path argument. |
| `GUARD_001` | HIGH | Direct network I/O in a module with no `offline_guard` hook (G-1035). |

Python files are inspected with `ast`, so documentation strings, comments and
strings that merely mention `eval(` or `<!DOCTYPE` are not treated as calls.
JavaScript and HTML are scanned line by line for the two dynamic-code/HTML
rules. Text files up to 2 MiB are considered; binary files, binary-looking
suffixes, `.git`, `__pycache__`, `node_modules`, `dist`, `build`, virtualenvs and
`*.min.js` are skipped. Findings are deduplicated and sorted by severity, path
and line.

## Offline guard rule

Modules that reach the network through the shared client in
`garbage_intel/net.py` are already gated by `offline_guard.assert_network_allowed()`
before name resolution, so `net.fetch` callers are not flagged. The rule reports
modules that instead open a connection directly (`urllib`, `http.client`,
`socket`) without importing or calling the guard. `offline_guard.py` itself,
`net.py` and `plugin_runner.py` (which refuses network calls) are exempt; code
that is explicitly bound to loopback or a Unix socket is not flagged as an
external egress. See `docs/OFFLINE_GUARD.md`.

## Limitations

- The heuristics are syntactic and conservative: external data is recognised by
  common identifier names, guards by common helper names. They can miss a real
  issue or flag a safe line, especially in a large file where a guard anywhere
  in the file suppresses an `XXE_001`/`PATH_001` report.
- `SECRET_003` only catches quoted literals with a secret-shaped key; a key
  assembled from parts, stored in the database or pasted into a note is not
  detected. See `docs/SECURITY.md` for the plaintext-at-rest limitation.
- Findings are advisory and untrusted input must still be handled by the
  application's own validation. Nothing is changed, deleted or transmitted.

## Tests

```bash
python3 -m unittest tests.test_security_tooling -v
```

Tests create temporary files with synthetic values, check every rule and the
redaction guarantee, run the CLI as a subprocess and scan the repository once
to confirm it stays well-formed. No test opens a socket or contacts a host.
