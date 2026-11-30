## All Repos
- Python 3.10+, standard library only. No new framework/package without measured need.
- Layout: `garbage_intel/` package, `garbage_intel/modules/` bounded analysis modules, `web/` vanilla HTML/CSS/JS, `tests/` unittest, `docs/`, `scripts/`, `tools/`.
- Checks: `python3 -m unittest discover -s tests -v`, `python3 -m compileall -q garbage_intel tests`, `for f in web/*.js; do node --check "$f"; done`, `git diff --check`.
- Offline by default: no network, no execution of operator-supplied input, bounded size/time/memory.
- Security: no people/username search, no breach/stealer data, no profile correlation, no unauthorized access or stealth collection. Mutating external operations require explicit scope, confirmation, audit and simulation mode.
- New adapters start read-only. Prove behavior with offline fixtures, negative tests and docs.
- Preserve existing API routes and schema compatibility (schema version 20).
