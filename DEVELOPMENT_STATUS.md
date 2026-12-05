# Development status

Updated 2026-11-30, after the wave-1, wave-2 and wave-3 consolidation of
offline modules, tools and interface views
([wave-1/2 index](README.md#modules-and-tools-added-in-waves-1-and-2),
[wave-3 index](docs/W3_INDEX.md)) on top of the Sniper cascade search
([docs/SNIPER.md](docs/SNIPER.md)). Schema version 20.
The feature list is in the [README](README.md); what each test covers is in
[docs/TESTING.md](docs/TESTING.md).

Test suite (2026-12-03): **5296 tests run, OK (49 skipped)** — 5247 executed
and passed; the remaining 49 skips depend on optional native/platform tooling
(the PowerShell launcher cases need `pwsh` or `powershell` on PATH).

## Implemented and tested

- **Workspace:** cases with objective, archive, duplicate and package
  export/import; observations; activity log; settings; module registry; FTS5
  search with ranking and a LIKE fallback.
- **Records:** sources, entities with aliases, relationships, entity
  resolution with analyst-approved merges, evidence with hash-chained custody
  and notes.
- **Sniper:** cascade search over the shared runtime with scope lock,
  depth/query/per-level budgets, relevance threshold, deduplication by
  content hash, confidence with corroboration and contradiction, information
  policy with recorded suppressions, audit, retention, deletion, case
  promotion, graph and JSON/CSV/HTML/PDF reports (native PDF writer).
- **Runtime:** retries with exponential backoff and jitter (3 attempts),
  per-connector time limits, cancellation of runs, per-connector switches,
  keys from environment variables, average answer time per source.
- **Collection:** 92 multi-source connectors with gates, keys, cache, rate
  limits and async runs; transforms from entities; local plugins in a separate
  process; monitors on a schedule with differences and notifications.
- **Analysis:** graph with eight layouts (Barnes-Hut above 200 nodes), matrix
  and timeline views, path finding, import/export; board; analytics; indicator
  extraction and correlation; typosquatting.
- **Files and media:** bounded static analysis of documents, archives, images
  and executables; YARA; TLSH/ssdeep; EXIF with GPS; perceptual hashes; GEOINT
  map.
- **CTI:** ATT&CK offline, Sigma, TAXII 2.1, CISA KEV, NVD/EPSS/OSV, STIX 2.1,
  MISP and IOC export.
- **Reports:** chosen sections, generated methodology, graph picture, custody
  and techniques, in HTML, Markdown, JSON and CSV; PDF through the browser's
  print.
- **Native helpers:** C, C++ and Rust, each with a Python fallback and parity
  tests.
- **Offline library (wave 1):** 29 standard-library-only modules that read
  operator-supplied bytes and exports: acquisition/BagIt, host and browser
  artifacts, partition tables, PCAP/SMB2, PDF revision chains, OCI/CloudTrail,
  CAPA/SARIF/SBOM/vulnerability/bulk imports, Ghidra bridge, incident model,
  hunt notebook, deletion audit, redaction, fixture audit and diagnostics.
  No HTTP routes, no migrations, no network and no execution of input.
- **Operator tools (wave 1):** browser timestamp/subnet/JSON tools, hex
  viewer, accessibility panel, operations screen over existing API routes and
  the local fixture audit (`tools/check_fixtures.py`).
- **Offline modules (wave 3):** 60 module/area suites closing gaps G-0001 to
  G-1200 across acquisition, host artifacts, cloud, network, detection,
  governance and reliability, with no network and no execution of input;
  indexed in [docs/W3_INDEX.md](docs/W3_INDEX.md).
- **Backlog of 59,292 proposals:** collapsed to 732 capabilities in
  [docs/implementation/FEATURE_STATUS.json](docs/implementation/FEATURE_STATUS.json)
  (288 existing, 298 partial, 106 planned, 40 needing research), with
  `tools/check_feature_status.py` failing the suite when an "existing" claim
  cites a file or symbol that is gone. Offline domains closed so far: Git,
  temporal series, CTI bundles, Nmap XML, osquery/Fleet endpoint
  inventory ([docs/ENDPOINT_INVENTORY.md](docs/ENDPOINT_INVENTORY.md)),
  database schema/grants audit ([docs/DB_AUDIT.md](docs/DB_AUDIT.md)) and
  firmware partitions/strings ([docs/FIRMWARE.md](docs/FIRMWARE.md));
  progress in [docs/implementation/PROGRESS.md](docs/implementation/PROGRESS.md).

## Not implemented

- Expanded media forensics: OCR, video frames (module stays `planned`).
- Email or webhook delivery of notifications (would send case data out).
- Authentication, roles, TLS or remote deployment; the server is loopback
  only.
- Anything about people: person or username search, breach data, stealer
  logs, profile correlation. These are refused, not pending.

## Not verified

- No automated real-browser suite; the browser checks were done by hand and
  the accessibility audit is a browser script.
- Native builds only on Linux.
- Live sources are tested against recorded responses. Sniper's keyed sources
  (SecurityTrails, Netlas, Hunter, EmailRep, Brave, Google Programmable
  Search, Tavily, Exa, Etherscan, OpenCorporates, Companies House,
  OpenSanctions) were not run against the live APIs.
- Sherlock, Maigret and theHarvester were tested with a simulated
  subprocess; they were not installed on the development machine.
- The wave-1 offline readers were exercised with synthetic fixtures only;
  Parquet support reads the footer and was not cross-checked against files
  from other implementations (no `pyarrow`, `duckdb`, `pandas` or
  `fastparquet` available). Each module document states its limits.

## Dependencies

- Python 3.10+ standard library only.
- Node.js only for `node --check`; it is not a runtime dependency.
- Optional native builds need gcc, g++, make and a Rust toolchain.
