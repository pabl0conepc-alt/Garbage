# GARBAGE

GARBAGE is a local-first investigation workstation for structured case work:
sources, evidence, entities, relationships, timelines, boards, graph analysis,
indicator extraction and bounded static file intelligence, in one SQLite-backed
application.

It runs on Python 3.10+ with **no third-party Python dependencies**, serves a
vanilla HTML/CSS/JavaScript interface on loopback, and can be packaged as a
zipapp. There is no telemetry, no cloud account and no hidden collection.

> GARBAGE is for lawful, authorized analysis. It does not exploit systems,
> bypass authentication, execute submitted files or perform covert collection.
> It is not a multi-user service and must not be exposed to a network.

## What is implemented

| Area | Capability |
| --- | --- |
| Cases | Objective, lifecycle, archive, duplicate, observations, timeline; whole-case package (`garbage-case` v1, SHA-256) with preview and import |
| Evidence | Upload, SHA-256 integrity, verification, download, preview; hash-chained chain of custody (recorded, verified, accessed, annotated, exported, imported, deleted) and notes |
| Preservation | Capture a page as evidence (exact bytes, final URL, status, redirects, server address, headers, time) with a text-only working copy; verifiable package (manifest with custody chain, SHA256SUMS, stand-alone verify.py); daily integrity re-check |
| Companies | CNPJ: public Receita record (partners as counts only, the owner's CPF masked in individual entrepreneurs' names), map by CEP, the company's .br domains, IP blocks and AS counted by Registro.br, likely sites confirmed by the domain holder's CNPJ, and, with a free Portal da Transparência key, federal sanctions (CEIS, CNEP, CEPIM, leniency), federal contracts and the largest payments of the last two years |
| Sources and entities | Source registry with access time and verification; canonical entities with aliases, confidence and relationships; entity resolution (exact, probable, weak candidates, analyst-approved merge) |
| Multi-source search | One artifact (domain, IP, CIDR, URL, email, hash, ASN, CVE, CNPJ, address or coordinates) fanned out to 99 connectors with live per-source status, cache, rate limits and async runs; CPF and phone numbers are checked offline only (validity, region, line type), never looked up |
| OSINT Investigation | One target (domain, URL, IP, CIDR, ASN, email, phone, numeric or alphanumeric CNPJ, organisation, username or name) run from the Pesquisa screen by choosing a cascade depth; independent modules over the Sniper cascade and the multi-source runtime, one result format (value, type, source, URL, UTC date, status, confidence), per-source state, partial results, cache with forced refresh, cancel, rerun with added/changed/removed comparison, notes, tags, timeline, documented versus inferred relations with confirm/reject history, light graph, map with uncertainty radius, file hashes and metadata, JSON/CSV/printable HTML export and complete deletion. CPF and phone numbers are checked offline only (check digits, fiscal region, area code); person search is refused; the purpose is optional. See [docs/OSINT_INVESTIGATION.md](docs/OSINT_INVESTIGATION.md) |
| Authorized people registry | Data supplied by the person or an authorized party, with source, purpose and authorization; passphrase (scrypt) and session token checked by the API; per-field status, history, revocation, retention, deletion that purges history, per-subject export; never searched or correlated. See [docs/PERSON_REGISTRY.md](docs/PERSON_REGISTRY.md) |
| Sniper (cascade search) | One indicator plus a stated purpose; related indicators (DNS answers, certificate names, subdomains, ASNs, CVEs, an organisation's official site) are discovered and queried in turn within depth, query and per-level budgets, a relevance threshold and a scope lock. Findings carry source, method, time, confidence (confirmed, probable, possible, unverified, contradictory) and raw data; personal data of third parties is suppressed with a stated reason; graph, history, connector panel with per-source switches, JSON/CSV/HTML/PDF reports, audit, retention and deletion on demand. New sources: GLEIF, SEC EDGAR, Wikidata, ICIJ Offshore Leaks, PNCP, CIRCL Vulnerability-Lookup, mempool.space, Blockscout, Blockchair; with keys from the environment: SecurityTrails, Netlas, Hunter (counts), EmailRep, Brave, Google Programmable Search, Tavily, Exa, Etherscan, OpenCorporates, Companies House, OpenSanctions; Sherlock, Maigret and theHarvester when installed. See [docs/SNIPER.md](docs/SNIPER.md) |
| Accounts and usernames | Discord IDs and invites, Roblox, Telegram, Minecraft and Steam public profiles; a username across 17 sites plus offline variations; Have I Been Pwned breach names with your own key |
| News and research | `topic:` search across GDELT, Hacker News, Wikipedia/Wikidata, Crossref and OpenAlex; RSS/Atom feeds by URL |
| Website surface | robots.txt, sitemap, SEO and Open Graph, canonical, hreflang, manifest, Content-Security-Policy weak points, mixed content and a visible-text hash for change monitoring |
| Comparison | Two saved queries side by side with an explainable score (names, images, sites, links, bios, shared findings), labelled as a lead, not an identification |
| Transforms and pivot | Connectors as typed transforms from an entity, with parameters, logs, measured duration and enrichment history; plugins become transforms |
| Monitoring | Saved queries on a local schedule, differences between runs (what appeared, what disappeared, ignoring counts that drift on their own), warnings for TLS certificates and domain registrations within 30 days of expiry, in-app notifications and a webhook (Discord, Slack or JSON) for changes, failures and evidence integrity |
| Graph and board | Relationship graph with eight layouts, multi-select, pin/hide, undo/redo, minimap, matrix and timeline views, path finding, PNG/SVG/GraphML/JSON export and GraphML/JSON import; investigation board with layers and autosave |
| Analysis | Indicator extraction with refanging and provenance, correlation, analytics dashboard, typosquatting candidates (Rust) |
| Offline analysis library | 29 standard-library-only modules for operator-supplied bytes and exports: acquisition metadata, partition tables, Windows/Linux/macOS/mobile/browser artifacts, PCAP/SMB2, PDF revision chains, OCI/CloudTrail inventories and IAM policies, CAPA/SARIF/SBOM/vulnerability/bulk imports, a Ghidra bridge, incident model, hunt notebook, deletion audit and diagnostics. No network, no execution of input; index below |
| Git repository (offline) | Analyst-supplied `.git` copies only: read loose objects and pack indexes with SHA-1/SHA-256 checks and bounded delta resolution, plus HEAD, loose/packed refs and annotated tags; inventory, classify, index and query; compare two snapshots, detect changes and correlate records; validate records and verify digests (tamper evidence only, not signatures or a trust anchor); explain, export, report and track supplied snapshots. Deterministic, standard-library only, no git subprocess, no network and no attribution or people data. See [docs/GIT_REPOSITORY.md](docs/GIT_REPOSITORY.md) |
| Nmap services inventory (offline) | Read-only parsing of analyst-supplied Nmap XML: inventory, validation, compare, correlate, classify, detect changes, explain, export, report, index, integrity and manual track; no active scan. | [NMAP_SERVICES.md](docs/NMAP_SERVICES.md) |
| Endpoint inventory (offline) | Read-only reading of analyst-supplied osquery/Fleet exports (Fleet hosts JSON, osqueryi snapshots, osqueryd results logs): host inventory with provenance, package and listening-port changes between exports, shared packages, OS/exposure classes, export, report, index and integrity; people tables omitted; no host contacted. | [ENDPOINT_INVENTORY.md](docs/ENDPOINT_INVENTORY.md) |
| Database schema and grants audit (offline) | Read-only audit of an analyst-supplied catalog export (information_schema columns and table privileges, pg_roles, sqlite_master): tables, grants and roles, risky grants and roles, roles that can read credential-like columns, schema and grant changes between exports, export, report, index and integrity; no database contacted, column data never read. | [DB_AUDIT.md](docs/DB_AUDIT.md) |
| Firmware partitions and strings (offline) | Signature scan of an analyst-supplied image (uImage, TRX, SquashFS, CramFS, JFFS2, UBI, FDT, ext, Android boot, compressed streams): partitions by declared extent with nested signatures, uImage and TRX CRC32 recomputed, categorised strings with e-mails dropped and secret values masked, changes between images; nothing decompressed or executed. | [FIRMWARE.md](docs/FIRMWARE.md) |
| Temporal series (offline) | Analyst-supplied event series only: stable deduplicated inventory with separated provenance, a bounded index persisted only at an operator-supplied path, per-record validation with reason codes, SHA-256 hash-chain tamper evidence (not a signature or a trusted timestamp), deterministic rule-based classification as a lead for review, provenance-carrying explanations without causal claims, bounded JSON/CSV/Markdown export, series-only report sections and manual baseline/change tracking of supplied snapshots. Standard-library only; no live monitoring, no network, no scheduler, no attribution and no people data. See [docs/SERIES_ANALYSIS.md](docs/SERIES_ANALYSIS.md) |
| CTI bundles (offline) | Analyst-supplied STIX 2.1 bundles, MISP event exports and OpenCTI exports only: stable deduplicated inventory, deterministic classification and a bounded queryable index; object comparison, change detection and relationship/event correlation with separated provenance; per-record validation with reason codes and declared-digest tamper evidence (not a signature); provenance-carrying explanations, bounded JSON/JSON-Lines/CSV/Markdown/STIX export, selectable report sections and manual tracking of supplied snapshots. Standard-library only, with additive read-only `/api/cti-bundle/*` routes and one offline screen. No live feeds, no external CTI clients and no people data. See [docs/CTI_BUNDLES.md](docs/CTI_BUNDLES.md) |
| E-mail | .eml files and pasted headers: the Received chain with delays and the first public IP, SPF/DKIM/DMARC verdicts, Return-Path / Reply-To / DKIM / Message-ID domains that differ from the sender, display-name spoofing, disguised links and attachments (hashed, never opened) |
| E-mail and domain posture | Grade A–F for SPF, DMARC, DKIM (common selectors), DNSSEC, MTA-STS, TLS-RPT, BIMI and CAA from public DNS, mail provider and disposable-mail domains |
| Live URL check | On request: every redirect hop (status, address, server), the final page read without running it (title, forms and where a password field posts, other hosts it loads, frames, obfuscated scripts, downloads, technologies) and a screenshot from a headless Chromium or Firefox with a throwaway profile, JavaScript off unless chosen; stored with its screenshot |
| Ransomware leak sites | Whether the organisation behind a domain or CNPJ appears as a victim in ransomware groups' posts tracked by ransomware.live (same domain, same name, or only a mention in another victim's description) |
| Phishing lists | OpenPhish, Phishing Army, Block List Project and Phishing.Database downloaded whole and matched locally for domains and URLs, including names listed under the domain |
| File intelligence | ClamAV verdict for every analysed file when ClamAV is installed (clamd socket, or clamscan); readable text of Word, Excel, PowerPoint, OpenDocument, EPUB, PDF, RTF and HTML, and OCR of images and scanned PDFs when Tesseract is installed (pdftoppm from Poppler for PDF pages); bounded static analysis of PDF, OOXML/ZIP, TAR, GZIP, images, PCAP/PCAPNG, ELF, PE and Mach-O; DNS/TLS/HTTP names from captures; YARA rules; TLSH/ssdeep; EXIF with GPS; perceptual hashes (pHash/dHash) and similar images |
| GEOINT | Local world map (Natural Earth) with EXIF positions of analysed images and JPEG evidence, approximate network locations and points the analyst adds to a case, always with origin and precision; GeoJSON and KML export |
| CTI | Offline MITRE ATT&CK with case techniques and threat-actor profiles (groups ranked by techniques shared with a case, never as attribution), Sigma rules from SigmaHQ, TAXII 2.1 client, CISA KEV, NVD/EPSS/OSV, STIX 2.1 / MISP / IOC export with TLP |
| MISP and OpenCTI | Send a case to your own MISP (as an event, updated on resend) or OpenCTI (observables plus one report), and see in every multi-source search whether the value is already in your MISP events or OpenCTI observables; internal servers on private addresses are allowed when you say so |
| Plugins | Local folder, validated manifest, declared permissions, approval by code SHA-256, separate process with brokered network |
| Reports | Chosen sections, generated methodology, graph picture, custody and techniques; HTML, Markdown, JSON, CSV and browser print to PDF |
| AI assistant | Side panel (robot button) driven by the model chosen in Settings: local (Ollama, LM Studio, llama.cpp, vLLM), OpenAI-compatible (OpenRouter, OpenAI…) or Anthropic; it searches, creates cases, notes, entities and links, arranges the board and graph and opens screens, asking before destructive actions |
| AI investigator | The same model plans and chains multi-source queries on its own, within a query budget; results reach it as untrusted data; the report separates evidence (with source), inference, hypothesis and what was not confirmed |
| System | FTS5 global search with ranking, settings, activity log, module registry with capability gating |

The **module registry** is the source of truth. Modules without a tested backend
are marked `planned` and cannot be enabled; the UI does not show navigation for
them. The only planned module left is expanded media forensics (OCR, video
frames).

People are out of scope by design: no person or username search, no breach
or stealer-log data, no profile correlation. Person, username and profile
entities can be recorded by hand but are never transform inputs and never
leave in CTI exports.

## Modules and tools added in waves 1 and 2

The registry and the docs below are the index of the new work; each entry has
its own tests and a Python fallback where it touches an optional helper.

**Wave 1 — acquisition, artifacts, import/export and privacy**

| Area | Modules | Details |
| --- | --- | --- |
| Acquisition and preservation | `acquisition.py`, `bagit.py`, `browser_artifacts.py`, `deletion_audit.py` | [ACQUISITION.md](docs/ACQUISITION.md), [BAGIT.md](docs/BAGIT.md), [BROWSER_ARTIFACTS.md](docs/BROWSER_ARTIFACTS.md), [DELETION_AUDIT.md](docs/DELETION_AUDIT.md) |
| Host and document artifacts | `windows_artifacts.py`, `macos_artifacts.py`, `linux_artifacts.py`, `mobile_artifacts.py`, `partition_tables.py`, `smb_parser.py`, `pdf_revisions.py` | [WINDOWS_ARTIFACTS.md](docs/WINDOWS_ARTIFACTS.md), [MACOS_ARTIFACTS.md](docs/MACOS_ARTIFACTS.md), [LINUX_ARTIFACTS.md](docs/LINUX_ARTIFACTS.md), [MOBILE_ARTIFACTS.md](docs/MOBILE_ARTIFACTS.md), [PARTITION_TABLES.md](docs/PARTITION_TABLES.md), [SMB_PARSER.md](docs/SMB_PARSER.md), [PDF_REVISIONS.md](docs/PDF_REVISIONS.md) |
| Import and export | `bulk_import.py`, `capa_import.py`, `vuln_import.py`, `reverse_export.py`, `sarif_code.py`, `sbom.py`, `sigma_validator.py`, `oci_inventory.py`, `cloud_audit.py` | [BULK_IMPORT.md](docs/BULK_IMPORT.md), [CAPA_IMPORT.md](docs/CAPA_IMPORT.md), [VULN_IMPORT.md](docs/VULN_IMPORT.md), [REVERSE_EXPORT.md](docs/REVERSE_EXPORT.md), [SARIF_CODE.md](docs/SARIF_CODE.md), [SBOM.md](docs/SBOM.md), [SIGMA_VALIDATOR.md](docs/SIGMA_VALIDATOR.md), [OCI_INVENTORY.md](docs/OCI_INVENTORY.md), [CLOUD_AUDIT.md](docs/CLOUD_AUDIT.md) |
| Cases and investigations | `incident_model.py`, `hunt_notebook.py`, `pcap_offline.py` | [INCIDENT_MODEL.md](docs/INCIDENT_MODEL.md), [HUNT_NOTEBOOK.md](docs/HUNT_NOTEBOOK.md), [PCAP_OFFLINE.md](docs/PCAP_OFFLINE.md) |
| Privacy, limits and offline mode | `redaction.py`, `offline_guard.py`, `parser_cache.py`, `parser_limits.py`, `schema_audit.py` | [SECURITY.md](docs/SECURITY.md), [OFFLINE_GUARD.md](docs/OFFLINE_GUARD.md), [PARSER_CACHE.md](docs/PARSER_CACHE.md), [PARSER_LIMITS.md](docs/PARSER_LIMITS.md), [SCHEMA_AUDIT.md](docs/SCHEMA_AUDIT.md) |
| Interface | `web/a11y.js`, `web/hexview.js` and their styles, `web/views-ops.js` | [ACCESSIBILITY.md](docs/ACCESSIBILITY.md), [A11Y_AUDIT_TOOL.md](docs/A11Y_AUDIT_TOOL.md), [HEX_VIEWER.md](docs/HEX_VIEWER.md), [UI_UTILITIES_VIEWS.md](docs/UI_UTILITIES_VIEWS.md) |

**Wave 2 — runtime hardening, operator tools and interface polish**

| Area | Modules / tools | Details |
| --- | --- | --- |
| Runtime and API | `workspace.py` search, `monitoring.py` schedules, `intel.py`, `sniper/engine.py`, `sniper/connectors_*`, `validation.py`, `cli.py`, `api.py`, `net.py` | [WORKSPACE_SEARCH.md](docs/WORKSPACE_SEARCH.md), [MONITORING_SCHED.md](docs/MONITORING_SCHED.md), [INTEL_RUNTIME_IMPROVEMENTS.md](docs/INTEL_RUNTIME_IMPROVEMENTS.md), [SNIPER_ENGINE_IMPROVEMENTS.md](docs/SNIPER_ENGINE_IMPROVEMENTS.md), [SNIPER_CONNECTORS_IMPROVEMENTS.md](docs/SNIPER_CONNECTORS_IMPROVEMENTS.md), [VALIDATION_LAYER.md](docs/VALIDATION_LAYER.md), [CLI_UX.md](docs/CLI_UX.md), [API_ROUTES_IMPROVEMENTS.md](docs/API_ROUTES_IMPROVEMENTS.md), [NET_HARDENING.md](docs/NET_HARDENING.md) |
| CTI, reporting and transforms | `modules/yara_engine.py`, `modules/sigma.py`, `reporting.py`, `cti_export.py`, `cti_platforms.py`, `transforms.py` | [YARA_ENGINE_IMPROVEMENTS.md](docs/YARA_ENGINE_IMPROVEMENTS.md), [SIGMA_VALIDATOR.md](docs/SIGMA_VALIDATOR.md), [REPORTING_IMPROVEMENTS.md](docs/REPORTING_IMPROVEMENTS.md), [CTI_EXPORT.md](docs/CTI_EXPORT.md), [CTI_PLATFORMS_IMPROVEMENTS.md](docs/CTI_PLATFORMS_IMPROVEMENTS.md), [TRANSFORMS_IMPROVEMENTS.md](docs/TRANSFORMS_IMPROVEMENTS.md) |
| Native helpers and packaging | `native/` C, C++ and Rust with Python fallbacks, `tools/build_zipapp.py`, `tools/check_fixtures.py`, `tools/check_test_count_docs.py`, `garbage_intel/fixture_audit.py` | [NATIVE_FALLBACKS.md](docs/NATIVE_FALLBACKS.md), [NATIVE_BUILD.md](docs/NATIVE_BUILD.md), [BUILD_ZIPAPP_IMPROVEMENTS.md](docs/BUILD_ZIPAPP_IMPROVEMENTS.md), [FIXTURE_CHECK_TOOL.md](docs/FIXTURE_CHECK_TOOL.md), [CI_WORKFLOW.md](docs/CI_WORKFLOW.md), [TEST_COVERAGE.md](docs/TEST_COVERAGE.md) |
| Operator tools (`tools/`) | `benchmark.py`, `config_validator.py`, `evidence_export.py`, `log_viewer.py`, `migration_helper.py`, `release_manifest.py`, `security_scan.py`, `build_world_map.py`, `run.sh`/`run.ps1` | [BENCHMARK_TOOL.md](docs/BENCHMARK_TOOL.md), [CONFIG_VALIDATOR_TOOL.md](docs/CONFIG_VALIDATOR_TOOL.md), [EVIDENCE_EXPORT_TOOL.md](docs/EVIDENCE_EXPORT_TOOL.md), [LOG_VIEWER_TOOL.md](docs/LOG_VIEWER_TOOL.md), [MIGRATION_HELPER_TOOL.md](docs/MIGRATION_HELPER_TOOL.md), [RELEASE_MANIFEST.md](docs/RELEASE_MANIFEST.md), [SECURITY_TOOLING.md](docs/SECURITY_TOOLING.md), [WORLD_MAP_TOOL.md](docs/WORLD_MAP_TOOL.md), [RUN_SCRIPTS.md](docs/RUN_SCRIPTS.md) |
| Interface | `web/forms.js`, `web/i18n.js`, `web/keyboard.js`, `web/print.css`, `web/responsive.css`, `web/tools.js`, graph views and layouts | [UI_FORMS.md](docs/UI_FORMS.md), [UI_I18N.md](docs/UI_I18N.md), [UI_KEYBOARD.md](docs/UI_KEYBOARD.md), [UI_PRINT.md](docs/UI_PRINT.md), [UI_RESPONSIVE.md](docs/UI_RESPONSIVE.md), [UI_GRAPH_PERF.md](docs/UI_GRAPH_PERF.md), [UI_CONTRAST.md](docs/UI_CONTRAST.md), [UI_NAV_ROUTING.md](docs/UI_NAV_ROUTING.md) |

## Quick start

Clone the repository and run from its root.

Linux/macOS:

```sh
./scripts/run.sh doctor
./scripts/run.sh init
./scripts/run.sh serve --port 8765
```

Windows PowerShell:

```powershell
.\scripts\run.ps1 doctor
.\scripts\run.ps1 init
.\scripts\run.ps1 serve --port 8765
```

Open <http://127.0.0.1:8765/>. The same server exposes the JSON API at
`/api`. The server binds to loopback only and has no authentication.

Equivalent direct invocation:

```sh
python3 -m garbage_intel doctor
python3 -m garbage_intel init
python3 -m garbage_intel serve --port 8765
```

Select a different database with `--database PATH` or `GARBAGE_DATABASE`.
Evidence bytes are stored next to the database by default.

### In its own window

```sh
python3 -m garbage_intel app
```

`app` serves the same interface on a free loopback port and opens it in a
window of its own, not a browser tab; closing the window stops it. It uses
[pywebview](https://pywebview.flowrl.com/) when installed (`pip install
pywebview`; a native window on the system's web engine), otherwise a
Chrome, Chromium, Edge, Brave or Vivaldi window in app mode with its own
profile next to the database, otherwise the default browser. Force one with
`--engine webview|browser|none`.

### Zipapp

```sh
python3 tools/build_zipapp.py
python3 dist/garbage.pyz doctor
python3 dist/garbage.pyz serve --port 8765
```

The build refuses to overwrite an existing output; pass `--output PATH` for a
new artifact. The zipapp still requires Python 3.10+ on the target machine.

## Using the interface

- **Overview** — counts, recent activity, case health and quick entry points.
- **Investigations** — create, edit, close and reopen cases; each case file has
  observations, sources, entities, evidence, indicator, timeline, report, board
  and graph tabs. **Coverage review** lists factual attention items such as
  observations without a source, unverified evidence or unassessed indicators;
  it is not a risk score.
- **Entities** — canonical records shared across cases, with aliases, source
  links and relationships.
- **Indicators** — extracted values grouped by type, with provenance and analyst
  assessment. **Text triage** (`T`) extracts indicators from pasted text in
  memory without storing it. **Inspect value** explains one URL, address, CIDR,
  domain, hash, email, ASN or filename and lists exact local matches,
  co-occurring values and structural domain lookalikes with a Rust fast path.
  **Cross-source matches** show observation count,
  independent source count and a corroboration strength. Matches are not
  reputation verdicts.
- **File intelligence** — select or drop a file up to 4 MiB; documents show their
  text in a searchable panel (copy, download as .txt) and the indicators inside
  it. OCR is optional: install `tesseract` (with the `por` language for
  Portuguese) and Poppler's `pdftoppm`, or point `GARBAGE_TESSERACT` /
  `GARBAGE_PDFTOPPM` at them; files also go through ClamAV when it is
  installed: a running `clamd` (local socket or `tcp://127.0.0.1:3310`, or
  `GARBAGE_CLAMD`) answers in milliseconds, otherwise `clamscan` is used
  (`GARBAGE_CLAMSCAN`); run `freshclam` to keep its signatures current; results include
  hashes, format, entropy, strings, metadata, structure, findings, binary
  hardening markers, PCAP/PCAPNG protocol and name triage, and embedded
  indicators. An analysis can be attached to an open case as evidence.
- **Evidence** — upload with acquisition context, verify integrity, preview
  supported images.
- **Sources** — record where material came from and how it was obtained.
- **Boards** — arrange entity-backed cards and notes, connect them, group them
  into layers and export the board as SVG.
- **Graph** — a tab next to Search that fills the screen. Entities are cards
  (icon, kind, name) that open on click to show what is recorded; edges are
  curves between cards. A dock on the right appears on hover: graph types
  (keys 1–8), settings, actions, the selected entity and the shortcut list
  (N or double-click: new entity, L: link two cards, X: expand a domain or IP
  into its addresses, mail and name servers, AS and recent passive DNS — Shift+X
  goes two levels —, E: open cards, F: fit,
  D: keep the dock open). Every finding on the search screen is a box with a
  **+** that puts it on the graph, linked to the searched artifact, and opens
  the graph on it.
- **Threat intel** — view the cached CISA KEV catalogue and refresh it
  explicitly. Page loads never contact CISA.
- **Modules / Settings** — inspect capability state, storage and preferences.
- **Assistant** — the robot button in the corner opens a side panel. Add an
  OpenRouter key and pick a model (only models that accept tools are listed);
  then ask in plain language. The model works only through the workstation's
  own actions, so it has the same limits (no people search). Each action shows
  in the conversation; deleting waits for **Permitir**. Messages and action
  results go to OpenRouter and the chosen model.
- **Command palette** (`Ctrl/⌘ K` or `/`) — search local records or run quick actions
  such as creating a case, registering an entity, adding evidence and switching density.
- **Display menu** (◐) — persist theme, comfortable/compact density and reduced motion
  without opening Settings.
- **Keyboard shortcuts** (`?`) — search, new case, refresh and dialog controls.
- **Mobile navigation** — a slide-out drawer keeps every module reachable on small screens;
  dialogs become bottom sheets and tables scroll horizontally.

Closed or cancelled cases are read-only until reopened. Actions that mutate a
case report structured errors rather than silently succeeding.

## Indicator precision

- Common defanged notation (`hxxp`, `[.]`, `(.)`, `[:]`, `[at]`) is refanged
  before matching. Text triage reports whether the input was defanged.
- The host inside a URL or email is not emitted as a second domain indicator.
  The URL or email is the observed value, and duplication would inflate counts.
- A final label that is a common non-TLD file suffix (`report.pdf`, `image.png`)
  is treated as a filename, not a domain. Real TLDs such as `.zip`, `.md`, `.sh`
  and `.py` are not excluded.
- IPv6 and CIDR candidates are validated with `ipaddress`; clock times, MAC
  addresses and malformed ranges are rejected. IPv4-mapped IPv6 stays one
  value instead of becoming a bogus IPv6 fragment plus an IPv4 address.
- Bracketed IPv6 URLs keep their brackets when canonicalized, and scoped
  link-local values keep their zone for inspection.
- Correlation counts distinct observations and distinct source references.
  Two observations from the same source are not called independent evidence.
- All values remain syntactic. No DNS, WHOIS, reputation or attribution lookup
  is performed by the indicator tools.

## File intelligence limits

- 4 MiB decoded input.
- Base64 body up to 6 MiB; invalid base64 is rejected.
- 500 archive members listed, 1 MiB GZIP preview, 150 strings, 96 sections and
  80 imports.
- Nothing is executed, emulated, mounted or extracted. Archive path traversal
  and macros are reported, not followed.
- Binary parsing is header/section oriented; it is not disassembly, malware
  detonation or a safety verdict.
- Embedded indicators are syntactic string matches. They are not checked
  against reputation services and do not imply attribution.

## CLI

```sh
python3 -m garbage_intel init
python3 -m garbage_intel investigation create --name "Example investigation"
python3 -m garbage_intel investigation list
python3 -m garbage_intel observation add \
  --investigation-id INVESTIGATION_ID \
  --title "Public notice" \
  --content "A concise description." \
  --source-reference "https://example.org/notice" \
  --collection-basis public \
  --observed-at "2025-01-02T03:04:05Z"
python3 -m garbage_intel report --investigation-id INVESTIGATION_ID --format html
```

Collection basis must be `public`, `authorized` or `user-provided`. Reports are
escaped and printable. CSV exports prefix formula-like cells.

Backup and restore:

```sh
python3 -m garbage_intel backup --output archive.json
python3 -m garbage_intel --database restored.sqlite3 import --input archive.json
```

JSON imports are capped at 10 MiB, fully validated before changes, transactional
and refuse to overwrite existing records. SQLite backups are also available with
`backup --format sqlite`. Both formats refuse to replace an existing file.

CISA KEV:

```sh
python3 -m garbage_intel intel kev refresh
python3 -m garbage_intel intel kev status
python3 -m garbage_intel intel kev list --search "Example Vendor"
```

The connector uses the fixed public CISA feed, a 10-second timeout, a 10 MiB
response cap, HTTPS CISA-host redirects and a 15-minute freshness window.
`--force` bypasses the window but still performs one request. It does not scan
targets or take action.

Single-file hashing and document metadata (read-only):

```sh
python3 -m garbage_intel forensics hash-file \
  --investigation-id INVESTIGATION_ID --path /path/to/authorized/evidence.bin
python3 -m garbage_intel forensics document-metadata --path /path/to/document.pdf
```

## Architecture

```text
web/ (vanilla JS) ── same-origin JSON ──> garbage_intel/api.py
                                              │
                                              ├─ validation + module gate
                                              ├─ store / entities / sources / evidence / boards
                                              ├─ modules/ (indicators, hardening, lookalikes, imaging, file_intel, kev, connectors)
                                              ├─ offline libraries/ (29 stdlib-only readers, see the index above)
                                              ├─ optional native/ C, C++ and Rust helpers
                                              └─ SQLite + evidence files
```

- No framework, bundler or CDN.
- SQLite migrations are additive; schema version 20 adds the Sniper cascade-search tables and version 21 the OSINT Investigation and authorized registry tables. An existing database is copied to `<db>.pre-migration-<stamp>.sqlite3` before any migration runs.
- The HTTP server enforces loopback Host/Origin, a strict CSP, `no-store`,
  `nosniff`, `no-referrer` and bounded bodies.
- Reports and UI escape record content.

See [ARCHITECTURE.md](docs/ARCHITECTURE.md) and
[DATABASE_SCHEMA.md](docs/DATABASE_SCHEMA.md).

## Testing

```sh
python3 -m unittest discover -s tests -v
python3 -m compileall -q garbage_intel tests
for f in web/*.js; do node --check "$f"; done
```

Local helper commands (no network):

```sh
python3 tools/check_fixtures.py
python3 -m unittest tests.test_sbom -v   # any single module, e.g. test_pcap_offline
python3 tools/build_world_map.py <land.geojson> <borders.geojson> web/world.json
```

Current result (2026-12-03): **5296 tests run, OK (49 skipped)** — 5247 executed
and passed. The remaining 49 skips depend on optional native/platform tooling
(the PowerShell launcher cases need `pwsh`/`powershell`, which is not installed
on this host).
The active tests include an end-to-end run of a whole case over HTTP and a
contract check between the web interface and the API routes.
`tools/a11y_audit.js` audits every screen in a real browser for names, labels,
contrast, ids and headings. See [TESTING.md](docs/TESTING.md) for the list of
skipped tests and for what is and is not verified.

Optional native helpers:

```sh
make -C native
make -C native check
```

Builds are optional; a missing library automatically uses the tested Python
fallback. See [native/README.md](native/README.md).

## Security and limitations

- Loopback only; no authentication, TLS or CSRF token. Do not expose it.
- No encryption at rest. Protect the database and evidence directory.
- Static analysis is not antivirus and does not prove a file is safe.
- Passive network sources (registries, certificate logs, reputation services)
  are on for a new workspace: they receive the value you search. Turn them off
  in Configurações › Conectores. Sources that contact the target itself have a
  second switch, off by default. Keys are stored locally and never returned by
  the API.
- Plugins run in a separate process with brokered network access. That is
  containment, not a sandbox: approve only code you have read.
- The custody log is hash-chained, which shows tampering inside the
  database; it is not a digital signature or a trusted timestamp.
- Monitors run only while `garbage serve` is running.
- Native helpers are optional and loaded only from an explicit build directory
  or `GARBAGE_NATIVE_DIR`; they are never downloaded. Missing, mismatched or
  malformed libraries fall back to Python. Native code does not execute input,
  open files or use the network.
- The reference product is **OpenArchive X** (openarchivex.net). GARBAGE
  adopts its architecture for infrastructure and threats, and refuses its
  people, breach and stealer-log features. See
  [OPENARCHIVE_FEATURE_MATRIX.md](docs/OPENARCHIVE_FEATURE_MATRIX.md).

Report vulnerabilities privately; see [SECURITY.md](docs/SECURITY.md).

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [OpenArchive feature matrix](docs/OPENARCHIVE_FEATURE_MATRIX.md)
- [Roadmap and phase status](docs/ROADMAP.md)
- [API reference](docs/API_REFERENCE.md)
- [Database schema](docs/DATABASE_SCHEMA.md)
- [Module development](docs/MODULE_DEVELOPMENT.md)
- [Testing](docs/TESTING.md)
- [Security](docs/SECURITY.md)
- [Installation](docs/INSTALLATION.md)
- [Development](docs/DEVELOPMENT.md)
- [Development status](DEVELOPMENT_STATUS.md)
- [Sniper: cascade OSINT search and API key setup](docs/SNIPER.md)
- [OSINT Investigation](docs/OSINT_INVESTIGATION.md)
- [Authorized people registry](docs/PERSON_REGISTRY.md)
- [Offline module and tool index](#offline-module-and-tool-index)
- [OSINT/CTI expansion plan](docs/PLANO_OSINT_CSINT.md)
- [Tool catalogue and scope](docs/CATALOGO_FERRAMENTAS.md)

### Offline module documents

- [Acquisition metadata](docs/ACQUISITION.md) · [BagIt transfer](docs/BAGIT.md) · [Browser artifacts](docs/BROWSER_ARTIFACTS.md)
- [Linux artifacts](docs/LINUX_ARTIFACTS.md) · [macOS artifacts](docs/MACOS_ARTIFACTS.md) · [Mobile artifacts](docs/MOBILE_ARTIFACTS.md) · [Windows artifacts](docs/WINDOWS_ARTIFACTS.md)
- [Partition tables](docs/PARTITION_TABLES.md) · [PCAP/PCAPNG](docs/PCAP_OFFLINE.md) · [SMB2/SMB3](docs/SMB_PARSER.md) · [PDF revisions](docs/PDF_REVISIONS.md)
- [OCI inventory](docs/OCI_INVENTORY.md) · [Cloud audit](docs/CLOUD_AUDIT.md)
- [Bulk import](docs/BULK_IMPORT.md) · [CAPA import](docs/CAPA_IMPORT.md) · [Ghidra bridge](docs/REVERSE_EXPORT.md) · [SARIF code](docs/SARIF_CODE.md) · [SBOM](docs/SBOM.md) · [Sigma validator](docs/SIGMA_VALIDATOR.md) · [Vulnerability import](docs/VULN_IMPORT.md)
- [Deletion audit](docs/DELETION_AUDIT.md) · [Hunt notebook](docs/HUNT_NOTEBOOK.md) · [Incident model](docs/INCIDENT_MODEL.md) · [Offline guard](docs/OFFLINE_GUARD.md)
- [Parser cache](docs/PARSER_CACHE.md) · [Parser limits](docs/PARSER_LIMITS.md) · [Schema audit](docs/SCHEMA_AUDIT.md)
- [CTI export labelling](docs/CTI_EXPORT.md) · [Operator tools](docs/FERRAMENTAS_OPERADOR.md) · [Hex viewer](docs/HEX_VIEWER.md) · [Accessibility](docs/ACCESSIBILITY.md)
- [Git repository (domain closure)](docs/GIT_REPOSITORY.md) · [Git model](docs/GIT_MODEL.md) · [Git objects](docs/GIT_OBJECTS.md) · [Git refs](docs/GIT_REFS.md) · [Git inventory](docs/GIT_INVENTORY.md) · [Git compare](docs/GIT_COMPARE.md) · [Git integrity](docs/GIT_INTEGRITY.md) · [Git reporting](docs/GIT_REPORTING.md)
- [Temporal series (domain closure)](docs/SERIES_ANALYSIS.md) · [Series primitives](docs/SERIES_COMMON.md) · [Series inventory](docs/SERIES_CATALOG.md) · [Series index](docs/SERIES_INDEX.md) · [Series validation](docs/SERIES_VALIDATION.md) · [Series integrity](docs/SERIES_INTEGRITY.md) · [Series classifier](docs/SERIES_CLASSIFIER.md) · [Series explanation](docs/SERIES_EXPLAIN.md) · [Series export](docs/SERIES_EXPORT.md) · [Series reports](docs/SERIES_REPORT.md) · [Series watch](docs/SERIES_WATCH.md)
- [CTI bundles (domain closure)](docs/CTI_BUNDLES.md) · [Bundle model](docs/CTI_BUNDLE_MODEL.md) · [Bundle readers](docs/CTI_BUNDLE_READER.md) · [CTI inventory](docs/CTI_BUNDLE_INVENTORY.md) · [CTI compare](docs/CTI_BUNDLE_COMPARE.md) · [CTI integrity](docs/CTI_BUNDLE_INTEGRITY.md) · [CTI reporting](docs/CTI_BUNDLE_REPORTING.md)

## Licence and provenance

See the repository licence. GARBAGE is an independent implementation; no
OpenArchive (Save or X) source code is included. Names and links are used only
for identification and comparison. Data that GARBAGE ships or downloads keeps
its own terms: MITRE ATT&CK, SigmaHQ rules (Detection Rule License 1.1) and
Natural Earth (public domain).
