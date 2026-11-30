# Stage 01 (Fase C) — Reviewer R4: feasibility-ranked backlog for Stage 002+

Scope: reviewer only. No source, docs, tests or git index were modified. The single
output of this review is this file.

Evidence base read: `docs/implementation/FEATURE_STATUS.json` (generated
2026-11-30T04:33:57+00:00), `docs/implementation/MASTER_ROADMAP.md`,
`README.md`, `docs/DEVELOPMENT.md`, `docs/ARCHITECTURE.md`,
`docs/DATABASE_SCHEMA.md`. Supporting context only (not modified):
`.orchestra/results/stage01/corrections.json`, `debug-10.md`, several
`agent-*-classification.md` files, `docs/MODULE_DEVELOPMENT.md`,
`docs/ROADMAP.md`, `garbage_intel/offline_guard.py`.

## Verdict

**Stage 01 is sound and can proceed, with one numerical correction and one
planning correction.** The audit is internally consistent: 732 capabilities,
each with 81 backlog proposal IDs (59,292 proposals), 61 domains of 12 verbs,
and the declared status counts in `FEATURE_STATUS.json` match the file exactly
(`partial` 360, `planned` 148, `existing` 181, `needs_research` 43; 20 debug
corrections recorded).

Two corrections for the orchestrator:

1. **"540 open capabilities" is wrong; the authoritative figure is 551.**
   `360 partial + 148 planned + 43 needs_research = 551`, and
   `732 - 181 existing = 551`. Both the `MASTER_ROADMAP.md` section headers
   (61 domains, sums to 551) and the JSON list enumerate exactly 551 open
   capabilities with zero missing or duplicate entries. The same error appears
   in `.orchestra/results/stage01/debug-10.md` ("61 MASTER_ROADMAP domain
   groups (540 open capabilities)"). Stage 002+ should plan against **551**;
   the 11-capability shortfall is an arithmetic error, not a filtered set.
2. **`needs_research` mostly means "external tool licence/availability could
   not be verified offline", not "infeasible".** The debug corrections D09/D10
   were right about missing implementations and right to harmonise statuses,
   but a feasibility review must separate *tool absence* from *format
   infeasibility*. Three entire `needs_research` families (MISP 3, VQL 10 of
   12, OpenAPI 12) and two SAST verbs can be delivered as pure stdlib readers
   of operator-supplied exports. Only 50 of 551 open capabilities genuinely
   depend on an absent external engine, decoder or cryptographic primitive.

Under the repository's hard constraints (Python 3.10+ stdlib only, offline, no
execution of input, 4 MiB/10 MiB bounds, loopback-only, no people/breach/
stealer-log scope), the dominant feasible pattern is: **one new bounded reader
per data format + the same twelve generic record operations** (acompanhar,
classificar, comparar, correlacionar, detectar alterações, explicar, exportar,
gerar relatório, indexar, inventariar, validar, verificar integridade). A
single module therefore closes up to 12 capabilities, not one. Prioritise
domains by `(capabilities closed ÷ reader effort)` and by how many capabilities
are currently `planned` (zero code) rather than `partial` (generic glue only).

## Feasibility summary

Classification rule applied to every one of the 551 open capabilities:

- `stdlib-feasible` — the data can be supplied by the operator as bytes/exports
  and the verb is a pure function over parsed records using `json`, `xml`,
  `zlib`, `hashlib`, `struct`, `sqlite3` (read-only), `email`, `statistics`,
  `re` or `dataclasses`. No socket, no subprocess, no eval, no third-party model.
- `external-dependent` — producing or interpreting the data inherently needs
  an absent tool/model/primitive: OCR engine (Tesseract), video/audio decoder
  (FFmpeg), memory framework (Volatility 3 with profiles), a source-language
  AST tool (Semgrep/Bandit), a live VQL/Rekor endpoint, or ECDSA verification
  for transparency-log signed entry timestamps.
- `blocked` — policy-forbidden or mathematically impossible under the above
  rule. **No currently-open capability is `blocked` as classified**: the
  people/username/breach/stealer-log features are already absent from the open
  set (refused, not pending, per `README.md:56-59` and `ARCHITECTURE.md:233`).
  Blocked *interpretations* are listed as rejections below.

| Class | Capabilities | Share | Notes |
|---|---:|---:|---|
| stdlib-feasible | 501 | 90.9% | Includes all 148 `planned`, most 360 `partial`, and 35 of 43 `needs_research` |
| external-dependent | 50 | 9.1% | 36 media (OCR 12, Vídeo 12, Áudio 12), Memória 6, Resposta endpoint 2, SAST 2, Transparência 4 |
| blocked | 0 | 0% | See `## Rejection flags` for 11 capability *variants* that must be rejected or scope-reduced |
| **Total open** | **551** | 100% | 360 partial + 148 planned + 43 needs_research |

Status-to-class cross-check (computed, not estimated):

| Source status | Open | Feasible | External |
|---|---:|---:|---:|
| partial | 360 | 354 | 6 (Memória) |
| planned | 148 | 112 | 36 (OCR/Vídeo/Áudio) |
| needs_research | 43 | 35 | 8 (Resposta endpoint 2, SAST 2, Transparência 4) |

Per-domain accounting (all 61 domains; E = stdlib-feasible, X = external-dependent):

| Domain | stdlib-feasible | external-dependent | External verbs |
|---|---:|---:|---|
| Anomalias | 9 | 0 | — |
| Artefatos Windows | 12 | 0 | — |
| Auditoria de banco | 12 | 0 | — |
| CI/CD | 10 | 0 | — |
| Capacidades de malware | 8 | 0 | — |
| Carving | 12 | 0 | — |
| Cloud AWS | 6 | 0 | — |
| Cloud Azure | 5 | 0 | — |
| Cloud GCP | 7 | 0 | — |
| Configuração segura | 11 | 0 | — |
| Containers OCI | 7 | 0 | — |
| DAST | 12 | 0 | — (captured responses only; live scanning rejected) |
| DNS | 9 | 0 | — |
| Dependências | 6 | 0 | — |
| Disco | 3 | 0 | — |
| Documentos | 7 | 0 | — |
| E-mail | 7 | 0 | — (technical headers only; no person correlation) |
| Engenharia reversa | 6 | 0 | — |
| Executáveis | 10 | 0 | — |
| Firmware | 12 | 0 | — |
| Gestão de vulnerabilidades | 4 | 0 | — |
| Git e histórico | 12 | 0 | — |
| IAM organizacional | 8 | 0 | — |
| IDS | 9 | 0 | — |
| IaC | 6 | 0 | — (bounded YAML subset, no PyYAML) |
| Integridade Git | 12 | 0 | — |
| Inventário de serviços | 12 | 0 | — |
| Inventário endpoint | 12 | 0 | — |
| Kubernetes | 7 | 0 | — |
| Licenças | 7 | 0 | — |
| Linux forensics | 12 | 0 | — |
| MISP | 12 | 0 | — (all 3 `needs_research` reclassified feasible) |
| Memória | 6 | 6 | acompanhar, comparar, correlacionar, detectar alterações, explicar, indexar |
| Metadados de rede | 10 | 0 | — |
| Mídia | 12 | 0 | — (EXIF/XMP/IPTC; OCR stays in the OCR family) |
| OCR | 0 | 12 | all 12 (Tesseract absent; `media-forensics` stays `planned`) |
| Observabilidade | 12 | 0 | — |
| OpenCTI | 10 | 0 | — |
| PCAP | 8 | 0 | — |
| Postura cloud | 2 | 0 | — |
| Resposta endpoint | 10 | 2 | acompanhar, correlacionar |
| SAST | 10 | 2 | acompanhar, classificar |
| SBOM CycloneDX | 4 | 0 | — |
| SBOM SPDX | 4 | 0 | — |
| STIX/TAXII | 11 | 0 | — |
| Segredos em código | 7 | 0 | — |
| Segurança de IA | 12 | 0 | — (static prompt/filter definitions only; live red-teaming rejected) |
| Sigma | 1 | 0 | — |
| Supply chain | 2 | 0 | — |
| TLS | 11 | 0 | — (own bounded DER parser; repo already has one for the TLS connector) |
| Testes de API | 12 | 0 | — (spec + captured responses only; Schemathesis live runs rejected) |
| Threat modeling | 12 | 0 | — |
| Timeline forense | 5 | 0 | — |
| Transparência | 8 | 4 | acompanhar, detectar alterações, validar, verificar integridade |
| Vulnerabilidades | 7 | 0 | — |
| Vídeo | 0 | 12 | all 12 (FFmpeg absent) |
| Windows Event Logs | 8 | 0 | — |
| Windows Registry | 9 | 0 | — |
| YARA | 12 | 0 | — |
| macOS forensics | 12 | 0 | — |
| Áudio | 0 | 12 | all 12 (FFmpeg absent) |

## Priority domains

Ranking uses capabilities closed per new module, current `planned` share,
reader complexity and reuse of existing helpers. All five are `stdlib-feasible`.
Following `ARCHITECTURE.md:102-105` and the 29 wave-1 offline libraries, these
should land **first as flat `garbage_intel/<name>.py` libraries with no HTTP
routes, no registry row and no schema migration**. Add API/UI only in a later
stage, after the parser has fixture tests.

### P1 — Git objects, refs and packs (33 capabilities, 12 of them with zero code)

- **Capabilities closed:** all 12 `Integridade Git` (every verb is `planned`,
  no implementation — `agent-17-classification.md` found only backlog text);
  12 `Git e histórico` (11 partial + `indexar` planned); 7 `Segredos em código`;
  2 `Supply chain`. Combined: 33.
- **Proposed module:** `garbage_intel/git_objects.py`. Bounded readers for
  loose objects (`zlib` + SHA-1/SHA-256 header check), `packed-refs` and
  symbolic refs, pack index v2 (fanout/checksum bounds), pack object headers
  and bounded OFS_DELTA/REF_DELTA resolution. Pure functions:
  `inventory`, `classify`, `compare`, `correlate`, `diff`, `explain`, `export`,
  `report`, `index_records`, `validate`, `verify_integrity`,
  `scan_history_for_secrets`. Accept operator-supplied bytes or an explicitly
  bounded operator directory — **never call `git fsck` as a subprocess**; the
  backlog's `git fsck` tool label is an external dependency we can replace.
- **Required tests:** `tests/test_git_objects.py` — synthetic blob/tree/commit/
  tag objects with matching SHA-1, corrupted SHA and zlib-bomb rejection,
  packed-refs/symbolic refs, pack idx v2 fanout and trailing-checksum bounds,
  delta chains with depth limit, dangling/missing object findings, malformed
  headers, 4 MiB cap, all nine proposal export formats, secret-scan false
  positives and a no-socket/no-subprocess assertion via `offline_guard`.
- **API/UI integration needs:** none initially (offline library precedent).
  Optional later: routes under a new `git-integrity` registry row seeded
  `planned`, surfaced through the existing `web/views-ops.js` panel — no new
  `web/views-*.js` file, therefore no `index.html` `<script defer>` or
  `_STATIC_FILES` edit. No additive migration unless results must persist.
- **Dependencies:** none new. Reuses `parser_limits.py`, `offline_guard.py`,
  `parser_cache.py`, `reporting.py`; upstream of `Segredos em código` and
  `Supply chain`; complements existing `iac_code_audit.py:1996` `parse_git_diff`
  and `local_app_artifacts.py:531` `parse_git_log` (text-only today).

### P2 — STIX / MISP / OpenCTI bundle reader (33 capabilities)

- **Capabilities closed:** `STIX/TAXII` 11 (incl. `comparar` planned), `MISP` 12
  (incl. the 3 `needs_research` indexar/inventariar/verificar integridade),
  `OpenCTI` 10 (incl. `comparar` and `explicar` planned). Combined: 33. Directly
  closes the documented "bulk import of STIX bundles and MISP events not
  delivered" gap (`docs/ROADMAP.md`, Phase 4).
- **Proposed module:** `garbage_intel/cti_bundle_import.py`, with a thin
  `garbage_intel/misp_events.py` for event/taxonomy normalisation. Operator
  supplies STIX 2.1 JSON bundles, TAXII collection dumps, MISP event JSON and
  taxonomy vocabularies; the reader emits normalised SDO/SCO/relationship and
  event/attribute records. **PyMISP is not required**: MISP events are JSON and
  can be read with `json` + a bounded field allowlist.
- **Required tests:** `tests/test_cti_bundle_import.py` and
  `tests/test_misp_events.py` — malformed/truncated JSON, unknown STIX types,
  relationships with missing targets, marking/TLP scope, bundle SHA-256
  verification, event/taxonomy dedup, before/after bundle diff, spec-conformance
  subset checks, 10 MiB import cap, FTS indexing of parsed records, no network
  (TAXII adapter stays read-only and is not invoked).
- **API/UI integration needs:** none initially. If later exposed, reuse the
  existing `cti` module gate and `web/views-ops.js`; do not add routes to
  `modules/taxii.py` (its docstring deliberately makes it read-only).
- **Dependencies:** reuses `cti_export.py` (`classification_to_tlp`,
  `pattern_values`), `modules/attack.py` bounded `parse_bundle`,
  `modules/taxii.py` stored objects; downstream of `Supply chain` and
  `Threat modeling` STIX export. No new schema if results stay in memory.

### P3 — Nmap / discovery-result XML (12 capabilities)

- **Capabilities closed:** all 12 `Inventário de serviços` — currently **all
  `planned`**, i.e. the cheapest full-domain win. Agent 18/notes confirm no
  `<host>`/`<port>` parser exists and that "offline parse+verify of an
  operator's own Nmap XML is in scope" while active port verification stays
  behind `intel.allow_target_contact`.
- **Proposed module:** `garbage_intel/service_inventory.py`. `xml.etree.ElementTree`
  with entity expansion and DTD disabled; read `<host>`, `<address>`,
  `<ports>/<port>/<service>`, `<os>`, `<hostscript>`, `<runstats>` and
  `nmaprun` arguments. Same twelve pure verbs over normalised
  host/port/service records.
- **Required tests:** `tests/test_service_inventory.py` — operator-supplied XML
  fixtures (no scan), XXE/entity-expansion and oversized-attribute rejection,
  4 MiB cap, truncated XML, hosts without ports, duplicate hosts and stable
  dedup keys, per-field source references, diff between two runs, all export
  formats, no-network assertion.
- **API/UI integration needs:** none initially; optional ops panel later.
  Explicitly document that no active port verification, target contact or
  `nmap` subprocess occurs.
- **Dependencies:** none new; shares record shapes with `IDS` and
  `Metadados de rede` (Suricata EVE/protocol logs), and can seed
  `net_protocol_forensics.py` HTTP-response analysis for DAST. Host promotion
  into `entities.py` is optional and should stay analyst-approved.

### P4 — osquery / Fleet endpoint snapshots (12 capabilities)

- **Capabilities closed:** all 12 `Inventário endpoint` (10 partial,
  `correlacionar` and `explicar` planned). Agent 18 identified the exact gap:
  MDM/Unix inventories exist but there is no osquery/Fleet snapshot importer.
- **Proposed module:** `garbage_intel/endpoint_inventory.py`. Bounded reader for
  osquery JSON Lines (`{"name","columns","status"}`), Fleet JSON exports and
  CSV; optional read-only SQLite snapshot via `sqlite3` URI `mode=ro&immutable=1`
  only when the operator supplies the file. Normalised host/table/row records
  feed the same twelve verbs.
- **Required tests:** `tests/test_endpoint_inventory.py` — multiple query
  results in one snapshot, malformed columns/status, 4 MiB cap, identifier
  redaction (serials, local users) via `redaction.py`, cross-snapshot diff,
  dedup, export/report/index, no write to the supplied SQLite file and no
  network/subprocess.
- **API/UI integration needs:** none initially; optional ops panel later.
  No schema change for library-only delivery.
- **Dependencies:** reuses `redaction.py`, `parser_limits.py`, `offline_guard.py`;
  complements `macos_inventory.py`, `unix_artifacts.py`, `windows_artifacts.py`;
  downstream linkage to `IAM organizacional` and `Cloud posture` role/identity
  inventories. Person/profile correlation remains out of scope.

### P5 — Velociraptor VQL artifacts, offline only (10 of 12 capabilities)

- **Capabilities closed:** 10 of 12 `Resposta endpoint` — `classificar`,
  `comparar`, `detectar alterações`, `explicar`, `exportar`, `gerar relatório`,
  `indexar`, `inventariar`, `validar`, `verificar integridade`. The two
  remaining verbs (`acompanhar`, `correlacionar`) are external-dependent:
  they imply live VQL evaluation on endpoints.
- **Proposed module:** `garbage_intel/vql_artifacts.py`. A bounded YAML-subset
  parser for artifact definitions (name, description, sources, preconditions,
  queries, parameters, column types) plus a **VQL text lexer only — no
  evaluator**. Operator also supplies saved result exports (JSON Lines) for
  diff/correlation. All twelve operations are pure over parsed records.
- **Required tests:** `tests/test_vql_artifacts.py` — nested sources and
  preconditions, invalid YAML, query text stored never executed (assert no
  `eval`/`exec`/`subprocess`/socket), version diff, hash integrity, 4 MiB cap,
  export formats, FTS index records.
- **API/UI integration needs:** library-only. No registry row: VQL execution
  must never be exposed as an enabled capability.
- **Dependencies:** reuses `hunt_workbench.py` `diff_query_versions`,
  `hunt_notebook.py` `dataset_manifest`, and host-artefact parsers
  (`windows_artifacts.py`, `linux_artifacts.py`, `macos_artifacts.py`). Requires
  an explicit scope rule: "VQL is data, never code" (`README.md:12-14`).

Fast follow (rank 6, not in the top five): `garbage_intel/openapi_contract.py`
reading operator-supplied OpenAPI JSON/YAML plus captured HTTP responses closes
`Testes de API` 12 and reuses `net_protocol_forensics.py`:798
`http_header_analysis` for `DAST` 12 — 24 capabilities for one reader, with all
live-request variants rejected.

## Rejection flags

These capability *variants* cannot meet the offline / no-execution-of-input
rule and should be **rejected or scope-reduced before implementation**. Keep the
capability name, narrow the contract to operator-supplied artifacts; if the
proposal insists on live behaviour, mark it `rejected` (currently 0 rejected).

| Capability | Reason | Offline-compatible replacement |
|---|---|---|
| Testes de API — acompanhar OpenAPI e respostas | Schemathesis-style generation sends live requests to a target | Track versions of operator-supplied spec + captured responses |
| Testes de API — correlacionar OpenAPI e respostas | Live request/response pairing needs target contact | Pair spec operations with already-captured response files |
| DAST — acompanhar respostas HTTP | Active scanning/monitoring contacts the target | Follow captured HTTP response sets over time |
| DAST — correlacionar respostas HTTP | Live flow interception required | Correlate flows in operator-supplied captures (EVE/PCAP) |
| Resposta endpoint — acompanhar artefatos e consultas VQL | Requires running VQL on live endpoints (= executing supplied queries) | Track locally stored artifact definitions and saved result exports |
| Resposta endpoint — correlacionar artefatos e consultas VQL | Same live-evaluation dependency | Cross-reference stored artifact definitions and exported results |
| Transparência — acompanhar provas de logs | Live Rekor log follower requires network | Import proof bundles supplied by the operator |
| Segurança de IA — acompanhar prompts e filtros | garak/PyRIT-style red-teaming calls an external model | Version locally supplied prompt/filter definitions |
| Segurança de IA — correlacionar prompts e filtros | Requires live model interaction | Correlate stored prompt/filter records and local test logs |
| Memória — acompanhar dumps de memória | Live acquisition needs Volatility 3 on a running host and external profiles | Inventory operator-supplied dump metadata and Volatility JSON exports |
| Memória — detectar alterações dumps de memória | Repeated live acquisition required | Diff two operator-supplied structured dump exports |

Two additional scope guards, not rejections: (a) `E-mail — correlacionar
EML/MIME/cabeçalhos` must remain technical-header correlation — person-level
correlation is refused by policy; (b) OCR, Vídeo and Áudio (36 capabilities)
stay `external-dependent` and `media-forensics` stays `planned` — do not flip
the registry state to `enabled` on the basis of metadata/hashing alone. Also
note that `Transparência — validar/verificar integridade/detectar alterações
provas de logs` need ECDSA signature verification, which has no stdlib
primitive: implement structural/Merkle-SHA-256 checks offline and keep signed
entry timestamp verification as an explicitly described limitation.

## Dependencies

- **No new third-party dependency is justified anywhere in the 501 feasible
  capabilities.** `DEVELOPMENT.md:12-13` forbids adding a framework or package
  without measured need and explicit approval; none of the top five requires one.
- **Shared prerequisites for every new reader:** `garbage_intel/parser_limits.py`
  (4 MiB input, bounded loops/output), `garbage_intel/offline_guard.py`
  (assert no egress), `garbage_intel/parser_cache.py` (bounded reuse),
  `garbage_intel/validation.py` + `errors.py` (typed errors),
  `garbage_intel/reporting.py` (nine proposal formats), and
  `garbage_intel/redaction.py` where identifiers can appear.
- **Cross-domain chains:** Git → `Segredos em código` + `Supply chain` +
  `CI/CD`/`IaC` text diffs; CTI bundles → `OpenCTI` + `STIX/TAXII` + `MISP`;
  Nmap → `IDS` + `Metadados de rede` + `DAST` (captures); osquery →
  `IAM organizacional` + `Cloud posture` + host-artifact modules; VQL →
  `hunt_workbench` / `hunt_notebook` / host-artifact modules.
- **Schema/API/UI coupling:** library-only delivery needs no migration
  (`ARCHITECTURE.md:229-231`). Any later HTTP exposure requires an additive
  migration only if results persist (`DATABASE_SCHEMA.md` rules), a `planned`
  registry row until routes are tested (`DEVELOPMENT.md:73-77`), and — for a new
  `web/views-*.js` file — both a `<script defer>` tag in `web/index.html` and an
  entry in `_STATIC_FILES` in `garbage_intel/api.py` (`DEVELOPMENT.md:105-109`).
  Reusing `web/views-ops.js` avoids that coupling.
- **External tool chain (do not schedule for stdlib-only stages):** Tesseract
  (OCR), FFmpeg/MediaInfo (Vídeo, Áudio), Volatility 3 + profiles (Memória),
  Semgrep/Bandit (SAST AST), Schemathesis (Testes de API live), Rekor + ECDSA
  (Transparência SET). These 50 capabilities need an explicit product decision
  on optional-tool policy, not a Python implementation ticket.
- **Policy boundary:** no open capability requires people, username, breach or
  stealer-log data; keep it that way when implementing the correlation verbs.

## Verification commands

Reviewer-side checks already run (read-only) to produce the counts above:

```sh
cd /home/pablo/Documentos/Projeto\ Padrão/Garbage
python3 - <<'PY'
import json, collections
d = json.load(open('docs/implementation/FEATURE_STATUS.json'))
c = collections.Counter(v['status'] for v in d['capabilities'].values())
print(c, sum(c.values()))
print('open', c['partial'] + c['planned'] + c['needs_research'])
PY
```

Expected: `{'partial': 360, 'planned': 148, 'existing': 181,
'needs_research': 43} 732` and `open 551`. Also verify the roadmap enumerates
the same 551 (regex over `### … (N open capabilities)` headers sums to 551,
and the non-`existing` bullet lines equal the JSON keys exactly).

Commands Stage 002+ must run **for each new module** (all local, no network):

```sh
cd /home/pablo/Documentos/Projeto\ Padrão/Garbage
python3 -m unittest discover -s tests -v
python3 -m compileall -q garbage_intel tests
for f in web/*.js; do node --check "$f"; done
git diff --check
python3 tools/check_fixtures.py
python3 tools/check_test_count_docs.py
python3 -m unittest tests.test_offline_guard -v
python3 -m unittest tests.test_git_objects -v      # per new module
python3 tools/build_zipapp.py                       # zipapp must still build
```

Focused new suites to add: `tests/test_git_objects.py`,
`tests/test_cti_bundle_import.py`, `tests/test_misp_events.py`,
`tests/test_service_inventory.py`, `tests/test_endpoint_inventory.py`,
`tests/test_vql_artifacts.py`, `tests/test_openapi_contract.py`. Baseline for
comparison: README records 3723 tests, OK (34 skipped) on 2026-11-29;
`.orchestra/results/stage01/baseline-tests.log` is empty, so Stage 002 must
capture its own baseline before editing. Do not report a check as passing if it
was skipped or unavailable (`DEVELOPMENT.md:36-37`).

## Recommendation

1. Correct Stage 001 planning figures from 540 to **551 open capabilities** and
   add a note to the roadmap that 35 of 43 `needs_research` items are feasible
   stdlib readers rather than tool-blocked work.
2. Open Stage 002 with the five priority domains in this order: **Git objects,
   STIX/MISP/OpenCTI bundles, Nmap XML, osquery/Fleet snapshots, offline VQL
   artifacts** — 100 capabilities across five new stdlib files, 24 of them
   `planned` in the Git and Nmap families alone. Keep each as a library first;
   no registry/UI/schema change until fixtures pass.
3. Schedule the 11 rejections as explicit scope decisions in Stage 002 (not as
   code), and keep the 36 media capabilities gated behind `media-forensics`
   `planned` pending an optional-tool decision.
4. Reuse the twelve generic verbs as a shared helper layer once two or more
   readers exist, so "compare/diff/export/report/index/validate/verify"
   are implemented once and each domain supplies only its parser and stable key.
