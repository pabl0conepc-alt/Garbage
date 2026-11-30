# Stage 01 — audit slice 32 classification (agent 32)

Source slice: `.orchestra/input/clusters/stage01-slice-32.md` (19 capabilities, 1539 backlog proposals).
Method: searched `README.md`, `DEVELOPMENT_STATUS.md`, `docs/**`, `garbage_intel/**`, `tools/**`, `web/**`,
`tests/**`. The generated proposal dump (`.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md`
and `docs/implementation/BACKLOG_CLUSTERS.json`) was read only to confirm that the entries are generic
"inspirado nas capacidades documentadas de <tool>" variants, not implementations.

Tool notes: OpenSSL *is* available indirectly — `garbage_intel/net.py:25` imports `ssl`, `:342`
(`tls_context`) finds the system CA bundle and `:566` (`tls_peer_certificate`) performs a verified
handshake. Schemathesis is **not** present anywhere in the repo (no import, no dependency declaration);
`openapi` appears only as Kubernetes CRD `openAPIV3Schema` keys in `garbage_intel/k8s_audit.py:2268`.
No capability in this slice involves people, unauthorized access, exploitation of third parties,
stealth collection or credential theft, so none is `rejected` on policy grounds; the API-testing
capabilities do require an explicit "authorized target only" guardrail if ever adopted.

| # | Capability | Backlog IDs | Status | Evidence | Notes / duplicate-of |
| --- | --- | --- | --- | --- | --- |
| 1 | TLS — classificar cadeias X.509 | 42121-42201 | partial | `garbage_intel/modules/x509.py:197` (`parse_certificate` emits `weak_signature`, `self_issued`, `expired`, `ca`, `key_usage`); `garbage_intel/static_triage.py:2543` (`certificate_provenance` emits four provenance classes); `tests/test_intel_target.py:41`, `tests/test_w3_17b.py:326` | Structural flags and certificate-sighting classes are tested; no classifier that takes an X.509 *chain* and assigns a taxonomy. |
| 2 | TLS — comparar cadeias X.509 | 41959-42039 | partial | `garbage_intel/reverse_static.py:5794` (`compare_apk_signatures` compares signing-certificate fingerprints across versions); `garbage_intel/modules/fuzzy_hash.py:361` (`tlsh_compare`); `garbage_intel/compare.py:134` (certificates as shared-value signal) | Comparison primitives exist in adjacent domains; no side-by-side diff of two X.509 chains (issuer/subject/SAN/key/validity). |
| 3 | TLS — correlacionar cadeias X.509 | 42040-42120 | partial | `garbage_intel/static_triage.py:2543` (group sightings by SHA-256 across caller-supplied sources); `garbage_intel/compare.py:134`; `garbage_intel/sniper/extract.py:36-37` (`ct-name`, `cert-san` pivots) | Only sighting grouping and certificate-name pivots exist; no flow that correlates one chain with another. |
| 4 | TLS — detectar alterações cadeias X.509 | 42202-42282 | partial | `garbage_intel/monitoring.py:244,251` (warns when a monitored TLS certificate is near expiry); `garbage_intel/api.py:572-573` (W3 network/certificate routes) | Expiry warning is the only certificate *change* signal; no before/after diff of a chain across saved runs. |
| 5 | TLS — explicar cadeias X.509 | 42283-42363 | partial | `garbage_intel/dossier.py:228-234,280,887` (TLS certificate section and expiry/trust flags); `garbage_intel/static_triage.py:2607-2610` (explicit notes); `garbage_intel/modules/x509.py:1-6` (documented limits) | Human-readable explanations are produced for leaf-certificate facts; no standalone "explain this chain" operation with stable reason codes. |
| 6 | TLS — exportar cadeias X.509 | 42364-42444 | partial | `garbage_intel/reporting.py:234,390,659` (CSV/HTML/Markdown); `garbage_intel/cti_export.py:449-450,544` (fuzzy hashes, not chains); `tools/evidence_export.py:53` | Generic serializers exist; no dedicated X.509 chain export (PEM/DER bundle plus metadata) in the nine proposal formats. |
| 7 | TLS — gerar relatório cadeias X.509 | 42445-42525 | partial | `garbage_intel/dossier.py:280` (TLS certificate section), `:887`; `garbage_intel/reporting.py:390,659`; `README.md:46` | Case-oriented report engine includes a TLS certificate section; no chain-specific report generator/selector. |
| 8 | TLS — indexar cadeias X.509 | 42526-42606 | partial | `README.md:49` (FTS5 global search with ranking); `garbage_intel/workspace.py` search; `garbage_intel/parser_cache.py` | Generic indexing/caching only; no index keyed by certificate serial, issuer or SPKI pin. |
| 9 | TLS — inventariar cadeias X.509 | 41797-41877 | existing | `garbage_intel/net_protocol_forensics.py:646` (`tls_certificate_inventory`), `:694` (`expired_certificates`); `garbage_intel/static_triage.py:2700` (`embedded_certificate_chains`, issuer/subject linkage), `:2414` (`signature_inventory`); `garbage_intel/mobile_backup.py:1114`; `garbage_intel/mobile_diagnostics.py:1101`; `garbage_intel/api.py:572-573`; `tests/test_w3_11b.py:272`, `tests/test_w3_17b.py:357`, `tests/test_w3_07b.py:325`; `docs/W3_11B.md:36`, `docs/W3_17B.md:27` | Bounded, read-only, tested inventories of DER/PEM/capture certificates, including chain depth and self-issued anchors — no trust claim. |
| 10 | TLS — validar cadeias X.509 | 41878-41958 | partial | `garbage_intel/net.py:566-629` (verified TLS handshake against system CA bundle, `verified` flag), `:342`; `garbage_intel/modules/x509.py:197` (structural parsing; doc at `:5` says "never validates a chain"); `garbage_intel/network_packets.py:1732` (`structural_valid`); `tests/test_intel_target.py:41,64` | Live leaf trust is verified by OpenSSL and DER structure is checked; no standalone offline X.509 path validation (issuer chain, revocation, constraints). |
| 11 | TLS — verificar integridade cadeias X.509 | 42688-42768 | partial | `garbage_intel/acquisition_workflow.py:908` (`verify_detached_signature`: HMAC/manifest SHA-256), `:838` (`_describe_chain`), `:977` (`unverified_offline`); `garbage_intel/modules/x509.py:308-310` (SHA-256/SHA-1/SPKI pins); `garbage_intel/custody.py:74`; `tests/test_w3_01b.py:217` | Integrity hashing and signature-record verification work; X.509 signature integrity of a chain is explicitly not verified offline. |
| 12 | Testes de API — acompanhar OpenAPI e respostas | 9559-9639 | needs_research | no match after searching `garbage_intel/**`, `tools/**`, `web/**`, `tests/**` for OpenAPI/response monitoring; only `BACKLOG_CLUSTERS.json:73837` and slice line 15 (`tool: Schemathesis`) | Schemathesis absent; stdlib-only design and license/availability unverified offline. Any live flow must be restricted to authorized targets. |
| 13 | Testes de API — classificar OpenAPI e respostas | 9073-9153 | needs_research | no match; nearest `garbage_intel/reliability_assurance.py:985` (`extract_api_surface`) classifies *Python* API surfaces via AST, a different domain | No OpenAPI operation/response classifier. Same external-tool constraint as #12. |
| 14 | Testes de API — comparar OpenAPI e respostas | 8911-8991 | needs_research | no Schemathesis/OpenAPI code; adjacent `garbage_intel/reliability_assurance.py:1001` (`compare_api_surfaces`), `:1181` (`diff_route_contracts`) compare Python AST signatures and static route tables, not OpenAPI specs or HTTP responses | Adjacent code is not equivalent; conformance of responses to a spec is absent. |
| 15 | Testes de API — correlacionar OpenAPI e respostas | 8992-9072 | needs_research | no match after searching `garbage_intel/**`, `tools/**`, `web/**`, `tests/**`; only `BACKLOG_CLUSTERS.json:74206` and slice line 18 | No spec-endpoint ↔ observed-response correlation. Same external-tool constraint as #12. |
| 16 | Testes de API — detectar alterações OpenAPI e respostas | 9154-9234 | needs_research | no OpenAPI/response diff; adjacent `garbage_intel/reliability_assurance.py:1181` (`diff_route_contracts`) diffs route tables from source only | Could be partially seeded from route-contract diff, but no schema/response drift detection. |
| 17 | Testes de API — explicar OpenAPI e respostas | 9235-9315 | needs_research | no match; `docs/API_REFERENCE.md` and `docs/ROADMAP.md:182` document GARBAGE's own API and its unittest coverage, not Schemathesis explanations | No explain operation for spec/response mismatches. |
| 18 | Testes de API — exportar OpenAPI e respostas | 9316-9396 | needs_research | no match after searching `garbage_intel/**`, `tools/**`, `web/**`, `tests/**`; generic serializers at `garbage_intel/reporting.py:234,390,659` are case-oriented | No export of an OpenAPI spec plus observed responses in the nine proposal formats. |
| 19 | Testes de API — gerar relatório OpenAPI e respostas | 9397-9477 | needs_research | no match; `tests/test_api.py` exercises GARBAGE's own routes; `garbage_intel/reporting.py:390,659` has no API-test report section | No report generator for API conformance results; would need to be built on a new Schemathesis-like flow. |

No duplicates: all 19 verbs are applied to two disjoint domains (X.509 chains vs. OpenAPI/responses).
The closest pairs — `validar` vs. `verificar integridade` (#10/#11) and `comparar` vs. `correlacionar`
(#2/#3, #14/#15) — perform different operations in the code and are kept separate.

## Gaps

- **#1 Classificar cadeias X.509 (partial)** — add a chain classifier (self-signed / CA-anchored / weak /
  expired) with stable category codes; reuse `parse_certificate` and `certificate_provenance` rather than
  adding a new parser.
- **#2 Comparar cadeias X.509 (partial)** — no side-by-side chain diff. Need a deterministic comparison of
  subject/issuer/SAN/key/validity/fingerprints with added/removed members, reusing `compare_apk_signatures`
  and `fuzzy_distance_report` patterns.
- **#3 Correlacionar cadeias X.509 (partial)** — no chain-to-chain correlation; only sighting grouping and
  cert-name pivots. Need issuer/subject/SPKI linkage across stored observations with a stated confidence.
- **#4 Detectar alterações cadeias X.509 (partial)** — only expiry warnings. Need a before/after diff of
  saved chain inventories via the `monitoring.py` run machinery, ignoring fields that drift on their own.
- **#5 Explicar cadeias X.509 (partial)** — promote `dossier.py` TLS flags and parser `notes` into a dedicated
  explain operation with stable reason codes and explicit "not verified" statements.
- **#6 Exportar cadeias X.509 (partial)** — no chain export artifact; add a PEM/DER bundle plus metadata in
  the requested formats, with provenance per field and bounded output.
- **#7 Gerar relatório cadeias X.509 (partial)** — case reports include a TLS leaf section only; add a
  chain-specific section selector to `reporting.py`.
- **#8 Indexar cadeias X.509 (partial)** — no certificate index. Define a stable key (SHA-256/SPKI pin,
  serial, issuer) and integrate with FTS5/parser_cache without indexing key material.
- **#10 Validar cadeias X.509 (partial)** — no offline chain-path validator (issuer linkage, basic
  constraints, validity window, revocation). Handshake trust via `net.py` covers only a live leaf; a
  stdlib-only structural validator with an explicit `unverified` verdict is missing.
- **#11 Verificar integridade cadeias X.509 (partial)** — no X.509 signature verification; stdlib cannot do
  it. Need at least a structural integrity proof (hash chain of DER bytes, issuer/subject linkage, tamper
  evidence) that never claims cryptographic verification.
- **#12–#19 Testes de API (all needs_research)** — the shared blocker is Schemathesis: not installed, not
  declared, license/availability unverified offline, and GARBAGE is stdlib-only by design. A decision is
  needed on (a) whether to adopt the external tool or implement a bounded stdlib conformance checker for
  operator-supplied spec + recorded responses, and (b) an authorization guardrail so no third-party API is
  fuzzed without explicit scope. Incidentally useful existing pieces: `reliability_assurance.py:985,1001,1181`
  (AST API-surface extraction/comparison and static route-contract diff), `docs/API_REFERENCE.md` and
  `tests/test_api.py` — none of which read an OpenAPI document or an HTTP response.

Top three gaps: (1) Schemathesis is absent and the whole API-testing family (#12–#19) is blocked pending a
tool/stdlib decision plus an authorized-target guardrail; (2) X.509 chain validation and integrity (#10, #11)
are explicitly structural-only, with no offline path/signature verification; (3) beyond the tested inventory
(#9), chain-level classify/compare/correlate/change-detection/export/report/index (#1–#8) reuse generic
infrastructure but have no dedicated, provenance-preserving flow.

## Applied corrections

- Testes de API — classificar OpenAPI e respostas → `needs_research` (orchestrator consolidation; see `.orchestra/results/stage01/corrections.json` and R3 review).
