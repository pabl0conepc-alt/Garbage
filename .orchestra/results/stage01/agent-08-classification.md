# Stage 01 — audit slice 08 classification (agent 08)

Source slice: `.orchestra/input/clusters/stage01-slice-08.md` (19 distinct capabilities,
1539 backlog proposals). For each capability I searched `README.md`, `docs/**`,
`garbage_intel/**`, `tools/**`, `web/**` and `tests/**` for a real implementation and
inspected behavior, not just names.

Notes on the reference tools: **OWASP ZAP** and **dnspython** are inspiration only in
the backlog ("inspirado nas capacidades documentadas de ..."). Neither is imported or
executed anywhere in the repository (no `import dns` / `dnspython` / ZAP invocation in
any `.py`; the only OWASP references are the local ASVS/SARIF tables at
`garbage_intel/iac_code_audit.py:1885` and `docs/W3_15B.md:41`). GARBAGE implements its
own standard-library HTTP/DNS readers. The two most relevant real modules are
`garbage_intel/net_protocol_forensics.py` (passive HTTP/1.1, HTTP/2, QUIC metadata from
saved captures) and `garbage_intel/network_packets.py` (passive DNS/TLS/TCP inspection),
both documented in `docs/W3_11B.md` and `docs/W3_11A.md` and tested in
`tests/test_w3_11b.py` and `tests/test_w3_11a.py`. Neither performs people search,
unauthorized access, third-party exploitation, stealth collection or credential theft —
`docs/W3_11A.md:18-22` explicitly states no conclusion about a person is derived and
credential-like headers are redacted (`net_protocol_forensics.py:711`). Therefore no
capability in this slice is `rejected` on policy grounds, and none requires unknown
third-party licensing, so none is `needs_research`.

Cluster/plan evidence: `docs/implementation/BACKLOG_CLUSTERS.json:16273-19102` and
`.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:7816-8748,41026-41715`.

| # | Capability | Backlog IDs | Status | Evidence | Notes / duplicate-of |
| --- | --- | --- | --- | --- | --- |
| 1 | DAST — classificar respostas HTTP | 8101-8181 | partial | `garbage_intel/modules/web_fingerprint.py:167` (`analyse_headers`), `:181` (`detect_technologies`), tested at `tests/test_intel_target.py:87-122`; `garbage_intel/net_protocol_forensics.py:1330` (`classify_flows`), `docs/W3_11B.md:43`, `tests/test_w3_11b.py`; `garbage_intel/modules/intel_target_connectors.py:159-201` (web-fingerprint connector) | Real classification of one HTTP response into technology/security-header categories with per-signal evidence exists, and flows are labelled by protocol. No DAST/ZAP artifact intake, no classification taxonomy over a set of captured responses, no per-field source-file provenance and none of the nine proposal output formats. |
| 2 | DAST — comparar respostas HTTP | 7939-8019 | planned | no match after searching `garbage_intel/net_protocol_forensics.py` (HTTP parsers), `garbage_intel/compare.py`, `garbage_intel/modules/correlation.py`, `tests/**`, `web/**` for an HTTP-response comparison; backlog only at `docs/implementation/BACKLOG_CLUSTERS.json:16519` and `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:7978` | `compare.py:79` compares *saved OSINT runs* and scores names/avatars/bios — person correlation, not applicable to HTTP responses. No before/after diff of HTTP messages. Not a duplicate of #3. |
| 3 | DAST — correlacionar respostas HTTP | 8020-8100 | planned | no match after searching `garbage_intel/net_protocol_forensics.py`, `garbage_intel/modules/correlation.py:20` (`correlate_indicators` works on typed indicators, not HTTP responses), `garbage_intel/analytics.py`, `tests/**`; backlog only at `docs/implementation/BACKLOG_CLUSTERS.json:16642` | No cross-response correlation (e.g. shared headers, bodies or flows across captures). `compare.py:79` is person-correlation and is excluded by policy. |
| 4 | DAST — detectar alterações respostas HTTP | 8182-8262 | partial | `garbage_intel/modules/intel_web_surface.py:50` (`visible_text_hash`), `:183-184` (page-text-hash finding "used by watchlists"), `README.md:36` (Website surface change monitoring); `garbage_intel/monitoring.py:262` (`run_monitor` stores added/removed diffs); `garbage_intel/net_protocol_forensics.py:842` (`content_length_mismatches`) | Change monitoring exists for live website *visible text* and for saved-query runs, and length anomalies are flagged on captured responses. No before/after diff over analyst-supplied HTTP response artifacts with the proposed "comparação antes/depois e resumo de alterações" output. |
| 5 | DAST — explicar respostas HTTP | 8263-8343 | partial | `garbage_intel/modules/web_fingerprint.py:167-178` (present/missing/disclosure header explanations), `:181-198` (technology evidence field); `garbage_intel/net_protocol_forensics.py:798-838` (per-message structured reasons, redaction); `docs/W3_11B.md:36-42` | Explanation-bearing fields are produced, but there is no standalone "explain HTTP response" operation with stable reason codes and provenance. |
| 6 | DAST — exportar respostas HTTP | 8344-8424 | partial | `garbage_intel/reporting.py:234,390,659,856` (CSV/HTML/Markdown/JSON serializers); `tools/evidence_export.py:263` (`export_case_evidence`); `garbage_intel/cti_export.py` (STIX/MISP/IOC); `garbage_intel/preservation.py:132` (`export_package`) | Generic serializers and evidence-package export exist; no export path consumes parsed HTTP response messages or emits them in the nine proposed formats with per-field provenance. |
| 7 | DAST — gerar relatório respostas HTTP | 8425-8505 | partial | `garbage_intel/reporting.py:390,659,856`; `garbage_intel/report_sections.py:20` (`SECTIONS`), `:46` (`methodology`); `README.md:46` (Reports) | Report engine is case/investigation oriented; no HTTP-response section selector exists. |
| 8 | DAST — indexar respostas HTTP | 8506-8586 | planned | no match after searching `garbage_intel/db.py:1110-1156` (FTS5 `search_index` covers cases, entities, sources, evidence only), `garbage_intel/store.py`, `garbage_intel/parser_cache.py` for indexing of HTTP response messages; backlog only at `docs/implementation/BACKLOG_CLUSTERS.json:17257` | No HTTP-response index or query path; FTS5 would need a new indexed kind with provenance. |
| 9 | DAST — inventariar respostas HTTP | 7777-7857 | partial | `garbage_intel/net_protocol_forensics.py:798` (`http_header_analysis`) emits one structured record per request/response with flow, headers, byte counts and truncation flags; `docs/W3_11B.md:41`; `tests/test_w3_11b.py`; `garbage_intel/preservation.py:64,76-95` (`capture_url` stores exact response bytes, status, headers, final URL) | Real inventory-shaped parsing/capture exists and is tested, but there is no DAST inventory flow with deterministic dedup/stable key, per-field source-file reference and the nine proposal formats. |
| 10 | DAST — validar respostas HTTP | 7858-7938 | partial | `garbage_intel/net_protocol_forensics.py:842` (`content_length_mismatches`), `:715-790` (`_parse_http_stream` bounds/truncation checks); `garbage_intel/validation.py:497` (`json_records`), `:299` (`reject_unknown_fields`); `docs/W3_11B.md:43` | Structural checks and generic schema validation exist. No HTTP-response schema validator that reports per-record errors over analyst-supplied artifacts. Distinct from #11 (integrity proof). |
| 11 | DAST — verificar integridade respostas HTTP | 8668-8748 | partial | `garbage_intel/evidence.py:300` (`verify_evidence`), `garbage_intel/preservation.py:199` (`verify_all`), `:49-58` (SHA-256/manifest check), `garbage_intel/custody.py:74` (hash chain); `README.md:19-20` | Generic SHA-256 verification protects a captured page saved as evidence, but there is no HTTP-response-level integrity verdict (e.g. field hashes, body hash vs. recorded headers, before/after proof) with provenance. |
| 12 | DNS — acompanhar consultas e respostas | 41635-41715 | partial | `garbage_intel/monitoring.py:146` (`create_monitor`), `:262` (`run_monitor`); `garbage_intel/network_packets.py:1061` (`dns_messages`); `README.md:35` (Monitoring) | Scheduling/diffing exists for saved intel queries and DNS messages can be parsed from captures. No watcher that continuously tracks DNS query/response streams with the proposal's provenance and output variants. |
| 13 | DNS — classificar consultas e respostas | 41149-41229 | partial | `garbage_intel/network_packets.py:1061-1124` (`dns_messages` labels `query`, `opcode`, `rcode`, flags and `type_name`), `:86-100` (`_DNS_TYPE_NAMES`), `docs/W3_11A.md:63` (G-0510), `tests/test_w3_11a.py` | Direct, tested parse-and-label of DNS queries and answers. No classification taxonomy beyond wire types/flags, no per-field source-file provenance and no nine-format output flow. |
| 14 | DNS — comparar consultas e respostas | 40987-41067 | partial | `garbage_intel/network_packets.py:1177` (`dns_response_ttls`, docstring "Compare TTLs ... across the capture", returns `first_ttl`/`last_ttl`/`changes`), `:1210` (`dns_unanswered` matches queries to answers); `docs/W3_11A.md:65-66`; `tests/test_w3_11a.py` | Real comparison primitives exist but only for TTL values and unanswered-query matching; no general before/after comparison of DNS messages with change summary. Not a duplicate of #16 (#16 also uses `dns_truncation`). |
| 15 | DNS — correlacionar consultas e respostas | 41068-41148 | planned | no match after searching `garbage_intel/network_packets.py` (DNS helpers at `:1061-1245`), `garbage_intel/modules/correlation.py:20`, `garbage_intel/analytics.py`, `tests/**` for DNS-specific correlation; backlog only at `docs/implementation/BACKLOG_CLUSTERS.json:18118` | Generic `correlate_indicators` joins typed indicator values; no cross-capture DNS query/response correlation or stable-key dedup. `compare.py:79` is person-correlation and excluded. |
| 16 | DNS — detectar alterações consultas e respostas | 41230-41310 | partial | `garbage_intel/network_packets.py:1177-1208` (`dns_response_ttls` computes `changes` per record), `:1131` (`dns_truncation` pairs TC=1 answers with TCP fallback); `docs/W3_11A.md:65,64`; `tests/test_w3_11a.py` | Change detection exists for TTL drift and truncation fallback. No detection of changed answer sets, flags, rcodes or authoritative sections across captures. |
| 17 | DNS — explicar consultas e respostas | 41311-41391 | partial | `garbage_intel/network_packets.py:953-1045` (`_parse_dns` returns opcode/rcode/flags/questions/answers with typed fields), `:1061`; `docs/W3_11A.md:63-67` | Structured fields carry interpretive labels (type names, flag states), but no standalone explain operation with stable reason codes over DNS messages. |
| 18 | DNS — exportar consultas e respostas | 41392-41472 | partial | `garbage_intel/reporting.py:234,390,659,856`; `tools/evidence_export.py:263`; `garbage_intel/cti_export.py` (STIX/MISP/IOC); no DNS consumer of these serializers after searching `garbage_intel/network_packets.py` and `tests/**` | Generic format serializers exist; DNS parse results are in-memory dicts only, with no dedicated export in the nine proposed formats and no provenance wrapper. |
| 19 | DNS — gerar relatório consultas e respostas | 41473-41553 | partial | `garbage_intel/reporting.py:390,659,856`; `garbage_intel/report_sections.py:20,46`; `garbage_intel/network_packets.py:1061-1245` (dict output only); `README.md:46` | No report builder consumes DNS message/TTL/unanswered output; case report sections are unrelated. |

No duplicates: all 19 verbs+domains are distinct. The closest pairs
(`comparar` vs. `correlacionar`, `validar` vs. `verificar integridade`,
`detectar alterações` vs. `acompanhar`, and DAST vs. DNS versions of the same verb)
perform different operations on different objects in the code; #14 and #16 share
`dns_response_ttls` but add different behavior (`dns_unanswered` vs. `dns_truncation`).

## Gaps

- **#1 Classificar respostas HTTP (partial)** — the existing `detect_technologies` /
  `classify_flows` must be wrapped in an offline DAST flow that ingests analyst-supplied
  HTTP response artifacts, emits a classification taxonomy with per-field provenance and
  source-file reference, and serializes to the nine proposal formats. No OWASP ZAP engine
  is required; inspiration only.
- **#2 Comparar respostas HTTP (planned)** — no implementation. Need a bounded, offline
  before/after diff of captured HTTP messages (status, headers, body hash/length) with a
  stable key and change summary. Do **not** reuse `compare.py:79` (person correlation).
- **#3 Correlacionar respostas HTTP (planned)** — no implementation. Need correlation of
  HTTP responses across captures/flows (shared header sets, hashes, endpoints) with
  source references; generic `correlate_indicators` would need an HTTP-response adapter.
- **#4 Detectar alterações respostas HTTP (partial)** — visible-text hashing and monitor
  diffs exist; add a diff over analyst-supplied HTTP response artifacts, reusing
  `monitoring.py` scheduling/diff primitives and the "comparação antes/depois" modifier.
- **#5 Explicar respostas HTTP (partial)** — promote the evidence fields from
  `analyse_headers` / `detect_technologies` / `http_header_analysis` into a dedicated
  explain operation with stable reason codes.
- **#6 Exportar respostas HTTP (partial)** — add an explicit HTTP-response export
  artifact (JSON Lines, CSV, JSON, HTML, Markdown, SQLite, SARIF, STIX 2.1, CycloneDX)
  with per-field provenance; generic `reporting.py`/`evidence_export.py` are not enough.
- **#7 Gerar relatório respostas HTTP (partial)** — add an HTTP-response section selector
  to `reporting.py` / `report_sections.py`.
- **#8 Indexar respostas HTTP (planned)** — no index. Add a bounded FTS5/keyword index of
  HTTP response messages keyed by flow/status/hash and a query path; current
  `search_index` only covers cases/entities/sources/evidence.
- **#9 Inventariar respostas HTTP (partial)** — parser/capture exist; add deterministic
  dedup, stable keys, per-field provenance and the nine output formats.
- **#10 Validar respostas HTTP (partial)** — add an HTTP-response schema validator with
  per-record errors over supplied captures, beyond Content-Length checks and generic
  `validation.py`.
- **#11 Verificar integridade respostas HTTP (partial)** — add an HTTP-response-level
  integrity verdict (field/body hashes vs. recorded headers, before/after proof); generic
  evidence SHA-256 and custody cover only the saved file.
- **#12 Acompanhar consultas e respostas DNS (partial)** — add a DNS watcher over saved
  captures or declared authorized sources with scheduled diffs; current monitors track
  saved intel queries only.
- **#13 Classificar consultas e respostas DNS (partial)** — `dns_messages` labels wire
  fields only; add a classification taxonomy, per-field provenance and proposal formats.
- **#14 Comparar consultas e respostas DNS (partial)** — extend TTL-only/unanswered
  comparison to full message comparison (questions, answers, flags, rcodes) with a
  before/after summary; reuse `dns_response_ttls` and `dns_unanswered`.
- **#15 Correlacionar consultas e respostas DNS (planned)** — no DNS-specific correlation;
  need cross-capture correlation with stable keys and independent-source reasoning; generic
  `correlate_indicators` has no DNS adapter.
- **#16 Detectar alterações consultas e respostas DNS (partial)** — TTL changes and
  truncation fallback are covered; add changes in answer sets, flags and rcodes across
  captures.
- **#17 Explicar consultas e respostas DNS (partial)** — add a standalone explain
  operation with stable reason codes over `dns_messages` output.
- **#18 Exportar consultas e respostas DNS (partial)** — expose DNS parse results in the
  nine proposal formats with provenance; currently in-memory dicts only.
- **#19 Gerar relatório consultas e respostas DNS (partial)** — add a DNS section selector
  to the report engine.

Top three gaps: (1) no DAST/ZAP-style offline flow for HTTP responses at all — comparison,
correlation and indexing are entirely missing (#2, #3, #8); (2) no domain-specific
export/report/validate/integrity layer for either HTTP responses or DNS messages — only
generic case-oriented serializers and schema/input helpers exist (#6, #7, #10, #11, #18,
#19); (3) DNS analysis stops at TTL/unanswered/truncation primitives, with no
classification taxonomy, full-message comparison/correlation or explain layer
(#13, #14, #15, #16, #17).
