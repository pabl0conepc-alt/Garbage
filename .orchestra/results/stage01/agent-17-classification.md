# Stage 01 — audit slice 17 classification (agent 17)

Source slice: `.orchestra/input/clusters/stage01-slice-17.md` (19 capabilities, 1539 proposals).
Method: searched `README.md`, `docs/**`, `garbage_intel/**`, `tools/**`, `web/**`, `tests/**`.
The backlog dump (`.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md`) and
`docs/implementation/**` were read only as evidence of a documented plan, not as
implementation. Neither `fsck` nor a literal Nmap parser occurs in any Python/JS source:
`grep fsck` matches only `BACKLOG_CLUSTERS.json` and the proposal dump; the `.py` hits for
"nmap" are the substring in `unmapped`, plus one `tool="nmap"` label in
`tests/test_w3_15b.py:312`. Neither capability family involves people, unauthorized
access, exploitation of third parties, stealth collection or credential theft: all 81
variants of each capability are limited to operator-supplied files, own labs, explicitly
authorized assets, stored collections or synthetic data (`...FUNCIONALIDADES.md:1012`,
`:42808`), so none is `rejected` on policy grounds. Nmap is used only as a parser of
operator-provided XML, not as an active scanner; the scope note in
`docs/CATALOGO_FERRAMENTAS.md:46` keeps third-party port scanning out and own/authorized
assets behind `intel.allow_target_contact`.

| # | Capability | Backlog IDs | Status | Evidence | Notes / duplicate-of |
| --- | --- | --- | --- | --- | --- |
| 1 | Integridade Git — detectar alterações objetos, refs e packs | 1378-1458 | planned | `docs/implementation/BACKLOG_CLUSTERS.json:37429`; `...FUNCIONALIDADES.md:1417`; no match after searching `garbage_intel/**`, `tools/**`, `web/**`, `tests/**` for git object/ref/pack change detection | No fsck-based before/after diff. Closest code: `garbage_intel/local_app_artifacts.py:531` (`parse_git_log`, G-0287 reflog operations) — different domain. |
| 2 | Integridade Git — explicar objetos, refs e packs | 1459-1539 | planned | `BACKLOG_CLUSTERS.json:37552`; `...FUNCIONALIDADES.md:1498`; no match after searching `garbage_intel/**`, `tools/**`, `web/**` for git object/ref/pack explanation | No object/ref/pack explainer or reason codes. `parse_git_log` explains reflog operations only. |
| 3 | Integridade Git — exportar objetos, refs e packs | 1540-1620 | planned | `BACKLOG_CLUSTERS.json:37675`; `...FUNCIONALIDADES.md:1579`; no match after searching `garbage_intel/**`, `tools/**`, `web/**` for a git object/ref/pack export | `garbage_intel/reporting.py:234,390,659,856` exports generic case data, but there is no git object inventory to serialize. |
| 4 | Integridade Git — gerar relatório objetos, refs e packs | 1621-1701 | planned | `BACKLOG_CLUSTERS.json:37798`; `...FUNCIONALIDADES.md:1660`; no match after searching `garbage_intel/**`, `tools/**`, `web/**` for a git integrity report | No report section/route for git fsck results. |
| 5 | Integridade Git — indexar objetos, refs e packs | 1702-1782 | planned | `BACKLOG_CLUSTERS.json:37921`; `...FUNCIONALIDADES.md:1741`; no match after searching `garbage_intel/**`, `tools/**`, `web/**` for a git object/ref index | FTS5 global search (`README.md:49`) and `garbage_intel/parser_cache.py` are generic; no git-specific keys or records. |
| 6 | Integridade Git — inventariar objetos, refs e packs | 0973-1053 | planned | `BACKLOG_CLUSTERS.json:38044`; `...FUNCIONALIDADES.md:1012`; no match after searching `garbage_intel/**`, `tools/**`, `web/**`, `tests/**` for a git object/ref/pack inventory | No importer for loose/packed objects, refs or packfiles; no provenance-per-field records. |
| 7 | Integridade Git — validar objetos, refs e packs | 1054-1134 | planned | `BACKLOG_CLUSTERS.json:38167`; `...FUNCIONALIDADES.md:1093`; no match after searching `garbage_intel/**`, `tools/**`, `web/**` for git object/ref/pack validation | `garbage_intel/validation.py` validates generic case input only. `garbage_intel/supply_chain.py:2145` `list_action_refs` validates GitHub Actions refs — different domain. |
| 8 | Integridade Git — verificar integridade objetos, refs e packs | 1864-1944 | planned | `BACKLOG_CLUSTERS.json:38290`; `...FUNCIONALIDADES.md:1903`; no match after searching `garbage_intel/**`, `tools/**`, `web/**` for git fsck integrity verification | Near-duplicate of #7 in tooling (both cite `git fsck`), but "validate" and "verify integrity" imply different outputs; kept separate. Generic hash-chained custody (`README.md:21`) does not cover git objects. |
| 9 | Inventário de serviços — acompanhar resultados de descoberta | 43579-43659 | planned | `BACKLOG_CLUSTERS.json:38413`; `...FUNCIONALIDADES.md:43618`; no match after searching `garbage_intel/**`, `tools/**`, `web/**` for a discovery-results monitor | `garbage_intel/monitoring.py:146,262` schedules saved queries, not Nmap XML result sets. |
| 10 | Inventário de serviços — classificar resultados de descoberta | 43093-43173 | planned | `BACKLOG_CLUSTERS.json:38536`; `...FUNCIONALIDADES.md:43132`; no match after searching `garbage_intel/**`, `tools/**`, `web/**` for Nmap host/port/service classification | No classifier for Nmap `host`/`port`/`service` elements. |
| 11 | Inventário de serviços — comparar resultados de descoberta | 42931-43011 | planned | `BACKLOG_CLUSTERS.json:38659`; `...FUNCIONALIDADES.md:42970`; no match after searching `garbage_intel/**`, `tools/**`, `web/**` for comparison of Nmap XML result sets | No side-by-side comparison of discovery runs. |
| 12 | Inventário de serviços — correlacionar resultados de descoberta | 43012-43092 | planned | `BACKLOG_CLUSTERS.json:38782`; `...FUNCIONALIDADES.md:43051`; no match after searching `garbage_intel/**`, `tools/**`, `web/**` for discovery-result correlation | Correlation would be of hosts/ports/services, not people (`README.md:56-59`), so it is not rejected. |
| 13 | Inventário de serviços — detectar alterações resultados de descoberta | 43174-43254 | planned | `BACKLOG_CLUSTERS.json:38905`; `...FUNCIONALIDADES.md:43213`; no match after searching `garbage_intel/**`, `tools/**`, `web/**` for before/after Nmap result diffs | `garbage_intel/monitoring.py` diffs saved queries, not imported discovery results. |
| 14 | Inventário de serviços — explicar resultados de descoberta | 43255-43335 | planned | `BACKLOG_CLUSTERS.json:39028`; `...FUNCIONALIDADES.md:43294`; no match after searching `garbage_intel/**`, `tools/**`, `web/**` for Nmap discovery-result explanation | No parser, so no explanatory notes/reason codes for hosts, ports or services. |
| 15 | Inventário de serviços — exportar resultados de descoberta | 43336-43416 | planned | `BACKLOG_CLUSTERS.json:39151`; `...FUNCIONALIDADES.md:43375`; no match after searching `garbage_intel/**`, `tools/**`, `web/**` for Nmap discovery-result export | JSON/CSV/HTML serializers (`garbage_intel/reporting.py`) are generic; no discovery records to export. |
| 16 | Inventário de serviços — gerar relatório resultados de descoberta | 43417-43497 | planned | `BACKLOG_CLUSTERS.json:39274`; `...FUNCIONALIDADES.md:43456`; no match after searching `garbage_intel/**`, `tools/**`, `web/**` for a discovery-result report | No report section or API route for service inventory. |
| 17 | Inventário de serviços — indexar resultados de descoberta | 43498-43578 | planned | `BACKLOG_CLUSTERS.json:39397`; `...FUNCIONALIDADES.md:43537`; no match after searching `garbage_intel/**`, `tools/**`, `web/**` for a discovery-result index | FTS5/parser cache are generic; no host/port/service keys. |
| 18 | Inventário de serviços — inventariar resultados de descoberta | 42769-42849 | planned | `BACKLOG_CLUSTERS.json:39520`; `...FUNCIONALIDADES.md:42808`; no match after searching `garbage_intel/**`, `tools/**`, `web/**`, `tests/**` for an Nmap XML parser/inventory | `garbage_intel/supply_chain.py:3204` `import_service_inventory` (G-0691) normalizes declared SaaSBOM services — different input and semantics. No `<host>`/`<port>` parsing. |
| 19 | Inventário de serviços — validar resultados de descoberta | 42850-42930 | planned | `BACKLOG_CLUSTERS.json:39643`; `...FUNCIONALIDADES.md:42889`; no match after searching `garbage_intel/**`, `tools/**`, `web/**` for Nmap XML schema validation | `garbage_intel/validation.py` and XML parsers for other formats (`vuln_import.py:354`, `graph_io.py:167`) are unrelated domains. |

No duplicates: all 19 verb+domain pairs are distinct. The closest pairs (#7/#8 validar vs.
verificar integridade; #10/#12 classificar vs. correlacionar; #11/#13 comparar vs. detectar
alterações) differ in verb and intended output, and none has code that could establish
identical behavior.

## Gaps

All 19 capabilities are `planned`: the only repository evidence is the proposal backlog
(`docs/implementation/BACKLOG_ANALYSIS.md:1-10`, `BACKLOG_CLUSTERS.json`,
`.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md`). Missing work, by capability:

**Integridade Git (8 capabilities — no domain code at all)**
- #1 `1378-1458` detectar alterações — need an fsck-derived snapshot diff (objects/refs/packs) with before/after provenance.
- #2 `1459-1539` explicar — need reason codes/explanations for each object, ref and pack finding.
- #3 `1540-1620` exportar — need a domain-specific exporter in the nine proposal formats; generic `reporting.py` is insufficient without source records.
- #4 `1621-1701` gerar relatório — need a git-integrity report section and API/UI route.
- #5 `1702-1782` indexar — need an index keyed by OID/ref/pack with bounded, provenance-preserving storage.
- #6 `0973-1053` inventariar — first need a read-only importer for loose objects, `packed-refs` and packfiles; no such parser exists.
- #7 `1054-1134` validar — need a validator with per-record errors for object/ref/pack structure.
- #8 `1864-1944` verificar integridade — need an fsck-equivalent integrity verdict; hash-chained evidence custody is a different object.

**Inventário de serviços (11 capabilities — no Nmap XML parser at all)**
- #9 `43579-43659` acompanhar — need a watcher/diff flow over stored discovery runs (not saved queries).
- #10 `43093-43173` classificar — need a taxonomy for hosts, ports, states and services.
- #11 `42931-43011` comparar — need deterministic comparison of two discovery result sets.
- #12 `43012-43092` correlacionar — need host↔port↔service correlation with declared scope (services only, never people).
- #13 `43174-43254` detectar alterações — need change detection across runs with ignored volatile fields.
- #14 `43255-43335` explicar — need explanatory notes tied to source XML fields.
- #15 `43336-43416` exportar — need domain export in the nine formats.
- #16 `43417-43497` gerar relatório — need a discovery-inventory report section/route.
- #17 `43498-43578` indexar — need a host/port/service index.
- #18 `42769-42849` inventariar — first need a bounded stdlib Nmap XML reader with per-field provenance and stable dedup keys; `import_service_inventory` (SaaSBOM) is not a substitute.
- #19 `42850-42930` validar — need Nmap-XML schema validation with per-record errors.

**Cross-cutting gap**
Both families need a module-registry entry, API route, UI view and tests before any of the
nine output formats (JSON Lines, CSV, JSON, HTML, SQLite, SARIF, Markdown, CycloneDX, STIX)
can be reached. Both must stay offline, bounded and limited to operator-supplied or
explicitly authorized data; third-party active scanning must remain behind
`intel.allow_target_contact` (`docs/CATALOGO_FERRAMENTAS.md:46`).
