# Stage 01 — debug agent D06 report (slices 21–24)

Reviewed: `agent-21-classification.md`, `agent-22-classification.md`,
`agent-23-classification.md`, `agent-24-classification.md` (76 capabilities total).
Cross-checked against the four source slices, the generated proposal dump, and the
actual implementations/tests in `garbage_intel/**`, `tools/**`, `web/**`, `tests/**`
and `docs/**`. No source, doc, test or git-index changes made.

## Verdict

**Issues found.** Two status corrections are required (both false `existing` in
agent 22), plus one overstated gap narrative (agent 24) and one incomplete
negative-search claim (agent 21). No false `planned`, no wrong duplicate marks,
no missing-policy rejection, and no capability marked viable that involves people
search, username profiling, unauthorized access, exploitation, stealth collection
or credential theft. With the two status corrections applied, Stage 01 can proceed.

## Findings

| report | capability | problem | corrected status | evidence |
| --- | --- | --- | --- | --- |
| agent-22 | #9 Metadados de rede — verificar integridade logs de protocolos (39772-39852) | Marked `existing`, but the cited `provenance_hashes` only **records** SHA-256/SHA-512 + sizes of a capture and its derived logs; it never re-checks a stored log against a saved digest. The report's own note admits "no verifier that re-checks a stored log against a saved digest". Hash-recording ≠ integrity verification. Same behavior is `partial` in agent-21 #16 (dump SHA-256, "no comparison against a manifest") and agent-24 #19 (STIX digest), so agent-22 is the outlier. | `partial` | `garbage_intel/capture_review.py:1534-1582`; `tests/test_w3_11c.py:245,478-489`; only real verifier is `verify_evidence` at `garbage_intel/evidence.py:300` (evidence files, not protocol logs); compare agent-21 #16 and agent-24 #19. |
| agent-22 | #4 Metadados de rede — detectar alterações logs de protocolos (39286-39366) | Marked `existing` on the strength of `compare_captures` (packet-capture TCP/UDP flow diff), `capture_gaps` and `timestamp_report`. Agent-21 #19 "comparar logs de protocolos" cites the **same** `compare_captures` for the **same subject** but marks `partial` with the explicit reason that it diffs packet captures, not Zeek TSV logs and "there is no Zeek-log-to-Zeek-log diff". Identical evidence and subject cannot yield both `existing` and `partial`; agent-22 overstates completeness. | `partial` | `agent-21-classification.md` #19 vs `agent-22-classification.md` #4; `garbage_intel/capture_review.py:908-928,944-983`; `docs/W3_11C.md:36`. Tested code exists (`tests/test_w3_11c.py:295,320,331,339`), so it is `partial`, not `needs_research`. |
| agent-24 | Observabilidade — gaps section (lines 39-57) vs #1/#2 | The gap text says "No OpenTelemetry, OTLP, Prometheus-scrape or Loki code ... exists anywhere in the repository; all seven entries live only in the generated proposal backlog", but #1/#2 are marked `partial` with real, tested code in `tools/log_viewer.py` and `garbage_intel/k8s_audit.py`, and that same file parses/compares already-exported Prometheus metrics (`compare_resources_with_metrics`). The "nothing exists / backlog-only" claim is factually wrong and contradicts the report's own table. Statuses stay `partial`; the gap must be narrowed to "no OTel/OTLP receiver, no Loki query path, no unified telemetry model". | statuses unchanged; gap corrected | `agent-24-classification.md:10-12` vs `:39-57`; `garbage_intel/k8s_audit.py:1154-1161`; `tools/log_viewer.py:454,574`; `tests/test_w3_11c.py` not relevant — targeted tests listed in Commands run. |
| agent-21 | MISP — indexar / inventariar eventos e taxonomias (#1/#2, negative-search evidence) | Statement that "PyMISP occurs only in slice 21 and `BACKLOG_CLUSTERS.json`" is incomplete: `tests/test_cti_export.py:5` mentions PyMISP (historical validation note), and the derived `docs/implementation/STAGE01_AUDIT.md:520-524` mentions it too. The conclusion (`needs_research`, no vendored adapter) still holds — grep found no PyMISP import/call in any `.py` — but the cited negative search is not exhaustive. | `needs_research` (unchanged) | `grep -rniE 'pymisp' ...` → `tests/test_cti_export.py:5`, `docs/implementation/STAGE01_AUDIT.md:520-524`; no adapter in `garbage_intel/**`, `tools/**`. |

### Checks that passed (no finding)

- **False `existing`**: the other six `existing` marks are real. agent-22 #1/#3/#4-as-code/#9-as-code map to implemented, tested functions (`import_zeek_logs` :642, `protocol_coverage` :1590, `correlate_eve` :828, `compare_captures` :908, `provenance_hashes` :1534); agent-24 #14/#15 map to `build_stix` (`cti_export.py:369-485`, STIX 2.1 bundle + `report` SDO) and `_push_opencti` (`cti_platforms.py:369-404`), with `tests/test_cti_platforms.py:95-112` and `tests/test_cti_export.py`.
- **False `planned`**: none found. The 12 OCR page-image capabilities have no store/verbs — only OCR *text* extraction (`modules/document_text.py:428-559`) and temporary `pdftoppm` page rendering, which agents 23 correctly excludes; `media-forensics` is `planned`/`0.0.0` (`db.py:415-422`). Observabilidade "planned" entries have no unified telemetry model (`README.md:8-10`, no OTel/Loki code). Mídia EXIF "acompanhar" has no watcher (`monitoring.py` monitors saved queries only). OpenCTI "comparar/explicar" have no STIX-object implementation.
- **Cited evidence integrity**: spot-checked and confirmed the concrete symbols at the cited lines: `_validate_misp_event` (`cti_platforms.py:82`), `classify_core_dump`/`inspect_core_dumps`/`build_crash_debug_plan` (`unix_artifacts_ext.py:1153,1233,1169`), `ArtifactReport.to_dict` (:225), `inspect_paging_files` (`windows_artifacts_advanced.py:765`), `pdf_metadata_compare` (`document_containers.py:1580`), `exif-gps` finding (`modules/file_intel.py:1436-1444`), `parse_exif` (`modules/exif.py:221`), `compare_benchmark_snapshots` (`reliability_assurance.py:1254`), `LocalUsage`/`aggregate_usage` (`privacy_governance.py:791,751`), `parse_line`/`view`/`mask_secrets` (`log_viewer.py:238,454,157`), `endpoint_pivot`/`conversation_matrix` (`net_protocol_forensics.py:1357,1402`), TAXII `list_objects` (:319) and ATT&CK indexing. No capability was marked implemented on a similar-looking name only.
- **Duplicates**: no wrong duplicate marks. "indexar" vs "inventariar", "comparar" vs "detectar alterações", and "exportar" vs "gerar relatório" (agent-24 #14/#15: bundle vs `report` SDO) remain distinct behaviors; no two capabilities in these four slices are behaviorally identical.
- **Policy**: all 76 capabilities operate on analyst-supplied/local files, the analyst's own MISP/OpenCTI server, or workstation logs; correlation joins network records, dump metadata or EXIF GPS to case points — never people. No `rejected` status was warranted, and no people/username search, unauthorized access, exploitation, stealth collection or credential theft was marked viable. The backlog rows are uniformly "fluxo para datasets sintéticos de teste ... inspirado nas capacidades documentadas de <ferramenta>", confirming the reference tools are inspiration, not dependencies (which supports agent-22/23/24 not using `needs_research` for those tools).
- **Cross-slice consistency**: repeated subjects are handled consistently except the two discrepancies above — "EXIF/XMP/IPTC" (agent-22 #10-19 vs agent-23 #1-2) and "logs e métricas" (agent-23 #15-19 vs agent-24 #1-7) agree verb-by-verb; "logs de protocolos" is the only conflicting subject (agent-21 #17-19 vs agent-22 #1-9).

## Commands run

| command | outcome |
| --- | --- |
| `grep -nE "def (import_zeek_logs\|protocol_coverage\|correlate_eve\|compare_captures\|capture_gaps\|timestamp_report\|provenance_hashes\|_detect_zeek_type\|classify_flows\|export_flow_metadata\|_export_destination\|_validate_criteria\|map_sensor_fields)" garbage_intel/capture_review.py` | All 12 functions found at the cited lines (631, 642, 828, 908, 944, 984, 1061, 1479, 1501, 1534, 1590). |
| `grep -rniE "tesseract\|pdftoppm\|ocrmypdf\|page_image\|ocr" garbage_intel tools web --include=*.py --include=*.js` | Only `modules/document_text.py` OCR text extraction/page rendering; no page-image artifact store or verbs → agent-23 `planned` OCR verdicts hold. |
| `grep -rniE "exiftool\|mediainfo\|iptc" garbage_intel tools web tests --include=*.py --include=*.js` | No media ExifTool/MediaInfo adapter and no IPTC parser → agent-22/23 EXIF verdicts hold. |
| `grep -rniE "pymisp\|volatility\|opentelemetry\|otel\|loki\|otlp" garbage_intel tools web tests docs README.md --include=*.py --include=*.js --include=*.md` | No PyMISP/Volatility/OTel/Loki/OTLP implementation; found the PyMISP test docstring noted above. |
| `sed -n` spot checks: `cti_platforms.py:80-100,300-360,369-410,425-475`; `cti_export.py:369-488`; `unix_artifacts_ext.py:1233-1270`; `document_containers.py:1575-1590,1650-1666`; `k8s_audit.py:1150-1165`; `reliability_assurance.py:1248-1262`; `log_viewer.py` helpers; `privacy_governance.py:714-715,751,791`; `docs/ROADMAP.md:68-92`; `DEVELOPMENT_STATUS.md:60-67`; `README.md:6-12,27-34,44-55` | All cited evidence confirmed; surfaced the agent-24 Prometheus gap contradiction. |
| `python3 -m compileall -q garbage_intel tests` | Exit 0 — no syntax errors. |
| `python3 -m unittest tests.test_w3_11c tests.test_cti_platforms tests.test_cti_platforms_improvements tests.test_cti_export -q` | 72 tests run, OK (67.9 s). |

## Summary

All 76 classifications in reports 21–24 were checked against real code, tests and
docs. Four issues were found: two false `existing` statuses in agent 22 (#9
"verificar integridade logs de protocolos" → `partial` because hashes are recorded
but never verified; #4 "detectar alterações logs de protocolos" → `partial` to
match agent-21 #19, which rejects the same packet-capture diff as insufficient for
Zeek logs), one internally contradictory/overstated Observabilidade gap in agent
24 (Prometheus-exported metric comparison and the log viewer do exist), and one
incomplete negative-search claim about PyMISP in agent 21 (status unaffected).
No false `planned`, no duplicate-mark errors and no policy violations were found;
the remaining `existing`/`partial`/`planned`/`needs_research` verdicts are backed
by the cited implementations and are consistent across repeated capability names.
Stage 01 can proceed once the two status corrections and the two evidence-text
corrections are applied.
