# Stage 01 — audit agent 24 classification (slice 24/40)

Slice: `.orchestra/input/clusters/stage01-slice-24.md` — 19 distinct capabilities (1539 backlog proposals).
Repository searched: `README.md`, `DEVELOPMENT_STATUS.md`, `docs/**` (including
`docs/implementation/BACKLOG_CLUSTERS.json`), `garbage_intel/**`, `tools/**`,
`web/**`, `tests/**`. Offline, local files only. No source files modified.

| # | Capability | Backlog IDs | Status | Evidence | Notes / duplicate-of |
| --- | --- | --- | --- | --- | --- |
| 1 | Observabilidade — explicar logs e métricas | 57835-57915 | partial | `tools/log_viewer.py:1-10,32-44`; `docs/LOG_VIEWER_TOOL.md:32-44`; `garbage_intel/k8s_audit.py:1157`; `docs/implementation/BACKLOG_CLUSTERS.json:53788` | A stdlib log viewer normalizes and explains local/exported log records (level, component, timestamp, secret masking) and `k8s_audit` compares Prometheus-exported resource metrics. No OpenTelemetry/OTLP receiver, no Loki query path and no unified logs+metrics explainer. |
| 2 | Observabilidade — exportar logs e métricas | 57916-57996 | partial | `tools/log_viewer.py:53`; `docs/LOG_VIEWER_TOOL.md:46-75`; `docs/implementation/BACKLOG_CLUSTERS.json:53911` | Log records can be exported as text/CSV/JSON by the local viewer. No metrics export, no OTLP/Loki export and no export into a case as evidence. |
| 3 | Observabilidade — gerar relatório logs e métricas | 57997-58077 | planned | no match after searching `README.md`, `docs/`, `garbage_intel/**`, `tools/**`, `web/**`, `tests/**` for a log/metrics report generator; proposal only at `docs/implementation/BACKLOG_CLUSTERS.json:54034` | `reporting.py` generates case reports (README:46) and the viewer emits JSON `stats`, but neither produces a logs-and-metrics observability report. |
| 4 | Observabilidade — indexar logs e métricas | 58078-58158 | planned | no match after searching the same paths for a log/metrics index; proposal only at `docs/implementation/BACKLOG_CLUSTERS.json:54157` | FTS5 global search indexes workspace records (`README.md:49`), not OpenTelemetry/Loki streams; the viewer is read-only and keeps no index. |
| 5 | Observabilidade — inventariar logs e métricas | 57349-57429 | planned | no match after searching the same paths for a log/metrics inventory; proposal only at `docs/implementation/BACKLOG_CLUSTERS.json:54280` | Adjacent forensic parsers (`garbage_intel/macos_artifacts.py:302`, `garbage_intel/unix_artifacts.py:255`, `garbage_intel/industrial_net.py:1395`) parse supplied artifacts, not an observability inventory. |
| 6 | Observabilidade — validar logs e métricas | 57430-57510 | planned | no match after searching the same paths for log/metric schema validation; proposal only at `docs/implementation/BACKLOG_CLUSTERS.json:54403` | The viewer rejects invalid filter timestamps (`docs/LOG_VIEWER_TOOL.md:30`) and `validation.py` validates general inputs, but neither validates OpenTelemetry/Loki records or metric schemas. |
| 7 | Observabilidade — verificar integridade logs e métricas | 58240-58320 | planned | no match after searching the same paths for log/metric integrity verification; proposal only at `docs/implementation/BACKLOG_CLUSTERS.json:54526` | The hash-chained custody log covers evidence files (`README.md:21`, `README.md:364-365`), not telemetry streams. |
| 8 | OpenCTI — acompanhar objetos STIX | 45523-45603 | partial | `garbage_intel/monitoring.py:1-8,357`; `garbage_intel/cti_platforms.py:555-556`; `docs/implementation/BACKLOG_CLUSTERS.json:54649` | Saved monitors re-run searches (the `opencti` connector can be selected) and diff findings by (source, result type, value). No dedicated tracker for STIX objects or OpenCTI object state over time. |
| 9 | OpenCTI — classificar objetos STIX | 45037-45117 | partial | `garbage_intel/cti_export.py:31-45`; `docs/CTI_EXPORT.md:29-45`; `garbage_intel/modules/attack.py:206`; `garbage_intel/cti_platforms.py:508-509` | Classification exists for exported objects (internal labels → TLP marking definitions), ATT&CK object types and OpenCTI `entity_type`/labels in lookups. No general classifier for arbitrary STIX objects. |
| 10 | OpenCTI — comparar objetos STIX | 44875-44955 | planned | no match after searching the same paths for STIX object comparison; proposal only at `docs/implementation/BACKLOG_CLUSTERS.json:54895` | The comparison feature compares two saved queries (`README.md:30`), not STIX objects; TAXII `compare_resources_with_metrics` compares Kubernetes resources. |
| 11 | OpenCTI — correlacionar objetos STIX | 44956-45036 | partial | `garbage_intel/cti_export.py:418-440,456-463`; `garbage_intel/modules/attack.py:206` | Export emits STIX `relationship` SDOs linking indicators, SCOs, techniques and notes, and ATT&CK parsing links techniques/tactics/groups via refs. No standalone STIX-object correlation engine. |
| 12 | OpenCTI — detectar alterações objetos STIX | 45118-45198 | partial | `garbage_intel/modules/attack.py:115,134,252-257`; `garbage_intel/monitoring.py:357`; `garbage_intel/cti_platforms.py:388-397` | ATT&CK refresh records bundle version/digest changes, monitors diff search findings, and OpenCTI report resends update the same stable `report--` id. No generic change detection on arbitrary STIX objects. |
| 13 | OpenCTI — explicar objetos STIX | 45199-45279 | planned | no match after searching the same paths for a STIX object explainer; proposal only at `docs/implementation/BACKLOG_CLUSTERS.json:55264` | "Inspect value" explains indicators/artifacts (`README.md:158-160`), not STIX objects or their relationships. |
| 14 | OpenCTI — exportar objetos STIX | 45280-45360 | existing | `garbage_intel/cti_export.py:369-485`; `garbage_intel/api.py:1395-1397`; `garbage_intel/cti_platforms.py:361-404`; `tests/test_cti_platforms.py:95-112`; `docs/CTI_EXPORT.md:3-6` | `build_stix` emits a STIX 2.1 bundle (SCOs, indicators, relationships, attack-patterns, notes, TLP markings) via the export API; `_push_opencti` sends observables plus a report to the analyst's own OpenCTI. Tested with a recording fetch double. |
| 15 | OpenCTI — gerar relatório objetos STIX | 45361-45441 | existing | `garbage_intel/cti_export.py:465-480`; `garbage_intel/cti_platforms.py:390-402`; `tests/test_cti_platforms.py:107-109` | A STIX `report` SDO with `object_refs` is generated from the case, and an OpenCTI report is created with a stable `stix_id` so resends update it. Distinct from #14 (whole-bundle export), not a duplicate. |
| 16 | OpenCTI — indexar objetos STIX | 45442-45522 | partial | `garbage_intel/modules/attack.py:99-206`; `garbage_intel/modules/taxii.py:222,319,385`; `README.md:49` | Attack indexes the official ATT&CK STIX bundle into compact tables; TAXII pulls and stores STIX objects and can promote indicators into a case. No generic STIX object index; bulk STIX bundle import is explicitly not delivered (`docs/ROADMAP.md:70-72`). |
| 17 | OpenCTI — inventariar objetos STIX | 44713-44793 | partial | `garbage_intel/modules/taxii.py:152,191,319`; `garbage_intel/modules/attack.py:206`; `garbage_intel/cti_platforms.py:474-508` | TAXII server/collection/object listings, the ATT&CK object inventory and OpenCTI observable lookups exist. No inventory of all STIX objects in an OpenCTI instance. |
| 18 | OpenCTI — validar objetos STIX | 44794-44874 | partial | `garbage_intel/modules/attack.py:107-112,209-224`; `garbage_intel/cti_platforms.py:100-125`; `docs/CTI_EXPORT.md:47-63` | Bundle shape, ATT&CK version/digest, GraphQL variables, report input and TLP distribution are validated. No full STIX 2.1 schema validation of arbitrary objects. |
| 19 | OpenCTI — verificar integridade objetos STIX | 45604-45684 | partial | `garbage_intel/modules/attack.py:221,252`; `README.md:21,364-365` | ATT&CK bundle digest/sha256 is checked and recorded; evidence files have SHA-256 plus a hash chain. No integrity verification (hash/signature) for arbitrary STIX objects or bundles. |

No two capabilities in this slice are behaviorally identical; no duplicate marks.
No capability was rejected: none involves people search/enumeration/profiling,
unauthorized access, exploitation of third parties, stealth collection or
credential theft. The OpenCTI paths target the analyst's own configured server,
with keys masked and private addresses allowed only when explicitly configured
(`garbage_intel/cti_platforms.py:3-13`, `:94-96`).

## Gaps

### Observabilidade (tool reference: OpenTelemetry/Loki)
No OpenTelemetry, OTLP, Prometheus-scrape or Loki code, module registration or
documented integration exists anywhere in the repository; all seven entries
live only in the generated proposal backlog. Required to close:

- **#1 explicar** — an OTel/Loki data model and a logs+metrics explainer; today
  only a standalone local log viewer and Kubernetes Prometheus comparison.
- **#2 exportar** — metrics/OTLP/Loki export and optional attachment to a case;
  today only text/CSV/JSON log output.
- **#3 gerar relatório** — an actual logs-and-metrics report generator (reporting
  covers cases only).
- **#4 indexar** — an index for telemetry records (FTS5 indexes workspace rows
  only).
- **#5 inventariar** — a telemetry inventory; adjacent syslog/journald/macOS
  parsers handle supplied forensic artifacts only.
- **#6 validar** — schema validation of log/metric records; only filter-input
  checks exist.
- **#7 verificar integridade** — integrity checking for telemetry; the hash
  chain is scoped to evidence files.

### OpenCTI / STIX
The implemented surface is case → OpenCTI push (observables + one report),
OpenCTI observable lookup in search, STIX 2.1 export, TAXII pulls and ATT&CK
bundle indexing. Missing:

- **#8 acompanhar** — a dedicated STIX/OpenCTI object tracker (only generic
  saved-query diffs exist).
- **#9 classificar** — classification of arbitrary STIX objects (only TLP
  markings, ATT&CK typing and lookup labels).
- **#10 comparar** — any STIX object comparison/diff.
- **#11 correlacionar** — correlation driven from STIX objects themselves rather
  than emitted as relationships during case export/ATT&CK parsing.
- **#12 detectar alterações** — generic STIX object change history; only ATT&CK
  version metadata, monitor diffs and report-resend updates.
- **#13 explicar** — a STIX object/relationship explainer.
- **#16 indexar** — a general STIX object index; bulk STIX bundle import is
  explicitly listed as not delivered (`docs/ROADMAP.md:70-72`).
- **#17 inventariar** — an instance-wide STIX object inventory.
- **#18 validar** — full STIX 2.1 schema validation of arbitrary objects.
- **#19 verificar integridade** — hash/signature integrity verification for
  STIX objects and bundles.
