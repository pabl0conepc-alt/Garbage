# Testing

## 1. Commands

From the repository root:

```bash
python3 -m unittest discover -s tests -v
python3 -m compileall -q garbage_intel tests
for f in web/*.js; do node --check "$f"; done
```

One module or the fixture audit can be run on its own:

```sh
python3 -m unittest tests.test_sbom -v
python3 tools/check_fixtures.py
```

The suite uses only the Python standard library and creates temporary databases
and evidence directories. It does not need network access.

## 2. Current result

Measured on **2026-11-29** on the consolidated wave-1 branch with:

```bash
python3 -m unittest discover -s tests -v
```

- **915 tests run: OK (14 skipped)** — 901 executed and passed, 14 skipped
  because the optional native build is absent. A full run takes about 140
  seconds on this host. The added tests come from the 29 offline modules and
  the new tools/UI views listed in the
  [README index](../README.md#offline-module-and-tool-index).
- An earlier intermittent failure in
  `test_sniper_engine.RuntimeTests.test_cancel_run` was fixed: cancellation is
  now durable even when the background pool is saturated, and
  `test_cancel_run_when_background_pool_is_saturated` covers that case.
- `node --check` passes for every browser script.
- `tools/a11y_audit.js`, run in a real browser on all 27 navigation screens
  and the four extra views (investigations, activity, modules, compare) plus
  the detail screens (case, entity, graph, board, query run, monitor), in the
  dark and contrast themes, reports no issues.
- `python3 tools/check_fixtures.py` scans `tests/fixtures` without printing
  suspicious values; it reports a clean run on the shipped fixtures. See
  [SECURITY.md](SECURITY.md#error-and-log-redaction).

Native tests compare C, C++ and Rust helpers with the Python fallback for
entropy, ELF/PE hardening, graph metrics, fuzzy hashes, embedded signatures
and typosquatting. They skip cleanly when `native/build` is absent; the Python
fallbacks are covered by the active tests. No external dependency or build
step is needed to run the suite.

### Skipped tests (2026-11-29)

All 14 skips are legitimate platform/optional-dependency skips (category a):
they require the optional C, C++ or Rust shared libraries in `native/build`,
which are not present on this host. None is an easy, safe fix without adding
a build step or a dependency, so no skip was converted into an active test.

| Test | Reason reported | Requirement |
| --- | --- | --- |
| `test_native.NativeEngineTests.test_all_engines_report_their_abi` | native libraries are not built | `native/build` (C, C++, Rust) |
| `test_native.NativeEngineTests.test_native_entropy_matches_python` | native libraries are not built | `native/build` (C, C++, Rust) |
| `test_native.NativeEngineTests.test_elf_hardening_matches_python_fallback` | native libraries are not built | `native/build` (C, C++, Rust) |
| `test_native.NativeEngineTests.test_pe_hardening_matches_python_fallback` | native libraries are not built | `native/build` (C, C++, Rust) |
| `test_native.NativeEngineTests.test_truncated_binary_is_rejected_by_both_paths` | native libraries are not built | `native/build` (C, C++, Rust) |
| `test_native.NativeEngineTests.test_file_analysis_exposes_hardening` | native libraries are not built | `native/build` (C, C++, Rust) |
| `test_native.NativeEngineTests.test_graph_metrics_match_python_fallback` | native libraries are not built | `native/build` (C, C++, Rust) |
| `test_native.NativeEngineTests.test_rust_distance_and_skeleton_match_python` | native libraries are not built | `native/build` (C, C++, Rust) |
| `test_native.NativeEngineTests.test_lookalikes_use_rust_and_fall_back_cleanly` | native libraries are not built | `native/build` (C, C++, Rust) |
| `test_native.GraphAnalyticsParityTests.test_cpp_matches_python_exactly_on_random_graphs` | C++ graph analytics are not built | `libgarbage_cpp.so` with analytics symbols |
| `test_native.GraphAnalyticsParityTests.test_invalid_indexes_are_rejected` | C++ graph analytics are not built | `libgarbage_cpp.so` with analytics symbols |
| `test_embedded_scan.NativeParityTests.test_native_matches_reference` | Rust signature engine not built | `libgarbage_rust.so` with signature symbols |
| `test_fuzzy_hash.NativeParityTests.test_native_matches_python` | C similarity engine not built | `libgarbage_c.so` with TLSH/ssdeep symbols |
| `test_typosquat.GeneratorTests.test_rust_matches_python` | Rust engine not built | `libgarbage_rust.so` with typosquat symbols |

The symlink guards in `test_document_metadata.py` and `test_forensics.py` are
conditional platform skips; symbolic links work on this host, so those tests
run and pass.

## 3. What the tests cover

| Area | Files | Highlights |
| --- | --- | --- |
| End to end | `test_e2e.py` | A real server driven over HTTP through a whole case: entities and relationship, evidence upload, verification, download, notes and custody, search, a monitor detecting a change, report in four formats with sections, package and import into a second workspace, archive |
| Interface contract | `test_e2e.py` | Every script in `index.html` is served and exists; every navigation entry has a renderer, an icon and a known module; every icon used is defined; every `/api/...` path in the web code matches a backend route |
| Core records | `test_store.py`, `test_api.py` | Cases, observations, timeline, reports, exports, HTTP validation |
| Cases and custody | `test_cases.py` | Objective, archive, duplicate, package digest and import, hash-chained custody, report sections and methodology |
| Workspace and search | `test_workspace.py`, `test_search.py` | FTS5 ranking, snippets, accents, prefix, LIKE fallback, settings, activity, module gates |
| Entities and graph | `test_entities.py`, `test_graph_io.py`, `test_foundation.py` | Relationships, graph payload and its cut by degree, GraphML/JSON import, transforms, entity resolution |
| Multi-source intelligence | `test_intel*.py`, `test_br_search.py` | Connectors against recorded responses (including a CNPJ record with partner data removed), CNPJ/CPF/phone/address detection, gates, keys, cache, rate limits, async runs and recovery, target-contact switch |
| Monitoring | `test_monitoring.py` | Validation, baseline/unchanged/changed, a failed source is not "removed", notifications, scheduler, overlapping runs |
| CTI | `test_attack.py`, `test_actors.py`, `test_feeds.py`, `test_cti_export.py`, `test_cisa_kev.py`, `test_typosquat.py` | ATT&CK, actor profiles and case overlap ranking, TAXII paging and retries, Sigma parsing, STIX/MISP/IOC export, KEV, typosquatting |
| Plugins | `test_plugins.py` | Manifest validation, approval by SHA-256, process isolation, brokered network, refused personal types |
| Files and media | `test_file_intel.py`, `test_imaging.py`, `test_geoint.py`, `test_yara.py`, `test_fuzzy_hash.py` | Parsers with malformed input, EXIF/GPS, perceptual hashes, map points, YARA, TLSH/ssdeep |
| Evidence and boards | `test_evidence.py`, `test_boards.py` | Upload limits, hashing, verification, preview, deletion; layout revisions |
| Offline acquisition and host artifacts | `test_acquisition.py`, `test_bagit.py`, `test_browser_artifacts.py`, `test_linux_artifacts.py`, `test_macos_artifacts.py`, `test_mobile_artifacts.py`, `test_partition_tables.py`, `test_pdf_revisions.py`, `test_windows_artifacts.py` | Operator-supplied exports and byte streams, bounded reads, malformed input, no network |
| Network captures | `test_pcap_offline.py`, `test_smb_parser.py` | PCAP/PCAPNG block validation, TCP/UDP flow summaries, SMB2 session and command grouping |
| Inventories and cloud | `test_cloud_audit.py`, `test_oci_inventory.py` | CloudTrail/IAM expansion and OCI layer metadata from local files only |
| Imports and exchanges | `test_bulk_import.py`, `test_capa_import.py`, `test_reverse_export.py`, `test_sarif_code.py`, `test_sbom.py`, `test_sigma_validator.py`, `test_vuln_import.py` | JSONL/Parquet footer/incremental reading, CAPA, Ghidra, SARIF, CycloneDX/SPDX, Sigma pinning, SARIF/GVM/Nessus with credential scrubbing |
| Local work and governance | `test_deletion_audit.py`, `test_hunt_notebook.py`, `test_incident_model.py`, `test_redaction.py` | Deletion plans, question/byte-history notebook, local incident checklist, secret masking |
| Diagnostics, limits and UI assets | `test_fixture_audit.py`, `test_offline_guard.py`, `test_parser_cache.py`, `test_parser_limits.py`, `test_schema_audit.py`, `test_ui_assets.py` | Fixture scan, no-network mode and egress report, parser cache/bounds, migration and schema checks, served asset regression checks |
| Native parity | `test_native.py` | C, C++ and Rust against Python fallbacks |

## 4. What is not verified

- **No automated real-browser suite.** `test_e2e.py` covers the HTTP side
  and the static contract between interface and API. The interface itself was
  checked by hand in a browser for each step, and the accessibility audit is a
  script run in the browser, not part of `unittest`.
- **Performance is measured, not benchmarked in CI.** On a 1,500-entity,
  2,139-relationship case: graph payload 0.22 s, force layout 1.1 s
  (8.6 s before Barnes-Hut), community layout 1.0 s (16.9 s), hover 26 ms
  (530 ms before), whole view about 2.7 s.
- **Native builds are verified on Linux**, not on macOS or Windows.
- **No authenticated or multi-user tests**, because there is no
  authentication.
- **No fuzzing.** Parsers are bounded and covered by malformed fixtures.
- **Live sources** are tested against recorded responses. Live runs were done
  by hand (for example TAXII against MITRE, Sigma from SigmaHQ, GitHub on a
  public organisation).
- **Offline modules use synthetic fixtures.** The new readers were checked
  against bounded, synthetic inputs; no cross-validation with real Parquet
  files was possible in this environment (no `pyarrow`, `duckdb`, `pandas` or
  `fastparquet`), so `read_parquet_metadata` inspects the footer only. Each
  module's document states its own limits.
- **No live validation of external tool output** (for example Ghidra exports
  or CloudTrail dumps from a real account); integration points are exercised
  with representative local files.

## 5. Accessibility audit

`tools/a11y_audit.js` runs in the browser console of a running GARBAGE page
(or through browser automation):

```js
const report = await garbageA11yAudit();          // every navigation screen
const one = await garbageA11yAudit(["#/graph"]);  // chosen routes
garbageA11yAuditPage();                           // the current page only
```

It reports controls without an accessible name, fields without a label,
images without alt text, duplicate ids, positive tabindex, skipped heading
levels and text below WCAG AA contrast. Disabled controls are exempt from the
contrast rule, as in WCAG. It only reads the page.

## 6. Adding tests

- Use `unittest`, not a new framework.
- Use temporary directories; never write into the repository's data folder.
- Test both success and validation failure.
- Test module gating when adding a capability.
- For parsers, include malformed/truncated fixtures and verify no crash.
- Report skipped or unavailable checks explicitly; never describe an unrun test
  as passing.
