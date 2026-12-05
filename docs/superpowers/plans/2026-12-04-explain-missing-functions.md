# Explain Functions (OCI, SBOM, PCAP) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add three missing "explain" capabilities from the 59,292-proposal catalogue: `oci_inventory.explain_manifest`, `sbom.explain_document` and `pcap_offline.explain_capture`, on branch `feat/explain-missing-functions`.

**Architecture:** Each function lives in the module that already parses its data and reuses the existing validated parsers (`validate_manifest`/`layer_report`/`compare_digests`, `SbomDocument`, `validate_pcap`/`iter_frames`/`iter_packets`/`tcp_flow_summary`/`udp_sessions`). Every function returns a deterministic dict with `summary`, `lines`, `facts` and `reason_codes`; nothing opens a socket, executes input or writes files.

**Tech Stack:** Python 3.10+ standard library only, `unittest`, existing `garbage_intel.errors.ValidationError`.

**Spec:** Design approved in session on 2026-12-04 (three planned capabilities from `GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md`, summarized in Goal/Architecture above).

## Global Constraints

- Python 3.10+ standard library only; no new dependency.
- Offline: no network, no socket, no execution of analyst-supplied content.
- Bounded input: keep the existing `MAX_*` limits in `pcap_offline.py`.
- Deterministic output: same input, same dict stringification; sort every mapping/list that could vary.
- Bad input raises `garbage_intel.errors.ValidationError`; findings (digest mismatch, missing fields) are reported in the result instead.
- Follow each module's existing docstring language (English in `oci_inventory.py` and `pcap_offline.py`, mixed PT/EN in `sbom.py`).
- Tests use `unittest` and live in the existing per-module files.
- Branch: `feat/explain-missing-functions`; one commit per task.

## Review Focus

- Malformed manifest JSON or a non-OCI manifest: `ValidationError`, never a crash or a partial explanation.
- Empty but valid capture: explain must not divide by zero or invent timestamps.
- Very large capture: explain must not buffer every packet in memory (stream through the existing iterators).
- SPDX tag-value relationships are stored as a string (one) or a list (many); both must be counted.
- Components without purl/version/supplier/license: counted deterministically, never merged with each other.

---

### Task 1: `oci_inventory.explain_manifest`

**Files:**
- Modify: `garbage_intel/oci_inventory.py` (append after `layer_report`)
- Test: `tests/test_oci_inventory.py` (append class `ExplainManifestTests`)
- Modify: `docs/OCI_INVENTORY.md` (append section)

**Interfaces:**
- Consumes: `_manifest`, `validate_manifest`, `compare_digests`, `layer_report`.
- Produces: `explain_manifest(manifest: Any, *, blobs: Mapping[str, Any] | None = None, inventory: Any | None = None) -> dict[str, Any]` returning `{"summary": str, "lines": list[str], "layers": list[dict], "facts": dict, "reason_codes": list[str], "problems": list[str]}`. Each layer dict: `{"index", "digest", "media_type", "status", "size_compressed", "size_uncompressed", "code"}`.

- [ ] **Step 1: Write the failing tests**

```python
class ExplainManifestTests(unittest.TestCase):
    def test_explains_verified_manifest_and_layers(self):
        result = explain_manifest(make_manifest(), blobs=exported_blobs())
        self.assertIn("2 layer(s)", result["summary"])
        self.assertEqual(result["facts"]["verified"], 3)
        self.assertEqual(result["facts"]["mismatch"], 0)
        self.assertEqual(result["facts"]["not_exported"], 0)
        self.assertEqual([item["code"] for item in result["layers"]],
                         ["layer_digest_verified", "layer_digest_verified"])
        self.assertEqual(result["reason_codes"], ["all_digests_verified"])
        self.assertEqual(result["problems"], [])
        self.assertEqual(result, explain_manifest(make_manifest(), blobs=exported_blobs()))

    def test_explains_mismatch_and_not_exported(self):
        blobs = exported_blobs()
        bad = sha256_digest(LAYER_PLAIN)
        blobs[bad] = b"tampered"
        result = explain_manifest(make_manifest(), blobs=blobs)
        self.assertEqual(result["layers"][0]["code"], "layer_digest_mismatch")
        self.assertEqual(result["layers"][1]["code"], "layer_not_exported")
        self.assertIn("digest_mismatch", result["reason_codes"])
        self.assertIn("blobs_not_exported", result["reason_codes"])
        self.assertTrue(any(line.startswith("problem: ") for line in result["lines"]))

    def test_explains_inventory_comparison(self):
        full = {"config": sha256_digest(CONFIG),
                "layers": [sha256_digest(LAYER_PLAIN), sha256_digest(LAYER_GZIP)]}
        result = explain_manifest(make_manifest(), inventory=full)
        self.assertTrue(result["facts"]["inventory_match"])
        self.assertIn("inventory_match", result["reason_codes"])
        partial = {"config": sha256_digest(CONFIG), "layers": [sha256_digest(LAYER_PLAIN)]}
        result = explain_manifest(make_manifest(), inventory=partial)
        self.assertFalse(result["facts"]["inventory_match"])
        self.assertIn("inventory_mismatch", result["reason_codes"])

    def test_explains_sizes_from_layer_report(self):
        result = explain_manifest(make_manifest(), blobs=exported_blobs())
        gzip_layer = result["layers"][1]
        self.assertEqual(gzip_layer["size_uncompressed"], len(LAYER_UNCOMPRESSED))
        self.assertEqual(gzip_layer["size_compressed"], len(LAYER_GZIP))

    def test_rejects_invalid_manifest(self):
        bad = make_manifest()
        bad["schemaVersion"] = 1
        with self.assertRaises(ValidationError):
            explain_manifest(bad)
```

Add `explain_manifest` to the imports at the top of the test file.

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m unittest tests.test_oci_inventory.ExplainManifestTests -v`
Expected: FAIL/ERROR with `ImportError: cannot import name 'explain_manifest'`.

- [ ] **Step 3: Implement `explain_manifest` in `garbage_intel/oci_inventory.py`**

Rules the tests pin:
- Call `_manifest(manifest)` first (raises `ValidationError` on bad structure).
- `report = validate_manifest(manifest, blobs=blobs)`; when `blobs is not None`, `sizes = layer_report(manifest, blobs=blobs)`, else sizes are `None`.
- Layer `code`: `layer_digest_verified` / `layer_digest_mismatch` / `layer_not_exported` from `report["layers"][i]["status"]`.
- `facts`: `schema_version`, `media_type`, `config_digest`, `layer_count`, `verified`, `mismatch`, `not_exported`, `total_size_compressed`, `total_size_uncompressed`, `inventory_match` (`None` when no inventory).
- `reason_codes` (sorted, unique): `all_digests_verified` when mismatch == 0 and verified > 0; `digest_mismatch` when mismatch > 0; `blobs_not_exported` when not_exported > 0; `no_blobs_supplied` when `blobs is None`; `inventory_match`/`inventory_mismatch` when an inventory was given.
- `summary`: `f"OCI image manifest v{version} with {n} layer(s): {verified} verified, {mismatch} mismatch, {not_exported} not exported."` plus `" Inventory: match."`/`" Inventory: mismatch."` when applicable.
- `lines`: manifest line, config line, one line per layer (`compressed=None`/`uncompressed=None` rendered as `unknown`), inventory line when given, then `f"problem: {problem}"` for each problem.
- `problems`: `report["problems"]`, plus inventory problems when applicable.

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m unittest tests.test_oci_inventory -v`
Expected: OK.

- [ ] **Step 5: Update `docs/OCI_INVENTORY.md`**

Append a short section documenting the function, its parameters, return keys, reason codes and the offline/non-execution limits.

- [ ] **Step 6: Commit**

```bash
git add garbage_intel/oci_inventory.py tests/test_oci_inventory.py docs/OCI_INVENTORY.md
git commit -m "feat(oci): explain manifests and layers"
```

---

### Task 2: `sbom.explain_document`

**Files:**
- Modify: `garbage_intel/sbom.py` (append after the importers)
- Test: `tests/test_sbom.py` (append class `ExplainDocumentTests`)
- Modify: `docs/SBOM.md` (append section)

**Interfaces:**
- Consumes: `SbomDocument`, `Component` and the existing importers used by tests.
- Produces: `explain_document(document: SbomDocument) -> dict[str, Any]` returning `{"summary": str, "lines": list[str], "facts": dict, "reason_codes": list[str]}`. `facts`: `format`, `version`, `name`, `components`, `unique_purls`, `duplicate_purls`, `missing_version`, `missing_supplier`, `missing_license`, `licenses` (sorted id → count), `relationships` (total), `relationship_types` (sorted type → count).

- [ ] **Step 1: Write the failing tests**

```python
class ExplainDocumentTests(unittest.TestCase):
    def test_explains_cyclonedx_components(self):
        document = import_cyclonedx_json({
            "bomFormat": "CycloneDX", "specVersion": "1.5",
            "components": [
                {"name": "a", "version": "1", "purl": "pkg:generic/a@1",
                 "licenses": [{"license": {"id": "MIT"}}]},
                {"name": "b", "purl": "pkg:generic/a@1"},
            ],
        })
        result = explain_document(document)
        self.assertEqual(result["facts"]["components"], 2)
        self.assertEqual(result["facts"]["unique_purls"], 1)
        self.assertEqual(result["facts"]["duplicate_purls"], 1)
        self.assertEqual(result["facts"]["missing_version"], 1)
        self.assertEqual(result["facts"]["missing_supplier"], 2)
        self.assertEqual(result["facts"]["missing_license"], 1)
        self.assertEqual(result["facts"]["licenses"], {"MIT": 1})
        self.assertIn("duplicate_purls", result["reason_codes"])
        self.assertIn("no_relationships", result["reason_codes"])
        self.assertEqual(result, explain_document(document))

    def test_explains_spdx_relationships(self):
        document = import_spdx_json(SPDX_JSON)
        result = explain_document(document)
        self.assertEqual(result["facts"]["relationship_types"], {"DESCRIBES": 1})
        self.assertEqual(result["facts"]["relationships"], 1)
        self.assertIn("relationships_present", result["reason_codes"])
        tag = import_spdx_tag_value(SPDX_TAG + "\nRelationship: SPDXRef-lib DEPENDS_ON SPDXRef-doc\nRelationship: SPDXRef-lib CONTAINS SPDXRef-doc\n")
        self.assertEqual(explain_document(tag)["facts"]["relationship_types"],
                         {"CONTAINS": 1, "DEPENDS_ON": 1})

    def test_rejects_non_document(self):
        with self.assertRaises(ValidationError):
            explain_document({"format": "SPDX"})
```

Add `explain_document` to the imports. If `SPDX_JSON`/`SPDX_TAG` fixtures differ slightly, use the module-level fixtures already present in `tests/test_sbom.py` and keep the assertions.

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m unittest tests.test_sbom.ExplainDocumentTests -v`
Expected: FAIL/ERROR with `ImportError: cannot import name 'explain_document'`.

- [ ] **Step 3: Implement `explain_document` in `garbage_intel/sbom.py`**

Rules the tests pin:
- `if not isinstance(document, SbomDocument): raise ValidationError("document must be an SbomDocument")`.
- purl duplicate count: `len(purls) - len(set(purls))` counting only non-empty purls; `unique_purls` = distinct non-empty purls.
- `missing_version` / `missing_supplier` / `missing_license`: components whose field is empty.
- `licenses`: Counter over every license expression of every component, sorted.
- Relationship counts helper `_relationship_counts(extra)`: SPDX JSON `extra["relationships"]` (list of dicts → `relationshipType`); SPDX tag-value `extra["Relationship"]` (str or list of `"A TYPE B"` → second token); CycloneDX `extra["dependencies"]` (list of `{"dependsOn": [...]}` edges, type `DEPENDS_ON`). Unknown shapes are ignored, never raised.
- `reason_codes` (sorted): `no_components`/`single_component`/`multiple_components`, `duplicate_purls`, `missing_versions`, `missing_suppliers`, `missing_licenses`, `multiple_licenses` (when >1 distinct license), `relationships_present`/`no_relationships`.
- `summary`: `f"{format} {version} document '{name}': {n} component(s), {r} relationship(s)."`.
- `lines`: component line, missing-fields line, license line, relationship line.

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m unittest tests.test_sbom -v`
Expected: OK.

- [ ] **Step 5: Update `docs/SBOM.md`**

Append a short section documenting the function, return keys, reason codes and limits (explains metadata only; never resolves or downloads a package).

- [ ] **Step 6: Commit**

```bash
git add garbage_intel/sbom.py tests/test_sbom.py docs/SBOM.md
git commit -m "feat(sbom): explain packages and relationships"
```

---

### Task 3: `pcap_offline.explain_capture`

**Files:**
- Modify: `garbage_intel/pcap_offline.py` (append at end)
- Test: `tests/test_pcap_offline.py` (append class `ExplainCaptureTests`)
- Modify: `docs/PCAP_OFFLINE.md` (append section)

**Interfaces:**
- Consumes: `validate_pcap`, `iter_frames`, `iter_packets`, `_ip_packet`, `_layer4`, `tcp_flow_summary`, `udp_sessions`, `SUPPORTED_LINKTYPES`.
- Produces: `explain_capture(data: bytes, *, max_flows: int = 10, udp_window: float = 60.0) -> dict[str, Any]` returning `{"summary": str, "lines": list[str], "facts": dict, "top_tcp_flows": list[dict], "top_udp_sessions": list[dict], "reason_codes": list[str]}`.

- [ ] **Step 1: Write the failing tests**

Use the existing builders (`ip_packet`, `ethernet`, `tcp_segment`, `udp_datagram`, `classic_pcap`) from `tests/test_pcap_offline.py`.

```python
class ExplainCaptureTests(unittest.TestCase):
    def test_explains_classic_capture(self):
        capture = classic_pcap([
            (1, 0, ethernet(ip_packet(6, tcp_segment(50000, 80, payload=b"GET /")))),
            (2, 0, ethernet(ip_packet(6, tcp_segment(80, 50000, flags=0x12)))),
            (3, 0, ethernet(ip_packet(17, udp_datagram(53000, 53, b"dns")))),
        ])
        result = explain_capture(capture)
        self.assertEqual(result["facts"]["format"], "pcap")
        self.assertEqual(result["facts"]["frames"], 3)
        self.assertEqual(result["facts"]["ip_packets"], 3)
        self.assertEqual(result["facts"]["transport"], {"tcp": 2, "udp": 1, "other": 0})
        self.assertEqual(result["facts"]["first_timestamp"], 1.0)
        self.assertEqual(result["facts"]["last_timestamp"], 3.0)
        self.assertEqual(result["facts"]["duration_seconds"], 2.0)
        self.assertEqual(result["top_tcp_flows"][0]["packets"], 2)
        self.assertIn("tcp_present", result["reason_codes"])
        self.assertIn("udp_present", result["reason_codes"])
        self.assertEqual(result, explain_capture(capture))

    def test_explains_empty_capture(self):
        result = explain_capture(classic_pcap([]))
        self.assertEqual(result["facts"]["frames"], 0)
        self.assertIsNone(result["facts"]["first_timestamp"])
        self.assertIn("empty_capture", result["reason_codes"])
        self.assertEqual(result["top_tcp_flows"], [])

    def test_explains_pcapng_and_limits_flows(self):
        capture = shb() + idb() + epb(frame=ethernet(ip_packet(6, tcp_segment(50000, 80))))
        result = explain_capture(capture, max_flows=1)
        self.assertEqual(result["facts"]["format"], "pcapng")
        self.assertEqual(len(result["top_tcp_flows"]), 1)
        with self.assertRaises(ValidationError):
            explain_capture(classic_pcap([]), max_flows=0)

    def test_rejects_invalid_capture(self):
        with self.assertRaises(ValidationError):
            explain_capture(b"not a capture")
```

Add `explain_capture` to the imports. The module already defines the `classic_pcap`, `ethernet`, `ip_packet`, `tcp_segment`, `udp_datagram`, `shb`, `idb` and `epb` helpers used above.

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m unittest tests.test_pcap_offline.ExplainCaptureTests -v`
Expected: FAIL/ERROR with `ImportError: cannot import name 'explain_capture'`.

- [ ] **Step 3: Implement `explain_capture` in `garbage_intel/pcap_offline.py`**

Rules the tests pin:
- Validate `max_flows` (`int`, not bool, `0 < max_flows <= MAX_PACKETS`) and `udp_window` (same bounds as `udp_sessions`, reuse `MAX_WINDOW_SECONDS`); invalid → `ValidationError`.
- `report = validate_pcap(data)` gives `format`, `bytes`, `sections`, `interfaces`, `linktypes`.
- One streaming pass over `iter_frames(data)`: count frames, first/last timestamp, linktypes, non-IP frames (via `_ip_packet(frame, linktype)`), IPv4/IPv6 counts, and transport counts (via `_layer4`: 6→tcp, 17→udp, everything else→other).
- `tcp_flows = tcp_flow_summary(iter_packets(data))`; `top_tcp_flows` = flows sorted by `(-packets, -total_bytes, flow)` limited to `max_flows`, each `{"flow", "packets", "bytes", "total_bytes"}`.
- `sessions = udp_sessions(iter_packets(data), udp_window)`; `top_udp_sessions` = sessions sorted by `(-bytes, flow, start)` limited to `max_flows`.
- `facts`: `format`, `bytes`, `sections`, `interfaces`, `linktypes`, `frames`, `ip_packets`, `non_ip_frames`, `first_timestamp`, `last_timestamp`, `duration_seconds`, `ip_versions` (`{"4": n, "6": n}`), `transport` (`{"tcp", "udp", "other"}`), `tcp_flows`, `udp_sessions`.
- `reason_codes` (sorted): `empty_capture` (frames == 0), `no_ip_packets`, `ipv4_present`, `ipv6_present`, `tcp_present`, `udp_present`, `other_transport_present`, `multiple_linktypes`.
- `summary`: `f"{format} capture: {frames} frame(s), {ip} IP packet(s), {tcp} TCP, {udp} UDP."` plus `f" Duration: {duration:.3f}s."` when known.
- `lines`: format line, frames line, time line, linktypes line, IP versions line, transport line, one line per top flow.
- Document in the docstring that the capture is parsed in several streaming passes (no packet list is buffered).

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m unittest tests.test_pcap_offline -v`
Expected: OK.

- [ ] **Step 5: Update `docs/PCAP_OFFLINE.md`**

Append a short section documenting the function, return keys, reason codes and limits (offline, no socket, bounded by `MAX_*`).

- [ ] **Step 6: Commit**

```bash
git add garbage_intel/pcap_offline.py tests/test_pcap_offline.py docs/PCAP_OFFLINE.md
git commit -m "feat(pcap): explain captures"
```

---

### Task 4: Ledger, full suite and branch check

**Files:**
- Modify: `docs/implementation/FEATURE_STATUS.json` (three entries + `counts`)
- Modify: `docs/implementation/PROGRESS.md` (current counts line)

**Interfaces:**
- Consumes: the functions and tests produced by Tasks 1-3.

- [ ] **Step 1: Update the three ledger entries to `existing`**

For each of `Containers OCI — explicar manifestos e camadas`, `SBOM SPDX — explicar pacotes e relações`, `PCAP — explicar capturas de pacotes`: set `"status": "existing"`, replace `evidence` with the new files/symbols/tests (e.g. `` `garbage_intel/oci_inventory.py` (`explain_manifest`); `tests/test_oci_inventory.py` (`ExplainManifestTests`) ``), and update `notes` to state the limits (offline, no execution, metadata only). Update the top-level `counts` (existing +3, planned −3) and the counts line in `PROGRESS.md`.

- [ ] **Step 2: Run the ledger checker**

Run: `python3 tools/check_feature_status.py --json`
Expected: no problem for the three new `existing` entries.

- [ ] **Step 3: Run the full suite**

Run: `python3 -m unittest discover -s tests`
Expected: OK (same skips as before).

- [ ] **Step 4: Commit and show the branch**

```bash
git add docs/implementation/FEATURE_STATUS.json docs/implementation/PROGRESS.md
git commit -m "docs: mark explain capabilities as existing"
git log --oneline main..HEAD
```
