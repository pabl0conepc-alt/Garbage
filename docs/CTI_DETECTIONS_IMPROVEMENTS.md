# CTI detections: offline validation, limits and egress guard

This note covers the hardening of six offline CTI detection modules:
`garbage_intel/modules/attack.py`, `actors.py`, `taxii.py`, `sigma.py`,
`cisa_kev.py` and `typosquat.py`. The work is standard-library only and does
not add a network call. It is a local policy and data-hygiene layer: it does
not replace the SSRF checks in `garbage_intel/net.py` or the operator's
`intel.allow_network` setting.

## Offline guard: closing the fail-open paths

`garbage_intel/offline_guard.py` is the process-wide no-network policy hook.
`net.fetch()` already calls `assert_network_allowed()`, but every CTI module
here exposes an injectable transport (`FETCH`, `opener`, `_get_json`) so tests
can replay recorded responses. A replacement transport does not go through
`net.fetch()`; without an explicit check in the module, enabling offline mode
would still let the fetch happen. That was the fail-open.

Each path that can leave the machine now checks the guard itself, with the
permanent capability label for CTI sources (`taxii_cti`), before doing any
work:

| Module | Network path | Guard |
| --- | --- | --- |
| `attack.py` | `refresh()` (index and bundle) | checked at the start of `refresh()` |
| `taxii.py` | `_request()` used by `discover()`, `collections()` and `pull()` | checked on **every** fetch, including retries, before any sleep |
| `sigma.py` | `refresh()` (release zip) | checked at the start of `refresh()` |
| `cisa_kev.py` | `refresh_cisa_kev()` (urllib opener, not `net.fetch`) | checked just before the request is built; the egress is logged with host `www.cisa.gov` |
| `typosquat.py` | `_exists()` -> DNS-over-HTTPS, called from `_connector()` | checked before workers start and again in `_exists()` for direct calls (label `connectors`) |
| `actors.py` | none: reads only the local ATT&CK and Sigma tables | no guard needed |

`OfflineModeError` derives from `RuntimeError`, while the modules catch
`NetworkError`. A refusal therefore propagates to the caller instead of being
swallowed as a "source error" and recorded as a completed or partial pull.
Nothing is written to the database or cache on a blocked request.

Offline reads of already imported data are deliberately still allowed:
`attack.matrix()`, `actors.group()`, `sigma.search()`, `taxii.list_objects()`
and `cisa_kev.cached_status()`/`list_cached()` work without network. In
particular, `cisa_kev.refresh_cisa_kev()` returns a fresh cache before the
guard check, so offline mode does not make a locally cached catalog
unreadable; an explicit `force=True` refresh is refused.

## Offline data validation

All imported documents are treated as untrusted input even when no network is
involved. Nothing below accepts data from a new source; it only reduces what
an on-disk or injected document may contribute.

- **ATT&CK** (`attack.py`): `parse_bundle()` requires a bounded object list and
  validates STIX ids, external ids (TA/T/G/S/M shapes), relation endpoints and
  duplicates; malformed objects are skipped instead of being stored. `store()`
  checks the parsed tables, version, source URL and SHA-256 digest before any
  `DELETE`/`INSERT`. `refresh()` validates the index shape, response status and
  body type, and does not fetch a bundle from an unexpected location.
  `search()`, `technique()`, `link()`, `unlink()`, `matrix()`,
  `case_techniques()` and `suggestions()` validate their inputs and tolerate
  malformed analysis JSON instead of raising an attribute error.
- **TAXII** (`taxii.py`): requests must stay on the registered server's HTTPS
  host; discovery roots pointing elsewhere are ignored. Pages must be
  bounded JSON objects with a bounded object list and continuation token;
  non-object responses are rejected. `list_objects()`, `get_object()` and
  `indicators_to_case()` validate their arguments.
- **Sigma** (`sigma.py`): `parse_rule()` rejects unbounded rule text.
  `load_package()` bounds the zip size, entry count, rule count and total
  uncompressed size, refuses path-traversal entry names, and converts zip
  read failures into `SigmaError`. `refresh()` also checks the body type and
  size. `search()`, `get_rule()` and `counts_for()` validate and cap their
  inputs.
- **CISA KEV** (`cisa_kev.py`): `parse_feed()` requires bytes; `read_cache()`
  refuses a non-regular file as well as a symlink; `list_cached()` validates
  the search string. Existing checks on count, CVE ids, duplicates, headers,
  digests and timestamps are unchanged.
- **Typosquatting** (`typosquat.py`): `generate()` rejects non-string and
  overlong domains; `_exists()` rejects malformed names without calling the
  resolver and caps the returned nameservers.
- **Actors** (`actors.py`): group ids and investigation ids are type-checked,
  profile and case technique lists are bounded for the generated SQL, and
  aliases are capped.

## Explicit limits

The new constants are module-level so callers and tests can see them:
`MAX_BUNDLE_OBJECTS`, `MAX_STIX_ID_LENGTH`, `MAX_EXTERNAL_ID_LENGTH`,
`MAX_LOOKUP_IDS` (ATT&CK); `MAX_GROUP_TECHNIQUES`, `MAX_CASE_TECHNIQUES`,
`MAX_ALIASES` (actors); `MAX_COLLECTIONS`, `MAX_PAGES`, `MAX_PAGE_OBJECTS`,
`MAX_URL_LENGTH`, `MAX_CURSOR_LENGTH`, `MAX_PATTERN_BYTES`,
`MAX_PATTERN_VALUES`, `MAX_INDICATOR_VALUES` (TAXII); `MAX_ZIP_ENTRIES`,
`MAX_RULES`, `MAX_TOTAL_RULE_BYTES`, `MAX_RULE_LINES`, `MAX_LOOKUP_IDS`
(Sigma); `MAX_SEARCH_LENGTH` (CISA KEV); `MAX_DOMAIN_LENGTH`, `MAX_NAME_LENGTH`,
`MAX_GENERATED`, `MAX_SERVERS` (typosquatting). Numeric query arguments use
the shared `bounded_int()` helper, so booleans, strings and out-of-range
values are rejected rather than silently clamped.

## Tests

`tests/test_cti_detections_improvements.py` contains 28 tests. Every fetcher
and opener is a local fake and the only payload read from disk is the recorded
ATT&CK bundle fixture, so the suite makes no real network calls. It checks
that offline mode blocks each transport without calling it, that cached
readers keep working, and that malformed or oversized inputs are rejected or
bounded. Run it alone with:

```
python -m unittest tests.test_cti_detections_improvements
```
