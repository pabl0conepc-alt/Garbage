# MISP/OpenCTI platform integration hardening

`garbage_intel/cti_platforms.py` exchanges a case with the analyst's own MISP
and OpenCTI servers (`push_case`, `check`, `status`, `configure`, `remove`,
`pushes`) and supplies the `misp` and `opencti` connectors used by the
multi-source search. This note records the hardening applied to that module:
payload validation, bounded pagination, consistent error shaping and a single
place where the offline policy is applied.

## Intent and scope

The module already talked to the two platforms, but four things were weak:

1. a malformed request body was serialised and sent instead of being refused
   locally;
2. lookups read a single page and silently ignored everything after it;
3. error messages came from several ad-hoc paths, some of which could echo a
   remote response (and therefore a credential) verbatim or crash on an
   unexpected response shape;
4. offline mode was only enforced by `net.fetch`, so a swapped `FETCH` callable
   (a test double, a future transport) could bypass the policy entirely.

Goals: validate before sending, page without unbounded work, make every
failure path safe and uniform, and apply `offline_guard` in this module itself.

Non-goals: no new dependency (standard library only), no change to the database
schema, no new network destination, no UI change, no rewrite of the export
formats in `cti_export`, and no real network call in tests.

## Approaches considered

- **Validate at each call site.** Rejected: the checks would drift apart and a
  new caller could skip them. A single `_json_payload` encoder plus three small
  shape validators is shared by every request instead.
- **Fetch all pages until the server stops.** Rejected: a broken server that
  ignores `page`/`after` would loop forever. Both lookups use a fixed
  `MAX_PAGES` cap and a findings cap.
- **Let `net.fetch` own offline mode alone.** Rejected: `FETCH` is an injected
  seam in this module, so the hook has to live above it as well. The guard is
  called in `_request` before the body is built and before `FETCH` runs.

The chosen approach is additive: with offline mode off (the default), callers
see the same result shapes as before.

## What changed

### Payload validation

- `_json_payload(payload)` encodes a request body with `allow_nan=False`,
  rejects values that are not JSON-serialisable and caps the body at
  `MAX_OUTBOUND_BYTES` (16 MiB). `ValidationError` is raised locally, before
  any request.
- `_validate_misp_event` requires an `Event` object with a `uuid` and a list of
  attributes, each with a `type` and a `value`. It is applied to the event from
  `build_misp` before `/events/add` and `/events/edit`.
- `_validate_graphql_variables` checks that variables are an object;
  `_validate_observable_variables` additionally requires a STIX `type`;
  `_validate_report_input` requires a name, a `report--` STIX id and an object
  list. All are applied before the corresponding OpenCTI mutation is sent.
- `_parse_json` turns an empty, invalid UTF-8 or malformed JSON body into
  `None` instead of raising at an arbitrary point in a caller.

### Bounded pagination

- MISP `restSearch` now sends `limit = MISP_PAGE_SIZE` (100) and `page`, and
  walks up to `MAX_PAGES` (10) pages, stopping on a short page. Repeated event
  ids are still folded into one finding; the final list is capped at
  `MAX_MISP_EVENTS` (50).
- OpenCTI's `_LOOKUP` query gained `first`/`after` variables and
  `pageInfo { hasNextPage endCursor }`. `_opencti_lookup` follows cursors up to
  `MAX_PAGES`, stops on a missing/false `hasNextPage` or a missing/repeated
  cursor, deduplicates findings by `(result_type, link)` and caps the result at
  `MAX_OPENCTI_FINDINGS` (100).
- Malformed connections, edges and nodes are ignored rather than crashing the
  connector; a response without `pageInfo` is treated as a single page, which
  keeps older/recorded responses working.

### Error handling

- `_remote_error` is the single builder for HTTP failures on either platform:
  `"MISP answered HTTP 500: <message>"` / `"OpenCTI answered HTTP …"`. The
  message comes from `_safe_error`, which reads the first usable `message`,
  `error`, `errors` or `detail` field, handles list/dict/string shapes and
  truncates at `MAX_ERROR_CHARS` (300).
- `_graphql_error` tolerates a list, dict, string or `None` in `errors` and
  always runs the text through `mask_secrets` with the OpenCTI token.
- Errors raised by `FETCH` are masked: `NetworkError` stays a `NetworkError`,
  while `NetworkPolicyError` becomes a `ValidationError` so a local policy
  refusal is not reported as a remote failure.
- Parsing of pushed responses is defensive (`Event`, `reportAdd`, labels,
  indicators and reports must be objects), so an unexpected but successful
  response cannot raise `AttributeError`.

No error message carries an API key; the key hint in `status()` remains the
only place where part of a key is shown, and it is still the last four
characters only.

### Offline guard

`_network_guard(kind, url, purpose)` calls
`offline_guard.assert_network_allowed("misp_opencti")` and then
`offline_guard.egress_log(...)` at the top of `_request`, before `FETCH`. Because
`check`, `push_case` and both connectors all funnel through `_request`, one
hook covers every network path in this module — including paths whose `FETCH`
has been replaced. A refusal raises `OfflineModeError` (`code = "OFFLINE_MODE"`)
and is counted in `egress_report()["blocked_attempts"]`. A successful request is
recorded under the permanent `misp_opencti` capability label with the host only
(no URL, payload, query string or credential).

`net.fetch` still applies its own hook; the two entries are intentional: the
module-level one attributes the egress to this feature, the transport one
attributes it to the shared client.

## Tests

```
python3 -m unittest tests.test_cti_platforms_improvements -v
```

`tests/test_cti_platforms_improvements.py` uses a recording `FETCH` double and
in-memory SQLite databases; nothing opens a socket or resolves a host. It
covers validation rejections, multi-page MISP and cursor-based OpenCTI lookups,
page caps, secret masking on every error path, blocked pushes/lookups under
offline mode, egress reporting, and the create/update and push flows that
existing callers rely on. The guard singleton is reset in `setUp`/`tearDown` so
state does not leak into other modules.

## Limitations

- The page caps bound work but can truncate a very large result set; callers
  that need more should narrow the query rather than raise the constants
  blindly.
- `hasNextPage` is trusted from the server; a server that always claims another
  page will be polled `MAX_PAGES` times and duplicates are dropped.
- The offline guard remains a local policy hook, not an operating-system
  firewall; code outside these entry points is not stopped by it.
