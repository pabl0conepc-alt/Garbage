# API route hardening

Scope: `garbage_intel/api.py` only. The HTTP surface still exposes the same
**183 routes** with the same methods, path patterns, handlers and body-size
limits; this change hardens validation, pagination, errors and static assets
without adding a route. No route exposing personal/people data was added, no
network call was introduced and the implementation remains stdlib-only.

## Input validation

- `_query_text()` caps every query-string value at `MAX_QUERY_TEXT_CHARS`
  (4096) and reports a uniform `ValidationError`.
- `_query_int()` is the single integer parser for query parameters. Values
  supplied by a caller are checked for type and range; route-owned defaults
  are trusted, so existing default limits are unchanged. `limit` is bounded
  to `1..1000` (the largest cap already used by the service layer, so the
  interface's `?limit=1000` calls keep working) and `offset` to `0..1_000_000`.
  `api_search` now uses the same
  helper instead of its own ad-hoc `int()` conversion.
- `_reject_unknown_fields()` replaces 33 duplicated "unsupported field"
  blocks, including the previously unchecked investigation creation route.
  Existing message wording (`unsupported <label>: <fields>`) is preserved.
- JSON bodies reject `NaN`/`Infinity` constants through `parse_constant`,
  keeping the response in the same error envelope as other bad bodies.
- `_body()` converts the new validation exception into a 400 response instead
  of letting it escape the request thread.

## Pagination and listing limits

All existing `limit`/`offset` query parameters are now validated and capped by
`_query_int()` before reaching the service layer (entities, evidence, sources,
activities, indicators, taxii objects, notifications, etc.).

Previously unpaged listings accept optional `limit`/`offset` through
`_page_items()`: investigations, modules, connectors, API keys, AI sessions,
assistant files, monitors, plugins (also after a rescan), TAXII servers, YARA
rule sets, evidence notes and case pushes. Without the parameters the response
is byte-for-byte identical to before; with them only the collection is sliced
and metadata such as `total`/`states` is preserved.

## Uniform error responses

Every error reply keeps the `{"error": ..., "code": ...}` shape. Codes are now
derived from the HTTP status by `_ERROR_CODES` when a handler does not provide
one:

| Status | Code |
| --- | --- |
| 400 | `VALIDATION_ERROR` |
| 403 | `FORBIDDEN` |
| 404 | `NOT_FOUND` |
| 409 | `CONFLICT` |
| 413 | `PAYLOAD_TOO_LARGE` |
| 415 | `UNSUPPORTED_MEDIA_TYPE` |
| 429 | `RATE_LIMITED` |
| 500 | `INTERNAL_ERROR` |
| 502 | `UPSTREAM_ERROR` |

`AppError` codes are unchanged. `ValueError` handling keeps the existing
404 mapping for missing investigations/CISA KEV caches and assigns the
validation code to everything else. Uncaught `NetworkError` now maps to 502
rather than 400. `_error()` applies the existing `mask_secrets()` helper to
every message, so upstream failures cannot echo credentials.

## Static assets

`hexview.css` was present in `web/` and referenced by `hexview.js` but missing
from `_STATIC_FILES`, so the request returned 404. It is now registered with
`text/css; charset=utf-8`. The registry covers every file in `web/`, and a
test fails if a future asset is forgotten.

## Compatibility and non-goals

- `_allowed_local_request()` (Host/Origin loopback check) and all security
  headers are untouched; no permissive CORS header was added.
- Route count, patterns, handlers and body limits are unchanged.
- No new data source, people directory, external dependency or network call.

## Verification

Run only the dedicated module:

```sh
python3 -m unittest tests.test_api_routes_improvements
```

The eight tests cover the 183-route catalogue, static-asset completeness,
query validation across several routes, pagination of previously unpaged
listings, uniform error envelopes, masked upstream errors, and preservation
of the loopback/Host/Origin and security-header behaviour.
