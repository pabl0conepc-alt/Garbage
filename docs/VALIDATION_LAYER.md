# Validation layer

`garbage_intel/validation.py` and `garbage_intel/errors.py` are the shared,
standard-library-only input-validation layer. The loopback HTTP API
(`garbage_intel/api.py`) and the command-line interface (`garbage_intel/cli.py`)
use the same helpers and the same error types, so a bad value is described the
same way in both front ends. The module performs no network or database I/O.

## Error model

`AppError` (a `ValueError`) is the base for every user-displayable error. It
carries:

- `message` / `str(exc)`: a short, actionable explanation of what is wrong and
  how to fix it;
- `status`: the HTTP status to use when the error reaches the API;
- `code`: a stable machine-readable code;
- optional `field` and `detail`: structured metadata attached by the new
  helpers (`InvalidIdentifierError`, `InvalidPathError`);
- `as_dict()`: a JSON-ready body (`error`, `code`, `status`, plus `field` and
  `detail` when present) suitable for both HTTP responses and CLI output.

| Error | Status | Code |
| --- | --- | --- |
| `ValidationError` | 400 | `VALIDATION_ERROR` |
| `InvalidIdentifierError` | 400 | `INVALID_IDENTIFIER` |
| `InvalidPathError` | 400 | `INVALID_PATH` |
| `PayloadTooLargeError` | 413 | `PAYLOAD_TOO_LARGE` |
| `UnsupportedMediaTypeError` | 415 | `UNSUPPORTED_MEDIA_TYPE` |
| `NotFoundError` | 404 | `NOT_FOUND` |
| `ConflictError` | 409 | `CONFLICT` |
| `ModuleDisabledError` | 409 | `MODULE_DISABLED` |

All existing error classes keep their names, status values, codes and the
one-positional-message constructor. The new subclasses are additive: they
inherit from `ValidationError`, so existing `except ValidationError` handlers
continue to catch them.

## Limits

The limits live in `validation.py` instead of being repeated in handlers:

| Constant | Value | Applies to |
| --- | --- | --- |
| `MAX_TEXT_LENGTH` | 20,000 | `clean_text`, `require_string` |
| `MAX_REFERENCE_LENGTH` | 2,000 | `safe_reference` |
| `MAX_QUERY_LENGTH` | 200 | search/query text |
| `MAX_IDENTIFIER_LENGTH` | 200 | `identifier` |
| `MAX_NAME_LENGTH` | 200 | display names |
| `MAX_PATH_LENGTH` | 4,096 | `safe_path` text length |
| `MAX_LIST_ITEMS` | 1,000 | `bounded_list` |
| `MAX_PAYLOAD_BYTES` | 10 MiB | `bounded_bytes`, `existing_file` |
| `MAX_PAGE_SIZE` | 200 | pagination (`limit`) |

Each helper also accepts an explicit override keyword, so a caller with a
different contract does not have to bypass the layer.

## Helpers

### Existing helpers (contracts unchanged)

- `clean_text(value, field, *, max_length, required, default)` — strips text,
  rejects non-strings and control characters.
- `choice(value, allowed, field)` /
  `optional_choice(value, allowed, field, default)` — enumerated values.
- `safe_reference(value, field, *, max_length, required)` — text with an
  optional `http`, `https`, `file` or `note` scheme.
- `search_pattern(value)` — LIKE-pattern escaping (`%`, `_`, `\`).
- `bounded_int(value, field, minimum, maximum, default)` — ints already parsed
  by the caller.

### New helpers

- `require_string(value, field, *, max_length)` — validates a string that must
  be preserved verbatim (request bodies), without stripping whitespace.
- `parse_integer(value, field, *, minimum, maximum, default, allow_blank)` —
  parses an `int` or decimal string, rejects booleans and reports bounds.
- `boolean_value(value, field, *, default)` — consistent boolean parsing
  (`true`/`1`/`yes`/`on` and their false counterparts).
- `bounded_bytes(value, field, *, max_bytes, min_bytes)` — byte size of bytes,
  UTF-8 text or an already-measured byte count (`int`); exceeding `max_bytes`
  raises `PayloadTooLargeError` with a human-readable message.
- `bounded_list(value, field, *, max_items, item_type, required)` — bounded
  sequences with optional element-type checks; mappings/strings are refused.
- `reject_unknown_fields(payload, allowed, field)` — reports typo'd fields.
- `identifier(value, field, *, max_length, required, pattern)` — short, safe
  token for route/record IDs: no whitespace, control characters, path
  separators or `..`.
- `uuid_identifier(value, field, *, required)` — canonical hyphenated UUID,
  returned lower-cased. Compact/braced/URN forms are refused so lookups match
  IDs produced by `db.new_id()`.
- `safe_path(value, field, *, base, must_exist, expect_file, allow_symlink,
  max_length)` — normalises a path, rejects control characters, symlinks and
  (with `base`) traversal outside the allowed directory; returns a `Path`.
- `existing_file(value, field, *, base, max_bytes, allow_symlink)` — combines
  `safe_path` with a size check for input archives/files.

`safe_path` and `existing_file` only validate the path; the caller still opens
it and remains responsible for time-of-check/time-of-use sensitive operations.

## API / CLI consistency

- `api._query_int` and CLI numeric options both go through `parse_integer`.
- `api.RequestHandler._text` and CLI text validation both go through
  `require_string` / `clean_text`.
- The CLI archive path uses `existing_file`, matching the API's file-size and
  path-safety rules (symlinks refused, bounded size).
- Error bodies produced by `AppError.as_dict()` use the same `code`/`status`
  vocabulary in both front ends.

The existing `MAX_BODY_BYTES` and archive-size behaviour is preserved: the
helpers cap the same overall payloads, they do not silently enlarge them.

## Non-goals

- No HTML sanitisation, SQL escaping or credential handling; those stay with
  their owning modules.
- No schema/version migration, database changes or network/egress policy.
- No authentication/authorisation decisions.
- No change to the contracts of existing public helpers or error classes.
