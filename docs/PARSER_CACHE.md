# Parser cache (G-1178 / G-1179)

`garbage_intel.parser_cache` is a standalone, standard-library-only cache for
parser results. It does **not** change any existing parser: it is an opt-in
helper that callers wrap around their own parse function.

## Cache key

`make_key(data, parser_version=..., options=...)` builds a composite key from:

| Factor | Meaning |
| --- | --- |
| `input_sha256` | SHA-256 of the input **bytes** |
| `parser_version` | Caller-supplied parser/implementation version |
| `options_sha256` | SHA-256 of the canonical JSON form of the options (`sort_keys=True`, compact separators) |

`CacheKey.identifier` is a filesystem-safe SHA-256 of those three factors. Only
hashes, the version string and timestamps are written to metadata; raw input is
never logged or stored as metadata.

**Invalidation semantics (G-1179):** a cached value is reused only when all
three factors match. New input bytes, new options or a new parser version
produce a different key and therefore a plain cache miss — no global purge is
needed when a parser is upgraded. `invalidate()` removes one exact key (e.g. a
known-bad entry), and `clear()` is an explicit full purge for maintenance.

## Usage

```python
from garbage_intel.parser_cache import ParserCache, make_key

cache = ParserCache("/path/to/app-owned/parser-cache", max_entries=256)

def parse(data: bytes, options: dict | None = None) -> dict:
    key = make_key(data, parser_version="2026.11", options=options)
    cached = cache.get(data, parser_version="2026.11", options=options, default=key)
    if cached is not key:
        return cached
    result = my_parser(data, options or {})   # the existing parser, unchanged
    cache.put(data, result, parser_version="2026.11", options=options)
    return result
```

Pass a unique sentinel as `default` when `None` itself may be a valid cached
result. `invalidate()` accepts either the bytes plus the same
`parser_version`/`options`, or the `CacheKey` returned by `put()`:

```python
cache.invalidate(data, parser_version="2026.11", options={"strict": True})
cache.invalidate(key)
```

`metadata(key)` returns hashes, `created_at`, `last_access`, `access_seq` and
`size_bytes` without the payload. `stats()` and `keys()` expose non-sensitive
counters and LRU order. `len(cache)` reports the number of live entries.

## Storage, limits and concurrency

* Each entry is one `<identifier>.cache` file in `directory` (default: a
  subfolder of the system temp directory). Prefer an application-owned,
  access-restricted directory; the payload holds parser results, which may be
  sensitive case content.
* Writes are atomic (`mkstemp` + `os.replace`). All public methods share a
  re-entrant lock, so they are thread-safe within one process. Use a separate
  directory per process if several processes may write concurrently.
* `max_entries` (default 128) and `max_size_bytes` (default 64 MiB, counted as
  serialized payload bytes) bound the cache. `put()` evicts the least recently
  used entries first; `get()` refreshes recency. A single payload larger than
  `max_size_bytes` is rejected rather than stored over the limit.
* Corrupt or incompatible entries are treated as misses, removed, and rebuilt
  on the next `put()`. An incompatible cache format is rejected by the
  `FORMAT_VERSION` stamp.

## Serialization

The default codec is JSON (`json.dumps(..., sort_keys=True)`), which is safe
for untrusted cache directories but requires JSON-compatible results. For
other result types, supply matching codecs:

```python
cache = ParserCache(directory, serializer=my_dump, deserializer=my_load)
```

`pickle` is possible but unsafe if the directory could be modified by anyone
else: deserialization can execute code. Only use it with a private, trusted
directory. Options are canonicalized with `json.dumps(..., sort_keys=True,
default=str)`; use plain JSON-compatible values for stable keys.

## Tests

```sh
python -m unittest tests.test_parser_cache -v
```

Covers hits/misses, invalidation on each of the three factors, exact-key
invalidation, entry and byte LRU limits, oversized rejection, metadata
timestamps, absence of raw input in stored data, and concurrent access.
