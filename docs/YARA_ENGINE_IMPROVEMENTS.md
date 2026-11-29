# YARA engine hardening: validation, limits, cache and fallbacks

This document describes the hardening of
`garbage_intel/modules/yara_engine.py` and
`garbage_intel/modules/yara_rules.py`. The engine remains a **standard-library
only** implementation of a well-defined YARA subset. It is not libyara and does
not gain modules, `include`, `base64`, `entrypoint`, external variables or
native code. No sample execution is performed by the engine: scanning means
matching bytes supplied by the caller.

## 1. Input validation and actionable errors

`compile_rules()` rejects bad sources before parsing:

* non-string input → `YaraError("rule source must be a string, not ...")`;
* blank input → an "empty" error suggesting a `rule` declaration;
* a NUL byte → error with the exact line;
* source larger than `MAX_SOURCE` (256 KiB) → error with the limit and the
  hint to split the rules or remove comments.

`YaraError` now carries structured fields in addition to `str(exc)`:

| Field | Meaning |
| --- | --- |
| `line` | 1-based line (`_Source` tracks it); `0` when source-wide. |
| `rule` | Name of the enclosing rule, attached as soon as the name parses. |
| `hint` | Short, concrete next action, when one exists. |

Rendered errors keep the existing `line N: ...` prefix, followed by
`rule 'name': ...` and ` (hint: ...)`. Examples:

```
line 4: rule 'alpha': undefined string $b (hint: declare it as '$b = ...' in this rule's strings section)
line 1: rule source exceeds 256 KiB (hint: split the rules into smaller rule sets or remove comments)
```

Additional validation added in the parser:

* unknown string modifiers are rejected with the supported-modifier list
  (section keywords such as `condition` remain legal after a string);
* identifiers longer than 128 characters, duplicate meta keys and invalid
  meta values produce explicit errors;
* `import` / `include` and unsupported modifiers keep their fail-closed
  messages with hints;
* all errors raised while parsing a rule body are enriched with that rule's
  name, including missing `condition` and malformed hex/regex strings.

## 2. Resource limits

| Constant | Default | Enforcement |
| --- | --- | --- |
| `MAX_SOURCE` | 256 KiB | Before parsing (UTF-8 byte length). |
| `MAX_RULES` | 500 | At the start of each new rule, before its body is parsed. |
| `MAX_STRINGS` | 10,000 | Before each string definition, across the whole set. |
| `MAX_STRINGS_PER_RULE` | 1,000 | Before each string definition, per rule. |
| `MAX_MATCHES_PER_STRING` | 10,000 | At scan time; extra matches are not collected. |
| `MAX_JUMP` | 65,536 | Hex jumps must have an explicit upper bound. |
| `MAX_REPORTED_MATCHES` | 10 | Match previews per string in scan results. |

Limits are module constants (no environment variables, no dependencies).
Hitting one raises `YaraError` with the value and a hint such as "split them
into several rule sets and enable them together". Scan-time capping is not an
error: `scan()` returns the names in `capped_strings` so callers can tell that
counts/previews are lower bounds.

## 3. Optional compilation cache

`yara_engine.CompilationCache` is an in-memory, bounded, thread-safe LRU. It is
**opt-in**: `compile_rules(source)` still compiles on every call and retains
nothing.

```python
from garbage_intel.modules import yara_engine as ye

cache = ye.CompilationCache(max_entries=64)
ruleset = cache.compile(source)          # == ye.compile_rules(source, cache=cache)
# ... later, identical source:
ruleset = cache.compile(source)          # hit, no reparse
```

Key facts:

* Keys come from `source_key(source)`: SHA-256 of the UTF-8 source prefixed by
  `CACHE_FORMAT_VERSION`. Changing the grammar, evaluation semantics or the
  limits means bumping that version; old entries then become plain misses.
* Only successful compilations are stored. Errors are never cached, so a fixed
  source is compiled normally on the next call.
* `get()` and `put()` copy the mutable containers (`RuleSet`, rules, tag and
  meta dictionaries, string lists). Compiled regex objects and the condition
  AST are shared and must be treated as read-only. Mutating a returned rule set
  therefore cannot poison the cache.
* `stats()` exposes non-sensitive counters (`entries`, `max_entries`, `hits`,
  `misses`); `clear()` drops all entries and returns how many were removed.
* Cache methods never raise on a miss or a corrupt conceptual entry: there is
  no deserialization, so the fallback is always "compile the source".

`yara_rules` opts in on behalf of workspace callers via the module-level
`COMPILATION_CACHE`. `validate_source()`, `check_source()`, `scan_with_enabled()`
and `test_source()` all use it. Pass `cache=None` to any of those functions to
bypass it, or call `clear_compilation_cache()` for explicit maintenance. Because
the key is content-based, editing or deleting a stored ruleset needs no
invalidation: the new source simply misses.

### Reuse across the isolation boundary

`run_isolated()` accepts an optional keyword argument `compiled`, mapping a
ruleset id to `(source_key(source), RuleSet)`. `yara_rules` populates it from
the cache before spawning the child, so repeated scans do not reparse unchanged
rules. The child validates each entry's fingerprint with `source_key(text)`
before using it.

## 4. Fallback behavior (contract)

| Situation | Behavior |
| --- | --- |
| No cache passed | Compile from source; no state kept. |
| Cache miss or new `CACHE_FORMAT_VERSION` | Compile from source, then store on success. |
| Compile error (any source) | `YaraError` with line/rule/hint; nothing cached; caller decides whether to store. |
| `compiled` entry missing, stale, or wrong shape | Child compiles that source normally; no match is fabricated. |
| One ruleset fails in an isolated batch | Its result has empty `matches` and an `error`/`line`/`rule`/`hint`; the other rulesets still run. |
| Child dies or exceeds the deadline (`run_isolated`) | `timed_out=True`, every ruleset gets empty `matches` and an error like `scan stopped after 20 s`; never a partial "clean" result. |
| A `global` rule does not match | All matches for that batch are suppressed; results still report each rule's own outcome. |
| More than `MAX_MATCHES_PER_STRING` hits | Counting stops at the cap and the string is listed in `capped_strings`. |
| Query outside a data range (`@`/`!`/`in`, `uintN`) | Undefined (`None`), treated as false in conditions; no exception. |
| Module disabled or no enabled rule sets | `scan_with_enabled()` returns `None`; file analysis simply has no YARA result. |

Unsupported constructs fail closed: `import`, `include`, `matches`, module
strings and `base64` are rejected or undefined with a message that says so.
This keeps scans deterministic and free of filesystem/network side effects.

## 5. Tests

```sh
python -m unittest tests.test_yara_engine_improvements -v
```

The module covers validation messages and structured fields, each limit,
cache hit/miss/LRU/concurrency/no-error-caching, `source_key` versioning, and
the isolated scan fallbacks (stale compiled entry, per-ruleset error, timeout).
Synthetic byte strings are used; no external samples are executed.
