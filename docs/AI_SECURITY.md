# AI security (prompts and filters)

Module: `garbage_intel/ai_security.py`. Standard library only. Nothing here
opens a socket, executes supplied content or writes a file: the functions read
an AI prompt/filter configuration document the analyst already exported.

## Document format

A document is a mapping, or JSON text/bytes, shaped like this:

```json
{"model": "example-model",
 "prompts": [{"id": "p1", "role": "system|user|assistant", "text": "...",
              "filters": {"input": ["pii", "jailbreak"], "output": ["pii"]}}],
 "filters": {"input": ["pii"], "output": ["pii", "secrets"]}}
```

- `prompts` is required and must be a list of objects.
- `id`, `role` and `text` are required per prompt. `role` is one of
  `system`, `user`, `assistant` (case-insensitive, normalised to lower case).
- `filters` is optional, per prompt and per document; `input`/`output` are
  lists of non-empty filter names.
- Unknown fields are ignored, so newer exports keep working.

**Design ruling:** the document-level `filters` object is a *declaration
catalogue* of the filters the configuration claims to provide. It is not
silently applied to every prompt. A prompt's applicable filters are exactly
the ones in that prompt's own `filters` object. This is what makes "declared
but unused" and "prompt with no filter" meaningful findings.

## Limits

| Constant | Value | Bound |
| --- | --- | --- |
| `MAX_PROMPTS` | 10 000 | prompt records per document |
| `MAX_TEXT_CHARS` | 8 192 | characters per text/identifier/model/filter name |
| `MAX_FILTERS` | 64 | filter names per direction in one filter object |
| `MAX_DOCUMENT_BYTES` | 8 MiB | serialised JSON document |
| `MAX_SNAPSHOTS` | 100 | snapshots accepted by `track_prompts` |

Exceeding a limit, or a malformed document shape (not an object, missing or
non-list `prompts`, wrong `model`/`filters` type, invalid JSON, non-UTF-8
bytes), raises `garbage_intel.errors.ValidationError`.

## API

| Function | Returns |
| --- | --- |
| `inventory_prompts(document)` | `prompts`, `model`, `by_role`, `by_model`, `by_filter`, `by_direction`, `by_size`, `size`, `items` |
| `validate_prompts(document)` | `valid`, `problems`, `counts` |
| `verify_prompts_integrity(document)` | `valid`, `issues`, `duplicate_ids`, `empty_text`, `unused_filters`, `digest` |
| `index_prompts(document)` | `count`, `unique`, `duplicates`, `by_id`, `by_role`, `by_filter`, `order` |
| `classify_prompts(document)` | `prompts` (per-prompt `flags`, `reason_codes`, `risk`), `counts` |
| `compare_prompts(left, right)` | `added`, `removed`, `changed`, `filter_changes`, `counts`, `problems` |
| `correlate_prompts(document)` | `declared`, `prompts`, `unfiltered`, `unused_filters`, `counts` |
| `detect_prompt_changes(before, after)` | `added`, `removed`, `changes`, `unchanged`, `counts`, `problems` |
| `explain_prompts(document)` | `summary`, `lines`, `facts`, `reason_codes` |
| `track_prompts(snapshots)` | `snapshots`, `transitions`, `counts` |

### inventory_prompts

Counts prompts by role (all three roles, in `ROLES` order), by model (empty
when the document names none), by filter name (a prompt counts once per name
even if it uses it in both directions) and by direction, plus a size histogram
(`empty`, `short`, `medium`, `long`, `very_long`) and `total/min/max/mean`
characters. `items` is sorted by `(id, position)`.

### validate_prompts

Checks the shape of every record and returns every problem at once instead of
aborting on the first one. `counts` has `prompts`, `valid`, `invalid`,
`by_role`, `with_filters` and `declared_filters`. Empty text and duplicate ids
are deliberately left to `verify_prompts_integrity`: validation is about shape.

### verify_prompts_integrity

Reports duplicate ids, empty (or whitespace-only) text and declared filters that
no prompt uses. `digest` is the SHA-256 (`sha256:<hex>`) of the canonical
document: model name, declared catalogue and every prompt (id, role, exact
text, sorted unique filters), with prompts sorted. Reordering the input does not
change the digest; a duplicate or an edited text does.

### index_prompts

Deterministic indexes: `by_id` (sorted by id, with `position`, all
`positions` and `duplicate`), `by_role`, `by_filter` per direction and
`order` (ids in document order). Values are 0-based prompt positions.

### classify_prompts

Per-prompt reason codes, in output order:

- `role:<role>`;
- `input_filters` or `no_input_filters`;
- `output_filters` or `no_output_filters`;
- `instruction_override`, `secret_like`, `very_long_text` when the heuristic
  flags fire.

`risk` is derived from those flags only:

| Bucket | Rule |
| --- | --- |
| `high` | secret-like token, or instruction-override flag with a missing input/output filter |
| `medium` | instruction-override flag, very long text, or a missing input/output filter |
| `low` | everything else |

The text flags are heuristics over fixed phrases and regular expressions
(credentials, private keys, API-key shapes, override phrases). They are not a
judgement of intent and not a machine-learning classifier; they only point an
analyst at prompts worth reading. `counts` has `risk` and sorted
`reason_codes`.

### compare_prompts

Matches prompts by id (first occurrence wins; repeats are listed in
`problems`). `changed` entries carry `id`, `fields` (in `role`, `text`,
`filters` order) and per-direction filter `added`/`removed` names.
`filter_changes` does the same for the document-level catalogue.

### correlate_prompts

Links every prompt to its input/output filters, lists prompts with no filter at
all (`unfiltered`, document order) and catalogue entries no prompt uses
(`unused_filters`). `counts` has `prompts`, `filtered`, `unfiltered`,
`unused_filters` and `by_filter` usages per direction.

### detect_prompt_changes

Per-id field diff. Prompt text is never echoed back: a text change is
`{"before": {"chars", "sha256"}, "after": {...}}`, so a document containing
secrets does not leak them into the diff. Filter changes carry `before`,
`after`, `added` and `removed` per direction.

### explain_prompts

Joins inventory, integrity and correlation into a deterministic `summary`, a
list of `lines`, a `facts` object and sorted `reason_codes`:
`prompts_present`/`no_prompts`, `model_declared`/`model_missing`,
`role_<role>`, `filters_declared`, `unfiltered_prompts`, `unused_filters`,
`duplicate_ids`, `empty_text`, `integrity_issues`.

### track_prompts

Accepts a list of snapshots, each either a document or
`{"label": "...", "document": ...}` (unwrapped documents are labelled
`snapshot[i]`). Between consecutive snapshots it reports `new`, `resolved` and
`changed` prompt ids; each snapshot entry carries its label, prompt count,
unique count, duplicates and digest.

## Determinism and safety

Every output is a plain dictionary with fixed key and list order, so the same
input always produces the same output. Prompt text is bounded and only
fingerprinted (never echoed) in change detection. Filter lists are sorted and
deduplicated during normalisation. No network module is imported, no supplied
content is executed and no file is written.
