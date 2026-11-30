# CTI export labelling and sharing policy

`garbage_intel.cti_export` produces STIX 2.1 bundles (`build_stix`), MISP
events (`build_misp`) and indicator CSV files (`build_ioc_csv`). Every package
is labelled with a TLP level, validated against its intended audience, and
filtered so restricted records are not released by accident.

## TLP levels

`TlpLevel` is a `str` enum with `WHITE`, `GREEN`, `AMBER` and `RED` (the four
TLP 1.0 levels defined by the STIX 2.1 marking-definition vocabulary). The
legacy `TLP` dict of `(marking id, created time)` pairs remains available;
callers may pass either a `TlpLevel`, a plain string such as `"amber"`, a
prefixed string such as `"TLP:AMBER"`, or a record carrying a classification
field.

`marking_definition(level)` returns the STIX `marking-definition` object for a
level, e.g. `definition_type: "tlp"`, `definition: {"tlp": "amber"}` and the
standard UUID from the STIX specification. `build_stix` emits that object and
references it from `object_marking_refs` on every exported SDO/SCO.

| Level | Maximum audience | MISP `Event.distribution` |
| ----- | ---------------- | ------------------------- |
| TLP:WHITE | `public` | `3` (all communities) |
| TLP:GREEN | `community` | `1` (this community) |
| TLP:AMBER (default) | `organization` | `0` (own organisation) |
| TLP:RED | `none` | `0` (own organisation) |

## Internal classification mapping

`classification_to_tlp()` maps internal labels to a `TlpLevel`:

- `public`, `public-domain`, `open` → `WHITE`
- `internal`, `internal-only`, `partner` → `GREEN`
- `confidential`, `confidencial`, `user-provided` → `AMBER`
- `restricted`, `restrito`, `secret`, `segredo`, `amber+strict` → `RED`

Recognised fields: `classification`, `classificacao`, `tlp`, `sensitivity`,
`sensibilidade`, `handling`, plus a nested `metadata` object. The database's
`collection_basis` field is also consulted, but only explicit restricted
labels there are honoured: unrecognised values are not treated as restricted
because the field is free-form. TLP spellings such as `TLP:RED`, `tlp:red`,
`TLP RED` and `TLP:AMBER+STRICT` count as explicit restricted labels there.
**An unrecognised value in an explicit classification field fails closed as
TLP:RED.**

## Distribution validation

`validate_distribution(tlp, *, distribution=None, allow_restricted=False)`
returns the normalised `(TlpLevel, audience)` pair and raises `ValidationError`
when:

- the TLP level is unknown;
- the requested audience is unknown or broader than the TLP level allows
  (e.g. `tlp="amber", distribution="public"`);
- TLP:RED is requested without `allow_restricted=True`, or with an audience
  other than `none` (TLP:RED is never for distribution, even when authorised).

All three builders validate before touching the database. `build_stix`
returns `{"bundle": ..., "skipped": ..., "tlp": ..., "distribution": ...}`;
`build_misp` carries the label in `Event.Tag` and the audience in
`Event.distribution`; `build_ioc_csv` appends `tlp` and `distribution` columns
to every row.

## Restricted evidence

`filter_restricted(items, *, allow_restricted=False)` drops records whose
explicit classification maps to TLP:RED. A record can be released individually
with `allow_export: true` / `export_allowed: true`. Without that, the caller
must pass `allow_restricted=True` to the export function.

The filter is applied to entities, observations, indicators and file analyses
in all three formats. `build_stix` also reports excluded records in `skipped`
as `restricted:<kind>`. Relationships whose endpoints were excluded are not
emitted.

```python
from garbage_intel.cti_export import build_stix, validate_distribution

level, audience = validate_distribution("amber", distribution="organization")
result = build_stix(database, investigation_id, tlp=level, distribution=audience)
# result["tlp"] == "amber"; result["distribution"] == "organization"

# Only an explicit authorisation releases TLP:RED content:
result = build_stix(database, investigation_id, tlp="red", allow_restricted=True)
```

## Non-goals

This policy governs export sharing only. It does not collect data, identify
people, access leaked databases or add external dependencies. In particular,
`person`, `username` and `profile` entities remain excluded unless
`include_personal=True` is passed.
