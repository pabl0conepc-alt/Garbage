# Dependency correlation (Dependências)

`garbage_intel/supply_chain.py` gains two offline helpers that compare what a
manifest **declares** with what a lockfile **resolved**:

```python
from garbage_intel.supply_chain import correlate_dependencies, explain_dependencies
```

They are metadata-only: no package is installed, downloaded or resolved on the
network, and no registry is queried. The comparison is a local, conservative
text/number check, not a package-manager resolver.

## Inputs

`manifest` is either:

* a mapping `{name: constraint}` (e.g. `{"requests": ">=2.0,<3"}`), or
* a list of requirement strings: `"name==1.2"`, `"name>=1,<2"`, `"name~=1.2"`,
  `"name"` (no constraint). Extras such as `name[security]>=1` are accepted and
  the bracketed part is ignored for matching.

`lockfile` is a mapping `{name: version}` with non-empty string versions.

Names and constraints are stripped. When a name appears twice in the manifest
list, the first declaration wins and the duplicate is reported. Invalid
shapes (non-string names/versions, empty names, non-mapping lockfile,
unparsable requirement strings, oversized values) raise
`garbage_intel.errors.ValidationError`.

| Constant | Value | Meaning |
| --- | --- | --- |
| `MAX_DEPENDENCY_ENTRIES` | `10_000` | maximum entries per manifest/lockfile |
| `MAX_CONSTRAINT_LENGTH` | `512` | maximum characters per name/constraint/version |

## Version comparison

Versions are compared by their leading numeric components (`v1.2.3-beta`
becomes `(1, 2, 3)`), padded with zeros (`1.2 == 1.2.0`). Supported operators:
`==`, `=`, `!=`, `>=`, `<=`, `>`, `<`, `^`, `~`, `~=` (comma-separated clauses
are ANDed). `^`, `~` and `~=` are approximations of semver/PEP 440 compatible
ranges. A constraint that cannot be parsed is **unverifiable**, never a false
mismatch. Empty, `*`, `any`, `latest` and `x` constraints are unpinned: they
match any resolved version but are reported.

## `correlate_dependencies(manifest, lockfile)`

| Key | Meaning |
| --- | --- |
| `declared` | `{name: constraint}`, sorted |
| `resolved` | `{name: version}`, sorted |
| `matched` | declared and resolved, constraint satisfied: `{name, constraint, version}` |
| `missing_from_lock` | declared names absent from the lockfile, sorted |
| `extra_in_lock` | lockfile names not declared, sorted |
| `version_mismatches` | resolved but constraint violated: `{name, constraint, version}` |
| `unverifiable` | resolved but constraint not comparable: same shape |
| `duplicate_declarations` | duplicated manifest names, sorted |
| `counts` | `declared`, `resolved`, `matched`, `missing_from_lock`, `extra_in_lock`, `version_mismatches`, `unverifiable` |
| `problems` | deterministic human-readable lines |

## `explain_dependencies(manifest, lockfile)`

Built on the correlation above and returns:

* `summary` - one sentence with the counts;
* `lines` - `declared`, `resolved`, `matched`, then one line per missing,
  extra, mismatch, unverifiable, unpinned or duplicate entry;
* `facts` - counts plus `unpinned`, `duplicates` and `all_declared_resolved`;
* `reason_codes` - sorted stable codes:

| Code | Meaning |
| --- | --- |
| `manifest_empty` | nothing declared |
| `lockfile_empty` | nothing resolved |
| `missing_from_lock` | declared names absent from the lockfile |
| `extra_in_lock` | lockfile names not declared |
| `version_mismatch` | a resolved version violates its constraint |
| `unverifiable_constraint` | a constraint could not be compared |
| `unpinned_constraints` | at least one unpinned constraint |
| `duplicate_manifest_entries` | a name was declared more than once |
| `all_declared_resolved` | every declared name resolved and satisfied |

## Example

```python
correlate_dependencies(
    {"django": ">=4.2,<5", "requests": "==2.31.0"},
    {"django": "4.2.7", "requests": "2.31.0", "urllib3": "2.0.0"},
)
# matched: django, requests; extra_in_lock: ["urllib3"]
```
