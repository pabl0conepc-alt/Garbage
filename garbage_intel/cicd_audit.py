"""Offline tracking and correlation of CI/CD workflow documents.

The parser is the existing :func:`garbage_intel.iac_code_audit.analyze_ci_workflow`:
nothing here runs a pipeline, resolves an action or reaches the network.

* ``track_ci_pipelines`` compares successive snapshots of a workflow set and
  reports findings that appeared or were resolved between them.
* ``correlate_ci_pipelines`` links each workflow's findings to the changed
  paths a patch touched, either by path, by directory or by textual
  reference inside the workflow.

Everything is bounded (``MAX_SNAPSHOTS``, ``MAX_WORKFLOWS``) and sorted.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from collections.abc import Mapping
from typing import Any

from .errors import ValidationError
from .iac_code_audit import analyze_ci_workflow

MAX_SNAPSHOTS = 1_000
MAX_WORKFLOWS = 5_000


def _workflows(value: Any, label: str = "workflows") -> dict[str, Any]:
    if isinstance(value, Mapping):
        items = list(value.items())
    elif isinstance(value, (list, tuple)):
        items = []
        for index, item in enumerate(value):
            if not isinstance(item, Mapping) or "path" not in item or "content" not in item:
                raise ValidationError(f"{label}[{index}] must have 'path' and 'content'")
            items.append((item["path"], item["content"]))
    else:
        raise ValidationError(
            f"{label} must be a mapping of path to document or a list of {{path, content}}"
        )
    if len(items) > MAX_WORKFLOWS:
        raise ValidationError(f"{label} exceeds {MAX_WORKFLOWS} entries")
    result: dict[str, Any] = {}
    for path, content in items:
        if not isinstance(path, str) or not path.strip():
            raise ValidationError(f"{label} path must be non-empty text")
        if not isinstance(content, (str, Mapping)):
            raise ValidationError(f"{label}[{path!r}] must be text or an object")
        result[path.strip()] = content
    return result


def _text(content: Any) -> str:
    if isinstance(content, str):
        return content

    def plain(value: Any) -> Any:
        if isinstance(value, Mapping):
            return {str(key): plain(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [plain(item) for item in value]
        if isinstance(value, (set, frozenset)):
            return sorted(str(item) for item in value)
        if isinstance(value, (str, int, float, bool)) or value is None:
            return value
        return str(value)

    return json.dumps(plain(content), sort_keys=True, ensure_ascii=False)


def _findings(workflows: Mapping[str, Any]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for path in sorted(workflows):
        report = analyze_ci_workflow(workflows[path])
        for finding in report["findings"]:
            items.append(
                {
                    "path": path,
                    "kind": finding["kind"],
                    "detail": finding["detail"],
                    "severity": finding["severity"],
                    "location": finding["location"],
                }
            )
    return items


def track_ci_pipelines(snapshots: Any) -> dict[str, Any]:
    """Track findings across successive snapshots of CI/CD workflows.

    Each snapshot is ``{"label": str, "workflows": {path: document}}`` (the
    label is optional; ``workflows`` also accepts ``[{"path", "content"}]``).
    A finding is identified by ``(path, kind, detail)``: between consecutive
    snapshots, keys that appear are ``new`` and keys that vanish are
    ``resolved``. Bad shapes raise ``ValidationError``.
    """
    if not isinstance(snapshots, (list, tuple)):
        raise ValidationError("snapshots must be a list")
    if len(snapshots) > MAX_SNAPSHOTS:
        raise ValidationError(f"snapshots exceed {MAX_SNAPSHOTS} entries")
    records: list[dict[str, Any]] = []
    new_all: list[tuple] = []
    resolved_all: list[tuple] = []
    previous: set[tuple] | None = None
    for index, snapshot in enumerate(snapshots):
        if not isinstance(snapshot, Mapping):
            raise ValidationError(f"snapshots[{index}] must be an object")
        label = snapshot.get("label", f"snapshot-{index + 1}")
        if not isinstance(label, str) or not label.strip():
            raise ValidationError(f"snapshots[{index}].label must be non-empty text")
        workflows = _workflows(
            snapshot.get("workflows") or {}, f"snapshots[{index}].workflows"
        )
        findings = _findings(workflows)
        keys = {(item["path"], item["kind"], item["detail"]) for item in findings}
        if previous is not None:
            new_all.extend(sorted(keys - previous))
            resolved_all.extend(sorted(previous - keys))
        records.append(
            {
                "label": label.strip(),
                "workflows": len(workflows),
                "findings": len(findings),
                "by_kind": dict(
                    sorted(Counter(item["kind"] for item in findings).items())
                ),
            }
        )
        previous = keys
    reason_codes = set()
    if len(records) == 1:
        reason_codes.add("single_snapshot")
    if any(record["findings"] for record in records):
        reason_codes.add("findings_present")
    else:
        reason_codes.add("no_findings")
    if new_all:
        reason_codes.add("new_findings")
    if resolved_all:
        reason_codes.add("resolved_findings")
    return {
        "snapshots": records,
        "new": [list(item) for item in new_all],
        "resolved": [list(item) for item in resolved_all],
        "counts": {
            "snapshots": len(records),
            "findings": sum(record["findings"] for record in records),
            "new": len(new_all),
            "resolved": len(resolved_all),
        },
        "reason_codes": sorted(reason_codes),
    }


def correlate_ci_pipelines(workflows: Any, changed_paths: Any) -> dict[str, Any]:
    """Link CI/CD findings to the changed paths a patch touched.

    A workflow is affected when a changed path is the workflow itself, lives
    in the workflow's directory, or is referenced as text inside the
    workflow. ``changed_paths`` is a list of paths or a mapping whose keys are
    paths. Bad shapes raise ``ValidationError``.
    """
    parsed = _workflows(workflows)
    if isinstance(changed_paths, Mapping):
        paths = [str(item) for item in changed_paths]
    elif isinstance(changed_paths, (list, tuple)):
        paths = []
        for index, item in enumerate(changed_paths):
            if not isinstance(item, str) or not item.strip():
                raise ValidationError(f"changed_paths[{index}] must be non-empty text")
            paths.append(item.strip())
    else:
        raise ValidationError("changed_paths must be a list of paths or a mapping")

    by_path: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for finding in _findings(parsed):
        by_path[finding["path"]].append(finding)

    matches: list[dict[str, Any]] = []
    for path in sorted(parsed):
        directory = path.rsplit("/", 1)[0] + "/" if "/" in path else ""
        text = _text(parsed[path])
        hits = sorted(
            {
                changed
                for changed in paths
                if changed == path
                or (directory and changed.startswith(directory))
                or changed in text
            }
        )
        if hits:
            matches.append(
                {"path": path, "changed_paths": hits, "findings": by_path.get(path, [])}
            )
    affected = {item["path"] for item in matches}
    reason_codes = set()
    if not parsed:
        reason_codes.add("no_workflows")
    if not paths:
        reason_codes.add("no_changed_paths")
    if matches:
        reason_codes.add("affected_workflows")
    else:
        reason_codes.add("no_affected_workflows")
    if any(item["findings"] for item in matches):
        reason_codes.add("findings_in_affected")
    return {
        "matches": matches,
        "unaffected": sorted(set(parsed) - affected),
        "counts": {
            "workflows": len(parsed),
            "changed_paths": len(paths),
            "affected": len(matches),
            "unaffected": len(set(parsed) - affected),
            "findings": sum(len(item["findings"]) for item in matches),
        },
        "reason_codes": sorted(reason_codes),
    }
