#!/usr/bin/env python3
"""Generate a standard 10-package stage spec for one backlog domain.

Usage: python3 tools/orchestra_make_domain_spec.py <stage> <category> <prefix> <reader-note>

The generated spec follows the proven ETAPA 002 pattern: shared model, reader,
inventory/classify/index, compare/detect/correlate, validation/integrity,
explain/export/report/track, API, UI, integration tests, docs+status.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def pkg(pid: str, title: str, objective: str, files: list[str], deps: list[str], criteria: list[str], priority: str = "high") -> dict:
    return {
        "id": pid,
        "title": title,
        "objective": objective,
        "files": files,
        "depends_on": deps,
        "priority": priority,
        "criteria": criteria,
    }


def main() -> None:
    stage, category, prefix, reader_note = sys.argv[1:5]
    p = prefix.lower().replace("-", "_")
    P = prefix
    module = f"{p}_model"
    pkgs = [
        pkg("P01", f"{P} shared model",
            f"Implement the shared {P} source model, bounds, canonicalisation and Result contract.",
            [f"garbage_intel/{module}.py", f"tests/test_{module}.py", f"docs/{P}_MODEL.md"], [],
            [f"coerce_{p} accepts the model, a dict, supplied data and a read-only filesystem path",
             "canonical/stable_id stable across key orders; input never mutated; oversized input raises a limit error",
             "invalid types raise TypeError/ValueError; no people/username fields",
             f"python3 -m unittest tests.test_{module} -v passes with at least 10 tests"]),
        pkg("P02", f"{P} bounded reader",
            f"Read operator-supplied {P} exports into the shared model with per-field provenance. {reader_note}",
            [f"garbage_intel/{p}_reader.py", f"tests/test_{p}_reader.py", f"docs/{P}_READER.md"], ["T001"],
            [f"read_{p} parses the supplied export deterministically with provenance",
             "malformed or truncated input becomes issues with stable reason codes; nesting and size bounded",
             "no subprocess, no network, no execution of supplied bytes; input never mutated",
             f"python3 -m unittest tests.test_{p}_reader -v passes"]),
        pkg("P03", f"{P} inventory, classify and index",
            f"Close inventariar, classificar and indexar over parsed {P} data.",
            [f"garbage_intel/{p}_inventory.py", f"tests/test_{p}_inventory.py", f"docs/{P}_INVENTORY.md"], ["T001", "T002"],
            [f"inventory_{p} produces a stable deduplicated catalogue with provenance",
             f"classify_{p} assigns deterministic categories and reason codes",
             f"index_{p} is serializable and queryable; no SQL, no db.py import, no schema change",
             f"python3 -m unittest tests.test_{p}_inventory -v passes"]),
        pkg("P04", f"{P} compare, detect changes and correlate",
            f"Close comparar, detectar alterações and correlacionar between {P} exports.",
            [f"garbage_intel/{p}_compare.py", f"tests/test_{p}_compare.py", f"docs/{P}_COMPARE.md"], ["T001", "T002"],
            [f"compare_{p} reports added/removed/changed records by stable key",
             f"detect_{p}_changes returns before/after verdicts with reason codes and no guessed identities",
             f"correlate_{p} links records with provenance, never people",
             f"python3 -m unittest tests.test_{p}_compare -v passes"]),
        pkg("P05", f"{P} validation and integrity",
            f"Close validar and verificar integridade for {P} exports.",
            [f"garbage_intel/{p}_integrity.py", f"tests/test_{p}_integrity.py", f"docs/{P}_INTEGRITY.md"], ["T001", "T002"],
            [f"validate_{p} reports per-record schema errors with stable reason codes and never raises on malformed data",
             f"verify_{p}_integrity compares declared digests and reports first_mismatch; no signature claim",
             f"python3 -m unittest tests.test_{p}_integrity -v passes"]),
        pkg("P06", f"{P} explain, export, report and track",
            f"Close explicar, exportar, gerar relatório and acompanhar for {P} exports.",
            [f"garbage_intel/{p}_reporting.py", f"tests/test_{p}_reporting.py", f"docs/{P}_REPORTING.md"], ["T003", "T004", "T005"],
            [f"explain_{p} produces provenance statements with reason codes and no inferred causality",
             f"export_{p} supports JSON, JSON Lines, CSV, Markdown and HTML with escaping and deterministic ordering",
             f"{p}_report_sections composes validated sections; track_{p} compares supplied snapshots only, no scheduler/network",
             f"python3 -m unittest tests.test_{p}_reporting -v passes"], "medium"),
        pkg("P07", f"Read-only {P} API wiring",
            f"Expose additive read-only routes under /api/{p}/* with unknown-field rejection.",
            ["garbage_intel/api.py", f"tests/test_{p}_api.py"], ["T003", "T004", "T005", "T006"],
            ["routes inventory, validate, compare, integrity, explain, export, report, index and track are read-only",
             "unknown fields rejected; standard VALIDATION_ERROR code at the HTTP boundary; disabled module yields ModuleDisabledError; schema stays 20",
             "each route registered exactly once",
             f"python3 -m unittest tests.test_{p}_api -v passes"]),
        pkg("P08", f"{P} UI wiring",
            f"Add one vanilla-JS screen driving the read-only {P} routes.",
            [f"web/views-{p}.js", "web/index.html", "web/app.js"], ["T007"],
            [f"node --check web/views-{p}.js passes and tests.test_web_surface still passes",
             "nav hidden when module disabled; escaped output; no eval; one script tag and one G.NAV item"], "medium"),
        pkg("P09", f"{P} integration and negatives",
            f"Prove the {P} capabilities compose offline and fail closed.",
            [f"tests/test_{p}_integration.py"], ["T003", "T004", "T005", "T006", "T007"],
            ["one flow covers inventory, index, compare, validate, verify, classify, explain, export, report and track",
             "negatives cover malformed input, oversized source, unknown API fields and a socket guard",
             f"python3 -m unittest tests.test_{p}_integration -v passes"]),
        pkg("P10", f"{P} docs and status bookkeeping",
            f"Make closure of the {category} capabilities auditable.",
            [f"docs/{P}.md", "README.md", "docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"],
            ["T001", "T002", "T003", "T004", "T005", "T006", "T007", "T008", "T009"],
            [f"all open '{category}' rows become existing with real function/test evidence",
             "total stays 732 and all counts consistent; README gets one row and one doc bullet",
             "json.tool and git diff --check clean"], "medium"),
    ]
    spec = {
        "stage": stage.zfill(2),
        "domain": category,
        "source_plan": ".orchestra/results/stage01/review-04.md",
        "shared_contract": {
            "module": f"garbage_intel/{module}.py",
            "rules": ["stdlib only, offline, no subprocess/network, no execution of input",
                      "caller-supplied data only; never mutate input",
                      "malformed data -> issues with stable reason codes; invalid types -> TypeError/ValueError",
                      "no people/username fields; read-only by default"],
        },
        "packages": pkgs,
    }
    out = REPO / ".orchestra" / "input" / f"stage{stage.zfill(2)}-packages.json"
    out.write_text(json.dumps(spec, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"wrote {out} ({len(pkgs)} packages)")


if __name__ == "__main__":
    main()
