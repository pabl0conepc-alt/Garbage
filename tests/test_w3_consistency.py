"""Consistency guards for the seven unified Wave-3 modules.

Checks the invariants established by ``orchestration/w3-fix-conflicts``:

* every ``__all__`` entry resolves and appears exactly once;
* every ``__w3_XXy`` rename is defined exactly once in its module;
* every rename is listed in ``docs/W3_CONFLICT_RESOLUTION.md``;
* imports of these modules in ``test_w3_*.py`` reference existing names.

Stdlib-only, offline; no module is executed and no file outside the checkout
is read.
"""

from __future__ import annotations

import ast
import pathlib
import re
import unittest

_ROOT = pathlib.Path(__file__).resolve().parent.parent
_MODULES = (
    "cloud_posture",
    "vuln_lifecycle",
    "supply_chain",
    "detection_lifecycle",
    "data_governance",
    "static_triage",
    "operator_workbench",
)
_RENAME = re.compile(r"__w3_(\d+[a-z])$")


def _tree(module: str) -> ast.Module:
    path = _ROOT / "garbage_intel" / f"{module}.py"
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _top_level_names(tree: ast.Module) -> set[str]:
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    names.add(target.id)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                names.add(alias.asname or alias.name.split(".")[0])
    return names


def _all_entries(tree: ast.Module) -> list[str]:
    entries: list[str] = []
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "__all__"
            for target in node.targets
        ):
            entries.extend(ast.literal_eval(node.value))
        elif (
            isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Call)
            and isinstance(node.value.func, ast.Attribute)
            and isinstance(node.value.func.value, ast.Name)
            and node.value.func.value.id == "__all__"
            and node.value.args
        ):
            entries.extend(ast.literal_eval(node.value.args[0]))
    return entries


def _defined_renames(tree: ast.Module) -> set[str]:
    return {name for name in _top_level_names(tree) if _RENAME.search(name)}


class W3ConsistencyTests(unittest.TestCase):
    def test_all_entries_are_defined_and_unique(self) -> None:
        for module in _MODULES:
            with self.subTest(module=module):
                tree = _tree(module)
                names = _top_level_names(tree)
                entries = _all_entries(tree)
                missing = [name for name in entries if name not in names]
                duplicated = sorted(
                    {name for name in entries if entries.count(name) > 1}
                )
                self.assertEqual(missing, [], f"{module}: __all__ has undefined names")
                self.assertEqual(duplicated, [], f"{module}: __all__ has duplicates")

    def test_renames_are_defined_once(self) -> None:
        for module in _MODULES:
            with self.subTest(module=module):
                tree = _tree(module)
                counts: dict[str, int] = {}
                for node in tree.body:
                    candidates: list[str] = []
                    if isinstance(
                        node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
                    ):
                        candidates.append(node.name)
                    elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                        targets = (
                            node.targets
                            if isinstance(node, ast.Assign)
                            else [node.target]
                        )
                        for target in targets:
                            if isinstance(target, ast.Name):
                                candidates.append(target.id)
                    for name in candidates:
                        if _RENAME.search(name):
                            counts[name] = counts.get(name, 0) + 1
                self.assertTrue(counts, f"{module}: no renamed symbols found")
                self.assertEqual(
                    [name for name, count in counts.items() if count != 1],
                    [],
                    f"{module}: renamed symbols defined more than once",
                )

    def test_renames_are_documented(self) -> None:
        doc = (_ROOT / "docs" / "W3_CONFLICT_RESOLUTION.md").read_text(
            encoding="utf-8"
        )
        sections: dict[str, str] = {}
        current: str | None = None
        parts: list[str] = []
        for line in doc.splitlines():
            match = re.match(r"^### `(.+\.py)`\s*$", line)
            if match:
                if current:
                    sections[current] = "\n".join(parts)
                current = match.group(1)
                parts = []
            elif line.startswith("### ") or line.startswith("## "):
                if current:
                    sections[current] = "\n".join(parts)
                current = None
                parts = []
            elif current:
                parts.append(line)
        if current:
            sections[current] = "\n".join(parts)

        for module in _MODULES:
            with self.subTest(module=module):
                section = sections.get(f"{module}.py", "")
                self.assertTrue(section, f"{module}: missing doc section")
                undocumented = []
                for name in sorted(_defined_renames(_tree(module))):
                    base = _RENAME.sub("", name)
                    if base not in section and name not in section:
                        undocumented.append(name)
                self.assertEqual(
                    undocumented, [], f"{module}: renames absent from conflict doc"
                )

    def test_test_imports_reference_existing_names(self) -> None:
        for path in sorted((_ROOT / "tests").glob("test_w3_*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if not isinstance(node, ast.ImportFrom) or not node.module:
                    continue
                parts = node.module.split(".")
                if len(parts) != 2 or parts[0] != "garbage_intel":
                    continue
                module = parts[1]
                if module not in _MODULES:
                    continue
                names = _top_level_names(_tree(module))
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    with self.subTest(test=path.name, name=alias.name):
                        self.assertIn(alias.name, names)


if __name__ == "__main__":
    unittest.main()
