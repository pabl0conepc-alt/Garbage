"""W10 gap-audit regressions for G-0785..G-0800 (W3-16C block).

The wave-3 merges for w3-16c used ``-s ours`` and dropped the whole block:
``deep_static.py``, ``W3_16C.md`` and ``test_w3_16c.py`` disappeared and the
16c half of ``reverse_static.py`` was never integrated.  This module pins the
restored content (recovered from ``orchestration/w7-restore-lost``) so a future
merge cannot silently lose it again.

Every fixture is synthetic and built in memory: no sample is executed, no
archive is written to disk and no network is used.
"""

import ast
import pathlib
import unittest

from garbage_intel import deep_static as ds
from garbage_intel import reverse_static as rs
from tests.test_w3_16c import (
    build_apk,
    build_dex,
    build_dotnet,
    build_java_class,
    build_msi,
    build_pe,
    build_wasm,
)

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCES = {
    "deep_static": ROOT / "garbage_intel" / "deep_static.py",
    "reverse_static": ROOT / "garbage_intel" / "reverse_static.py",
}
DOCS = {
    "W3_16C": ROOT / "docs" / "W3_16C.md",
    "W10_GAP_16C": ROOT / "docs" / "W10_GAP_16C.md",
}
ORIGINAL_TESTS = ROOT / "tests" / "test_w3_16c.py"

IDS = [f"G-{number:04d}" for number in range(785, 801)]
ID_TO_FUNCTION = {
    "G-0785": "entropy_regions",
    "G-0786": "pe_overlays",
    "G-0787": "abnormal_padding",
    "G-0788": "compare_toolchains",
    "G-0789": "wasm_sections",
    "G-0790": "validate_wasm",
    "G-0791": "java_class",
    "G-0792": "dex_header",
    "G-0793": "dotnet_metadata",
    "G-0794": "msi_tables",
    "G-0795": "apk_package",
    "G-0796": "compare_apk_signatures",
    "G-0797": "architecture_report",
    "G-0798": "parser_provenance",
    "G-0799": "build_analysis_project",
    "G-0800": "validate_corpus",
}

# Collisions renamed when w3-16c was unified into reverse_static.py.
SUFFIXED = [
    "SCHEMA__w3_16c",
    "MAX_SECTIONS__w3_16c",
    "_Truncated__w3_16c",
    "_first__w3_16c",
    "_int__w3_16c",
    "_size__w3_16c",
    "_text__w3_16c",
    "_u8__w3_16c",
    "_u16__w3_16c",
    "_u32__w3_16c",
    "_u64__w3_16c",
    "_uleb__w3_16c",
]
UNSUFFIXED_COLLISIONS = [name.removesuffix("__w3_16c") for name in SUFFIXED]

ALLOWED_IMPORTS = {
    "__future__",
    "collections",
    "collections.abc",
    "csv",
    "hashlib",
    "io",
    "json",
    "math",
    "platform",
    "plistlib",
    "re",
    "struct",
    "typing",
    "xml.etree.ElementTree",
    "zipfile",
}
FORBIDDEN_CALLS = {"open", "eval", "exec", "compile", "system", "popen", "urlopen"}
FORBIDDEN_NAMES = {
    "subprocess",
    "socket",
    "urllib",
    "requests",
    "ctypes",
    "shutil",
    "pathlib",
    "tempfile",
}


def module_calls():
    """One synthetic call per catalog id, shared by both implementations."""
    return {
        "G-0785": lambda m: m.entropy_regions(bytes(range(256)) * 4, window=64, threshold=0.1),
        "G-0786": lambda m: m.pe_overlays(build_pe(overlay=b"X" * 32)),
        "G-0787": lambda m: m.abnormal_padding(build_pe(), alignment=8192),
        "G-0788": lambda m: m.compare_toolchains([build_pe()]),
        "G-0789": lambda m: m.wasm_sections(build_wasm()),
        "G-0790": lambda m: m.validate_wasm(build_wasm()),
        "G-0791": lambda m: m.java_class(build_java_class()),
        "G-0792": lambda m: m.dex_header(build_dex()),
        "G-0793": lambda m: m.dotnet_metadata(build_dotnet()),
        "G-0794": lambda m: m.msi_tables(build_msi()),
        "G-0795": lambda m: m.apk_package(build_apk(b"cert")),
        "G-0796": lambda m: m.compare_apk_signatures([build_apk(b"cert"), build_apk(b"cert")]),
        "G-0797": lambda m: m.architecture_report([build_pe()]),
        "G-0798": lambda m: m.parser_provenance(),
        "G-0799": lambda m: m.build_analysis_project([build_pe()]),
        "G-0800": lambda m: m.validate_corpus({"app.dex": build_dex()}),
    }


def normalized(value):
    """Ignore only the module-level SCHEMA constant, which differs by design."""
    if isinstance(value, dict):
        return {key: ("<schema>" if key == "schema" else normalized(item)) for key, item in value.items()}
    if isinstance(value, list):
        return [normalized(item) for item in value]
    return value


def top_level_definitions(tree):
    names = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.append(node.name)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    names.append(target.id)
    return names


class RestorationTests(unittest.TestCase):
    def test_all_files_exist(self):
        for label, path in {**SOURCES, **DOCS, "original_tests": ORIGINAL_TESTS}.items():
            with self.subTest(path=label):
                self.assertTrue(path.is_file(), f"{path} is missing")

    def test_all_ids_implemented_in_both_modules(self):
        for identifier, function in ID_TO_FUNCTION.items():
            with self.subTest(identifier=identifier, function=function):
                self.assertTrue(callable(getattr(ds, function, None)), "missing in deep_static")
                self.assertTrue(callable(getattr(rs, function, None)), "missing in reverse_static")
                self.assertIn(function, rs.__all__)

    def test_16c_private_collisions_keep_suffix(self):
        text = SOURCES["reverse_static"].read_text(encoding="utf-8")
        for name in SUFFIXED:
            with self.subTest(name=name):
                self.assertIn(name, text)
        tree = ast.parse(text)
        start = next(
            node.lineno
            for node in tree.body
            if isinstance(node, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == "SCHEMA__w3_16c" for t in node.targets)
        )
        section = [
            node.name
            for node in tree.body
            if node.lineno >= start and isinstance(node, (ast.FunctionDef, ast.ClassDef))
        ]
        for name in UNSUFFIXED_COLLISIONS:
            with self.subTest(collision=name):
                self.assertNotIn(name, section, "16c helper lost its __w3_16c suffix")

    def test_no_duplicate_definitions_in_unified_module(self):
        names = top_level_definitions(ast.parse(SOURCES["reverse_static"].read_text(encoding="utf-8")))
        self.assertEqual(len(names), len(set(names)), "duplicate definitions shadow each other")

    def test_behaviour_parity_between_modules(self):
        calls = module_calls()
        self.assertEqual(set(calls), set(IDS))
        for identifier, call in calls.items():
            with self.subTest(identifier=identifier):
                self.assertEqual(normalized(call(ds)), normalized(call(rs)))


class VerificationDimensionTests(unittest.TestCase):
    def test_documentation_covers_every_id(self):
        for label, path in DOCS.items():
            text = path.read_text(encoding="utf-8")
            for identifier in IDS:
                with self.subTest(doc=label, identifier=identifier):
                    self.assertIn(identifier, text)

    def test_doc_table_maps_every_id_to_its_public_function(self):
        text = DOCS["W3_16C"].read_text(encoding="utf-8")
        for identifier, function in ID_TO_FUNCTION.items():
            with self.subTest(identifier=identifier):
                row = next((line for line in text.splitlines() if line.startswith(f"| {identifier} |")), None)
                self.assertIsNotNone(row, f"no catalog row for {identifier}")
                self.assertIn(f"`{function}(", row)

    def test_original_suite_references_every_public_function(self):
        text = ORIGINAL_TESTS.read_text(encoding="utf-8")
        for function in ID_TO_FUNCTION.values():
            with self.subTest(function=function):
                self.assertIn(function, text)

    def test_offline_stdlib_only(self):
        for label, path in SOURCES.items():
            tree = ast.parse(path.read_text(encoding="utf-8"))
            imports = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imports.update(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and not node.level:
                    imports.add(node.module or "")
            with self.subTest(module=label):
                self.assertTrue(imports)
                self.assertLessEqual(imports, ALLOWED_IMPORTS)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, FORBIDDEN_CALLS, f"forbidden call at line {node.lineno}")
                if isinstance(node, ast.Name):
                    self.assertNotIn(node.id, FORBIDDEN_NAMES, f"forbidden name at line {node.lineno}")

    def test_non_goals_are_documented(self):
        doc = DOCS["W3_16C"].read_text(encoding="utf-8")
        for phrase in ("Nada é executado", "Sem rede", "Sem perfilamento", "Sem classificação"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, doc)
        for label, module in (("deep_static", ds), ("reverse_static", rs)):
            with self.subTest(module=label):
                headline = " ".join(module.__doc__.split("Unified offline implementations")[0].split())
                self.assertIn("never executes", headline)
                self.assertIn("network", headline)


if __name__ == "__main__":
    unittest.main()
