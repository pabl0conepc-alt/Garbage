"""Testes do lote E04 (grupo E — malware e engenharia reversa).

Fixtures sintéticas em memória, sem rede e sem acesso a disco.
"""

import base64
import binascii
import json
import struct
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import (
    carving_cand_e1 as carving,
    compiler_id,
    config_extract,
    crypto_detect,
    document_containers_cand_e1 as doccont,
    dynamic_behavior,
    reverse_static_cand_e1 as rstatic,
    sandbox_import,
)

# ---------------------------------------------------------------------------
# Fixtures: compiler_id


def _go_buildinfo_bytes() -> bytes:
    return (b"\xff Go buildinf:" + b"\x08\x01" + b"go1.21.5\x00\n"
            b"path\tmain/app\n"
            b"mod\texample.com/lib\tv1.2.3\n"
            b"build\tCGO_ENABLED\t0\n")


def _go_pclntab_bytes() -> bytes:
    names = b"main.main\x00runtime.main\x00fmt.Println\x00"
    header_size = 8 + 64
    funcname_offset = header_size
    cu_offset = header_size + len(names)
    header = struct.pack("<I", 0xFFFFFFFB) + bytes([0, 0, 1, 8])
    header += struct.pack("<8Q", 3, 2, 0x1000, funcname_offset, cu_offset,
                          200, 300, 400)
    return header + names + b"\x00" * 64


def _go_binary() -> bytes:
    return _go_buildinfo_bytes() + b"\x00" * 16 + _go_pclntab_bytes() + b"runtime.main"


def _rust_binary() -> bytes:
    return (b"rustc version 1.75.0 (82e1608dfa 2023-12-21)\n"
            b"/rustc/abc123/library/std/src/panic.rs\n"
            b"/rustc/abc123/library/serde/src/lib.rs\n"
            b"panicked at 'index out of bounds'\n"
            b"core::panicking::panic_fmt\n"
            b"serde::Serialize::serialize\n"
            b"rust_begin_unwind\n")


def _xor_bytes(plain: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(plain))


def _minidump_bytes() -> bytes:
    header = b"MDMP" + struct.pack("<IIIIIQ", 1, 2, 32, 0, 123456, 0)
    streams = struct.pack("<III", 4, 100, 56) + struct.pack("<III", 7, 200, 156)
    return header + streams + b"\x00" * 200


def _pe_bytes() -> bytes:
    total = 512
    data = bytearray(b"\x00" * total)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 64)
    data[64:68] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", data, 68, 0x8664, 1, 0, 0, 0, 240, 0x0102)
    struct.pack_into("<H", data, 88, 0x20B)  # optional header magic PE32+
    struct.pack_into("<I", data, 88 + 56, total)  # SizeOfImage
    section = 88 + 240
    data[section:section + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", data, section + 8, 0x100, 0x1000, 0x100, 332)
    return bytes(data)


SANDBOX_REPORT = {
    "processes": [
        {"pid": 100, "ppid": 0, "name": "malware.exe", "cmdline": "malware.exe /x",
         "calls": [
             {"api": "VirtualAlloc", "timestamp": 1.0, "arguments": {}},
             {"api": "WriteProcessMemory", "timestamp": 2.0, "arguments": {}},
             {"api": "CreateRemoteThread", "timestamp": 3.0, "arguments": {}},
             {"api": "Sleep", "timestamp": 4.0, "arguments": {"milliseconds": 120000}},
             {"api": "IsDebuggerPresent", "timestamp": 5.0, "arguments": {}},
         ]},
        {"pid": 200, "ppid": 100, "name": "notepad.exe", "cmdline": "notepad.exe",
         "calls": [{"api": "CreateFileW", "timestamp": 1.5, "arguments": {}}]},
    ],
    "files_created": [r"C:\Users\test\evil.exe"],
    "files_modified": [r"C:\Windows\system32\drivers\etc\hosts"],
    "files_deleted": [r"C:\temp\old.txt"],
    "registry_created": [r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\evil"],
    "registry_modified": [r"HKLM\SOFTWARE\VMware, Inc.\VMware Tools"],
    "registry_deleted": [],
    "network": {
        "connections": [{"ip": "8.8.8.8", "port": 443}],
        "dns": ["evil.example.com"],
        "http": ["http://evil.example.com/beacon"],
    },
    "signatures": [{"name": "injection_detected"}],
}

VBA_CODE = """Sub AutoOpen()
    Shell("cmd.exe /c calc")
    Dim s As String
    s = Chr(72) & Chr(101) & Chr(108) & Chr(108) & Chr(111)
    CreateObject("WScript.Shell").Run s
End Sub
"""

XLM_CODE = """=CALL("kernel32","WinExec","JJ",0)
=EXEC("calc.exe")
=FORMULA("x",A1)
"""


class TestCompilerId(unittest.TestCase):
    def test_detect_go_binary(self):
        result = compiler_id.detect_go_binary(_go_binary())
        self.assertTrue(result["is_go"])
        self.assertIn("go_build_info_magic", result["evidence"])
        self.assertIn("go_pclntab_magic", result["evidence"])
        self.assertEqual(result["go_version"], "go1.21.5")
        self.assertTrue(result["has_build_info"])
        self.assertTrue(result["has_pclntab"])

    def test_detect_go_binary_negative(self):
        result = compiler_id.detect_go_binary(b"hello world, plain text")
        self.assertFalse(result["is_go"])
        self.assertEqual(result["evidence"], [])

    def test_detect_go_binary_invalid_type(self):
        with self.assertRaises(ValidationError):
            compiler_id.detect_go_binary("not bytes")

    def test_parse_go_build_info(self):
        info = compiler_id.parse_go_build_info(_go_buildinfo_bytes())
        self.assertTrue(info["found"])
        self.assertEqual(info["version"], "go1.21.5")
        self.assertEqual(info["path"], "main/app")
        self.assertEqual(info["mods"][0]["path"], "example.com/lib")
        self.assertEqual(info["mods"][0]["version"], "v1.2.3")
        self.assertEqual(info["settings"]["CGO_ENABLED"], "0")

    def test_parse_go_build_info_missing(self):
        info = compiler_id.parse_go_build_info(b"no go here")
        self.assertFalse(info["found"])
        self.assertIsNone(info["version"])

    def test_parse_go_pclntab(self):
        header = compiler_id.parse_go_pclntab(_go_pclntab_bytes())
        self.assertTrue(header["found"])
        self.assertEqual(header["magic"], "0xfffffffb")
        self.assertEqual(header["nfunc"], 3)
        self.assertEqual(header["nfiles"], 2)
        self.assertEqual(header["ptr_size"], 8)

    def test_parse_go_pclntab_missing(self):
        self.assertFalse(compiler_id.parse_go_pclntab(b"random bytes")["found"])

    def test_extract_go_function_names(self):
        result = compiler_id.extract_go_function_names(_go_pclntab_bytes())
        self.assertTrue(result["found"])
        self.assertIn("main.main", result["functions"])
        self.assertIn("runtime.main", result["functions"])
        self.assertIn("fmt.Println", result["functions"])
        self.assertEqual(result["count"], 3)

    def test_extract_go_module_paths(self):
        result = compiler_id.extract_go_module_paths(_go_buildinfo_bytes())
        self.assertTrue(result["found"])
        self.assertEqual(result["main_path"], "main/app")
        self.assertIn("example.com/lib", result["module_paths"])

    def test_detect_go_garble(self):
        result = compiler_id.detect_go_garble(b"garble build of something " + _go_binary())
        self.assertTrue(result["likely_garbled"])
        self.assertGreaterEqual(result["score"], 0.5)
        self.assertIn("garble_string_present", result["evidence"])

    def test_detect_go_garble_clean(self):
        result = compiler_id.detect_go_garble(_go_binary())
        self.assertFalse(result["likely_garbled"])

    def test_parse_go_runtime_version(self):
        result = compiler_id.parse_go_runtime_version(b"built with go1.20.3 linux")
        self.assertTrue(result["found"])
        self.assertEqual(result["version"], "go1.20.3")

    def test_parse_go_runtime_version_missing(self):
        self.assertFalse(compiler_id.parse_go_runtime_version(b"nothing")["found"])

    def test_detect_rust_binary(self):
        result = compiler_id.detect_rust_binary(_rust_binary())
        self.assertTrue(result["is_rust"])
        self.assertIn("rustc_version_string", result["evidence"])
        self.assertIn("rust_panic_strings", result["evidence"])
        self.assertEqual(result["rustc_version"], "1.75.0")

    def test_detect_rust_binary_negative(self):
        self.assertFalse(compiler_id.detect_rust_binary(b"plain text")["is_rust"])

    def test_extract_rust_crate_names(self):
        result = compiler_id.extract_rust_crate_names(_rust_binary())
        self.assertIn("serde", result["crates"])
        self.assertIn("std", result["std_crates"])

    def test_detect_delphi_binary(self):
        data = b"object Form1: TForm\nBorland Delphi System.Classes file.dfm"
        result = compiler_id.detect_delphi_binary(data)
        self.assertTrue(result["is_delphi"])
        self.assertIn("vcl_tform", result["evidence"])

    def test_detect_delphi_binary_negative(self):
        self.assertFalse(compiler_id.detect_delphi_binary(b"plain")["is_delphi"])

    def test_detect_vb6_binary(self):
        result = compiler_id.detect_vb6_binary(b"MSVBVM60.DLL VB6 __vbaInit")
        self.assertTrue(result["is_vb6"])
        self.assertIn("msvbvm60", result["evidence"])

    def test_detect_autoit_binary(self):
        result = compiler_id.detect_autoit_binary(b"AU3! AutoIt v3 AutoIt3.exe")
        self.assertTrue(result["is_autoit"])
        self.assertIn("au3_magic", result["evidence"])

    def test_detect_python_packaged(self):
        result = compiler_id.detect_python_packaged(b"PyInstaller _MEI pyi-1234 bootloader")
        self.assertTrue(result["is_packaged_python"])
        self.assertIn("PyInstaller", result["packagers"])

    def test_detect_python_packaged_nuitka(self):
        result = compiler_id.detect_python_packaged(b"compiled with Nuitka 2.0")
        self.assertIn("Nuitka", result["packagers"])

    def test_detect_python_packaged_negative(self):
        self.assertFalse(compiler_id.detect_python_packaged(b"plain")["is_packaged_python"])

    def test_detect_electron_app(self):
        result = compiler_id.detect_electron_app(b"resources/app/app.asar Electron runtime")
        self.assertTrue(result["is_electron"])
        self.assertIn("app_asar", result["evidence"])


class TestDynamicBehavior(unittest.TestCase):
    def test_parse_sandbox_process_tree(self):
        tree = dynamic_behavior.parse_sandbox_process_tree(SANDBOX_REPORT)
        self.assertEqual(tree["total"], 2)
        self.assertEqual(len(tree["roots"]), 1)
        self.assertEqual(tree["roots"][0]["pid"], 100)
        self.assertEqual(tree["roots"][0]["children"][0]["pid"], 200)
        self.assertEqual(tree["orphans"], [])

    def test_parse_sandbox_process_tree_orphan(self):
        tree = dynamic_behavior.parse_sandbox_process_tree(
            {"processes": [{"pid": 5, "ppid": 99, "name": "x.exe"}]})
        self.assertEqual(tree["orphans"], [5])

    def test_parse_sandbox_process_tree_invalid(self):
        with self.assertRaises(ValidationError):
            dynamic_behavior.parse_sandbox_process_tree("not a dict")

    def test_parse_sandbox_api_calls(self):
        parsed = dynamic_behavior.parse_sandbox_api_calls(SANDBOX_REPORT)
        self.assertEqual(parsed["total_calls"], 6)
        self.assertEqual(parsed["processes"]["100"][0]["api"], "VirtualAlloc")
        self.assertEqual(parsed["processes"]["100"][0]["timestamp"], 1.0)

    def test_api_call_frequency(self):
        freq = dynamic_behavior.api_call_frequency(SANDBOX_REPORT)
        self.assertEqual(freq["total"], 6)
        self.assertEqual(freq["by_category"]["memory"], 2)
        self.assertEqual(freq["by_category"]["process"], 1)
        self.assertEqual(freq["by_category"]["file"], 1)
        self.assertEqual(freq["top_api"], "CreateFileW")

    def test_detect_api_call_sequence(self):
        result = dynamic_behavior.detect_api_call_sequence(SANDBOX_REPORT)
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["matches"][0]["name"], "process_injection")
        self.assertEqual(result["matches"][0]["technique"], "T1055")
        self.assertEqual(result["matches"][0]["pid"], 100)

    def test_detect_api_call_sequence_negative(self):
        result = dynamic_behavior.detect_api_call_sequence(
            {"processes": [{"pid": 1, "calls": ["CreateFileW", "ReadFile"]}]})
        self.assertEqual(result["count"], 0)

    def test_parse_sandbox_file_activity(self):
        activity = dynamic_behavior.parse_sandbox_file_activity(SANDBOX_REPORT)
        self.assertIn(r"C:\Users\test\evil.exe", activity["created"])
        self.assertIn(r"C:\Windows\system32\drivers\etc\hosts", activity["modified"])
        self.assertIn(r"C:\temp\old.txt", activity["deleted"])
        self.assertEqual(activity["total"], 3)

    def test_parse_sandbox_registry_activity(self):
        activity = dynamic_behavior.parse_sandbox_registry_activity(SANDBOX_REPORT)
        self.assertEqual(len(activity["created"]), 1)
        self.assertEqual(len(activity["modified"]), 1)
        self.assertEqual(activity["total"], 2)

    def test_parse_sandbox_network_activity(self):
        activity = dynamic_behavior.parse_sandbox_network_activity(SANDBOX_REPORT)
        self.assertEqual(len(activity["connections"]), 1)
        self.assertEqual(activity["dns"], ["evil.example.com"])
        self.assertEqual(activity["http"], ["http://evil.example.com/beacon"])
        self.assertEqual(activity["total"], 3)

    def test_sandbox_verdict_summary(self):
        summary = dynamic_behavior.sandbox_verdict_summary([
            {"verdict": "benign", "score": 1.0, "signatures": ["a"]},
            {"verdict": "malicious", "score": 8.5, "signatures": ["b", "a"]},
            {"verdict": "suspicious", "score": 5.0, "signatures": []},
        ])
        self.assertEqual(summary["worst_verdict"], "malicious")
        self.assertEqual(summary["max_score"], 8.5)
        self.assertEqual(summary["signatures"], ["a", "b"])
        self.assertEqual(summary["report_count"], 3)

    def test_sandbox_verdict_summary_empty(self):
        with self.assertRaises(ValidationError):
            dynamic_behavior.sandbox_verdict_summary([])

    def test_parse_minidump(self):
        result = dynamic_behavior.parse_minidump(_minidump_bytes())
        self.assertEqual(result["signature"], "MDMP")
        self.assertEqual(result["num_streams"], 2)
        self.assertEqual(result["streams"][0]["type_name"], "module_list")
        self.assertEqual(result["streams"][1]["type_name"], "system_info")
        self.assertEqual(result["streams"][0]["size"], 100)

    def test_parse_minidump_invalid(self):
        with self.assertRaises(ValidationError):
            dynamic_behavior.parse_minidump(b"NOPE" + b"\x00" * 40)
        with self.assertRaises(ValidationError):
            dynamic_behavior.parse_minidump(b"short")

    def test_sandbox_behavior_timeline(self):
        timeline = dynamic_behavior.sandbox_behavior_timeline(SANDBOX_REPORT)
        self.assertEqual(timeline["total"], 6 + 3 + 2 + 3)
        timed = [e for e in timeline["events"] if e["timestamp"] is not None]
        self.assertEqual([e["timestamp"] for e in timed], sorted(e["timestamp"] for e in timed))
        self.assertEqual(timed[0]["detail"], "VirtualAlloc")

    def test_extract_sandbox_iocs(self):
        iocs = dynamic_behavior.extract_sandbox_iocs(SANDBOX_REPORT)
        self.assertIn("8.8.8.8", iocs["ips"])
        self.assertIn("evil.example.com", iocs["domains"])
        self.assertIn("http://evil.example.com/beacon", iocs["urls"])

    def test_extract_sandbox_iocs_hash_and_mutex(self):
        report = {"note": "hash " + "a" * 64 + " mutex Global\\MyMutex123"}
        iocs = dynamic_behavior.extract_sandbox_iocs(report)
        self.assertIn("a" * 64, iocs["hashes"])
        self.assertIn("Global\\MyMutex123", iocs["mutexes"])

    def test_detect_sandbox_evasion_attempts(self):
        result = dynamic_behavior.detect_sandbox_evasion_attempts(SANDBOX_REPORT)
        self.assertTrue(result["likely_evasion"])
        kinds = [a["kind"] for a in result["attempts"]]
        self.assertIn("sleep_longo", kinds)
        self.assertIn("debugger_check", kinds)
        self.assertIn("registry_vm_check", kinds)

    def test_detect_sandbox_evasion_attempts_negative(self):
        result = dynamic_behavior.detect_sandbox_evasion_attempts(
            {"processes": [{"pid": 1, "calls": ["CreateFileW"]}]})
        self.assertFalse(result["likely_evasion"])

    def test_detect_injected_code_regions(self):
        regions = [
            {"base": "0x1000", "size": 4096, "protection": "PAGE_EXECUTE_READWRITE",
             "mapped_file": None, "has_pe_header": False},
            {"base": "0x2000", "size": 4096, "protection": "PAGE_READONLY",
             "mapped_file": "kernel32.dll", "has_pe_header": True},
            {"base": "0x3000", "size": 4096, "protection": "PAGE_EXECUTE_READ",
             "mapped_file": None, "has_pe_header": True},
        ]
        result = dynamic_behavior.detect_injected_code_regions(regions)
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["total"], 3)
        self.assertIn("rwx_sem_arquivo_mapeado", result["flagged"][0]["reasons"])

    def test_detect_injected_code_regions_invalid(self):
        with self.assertRaises(ValidationError):
            dynamic_behavior.detect_injected_code_regions("not a list")


CFG_BLOCKS = [
    {"address": "0x1000", "successors": ["0x1010", "0x1020"]},
    {"address": "0x1010", "successors": ["0x1030"]},
    {"address": "0x1020", "successors": ["0x1030"]},
    {"address": "0x1030", "successors": []},
    {"address": "0x2000", "successors": []},
]


class TestReverseStatic(unittest.TestCase):
    def test_build_control_flow_graph(self):
        cfg = rstatic.build_control_flow_graph(CFG_BLOCKS)
        self.assertEqual(cfg["node_count"], 5)
        self.assertEqual(cfg["edge_count"], 4)
        self.assertEqual(cfg["entry"], "0x1000")
        self.assertIn("0x1030", cfg["exits"])
        self.assertIn("0x2000", cfg["exits"])

    def test_build_control_flow_graph_dict(self):
        cfg = rstatic.build_control_flow_graph({"A": ["B"], "B": []})
        self.assertEqual(cfg["nodes"], ["A", "B"])
        self.assertEqual(cfg["edges"], [["A", "B"]])

    def test_cfg_cyclomatic_complexity(self):
        cfg = rstatic.build_control_flow_graph(CFG_BLOCKS[:4])
        result = rstatic.cfg_cyclomatic_complexity(cfg)
        self.assertEqual(result["complexity"], 2)
        self.assertEqual(result["edges"], 4)
        self.assertEqual(result["nodes"], 4)

    def test_cfg_cyclomatic_complexity_per_function(self):
        cfg = {"nodes": ["A", "B"], "edges": [["A", "B"]], "entry": "A",
               "functions": {"f": {"nodes": ["A", "B"], "edges": [["A", "B"]]}}}
        result = rstatic.cfg_cyclomatic_complexity(cfg)
        self.assertEqual(result["per_function"]["f"], 1)

    def test_detect_dead_code_regions(self):
        result = rstatic.detect_dead_code_regions(CFG_BLOCKS)
        self.assertEqual(result["dead"], ["0x2000"])
        self.assertEqual(result["dead_count"], 1)
        self.assertEqual(result["reachable_count"], 4)

    def test_detect_dead_code_regions_none(self):
        result = rstatic.detect_dead_code_regions(CFG_BLOCKS[:4])
        self.assertEqual(result["dead"], [])

    def test_detect_thunk_functions(self):
        funcs = [
            {"name": "thunk", "address": "0x1000",
             "instructions": [{"mnemonic": "jmp", "operands": "0x5000"}]},
            {"name": "real", "address": "0x1010",
             "instructions": [{"mnemonic": "push", "operands": "rbp"},
                              {"mnemonic": "mov", "operands": "rax, rbx"},
                              {"mnemonic": "ret", "operands": ""}]},
        ]
        result = rstatic.detect_thunk_functions(funcs)
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["thunks"][0]["name"], "thunk")
        self.assertEqual(result["thunks"][0]["target"], "0x5000")

    def test_recover_jump_tables(self):
        instrs = [{"address": "0x1000", "mnemonic": "jmp",
                   "operands": "[0x4000 + rax*4]"},
                  {"address": "0x1010", "mnemonic": "mov",
                   "operands": "rax, rbx"}]
        result = rstatic.recover_jump_tables(instrs, {"0x4000": ["0x2000", "0x2004", "0x2008"]})
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["jump_tables"][0]["table_base"], "0x4000")
        self.assertEqual(result["jump_tables"][0]["targets"],
                         ["0x2000", "0x2004", "0x2008"])

    def test_resolve_string_xrefs(self):
        instrs = [{"address": "0x1000", "mnemonic": "lea", "operands": "rax, [0x5000]"},
                  {"address": "0x1010", "mnemonic": "mov", "operands": "rax, rbx"}]
        result = rstatic.resolve_string_xrefs(instrs, {"0x5000": "hello", "0x6000": "unused"})
        self.assertEqual(result["xrefs"], {"0x5000": ["0x1000"]})
        self.assertEqual(result["unreferenced"], ["0x6000"])
        self.assertEqual(result["total_refs"], 1)

    def test_enumerate_api_call_sites(self):
        instrs = [{"address": "0x1000", "mnemonic": "call", "operands": "0x6000"},
                  {"address": "0x1010", "mnemonic": "call", "operands": "0x6000"},
                  {"address": "0x1020", "mnemonic": "mov", "operands": "rax, 0x6000"}]
        result = rstatic.enumerate_api_call_sites(instrs, {"0x6000": "CreateFileW"})
        self.assertEqual(result["call_sites"], {"CreateFileW": ["0x1000", "0x1010"]})
        self.assertEqual(result["total"], 2)

    def test_function_fingerprint(self):
        fp = rstatic.function_fingerprint(["mov", "push", "call", "ret"])
        self.assertEqual(fp["instruction_count"], 4)
        self.assertEqual(fp["mnemonics"], ["mov", "push", "call", "ret"])
        fp2 = rstatic.function_fingerprint(
            [{"mnemonic": "MOV", "operands": "rax, rbx"}, {"mnemonic": "push", "operands": "rcx"},
             {"mnemonic": "call", "operands": "0x1"}, {"mnemonic": "ret", "operands": ""}])
        self.assertEqual(fp["fingerprint"], fp2["fingerprint"])

    def test_function_fingerprint_invalid(self):
        with self.assertRaises(ValidationError):
            rstatic.function_fingerprint("not a list")

    def test_compare_function_fingerprints(self):
        a = {"f1": {"fingerprint": "abc", "mnemonics": ["mov", "push", "ret"]}}
        b = {"g1": {"fingerprint": "abc", "mnemonics": ["mov", "push", "ret"]},
             "g2": {"fingerprint": "def", "mnemonics": ["xor", "xor", "ret"]}}
        result = rstatic.compare_function_fingerprints(a, b)
        self.assertEqual(result["best"]["similarity"], 1.0)
        self.assertTrue(result["best"]["exact_match"])
        self.assertEqual(result["exact_matches"], 1)
        self.assertLess(result["pairs"][1]["similarity"], 1.0)

    def test_compare_function_fingerprints_invalid(self):
        with self.assertRaises(ValidationError):
            rstatic.compare_function_fingerprints([], {})

    def test_detect_inlined_library_code(self):
        fp = rstatic.function_fingerprint(["mov", "push", "ret"])
        funcs = {"myfunc": fp}
        known = {"memcpy": fp, "other": {"fingerprint": "zzz", "mnemonics": ["xor"]}}
        result = rstatic.detect_inlined_library_code(funcs, known)
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["matches"][0]["library_function"], "memcpy")
        self.assertEqual(result["matches"][0]["confidence"], "exact")

    def test_compare_elf_headers(self):
        header_a = {"class": 2, "data": 1, "osabi": 0, "e_machine": 62,
                    "e_type": 2, "e_entry": 0x1000, "e_flags": 0}
        header_b = dict(header_a, e_entry=0x2000)
        result = rstatic.compare_elf_headers(header_a, header_b)
        self.assertTrue(result["same_toolchain"])
        self.assertIn("e_entry", result["differences"])
        self.assertEqual(result["fingerprint_a"], result["fingerprint_b"])

    def test_compare_elf_headers_bytes(self):
        elf = b"\x7fELF" + bytes([2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0])
        elf += struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x1000, 64, 0, 0, 64, 56, 1, 64, 0, 0)
        result = rstatic.compare_elf_headers(elf, elf)
        self.assertTrue(result["same_toolchain"])
        self.assertEqual(result["differences"], [])

    def test_compare_elf_headers_invalid(self):
        with self.assertRaises(ValidationError):
            rstatic.compare_elf_headers(b"not elf at all........", {})


class TestConfigExtract(unittest.TestCase):
    def test_score_domain_dga_benign(self):
        result = config_extract.score_domain_dga("google.com")
        self.assertLess(result["score"], 0.5)
        self.assertFalse(result["likely_dga"])

    def test_score_domain_dga_malicious(self):
        result = config_extract.score_domain_dga("qzwxecrvtbynumiopas.com")
        self.assertGreaterEqual(result["score"], 0.7)
        self.assertTrue(result["likely_dga"])
        self.assertIn("alta_entropia", result["reasons"])

    def test_score_domain_dga_invalid(self):
        with self.assertRaises(ValidationError):
            config_extract.score_domain_dga("")

    def test_detect_dga_domains(self):
        result = config_extract.detect_dga_domains(
            ["google.com", "qzwxecrvtbynumiopas.com", "github.com"])
        self.assertEqual(result["total"], 3)
        self.assertEqual(result["flagged_count"], 1)
        self.assertEqual(result["flagged"][0]["domain"], "qzwxecrvtbynumiopas.com")
        self.assertEqual(result["scored"][0]["domain"], "qzwxecrvtbynumiopas.com")

    def test_extract_c2_candidates(self):
        result = config_extract.extract_c2_candidates([
            {"value": "http://192.0.2.10:4444/beacon", "context": "http", "count": 12},
            {"value": "https://example.com/index.html", "context": "dns", "count": 1},
        ])
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["top"]["value"], "http://192.0.2.10:4444/beacon")
        self.assertGreater(result["top"]["score"], result["candidates"][1]["score"])

    def test_extract_c2_candidates_invalid(self):
        with self.assertRaises(ValidationError):
            config_extract.extract_c2_candidates("not a list")

    def test_extract_beacon_config_dict(self):
        result = config_extract.extract_beacon_config(
            {"interval": 60, "jitter": 0.2, "uris": ["/beacon"], "method": "post",
             "user_agent": "Mozilla/5.0"})
        self.assertTrue(result["found"])
        self.assertEqual(result["interval_seconds"], 60.0)
        self.assertEqual(result["jitter"], 0.2)
        self.assertEqual(result["uris"], ["/beacon"])
        self.assertEqual(result["method"], "POST")

    def test_extract_beacon_config_text(self):
        result = config_extract.extract_beacon_config(
            'sleep: 120\njitter: 0.3\nmethod: "GET"\nuri: "/gate"')
        self.assertTrue(result["found"])
        self.assertEqual(result["interval_seconds"], 120.0)
        self.assertEqual(result["method"], "GET")

    def test_extract_beacon_config_empty(self):
        self.assertFalse(config_extract.extract_beacon_config({})["found"])

    def test_parse_cobalt_strike_config(self):
        result = config_extract.parse_cobalt_strike_config({
            "beacon_type": "http", "sleep": 60, "jitter": 0.2,
            "user_agent": "Mozilla/5.0", "http_get_uri": "/beacon",
            "pipename": "msagent_123"})
        self.assertTrue(result["found"])
        self.assertEqual(result["sleep_seconds"], 60.0)
        self.assertEqual(result["http_get_uri"], "/beacon")
        self.assertEqual(result["confidence"], 1.0)

    def test_parse_cobalt_strike_config_text(self):
        result = config_extract.parse_cobalt_strike_config(
            "beacon_type: dns\nsleep: 30\njitter: 0.1\n")
        self.assertTrue(result["found"])
        self.assertEqual(result["beacon_type"], "dns")
        self.assertEqual(result["sleep_seconds"], 30.0)

    def test_parse_cobalt_strike_config_empty(self):
        self.assertFalse(config_extract.parse_cobalt_strike_config({})["found"])

    def test_extract_config_blob(self):
        data = b"A" * 100 + bytes(range(256)) * 2
        result = config_extract.extract_config_blob(data)
        self.assertGreaterEqual(result["count"], 1)
        self.assertGreaterEqual(result["blobs"][0]["entropy"], 7.0)
        self.assertGreaterEqual(result["blobs"][0]["size"], 64)

    def test_extract_config_blob_low_entropy(self):
        result = config_extract.extract_config_blob(b"A" * 4096)
        self.assertEqual(result["count"], 0)

    def test_recover_xor_key(self):
        plain = (b"hello world this is a test of xor recovery with some "
                 b"english text here for frequency analysis purposes")
        cipher = _xor_bytes(plain, b"KEY")
        result = config_extract.recover_xor_key(cipher, 3)
        self.assertEqual(result["key"], b"KEY")

    def test_recover_xor_key_invalid_length(self):
        with self.assertRaises(ValidationError):
            config_extract.recover_xor_key(b"abc", 0)

    def test_decrypt_xor_strings_known_key(self):
        plain = b"secret message here"
        cipher = _xor_bytes(plain, b"secret")
        result = config_extract.decrypt_xor_strings(cipher, b"secret")
        self.assertEqual(result["plaintext"], plain)
        self.assertEqual(result["key_hex"], b"secret".hex())

    def test_decrypt_xor_strings_recovered(self):
        plain = (b"hello world this is a longer english message used to "
                 b"recover the xor key by frequency analysis alone")
        cipher = _xor_bytes(plain, b"AB")
        result = config_extract.decrypt_xor_strings(cipher, key_length=4)
        self.assertEqual(result["plaintext"], plain)

    def test_extract_embedded_keys(self):
        key_hex = bytes(range(32)).hex().encode("ascii")
        data = b"-----BEGIN PUBLIC KEY-----\n" + key_hex + b"\nend"
        result = config_extract.extract_embedded_keys(data)
        kinds = [k["kind"] for k in result["keys"]]
        self.assertIn("pem", kinds)
        self.assertIn("aes_key_hex", kinds)


class TestCryptoDetect(unittest.TestCase):
    def test_detect_aes_constants(self):
        sbox = bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")
        result = crypto_detect.detect_aes_constants(b"\x00" * 10 + sbox + b"\x00" * 10)
        self.assertTrue(result["likely_aes"])
        self.assertEqual(result["matches"][0]["kind"], "aes_sbox")
        self.assertEqual(result["matches"][0]["offset"], 10)

    def test_detect_aes_constants_negative(self):
        self.assertFalse(crypto_detect.detect_aes_constants(b"plain text")["likely_aes"])

    def test_detect_rsa_constants(self):
        data = b"\x00\x01\x00\x01" + b"-----BEGIN RSA PRIVATE KEY-----"
        result = crypto_detect.detect_rsa_constants(data)
        self.assertTrue(result["likely_rsa"])
        kinds = [m["kind"] for m in result["matches"]]
        self.assertIn("pem_rsa_private", kinds)

    def test_detect_rc4_key_schedule(self):
        data = bytes(reversed(range(256)))
        result = crypto_detect.detect_rc4_key_schedule(data)
        self.assertTrue(result["likely_rc4"])
        self.assertEqual(result["matches"][0]["offset"], 0)

    def test_detect_rc4_key_schedule_negative(self):
        self.assertFalse(crypto_detect.detect_rc4_key_schedule(b"A" * 512)["likely_rc4"])

    def test_detect_sha_constants(self):
        data = struct.pack(">III", 0x428A2F98, 0x71374491, 0xB5C0FBCF)
        result = crypto_detect.detect_sha_constants(data)
        self.assertTrue(result["likely_hash"])
        self.assertGreaterEqual(result["matches"][0]["constants_found"], 2)

    def test_recover_single_byte_xor(self):
        plain = b"the quick brown fox jumps over the lazy dog and runs away"
        cipher = _xor_bytes(plain, b"\x42")
        result = crypto_detect.recover_single_byte_xor(cipher)
        self.assertEqual(result["key"], 0x42)
        self.assertEqual(result["plaintext"], plain)

    def test_recover_single_byte_xor_empty(self):
        with self.assertRaises(ValidationError):
            crypto_detect.recover_single_byte_xor(b"")

    def test_bruteforce_repeating_xor(self):
        plain = b"the quick brown fox jumps over the lazy dog and runs away fast"
        cipher = _xor_bytes(plain, b"KEY")
        result = crypto_detect.bruteforce_repeating_xor(cipher, max_key_length=8)
        self.assertEqual(result["key"], b"KEY")
        self.assertEqual(result["key_length"], 3)
        self.assertEqual(result["plaintext"], plain)

    def test_bruteforce_repeating_xor_invalid(self):
        with self.assertRaises(ValidationError):
            crypto_detect.bruteforce_repeating_xor(b"abc", max_key_length=0)

    def test_detect_base64_blobs(self):
        blob = base64.b64encode(bytes(range(32)))
        result = crypto_detect.detect_base64_blobs(b"  " + blob + b"  ")
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["blobs"][0]["decoded_length"], 32)

    def test_detect_base64_blobs_negative(self):
        self.assertEqual(crypto_detect.detect_base64_blobs(b"short text")["count"], 0)

    def test_detect_hex_encoded_blobs(self):
        blob = bytes(range(32)).hex().encode("ascii")
        result = crypto_detect.detect_hex_encoded_blobs(b"xx" + blob + b"yy")
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["blobs"][0]["decoded_length"], 32)

    def test_detect_custom_encoding(self):
        token = b"~!@#$%^&*()_+{}|:<>?~!@#$%^&*()_+{}|:<>?"
        result = crypto_detect.detect_custom_encoding(b"prefix " + token + b" suffix")
        self.assertEqual(result["count"], 1)
        self.assertIn("~", result["suspicious"][0]["unusual_chars"])

    def test_detect_custom_encoding_negative(self):
        blob = base64.b64encode(bytes(range(32)))
        self.assertEqual(crypto_detect.detect_custom_encoding(blob)["count"], 0)


class TestSandboxImport(unittest.TestCase):
    def test_import_cuckoo_json(self):
        report = {"info": {"score": 8.5}, "signatures": [{"name": "injection"}],
                  "behavior": {"processes": [{"pid": 1, "process_name": "a.exe",
                                              "calls": [{"api": "CreateFileW"}]}]},
                  "network": {"dns": [{"request": "evil.example.com"}]},
                  "target": {"file": "a.exe", "sha256": "b" * 64}}
        result = sandbox_import.import_cuckoo_json(report)
        self.assertEqual(result["sandbox"], "cuckoo")
        self.assertEqual(result["verdict"], "malicious")
        self.assertEqual(result["score"], 8.5)
        self.assertEqual(result["processes"][0]["name"], "a.exe")
        self.assertEqual(result["network"]["dns"], ["evil.example.com"])
        self.assertEqual(result["samples"][0]["sha256"], "b" * 64)

    def test_import_cuckoo_json_text(self):
        result = sandbox_import.import_cuckoo_json(json.dumps({"info": {"score": 1.0}}))
        self.assertEqual(result["verdict"], "benign")

    def test_import_cuckoo_json_invalid(self):
        with self.assertRaises(ValidationError):
            sandbox_import.import_cuckoo_json("{not json")
        with self.assertRaises(ValidationError):
            sandbox_import.import_cuckoo_json([1, 2, 3])

    def test_import_cape_json(self):
        report = {"info": {"score": 5.0},
                  "behavior": {"processes": [{"pid": 2, "name": "b.exe", "calls": []}]},
                  "CAPE": {"c2": "http://192.0.2.1/beacon"},
                  "static": {"sha256": "c" * 64}}
        result = sandbox_import.import_cape_json(report)
        self.assertEqual(result["sandbox"], "cape")
        self.assertEqual(result["config"]["c2"], "http://192.0.2.1/beacon")
        self.assertEqual(result["samples"][0]["sha256"], "c" * 64)

    def test_import_joe_sandbox_json(self):
        report = {"analysis": {"score": 85, "verdict": "malicious"},
                  "signaturedetections": [{"name": "sig1"}],
                  "behavior": {"processes": []}}
        result = sandbox_import.import_joe_sandbox_json(report)
        self.assertEqual(result["sandbox"], "joe_sandbox")
        self.assertEqual(result["verdict"], "malicious")
        self.assertEqual(result["signatures"], ["sig1"])

    def test_import_hybrid_analysis_json(self):
        report = {"verdict": "malicious", "threat_score": 90,
                  "mitre_attcks": [{"technique_id": "T1055"}],
                  "extracted_files": [{"sha256": "d" * 64, "name": "drop.exe"}]}
        result = sandbox_import.import_hybrid_analysis_json(report)
        self.assertEqual(result["sandbox"], "hybrid_analysis")
        self.assertEqual(result["verdict"], "malicious")
        self.assertIn("T1055", result["mitre"])
        self.assertEqual(result["samples"][0]["name"], "drop.exe")

    def test_import_anyrun_json(self):
        report = {"data": {"verdict": "MALICIOUS", "threatScore": 95,
                           "processes": [{"pid": 3, "name": "c.exe"}],
                           "network": {"dns": ["evil.example.com"]},
                           "mitre": ["T1055"]}}
        result = sandbox_import.import_anyrun_json(report)
        self.assertEqual(result["sandbox"], "anyrun")
        self.assertEqual(result["verdict"], "malicious")
        self.assertIn("T1055", result["mitre"])

    def test_import_triage_json(self):
        report = {"analysis": {"score": 7, "signatures": [{"name": "triage_sig"}],
                               "targets": [{"pid": 4, "name": "d.exe"}],
                               "extracted": [{"sha256": "e" * 64}]}}
        result = sandbox_import.import_triage_json(report)
        self.assertEqual(result["sandbox"], "triage")
        self.assertEqual(result["signatures"], ["triage_sig"])
        self.assertEqual(result["samples"][0]["sha256"], "e" * 64)

    def test_import_unpacme_json(self):
        report = {"unpacked": [{"sha256": "f" * 64, "name": "unpacked.exe",
                                "yara": ["rule1"]}]}
        result = sandbox_import.import_unpacme_json(report)
        self.assertEqual(result["sandbox"], "unpacme")
        self.assertEqual(result["samples"][0]["name"], "unpacked.exe")
        self.assertEqual(result["verdict"], "suspicious")

    def test_import_yaraify_json(self):
        report = {"metadata": {"sha256": "a" * 64, "md5": "b" * 32},
                  "yara_matches": [{"name": "win_malware"}]}
        result = sandbox_import.import_yaraify_json(report)
        self.assertEqual(result["sandbox"], "yaraify")
        self.assertEqual(result["signatures"], ["win_malware"])
        self.assertEqual(result["samples"][0]["sha256"], "a" * 64)


class TestDocumentContainers(unittest.TestCase):
    def test_analyze_vba_autoexec(self):
        result = doccont.analyze_vba_autoexec(VBA_CODE)
        self.assertTrue(result["has_autoexec"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["triggers"][0]["trigger"], "AutoOpen")
        self.assertEqual(result["triggers"][0]["line"], 1)

    def test_analyze_vba_autoexec_negative(self):
        result = doccont.analyze_vba_autoexec("Sub Foo()\n MsgBox 1\nEnd Sub\n")
        self.assertFalse(result["has_autoexec"])

    def test_detect_vba_shell_calls(self):
        result = doccont.detect_vba_shell_calls(VBA_CODE)
        self.assertTrue(result["has_shell"])
        self.assertEqual(result["count"], 2)
        kinds = [c["kind"] for c in result["calls"]]
        self.assertIn("shell", kinds)
        self.assertIn("wscript_shell", kinds)

    def test_score_vba_obfuscation(self):
        result = doccont.score_vba_obfuscation(VBA_CODE)
        self.assertEqual(result["metrics"]["chr_count"], 5)
        self.assertFalse(result["likely_obfuscated"])
        obfuscated = doccont.score_vba_obfuscation(
            "s = " + " & ".join(f'Chr({c})' for c in b"HelloWorld12") + "\n"
            "x = StrReverse(s)\n"
            "y = Replace(s, \"a\", \"b\")")
        self.assertTrue(obfuscated["likely_obfuscated"])
        self.assertGreaterEqual(obfuscated["score"], 50)

    def test_decode_vba_chr_strings(self):
        result = doccont.decode_vba_chr_strings(VBA_CODE)
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["decoded_strings"][0]["decoded"], "Hello")
        self.assertEqual(result["decoded_strings"][0]["line"], 4)

    def test_decode_vba_chr_strings_none(self):
        self.assertEqual(doccont.decode_vba_chr_strings("MsgBox 1")["count"], 0)

    def test_analyze_macro_formulas(self):
        result = doccont.analyze_macro_formulas(XLM_CODE)
        self.assertTrue(result["has_suspicious"])
        self.assertEqual(result["count"], 3)
        self.assertEqual(result["by_function"], {"CALL": 1, "EXEC": 1, "FORMULA": 1})
        self.assertEqual(result["findings"][0]["function"], "CALL")

    def test_analyze_macro_formulas_list(self):
        result = doccont.analyze_macro_formulas(["=SUM(A1:A2)", "=RUN(\"x\")"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["findings"][0]["function"], "RUN")

    def test_vba_invalid_type(self):
        with self.assertRaises(ValidationError):
            doccont.analyze_vba_autoexec(123)


class TestCarving(unittest.TestCase):
    def test_extract_embedded_pe(self):
        data = b"JUNKJUNK" + _pe_bytes() + b"TRAIL"
        result = carving.extract_embedded_pe(data)
        self.assertEqual(result["count"], 1)
        pe = result["pes"][0]
        self.assertEqual(pe["offset"], 8)
        self.assertEqual(pe["size"], 512)
        self.assertEqual(pe["machine"], "0x8664")
        self.assertEqual(pe["num_sections"], 1)
        self.assertEqual(pe["sections"][0]["name"], ".text")
        self.assertEqual(pe["data"], _pe_bytes())

    def test_extract_embedded_pe_none(self):
        result = carving.extract_embedded_pe(b"no pe here at all")
        self.assertEqual(result["count"], 0)
        self.assertEqual(result["pes"], [])

    def test_extract_embedded_pe_invalid_mz(self):
        data = b"MZ" + b"\x00" * 100  # e_lfanew aponta para fora
        result = carving.extract_embedded_pe(data)
        self.assertEqual(result["count"], 0)
        self.assertTrue(result["skipped"])

    def test_extract_embedded_pe_invalid_type(self):
        with self.assertRaises(ValidationError):
            carving.extract_embedded_pe("not bytes")


if __name__ == "__main__":
    unittest.main()
