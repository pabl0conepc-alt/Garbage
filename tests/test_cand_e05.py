"""Testes do lote E05 (grupo E — malware e engenharia reversa).

Fixtures sintéticas em memória, sem rede e sem acesso a disco: um PE32
mínimo construído à mão (com Rich header, imports e secções), um dump de
memória do mesmo PE, um archive PyInstaller, um archive asar, instaladores
NSIS/Inno e amostras para as funções YARA.
"""

import hashlib
import json
import struct
import unittest
import zlib

from garbage_intel.errors import ValidationError
from garbage_intel.modules import (
    deep_static_cand_e1 as deep,
    file_intel_cand_e1 as fintel,
    legacy_formats_cand_e1 as legacy,
    unpacking,
    yara_engine_cand_e1 as yeng,
    yara_rules_cand_e1 as yrules,
)


# ---------------------------------------------------------------------------
# Fixture: PE32 mínimo
# ---------------------------------------------------------------------------

RICH_KEY = 0x12345678
RICH_PLAIN = b"DanS" + struct.pack("<II", (0x1234 << 16) | 0x0093, 5)


def build_pe(overlay: bytes = b"") -> bytes:
    """Constrói um PE32 sintético: Rich header, 2 secções, 1 import."""
    buf = bytearray(0x800)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x100)
    # Rich header cifrado por XOR com RICH_KEY, a partir de 0x80.
    for index in range(0, len(RICH_PLAIN), 4):
        word = struct.unpack_from("<I", RICH_PLAIN, index)[0] ^ RICH_KEY
        struct.pack_into("<I", buf, 0x80 + index, word)
    buf[0x8C:0x90] = b"Rich"
    struct.pack_into("<I", buf, 0x90, RICH_KEY)
    pe = 0x100
    buf[pe:pe + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, pe + 4, 0x14C, 2, 0x5E0A0000, 0, 0, 0xE0, 0x010F)
    opt = pe + 24
    struct.pack_into("<H", buf, opt, 0x10B)          # magic PE32
    struct.pack_into("<I", buf, opt + 16, 0x1000)   # entry RVA (.text)
    struct.pack_into("<I", buf, opt + 28, 0x400000)  # image base
    struct.pack_into("<I", buf, opt + 32, 0x1000)   # section alignment
    struct.pack_into("<I", buf, opt + 36, 0x200)    # file alignment
    struct.pack_into("<I", buf, opt + 56, 0x3000)   # size of image
    struct.pack_into("<I", buf, opt + 60, 0x400)    # size of headers
    struct.pack_into("<I", buf, opt + 64, 0xAABBCCDD)  # checksum
    struct.pack_into("<I", buf, opt + 96, 0x2000)   # import directory RVA
    struct.pack_into("<I", buf, opt + 100, 40)
    sec = opt + 0xE0
    struct.pack_into("<8sIIIIIIHHI", buf, sec,
                     b".text\x00\x00\x00", 0x200, 0x1000, 0x200, 0x400, 0, 0, 0, 0, 0x60000020)
    struct.pack_into("<8sIIIIIIHHI", buf, sec + 40,
                     b".rdata\x00\x00", 0x200, 0x2000, 0x200, 0x600, 0, 0, 0, 0, 0x40000040)
    # .text: NOPs + jmp rel32 para o início de .rdata (0x2000).
    buf[0x400:0x600] = b"\x90" * 0x200
    struct.pack_into("<Bi", buf, 0x410, 0xE9, 0x2000 - (0x1000 + 0x10 + 5))
    # .rdata: descritor de import, ILT, IAT, nome da DLL e hint/name.
    struct.pack_into("<IIIII", buf, 0x600, 0x2028, 0, 0, 0x2050, 0x2038)
    struct.pack_into("<II", buf, 0x628, 0x2060, 0)
    struct.pack_into("<II", buf, 0x638, 0x2060, 0)
    buf[0x650:0x65D] = b"KERNEL32.dll\x00"
    struct.pack_into("<H", buf, 0x660, 0)
    buf[0x662:0x66E] = b"CreateFileA\x00"
    return bytes(buf) + overlay


def build_dump() -> bytes:
    """O mesmo PE como dump de memória (secções nos RVAs)."""
    pe = build_pe()
    dump = bytearray(0x3000)
    dump[0:0x400] = pe[0:0x400]
    dump[0x1000:0x1200] = pe[0x400:0x600]
    dump[0x2000:0x2200] = pe[0x600:0x800]
    return bytes(dump)


def build_pyinstaller() -> bytes:
    """Archive PyInstaller com um módulo comprimido e um PYZ interno."""
    mod_data = zlib.compress(b"print('hi')")
    # Entrada PYZ: entryLen(4) offset(4) length(4) typecode(1) nome.
    pyz_entry = struct.pack("<i", 13 + len(b"inner_mod\x00"))
    pyz_entry += struct.pack("<ii", 0, 0) + b"m" + b"inner_mod\x00"
    pyz = b"PYZ\x00" + struct.pack("<ii", 0x030B0000, 12) + pyz_entry
    blobs = mod_data + pyz
    toc = b""
    toc += struct.pack("<i", 18 + len("mymodule") + 1)
    toc += struct.pack("<iii", 0, len(mod_data), len(b"print('hi')"))
    toc += b"\x01m" + b"mymodule\x00"
    toc += struct.pack("<i", 18 + len("pyzdata") + 1)
    toc += struct.pack("<iii", len(mod_data), len(pyz), len(pyz))
    toc += b"\x00z" + b"pyzdata\x00"
    cookie = (
        b"MEI\x0c\x0b\x0a\x0b\x0e"
        + struct.pack("<iiii", len(blobs) + len(toc) + 88, len(blobs), len(toc), 0x030B0000)
        + b"python311.dll\x00" + b"\x00" * (64 - len(b"python311.dll\x00"))
    )
    return blobs + toc + cookie


def build_asar() -> bytes:
    """Archive asar com dois ficheiros."""
    header = {"files": {
        "app.js": {"size": 5, "offset": 0},
        "sub": {"files": {"b.txt": {"size": 3, "offset": 5}}},
    }}
    raw = json.dumps(header).encode("utf-8")
    return struct.pack("<I", len(raw)) + raw + b"hello" + b"bye"


RULE_SIMPLE = """rule test_rule {
    meta:
        description = "regra de teste"
    strings:
        $a = "malware_xyz" ascii
        $b = "evil-string-1234" ascii fullword
        $c = "another-distinctive-string" ascii
    condition:
        all of them
}
"""

RULE_ANY = """rule any_rule {
    strings:
        $a = "x" ascii
    condition:
        any of them
}
"""


class TestFileIntelCandE1(unittest.TestCase):
    def test_rich_header_hash(self):
        result = fintel.rich_header_hash(build_pe())
        self.assertTrue(result["found"])
        self.assertEqual(result["md5"], hashlib.md5(RICH_PLAIN).hexdigest())
        self.assertEqual(result["sha256"], hashlib.sha256(RICH_PLAIN).hexdigest())
        self.assertEqual(result["entries"], [{"product_id": 0x93, "build": 0x1234, "count": 5}])
        self.assertEqual(result["offset"], 0x80)

    def test_rich_header_missing(self):
        pe = bytearray(build_pe())
        pe[0x8C:0x90] = b"XXXX"  # apaga o marcador Rich
        result = fintel.rich_header_hash(bytes(pe))
        self.assertFalse(result["found"])
        self.assertIsNone(result["md5"])

    def test_rich_header_not_pe(self):
        with self.assertRaises(ValidationError):
            fintel.rich_header_hash(b"not a pe at all........")

    def test_compute_imphash(self):
        result = fintel.compute_imphash(build_pe())
        expected = hashlib.md5(b"kernel32.dll.createfilea").hexdigest()
        self.assertEqual(result["imphash"], expected)
        self.assertEqual(result["imports"], ["kernel32.dll.createfilea"])
        self.assertEqual(result["dll_count"], 1)

    def test_compute_imphash_not_pe(self):
        with self.assertRaises(ValidationError):
            fintel.compute_imphash(b"MZ" + b"\x00" * 100)

    def test_compute_pehash_stable_and_structural(self):
        pe = build_pe()
        first = fintel.compute_pehash(pe)
        self.assertEqual(len(first["pehash"]), 40)
        self.assertEqual(first["pehash"], fintel.compute_pehash(pe)["pehash"])
        # Mudar um byte de código não muda o pehash (só estrutura).
        changed = bytearray(pe)
        changed[0x420] ^= 0xFF
        self.assertEqual(fintel.compute_pehash(bytes(changed))["pehash"], first["pehash"])
        # Mudar o nome de uma secção muda o pehash.
        renamed = bytearray(pe)
        renamed[0x1F8] = ord("X")
        self.assertNotEqual(fintel.compute_pehash(bytes(renamed))["pehash"], first["pehash"])

    def test_compute_pehash_empty(self):
        with self.assertRaises(ValidationError):
            fintel.compute_pehash(b"")

    def test_compute_authentihash(self):
        pe = build_pe()
        result = fintel.compute_authentihash(pe)
        self.assertEqual(len(result["authentihash"]), 64)
        self.assertEqual(result["algorithm"], "sha256")
        self.assertFalse(result["certificate_excluded"])
        # Mudar o checksum não muda o authentihash.
        changed = bytearray(pe)
        struct.pack_into("<I", changed, 0x100 + 24 + 64, 0x11111111)
        self.assertEqual(fintel.compute_authentihash(bytes(changed))["authentihash"], result["authentihash"])

    def test_compute_authentihash_excludes_certificate(self):
        pe = build_pe()
        cert = b"\x00\x00\x00\x00\x00\x00\x00\x00CERTBLOB!"
        with_cert = bytearray(pe + cert)
        opt = 0x100 + 24
        struct.pack_into("<I", with_cert, opt + 96 + 32, len(pe))
        struct.pack_into("<I", with_cert, opt + 96 + 36, len(cert))
        result = fintel.compute_authentihash(bytes(with_cert))
        self.assertTrue(result["certificate_excluded"])
        # Mudar os bytes do certificado não muda o hash.
        tampered = bytearray(with_cert)
        tampered[-1] ^= 0xFF
        self.assertEqual(fintel.compute_authentihash(bytes(tampered))["authentihash"], result["authentihash"])
        self.assertEqual(result["authentihash"], fintel.compute_authentihash(pe)["authentihash"])

    def test_compute_authentihash_bad_algorithm(self):
        with self.assertRaises(ValidationError):
            fintel.compute_authentihash(build_pe(), "sha999")

    def test_identify_hash_type(self):
        self.assertEqual(fintel.identify_hash_type("a" * 32)["candidates"][0]["type"], "md5")
        self.assertEqual(fintel.identify_hash_type("b" * 40)["candidates"][0]["type"], "sha1")
        self.assertEqual(fintel.identify_hash_type("c" * 64)["candidates"][0]["type"], "sha256")
        self.assertEqual(fintel.identify_hash_type("d" * 128)["candidates"][0]["type"], "sha512")
        bcrypt = "$2b$12$abcdefghijklmnopqrstuv"
        self.assertEqual(fintel.identify_hash_type(bcrypt)["candidates"][0]["type"], "bcrypt")
        self.assertEqual(fintel.identify_hash_type("$argon2id$v=19$m=16,t=2,p=1$abc$def")["candidates"][0]["type"], "argon2")

    def test_identify_hash_type_unknown_and_empty(self):
        result = fintel.identify_hash_type("not-a-hash!!")
        self.assertFalse(result["identified"])
        self.assertEqual(result["candidates"], [])
        with self.assertRaises(ValidationError):
            fintel.identify_hash_type("")
        with self.assertRaises(ValidationError):
            fintel.identify_hash_type(123)  # type: ignore[arg-type]


class TestLegacyFormatsCandE1(unittest.TestCase):
    def test_detect_nsis_installer(self):
        data = b"MZ" + b"\x00" * 100 + b"NullsoftInst" + struct.pack("<I", 0xDEADBEEF) + b"Nullsoft Install System v3.08"
        result = legacy.detect_nsis_installer(data)
        self.assertTrue(result["detected"])
        self.assertEqual(result["version"], "3.08")
        self.assertTrue(result["siginfo_offsets"])

    def test_detect_nsis_weak_and_absent(self):
        weak = legacy.detect_nsis_installer(b"NullsoftInst sem siginfo")
        self.assertFalse(weak["detected"])
        self.assertTrue(weak["weak_match"])
        self.assertFalse(legacy.detect_nsis_installer(b"ficheiro qualquer")["detected"])
        with self.assertRaises(ValidationError):
            legacy.detect_nsis_installer(b"")

    def test_extract_nsis_script_compressed(self):
        script = b"Section\n  File foo.exe\nFunction\n  MessageBox MB_OK hello\nFunctionEnd\n"
        data = b"MZ" + b"NullsoftInst" + struct.pack("<I", 0xDEADBEEF) + zlib.compress(script)
        result = legacy.extract_nsis_script(data)
        self.assertTrue(result["found"])
        self.assertIn("zlib", result["method"])
        self.assertIn("Section", result["script"])
        self.assertIn("MessageBox", result["script"])

    def test_extract_nsis_script_no_signature(self):
        with self.assertRaises(ValidationError):
            legacy.extract_nsis_script(b"sem assinatura nenhuma aqui")

    def test_detect_inno_installer(self):
        data = b"MZ" + b"Inno Setup Setup Data (6.2.0)" + b"\x00" * 10
        result = legacy.detect_inno_installer(data)
        self.assertTrue(result["detected"])
        self.assertEqual(result["version"], "6.2.0")

    def test_detect_inno_absent(self):
        self.assertFalse(legacy.detect_inno_installer(b"nada aqui")["detected"])

    def test_extract_inno_script_compressed(self):
        script = b"[Setup]\nAppName=Test\n[Files]\nSource: foo.exe; DestDir: {app}\n"
        data = b"MZ" + b"Inno Setup Setup Data (6.2.0)" + zlib.compress(script)
        result = legacy.extract_inno_script(data)
        self.assertTrue(result["found"])
        self.assertIn("zlib", result["method"])
        self.assertIn("Setup", result["sections"])
        self.assertIn("Files", result["sections"])
        self.assertIn("AppName=Test", result["script"])

    def test_extract_inno_script_no_signature(self):
        with self.assertRaises(ValidationError):
            legacy.extract_inno_script(b"nada de inno aqui")


class TestUnpacking(unittest.TestCase):
    def test_reconstruct_pe_from_dump(self):
        result = unpacking.reconstruct_pe_from_dump(build_dump())
        self.assertEqual(result["pe_bytes"], build_pe())
        self.assertEqual(result["section_count"], 2)
        self.assertEqual(result["sections"][0]["name"], ".text")
        self.assertEqual(result["sections"][0]["raw_pointer"], 0x400)
        self.assertEqual(result["sections"][1]["raw_pointer"], 0x600)

    def test_reconstruct_pe_from_dump_not_pe(self):
        with self.assertRaises(ValidationError):
            unpacking.reconstruct_pe_from_dump(b"lixo" * 100)

    def test_find_oep_candidates(self):
        result = unpacking.find_oep_candidates(build_pe())
        rvas = [item["rva"] for item in result["candidates"]]
        self.assertIn(0x2000, rvas)  # destino do jmp a partir de .text
        self.assertIn(0x1000, rvas)  # entry point declarado
        self.assertEqual(result["entry_rva"], 0x1000)
        top = result["candidates"][0]
        self.assertEqual(top["rva"], 0x2000)
        self.assertIn("jmp", top["reason"])

    def test_find_oep_candidates_bad_limit(self):
        with self.assertRaises(ValidationError):
            unpacking.find_oep_candidates(build_pe(), max_candidates=0)

    def test_extract_pyinstaller_archive(self):
        result = unpacking.extract_pyinstaller_archive(build_pyinstaller())
        self.assertEqual(result["entry_count"], 2)
        self.assertEqual(result["python_lib"], "python311.dll")
        mod = result["entries"][0]
        self.assertEqual(mod["name"], "mymodule")
        self.assertEqual(mod["type"], "m")
        self.assertTrue(mod["compressed"])
        self.assertEqual(mod["data"], b"print('hi')")
        pyz = result["entries"][1]
        self.assertEqual(pyz["type"], "z")
        self.assertEqual(pyz["pyz_modules"], ["inner_mod"])

    def test_extract_pyinstaller_archive_no_cookie(self):
        with self.assertRaises(ValidationError):
            unpacking.extract_pyinstaller_archive(b"sem cookie pyinstaller")

    def test_extract_asar_archive(self):
        result = unpacking.extract_asar_archive(build_asar())
        self.assertEqual(result["file_count"], 2)
        paths = {item["path"]: item for item in result["files"]}
        self.assertEqual(paths["app.js"]["data"], b"hello")
        self.assertEqual(paths["sub/b.txt"]["data"], b"bye")
        self.assertEqual(paths["app.js"]["sha256"], hashlib.sha256(b"hello").hexdigest())

    def test_extract_asar_archive_bad_header(self):
        with self.assertRaises(ValidationError):
            unpacking.extract_asar_archive(b"\x05\x00\x00\x00notjson!!!")


class TestYaraRulesCandE1(unittest.TestCase):
    def test_generate_yara_rule_from_strings(self):
        result = yrules.generate_yara_rule_from_strings(
            ["malware_xyz", "evil-string-1234"], "my_rule", min_matches=2)
        self.assertTrue(result["valid"])
        self.assertEqual(result["string_count"], 2)
        self.assertIn("2 of them", result["source"])
        self.assertIn("malware_xyz", result["source"])

    def test_generate_yara_rule_from_strings_defaults(self):
        result = yrules.generate_yara_rule_from_strings(["only-one-string-here"])
        self.assertTrue(result["valid"])
        self.assertIn("any of them", result["source"])

    def test_generate_yara_rule_from_strings_errors(self):
        with self.assertRaises(ValidationError):
            yrules.generate_yara_rule_from_strings([])
        with self.assertRaises(ValidationError):
            yrules.generate_yara_rule_from_strings(["a"], "123bad")
        with self.assertRaises(ValidationError):
            yrules.generate_yara_rule_from_strings(["a", "b"], "r", min_matches=3)

    def test_generate_yara_rule_from_imports(self):
        result = yrules.generate_yara_rule_from_imports(
            ["kernel32.dll!CreateFileA", {"dll": "ws2_32.dll", "function": "connect"}], "imp_rule")
        self.assertTrue(result["valid"])
        self.assertEqual(result["import_count"], 2)
        self.assertIn("CreateFileA", result["source"])

    def test_generate_yara_rule_from_imports_errors(self):
        with self.assertRaises(ValidationError):
            yrules.generate_yara_rule_from_imports([])
        with self.assertRaises(ValidationError):
            yrules.generate_yara_rule_from_imports(["ok"], "r", min_matches=5)

    def test_yara_rule_similarity_identical(self):
        result = yrules.yara_rule_similarity(RULE_SIMPLE, RULE_SIMPLE)
        self.assertEqual(result["similarity"], 1.0)
        self.assertEqual(result["string_similarity"], 1.0)

    def test_yara_rule_similarity_different(self):
        other = RULE_SIMPLE.replace("malware_xyz", "totally-other-string")
        result = yrules.yara_rule_similarity(RULE_SIMPLE, other)
        self.assertLess(result["string_similarity"], 1.0)
        self.assertGreater(result["string_similarity"], 0.0)
        self.assertIn("malware_xyz", result["only_in_a"])
        self.assertIn("totally-other-string", result["only_in_b"])

    def test_yara_rule_similarity_empty(self):
        with self.assertRaises(ValidationError):
            yrules.yara_rule_similarity("", RULE_SIMPLE)

    def test_extract_yara_strings_from_sample(self):
        sample = b"\x00" * 10 + b"malware_xyz-unique-string" + b"\x00" * 5 + b"short" + b"\x00" * 5 + b"https://evil.example.com/payload"
        result = yrules.extract_yara_strings_from_sample(sample, min_length=6)
        values = [item["value"] for item in result["candidates"]]
        self.assertIn("malware_xyz-unique-string", values)
        self.assertIn("https://evil.example.com/payload", values)
        self.assertNotIn("short", values)
        self.assertTrue(all(item["score"] > 0 for item in result["candidates"]))

    def test_extract_yara_strings_from_sample_errors(self):
        with self.assertRaises(ValidationError):
            yrules.extract_yara_strings_from_sample(b"")
        with self.assertRaises(ValidationError):
            yrules.extract_yara_strings_from_sample(b"abc", min_length=2)


class TestYaraEngineCandE1(unittest.TestCase):
    def test_yara_rule_quality_score_good(self):
        result = yeng.yara_rule_quality_score(RULE_SIMPLE)
        self.assertGreaterEqual(result["score"], 60)
        self.assertIn(result["level"], ("boa", "excelente"))
        self.assertEqual(result["string_count"], 3)
        self.assertEqual(result["fullword_count"], 1)

    def test_yara_rule_quality_score_weak(self):
        result = yeng.yara_rule_quality_score(RULE_ANY)
        self.assertLess(result["score"], 60)
        self.assertEqual(result["level"], "fraca")
        self.assertEqual(result["short_string_count"], 1)

    def test_yara_rule_quality_score_invalid(self):
        with self.assertRaises(ValidationError):
            yeng.yara_rule_quality_score("rule broken {")
        with self.assertRaises(ValidationError):
            yeng.yara_rule_quality_score("")

    def test_yara_rule_test_against_corpus(self):
        rule = 'rule t { strings: $a = "malware_xyz" ascii condition: $a }'
        result = yeng.yara_rule_test_against_corpus(
            rule,
            benign_samples=[b"ficheiro limpo", {"name": "b2", "data": b"outro limpo"}],
            malicious_samples=[b"tem malware_xyz aqui", b"malware_xyz de novo"],
        )
        self.assertEqual(result["true_positives"], 2)
        self.assertEqual(result["false_positives"], 0)
        self.assertEqual(result["true_negatives"], 2)
        self.assertEqual(result["false_negatives"], 0)
        self.assertEqual(result["precision"], 1.0)
        self.assertEqual(result["recall"], 1.0)
        self.assertEqual(result["f1"], 1.0)

    def test_yara_rule_test_against_corpus_with_fp(self):
        rule = 'rule t { strings: $a = "common" ascii condition: $a }'
        result = yeng.yara_rule_test_against_corpus(
            rule,
            benign_samples=[b"common word here"],
            malicious_samples=[b"nothing here"],
        )
        self.assertEqual(result["false_positives"], 1)
        self.assertEqual(result["false_negatives"], 1)
        self.assertEqual(result["precision"], 0.0)
        self.assertEqual(result["recall"], 0.0)

    def test_yara_rule_test_against_corpus_errors(self):
        with self.assertRaises(ValidationError):
            yeng.yara_rule_test_against_corpus("rule broken {", [], [b"x"])
        with self.assertRaises(ValidationError):
            yeng.yara_rule_test_against_corpus('rule t { condition: true }', [], [])
        with self.assertRaises(ValidationError):
            yeng.yara_rule_test_against_corpus('rule t { condition: true }', ["não-bytes"], [])


class TestDeepStaticCandE1(unittest.TestCase):
    def test_classify_overlay_content_zip(self):
        result = deep.classify_overlay_content(build_pe(b"PK\x03\x04" + b"\x00" * 20))
        self.assertTrue(result["present"])
        self.assertEqual(result["classification"], "zip")
        self.assertEqual(result["confidence"], "alta")
        self.assertEqual(result["overlay_size"], 24)

    def test_classify_overlay_content_embedded_pe(self):
        result = deep.classify_overlay_content(build_pe(b"MZ" + b"\x00" * 40))
        self.assertEqual(result["classification"], "embedded_pe")

    def test_classify_overlay_content_text(self):
        result = deep.classify_overlay_content(build_pe(b"isto e texto legivel no overlay!!!"))
        self.assertEqual(result["classification"], "text")

    def test_classify_overlay_content_encrypted(self):
        blob = bytes(range(256)) * 4  # entropia 8, poucos imprimíveis
        result = deep.classify_overlay_content(build_pe(blob))
        self.assertEqual(result["classification"], "encrypted_or_compressed")
        self.assertGreaterEqual(result["entropy"], 7.5)

    def test_classify_overlay_content_zero_padding(self):
        result = deep.classify_overlay_content(build_pe(b"\x00" * 64))
        self.assertEqual(result["classification"], "zero_padding")

    def test_classify_overlay_content_none(self):
        result = deep.classify_overlay_content(build_pe())
        self.assertFalse(result["present"])
        self.assertEqual(result["classification"], "none")

    def test_classify_overlay_content_not_pe(self):
        result = deep.classify_overlay_content(b"isto nao e um PE")
        self.assertFalse(result["present"])
        self.assertEqual(result["classification"], "not_a_pe")

    def test_classify_overlay_content_empty(self):
        with self.assertRaises(ValidationError):
            deep.classify_overlay_content(b"")


if __name__ == "__main__":
    unittest.main()
