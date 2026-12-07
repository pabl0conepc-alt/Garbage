"""Testes do lote E01 — grupo E (malware e engenharia reversa).

Fixtures sintéticas em memória, sem rede ao vivo. Cobre
attack_mapping, dex_android, dotnet_deep e disassembly.
"""

import hashlib
import io
import struct
import unittest
import zipfile

from garbage_intel.errors import ValidationError
from garbage_intel.modules import attack_mapping as am
from garbage_intel.modules import dex_android as dx
from garbage_intel.modules import disassembly as dis
from garbage_intel.modules import dotnet_deep as dn


# ---------------------------------------------------------------------------
# Fixtures: DEX mínimo sintético
# ---------------------------------------------------------------------------

def _uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def build_dex() -> bytes:
    """Monta um DEX mínimo válido com 7 strings, 3 tipos, 1 proto,
    1 campo, 1 método, 1 classe, 1 code item, 1 debug info e 1 anotação."""
    strings = ["Ljava/lang/Object;", "Lcom/example/App;", "main", "V",
               "onCreate", "Test", "hello"]
    string_data = b"".join(_uleb(len(s.encode())) + s.encode() + b"\x00" for s in strings)
    # class_data: static=0, instance=0, direct=1, virtual=0; método diff=0,
    # flags=0x9, code_off (preenchido depois, placeholder de 1 byte).
    class_data = _uleb(0) + _uleb(0) + _uleb(1) + _uleb(0) + _uleb(0) + _uleb(0x9) + b"\x00\x00"
    code_item = struct.pack("<HHHHII", 1, 0, 0, 0, 0, 1) + struct.pack("<H", 0x000E)
    debug_info = _uleb(10) + _uleb(0) + b"\x00"
    annotation_item = b"\x00" + _uleb(1) + _uleb(0)
    annotation_set = struct.pack("<I", 1) + struct.pack("<I", 0)  # offset preenchido depois
    annotations_dir = struct.pack("<I", 0) + struct.pack("<I", 0) + struct.pack("<I", 0) + struct.pack("<I", 0)

    header_size = 112
    off = header_size
    string_ids_off = off
    off += len(strings) * 4
    type_ids_off = off
    off += 3 * 4
    proto_ids_off = off
    off += 12
    field_ids_off = off
    off += 8
    method_ids_off = off
    off += 8
    class_defs_off = off
    off += 32
    map_off = off
    map_entries = 14
    off += 4 + map_entries * 12
    data_off = off
    string_data_off = off
    off += len(string_data)
    class_data_off = off
    off += len(class_data)
    code_off = off
    off += len(code_item)
    debug_off = off
    off += len(debug_info)
    annotation_set_off = off
    off += len(annotation_set)
    annotation_off = off
    off += len(annotation_item)
    annotations_dir_off = off
    off += len(annotations_dir)
    file_size = off

    # Corrige offsets dependentes dentro dos blobs.
    annotation_set = struct.pack("<I", 1) + struct.pack("<I", annotation_off)
    annotations_dir = (struct.pack("<I", annotation_set_off) + struct.pack("<I", 0)
                       + struct.pack("<I", 0) + struct.pack("<I", 0))
    class_data = (_uleb(0) + _uleb(0) + _uleb(1) + _uleb(0) + _uleb(0)
                  + _uleb(0x9) + _uleb(code_off))
    code_item = struct.pack("<HHHHII", 1, 0, 0, 0, debug_off, 1) + struct.pack("<H", 0x000E)

    header = bytearray()
    header += b"dex\n035\x00"
    header += struct.pack("<I", 0)  # checksum
    header += b"\x00" * 20  # signature
    header += struct.pack("<20I",
                          file_size, header_size, 0x12345678, 0, 0, map_off,
                          len(strings), string_ids_off, 3, type_ids_off,
                          1, proto_ids_off, 1, field_ids_off, 1, method_ids_off,
                          1, class_defs_off, file_size - data_off, data_off)
    assert len(header) == header_size

    string_ids = b"".join(struct.pack("<I", string_data_off + _string_offset(string_data, s))
                          for s in strings)
    type_ids = b"".join(struct.pack("<I", i) for i in (0, 1, 3))
    proto_ids = struct.pack("<III", 3, 2, 0)
    field_ids = struct.pack("<HHI", 1, 2, 6)
    method_ids = struct.pack("<HHI", 1, 0, 2)
    class_defs = struct.pack("<8I", 1, 0x1, 0, 0, 5, annotations_dir_off, class_data_off, 0)
    sections = [
        (0x0000, 1, 0), (0x0001, len(strings), string_ids_off),
        (0x0002, 3, type_ids_off), (0x0003, 1, proto_ids_off),
        (0x0004, 1, field_ids_off), (0x0005, 1, method_ids_off),
        (0x0006, 1, class_defs_off), (0x1000, 1, map_off),
        (0x1006, len(strings), string_data_off), (0x1004, 1, class_data_off),
        (0x1005, 1, code_off), (0x1007, 1, debug_off),
        (0x1003, 1, annotation_set_off), (0x1008, 1, annotation_off),
    ]
    map_list = struct.pack("<I", len(sections)) + b"".join(
        struct.pack("<HHII", t, 0, size, o) for t, size, o in sections)
    return (bytes(header) + string_ids + type_ids + proto_ids + field_ids
            + method_ids + class_defs + map_list + string_data + class_data
            + code_item + debug_info + annotation_set + annotation_item
            + annotations_dir)


def _string_offset(string_data: bytes, target: str) -> int:
    """Offset de uma string dentro do blob de string_data."""
    pos = 0
    while pos < len(string_data):
        size, new_pos = 0, pos
        shift = 0
        while True:
            byte = string_data[new_pos]
            new_pos += 1
            size |= (byte & 0x7F) << shift
            if not byte & 0x80:
                break
            shift += 7
        value = string_data[new_pos:new_pos + size].decode()
        if value == target:
            return pos
        pos = new_pos + size + 1
    raise AssertionError(f"string {target!r} não encontrada")


# ---------------------------------------------------------------------------
# Fixtures: AXML mínimo sintético
# ---------------------------------------------------------------------------

def _axml_string_pool(strings: list[str]) -> bytes:
    body = bytearray()
    offsets = []
    data_start = 28 + len(strings) * 4
    pos = data_start
    encoded = []
    for s in strings:
        offsets.append(pos - data_start)
        raw = s.encode("utf-16-le") + b"\x00\x00"
        encoded.append(struct.pack("<H", len(s)) + raw)
        pos += len(encoded[-1])
    chunk = struct.pack("<HHIIIIII", 0x0001, 28, 0, len(strings), 0, 0,
                        data_start, 0)
    chunk += b"".join(struct.pack("<I", o) for o in offsets)
    chunk += b"".join(encoded)
    size = len(chunk)
    return struct.pack("<HHI", 0x0001, 28, size) + chunk[8:]


def _axml_typed_string(index: int) -> bytes:
    return struct.pack("<HBBI", 8, 0, 0x03, index)


def _axml_start_element(strings: list[str], name: str, attrs: list[tuple[int, str, int]]) -> bytes:
    name_idx = strings.index(name)
    body = struct.pack("<IIIIHHHHHH", 0, 0, 0xFFFFFFFF, name_idx, 20, 20,
                       len(attrs), 0xFFFF, 0xFFFF, 0xFFFF)
    for ns_idx, attr_name, value_idx in attrs:
        body += struct.pack("<III", ns_idx, strings.index(attr_name), 0xFFFFFFFF)
        body += _axml_typed_string(value_idx)
    size = 8 + len(body)
    return struct.pack("<HHI", 0x0102, 16, size) + body


def _axml_end_element(strings: list[str], name: str) -> bytes:
    body = struct.pack("<IIII", 0, 0, 0xFFFFFFFF, strings.index(name))
    return struct.pack("<HHI", 0x0103, 16, 8 + len(body)) + body


def build_axml() -> bytes:
    """Monta um AndroidManifest.xml binário mínimo: manifest com
    package, uses-permission INTERNET e uma activity."""
    strings = ["manifest", "package", "com.example.app", "uses-permission",
               "android:name", "android.permission.INTERNET", "activity",
               "com.example.MainActivity", "application"]
    pool = _axml_string_pool(strings)
    manifest = _axml_start_element(strings, "manifest", [(0xFFFFFFFF, "package", 2)])
    perm = _axml_start_element(strings, "uses-permission", [(0xFFFFFFFF, "android:name", 5)])
    app = _axml_start_element(strings, "application", [])
    act = _axml_start_element(strings, "activity", [(0xFFFFFFFF, "android:name", 7)])
    body = pool + manifest + perm + app + act + _axml_end_element(strings, "activity") \
        + _axml_end_element(strings, "application") + _axml_end_element(strings, "manifest")
    total = 8 + len(body)
    return struct.pack("<HHI", 0x0003, 8, total) + body


def build_apk_with_signing_block() -> bytes:
    """Monta um APK (ZIP) com assinatura v1 e bloco de assinatura v2."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("META-INF/CERT.RSA", b"fake-cert")
        zf.writestr("AndroidManifest.xml", build_axml())
        zf.writestr("lib/arm64-v8a/libflutter.so", b"\x7fELF fake")
    data = buf.getvalue()
    eocd = data.rfind(b"PK\x05\x06")
    cd_offset = struct.unpack_from("<I", data, eocd + 16)[0]
    # Bloco de assinatura v2: par (id 0x7109871A, valor "v2-signer").
    pair = struct.pack("<Q", 4 + 9) + struct.pack("<I", 0x7109871A) + b"v2-signer"
    block = struct.pack("<Q", len(pair) + 24) + pair + struct.pack("<Q", len(pair) + 24) \
        + b"APK Sig Block 42"
    new_data = bytearray(data[:cd_offset] + block + data[cd_offset:])
    new_eocd = bytes(new_data).rfind(b"PK\x05\x06")
    struct.pack_into("<I", new_data, new_eocd + 16, cd_offset + len(block))
    return bytes(new_data)


# ---------------------------------------------------------------------------
# Fixtures: metadata .NET mínima
# ---------------------------------------------------------------------------

def build_metadata_root() -> bytes:
    """Monta uma raiz de metadata BSJB com streams #~ e #Strings."""
    version = b"v4.0.30319\x00"
    version_padded = version + b"\x00" * ((4 - len(version) % 4) % 4)
    tilde = build_tilde_stream()
    strings_heap = b"\x00MyApp\x00System\x00Main\x00mscorlib\x00"
    header_len = 16 + len(version_padded) + 4
    tilde_off = (header_len + 8 + 8 + 4)  # aproximado; recalculado abaixo
    # Layout: header(16+ver+4) + stream headers (8 + nome alinhado a 4, cada).
    pos = 16 + len(version_padded) + 4
    tilde_hdr = struct.pack("<II", 0, len(tilde)) + b"#~\x00\x00"
    strings_hdr = struct.pack("<II", 0, len(strings_heap)) + b"#Strings\x00\x00\x00"
    data_start = pos + len(tilde_hdr) + len(strings_hdr)
    tilde_hdr = struct.pack("<II", data_start, len(tilde)) + b"#~\x00\x00"
    strings_hdr = struct.pack("<II", data_start + len(tilde), len(strings_heap)) + b"#Strings\x00\x00\x00"
    root = struct.pack("<IHHII", 0x424A5342, 1, 1, 0, len(version)) + version_padded
    root += struct.pack("<HH", 0, 2) + tilde_hdr + strings_hdr
    root += tilde + strings_heap
    return root


def build_tilde_stream() -> bytes:
    """Monta um stream #~ com TypeDef, MethodDef, AssemblyRef e ManifestResource."""
    valid = (1 << 0x02) | (1 << 0x06) | (1 << 0x23) | (1 << 0x28)
    header = struct.pack("<IBBBBQQ", 0, 2, 0, 0, 0, valid, 0)
    counts = struct.pack("<IIII", 1, 1, 1, 1)  # TypeDef, MethodDef, AssemblyRef, ManifestResource
    typedef = struct.pack("<IHHHHH", 0x1, 1, 6, 0, 1, 1)
    methoddef = struct.pack("<IHHHHH", 0x1000, 0, 0x96, 10, 0, 1)
    # AssemblyRef: major, minor, build, revision, flags, token blob idx, name, culture, hash
    assemblyref = struct.pack("<HHHHIHHHH", 4, 0, 0, 0, 0, 0, 19, 0, 0)
    manifest = struct.pack("<IIHH", 0, 0x1, 1, 0)
    return header + counts + typedef + methoddef + assemblyref + manifest


class AttackMappingTests(unittest.TestCase):
    def test_map_apis_to_attack(self):
        result = am.map_apis_to_attack(["VirtualAllocEx", "CreateRemoteThread", "MessageBoxA"])
        ids = [t["technique_id"] for t in result["techniques"]]
        self.assertIn("T1055", ids)
        self.assertIn("Defense Evasion", result["tactics"])
        self.assertEqual(result["total_apis"], 3)
        self.assertEqual(result["matched_apis"], 2)
        self.assertEqual(result["unmatched_apis"], ["MessageBoxA"])

    def test_map_apis_to_attack_empty(self):
        result = am.map_apis_to_attack([])
        self.assertEqual(result["techniques"], [])
        self.assertEqual(result["total_apis"], 0)

    def test_map_apis_to_attack_invalid(self):
        with self.assertRaises(ValidationError):
            am.map_apis_to_attack("VirtualAllocEx")

    def test_map_strings_to_attack(self):
        result = am.map_strings_to_attack(["mimikatz sekurlsa::logonpasswords", "hello world"])
        ids = [t["technique_id"] for t in result["techniques"]]
        self.assertIn("T1003.001", ids)
        self.assertEqual(result["matched_strings"], 1)

    def test_map_strings_to_attack_invalid(self):
        with self.assertRaises(ValidationError):
            am.map_strings_to_attack([123])

    def test_detect_persistence_registry(self):
        result = am.detect_persistence_registry([
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders",
        ])
        self.assertTrue(result["detected"])
        self.assertEqual(result["count"], 2)

    def test_detect_persistence_registry_clean(self):
        result = am.detect_persistence_registry([r"HKCU\Software\MyApp\Settings"])
        self.assertFalse(result["detected"])

    def test_detect_persistence_scheduled_task(self):
        result = am.detect_persistence_scheduled_task([
            {"name": "Updater", "action": r"C:\Users\bob\AppData\Local\Temp\up.exe",
             "trigger": "logon"},
        ])
        self.assertTrue(result["detected"])
        self.assertEqual(result["technique_id"], "T1053.005")

    def test_detect_persistence_service(self):
        result = am.detect_persistence_service([
            {"name": "Svc", "image_path": r"C:\Temp\evil.exe", "start_type": "auto"},
        ])
        self.assertTrue(result["detected"])
        self.assertGreaterEqual(result["count"], 1)

    def test_detect_persistence_startup_folder(self):
        result = am.detect_persistence_startup_folder([
            r"C:\Users\bob\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\evil.lnk",
        ])
        self.assertTrue(result["detected"])

    def test_detect_persistence_wmi(self):
        result = am.detect_persistence_wmi(["__EventFilter", "__EventConsumer",
                                            "__FilterToConsumerBinding"])
        self.assertTrue(result["detected"])
        self.assertEqual(result["count"], 3)

    def test_detect_persistence_com_hijack(self):
        result = am.detect_persistence_com_hijack([
            r"HKCU\Software\Classes\CLSID\{00000000-0000-0000-0000-000000000000}\InprocServer32"
            r" C:\Temp\evil.dll",
        ])
        self.assertTrue(result["detected"])

    def test_detect_dll_hijacking_markers(self):
        result = am.detect_dll_hijacking_markers([
            {"dll": "version.dll", "path": r"C:\Temp\version.dll"},
            r"C:\Windows\System32\kernel32.dll",
        ])
        self.assertTrue(result["detected"])

    def test_detect_appinit_dlls(self):
        result = am.detect_appinit_dlls([
            {"key": r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
             "value": "AppInit_DLLs", "data": r"C:\Temp\inject.dll"},
        ])
        self.assertTrue(result["detected"])
        self.assertIn("inject.dll", [d.rsplit("\\", 1)[-1] for d in result["findings"][0]["dlls"]])

    def test_detect_credential_access_markers(self):
        result = am.detect_credential_access_markers(["lsass.exe", "sekurlsa", "ntds.dit"])
        self.assertTrue(result["detected"])
        self.assertGreaterEqual(result["count"], 2)

    def test_detect_browser_credential_theft(self):
        result = am.detect_browser_credential_theft([
            r"C:\Users\bob\AppData\Local\Google\Chrome\User Data\Default\Login Data",
            r"C:\Users\bob\AppData\Roaming\Mozilla\Firefox\Profiles\x\key4.db",
        ])
        self.assertTrue(result["detected"])
        self.assertGreaterEqual(result["count"], 2)
        result = am.detect_keylogging_markers(["SetWindowsHookEx", "GetAsyncKeyState"])
        self.assertTrue(result["detected"])

    def test_detect_screenshot_markers(self):
        result = am.detect_screenshot_markers(["BitBlt", "GetDC"])
        self.assertTrue(result["detected"])

    def test_detect_clipboard_theft_markers(self):
        result = am.detect_clipboard_theft_markers(["OpenClipboard", "GetClipboardData"])
        self.assertTrue(result["detected"])

    def test_detect_lateral_movement_markers(self):
        result = am.detect_lateral_movement_markers(["psexec \\\\target -s cmd", "mstsc /v:target"])
        self.assertTrue(result["detected"])

    def test_detect_data_exfiltration_markers(self):
        result = am.detect_data_exfiltration_markers(["curl https://pastebin.com/upload"])
        self.assertTrue(result["detected"])

    def test_detect_discovery_markers(self):
        result = am.detect_discovery_markers(["net user", "ipconfig /all", "whoami"])
        self.assertTrue(result["detected"])

    def test_detect_privilege_escalation_markers(self):
        result = am.detect_privilege_escalation_markers(["fodhelper.exe", "JuicyPotato"])
        self.assertTrue(result["detected"])

    def test_detect_defense_evasion_summary(self):
        findings = [
            {"technique_id": "T1027", "technique": "Obfuscated Files", "tactic": "Defense Evasion"},
            {"technique_id": "T1055", "technique": "Process Injection", "tactic": "Defense Evasion"},
            {"technique_id": "T1087", "technique": "Account Discovery", "tactic": "Discovery"},
        ]
        result = am.detect_defense_evasion_summary(findings)
        self.assertTrue(result["detected"])
        self.assertEqual(result["total_evasion_findings"], 2)
        self.assertEqual(result["other_findings"], 1)
        self.assertEqual(result["tactic_id"], "TA0005")

    def test_detect_defense_evasion_summary_invalid(self):
        with self.assertRaises(ValidationError):
            am.detect_defense_evasion_summary("T1027")


if __name__ == "__main__":
    unittest.main()


class DexAndroidTests(unittest.TestCase):
    def test_parse_dex_map_list(self):
        entries = dx.parse_dex_map_list(build_dex())
        names = [e["type_name"] for e in entries]
        self.assertIn("string_id", names)
        self.assertIn("class_def", names)
        self.assertEqual(len(entries), 14)

    def test_parse_dex_map_list_invalid(self):
        with self.assertRaises(ValidationError):
            dx.parse_dex_map_list(b"not a dex file" * 20)

    def test_parse_dex_string_ids(self):
        strings = dx.parse_dex_string_ids(build_dex())
        values = [s["value"] for s in strings]
        self.assertEqual(values[0], "Ljava/lang/Object;")
        self.assertEqual(values[2], "main")
        self.assertEqual(values[6], "hello")
        self.assertEqual(len(strings), 7)

    def test_parse_dex_type_ids(self):
        types = dx.parse_dex_type_ids(build_dex())
        self.assertEqual([t["descriptor"] for t in types],
                         ["Ljava/lang/Object;", "Lcom/example/App;", "V"])

    def test_parse_dex_method_ids(self):
        methods = dx.parse_dex_method_ids(build_dex())
        self.assertEqual(len(methods), 1)
        self.assertEqual(methods[0]["name"], "main")
        self.assertEqual(methods[0]["class"], "Lcom/example/App;")
        self.assertIn("main", methods[0]["signature"])

    def test_parse_dex_field_ids(self):
        fields = dx.parse_dex_field_ids(build_dex())
        self.assertEqual(len(fields), 1)
        self.assertEqual(fields[0]["name"], "hello")
        self.assertEqual(fields[0]["type"], "V")

    def test_parse_dex_proto_ids(self):
        protos = dx.parse_dex_proto_ids(build_dex())
        self.assertEqual(len(protos), 1)
        self.assertEqual(protos[0]["return_type"], "V")
        self.assertEqual(protos[0]["parameters"], [])
        self.assertEqual(protos[0]["shorty"], "V")

    def test_parse_dex_class_defs(self):
        classes = dx.parse_dex_class_defs(build_dex())
        self.assertEqual(len(classes), 1)
        self.assertEqual(classes[0]["class"], "Lcom/example/App;")
        self.assertEqual(classes[0]["superclass"], "Ljava/lang/Object;")
        self.assertEqual(classes[0]["source_file"], "Test")
        self.assertIn("public", classes[0]["access"])

    def test_parse_dex_code_items(self):
        items = dx.parse_dex_code_items(build_dex())
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["registers_size"], 1)
        self.assertEqual(items[0]["insns_size"], 1)
        self.assertEqual(items[0]["insns"], "0e00")

    def test_parse_dex_annotations(self):
        annotations = dx.parse_dex_annotations(build_dex())
        self.assertEqual(len(annotations), 1)
        self.assertEqual(annotations[0]["type"], "Lcom/example/App;")
        self.assertEqual(annotations[0]["elements"], [])

    def test_parse_dex_debug_info(self):
        infos = dx.parse_dex_debug_info(build_dex())
        self.assertEqual(len(infos), 1)
        self.assertEqual(infos[0]["line_start"], 10)
        self.assertEqual(infos[0]["events"], [{"op": "end_sequence"}])

    def test_parse_apk_manifest_axml(self):
        manifest = dx.parse_apk_manifest_axml(build_axml())
        self.assertEqual(manifest["package"], "com.example.app")
        names = [e["name"] for e in manifest["elements"]]
        self.assertIn("uses-permission", names)
        self.assertIn("activity", names)

    def test_parse_apk_manifest_axml_invalid(self):
        with self.assertRaises(ValidationError):
            dx.parse_apk_manifest_axml(b"\x00\x01\x02\x03" * 10)

    def test_list_apk_permissions(self):
        perms = dx.list_apk_permissions(build_axml())
        self.assertIn("android.permission.INTERNET", perms["uses"])
        self.assertEqual(perms["total"], 1)

    def test_list_apk_components(self):
        comps = dx.list_apk_components(build_axml())
        self.assertEqual(len(comps["activity"]), 1)
        self.assertEqual(comps["activity"][0]["name"], "com.example.MainActivity")
        self.assertEqual(comps["total"], 1)

    def test_parse_apk_signatures(self):
        sigs = dx.parse_apk_signatures(build_apk_with_signing_block())
        self.assertTrue(sigs["v1"])
        self.assertTrue(sigs["v2"])
        self.assertTrue(sigs["signing_block"])
        self.assertIn("META-INF/CERT.RSA", sigs["v1_files"])

    def test_parse_apk_signatures_invalid(self):
        with self.assertRaises(ValidationError):
            dx.parse_apk_signatures(b"not a zip")

    def test_detect_apk_obfuscation(self):
        result = dx.detect_apk_obfuscation(["Lcom/example/App;", "La;", "Lb/a/a;",
                                            "Lcom/example/ProGuard;"])
        self.assertTrue(result["obfuscated"])
        self.assertIn("La;", result["short_class_names"])

    def test_detect_apk_obfuscation_clean(self):
        result = dx.detect_apk_obfuscation(["Lcom/example/MainActivity;",
                                            "Lcom/example/SettingsActivity;"])
        self.assertFalse(result["obfuscated"])

    def test_analyze_apk_native_libs(self):
        result = dx.analyze_apk_native_libs(build_apk_with_signing_block())
        self.assertTrue(result["has_native_code"])
        self.assertEqual(result["libraries"][0]["arch"], "arm64-v8a")
        self.assertEqual(result["libraries"][0]["name"], "libflutter.so")

    def test_detect_apk_dynamic_loading(self):
        result = dx.detect_apk_dynamic_loading(
            ["Ldalvik/system/DexClassLoader;-><init>", "System.loadLibrary"])
        self.assertTrue(result["detected"])
        self.assertEqual(result["count"], 2)

    def test_extract_apk_urls(self):
        result = dx.extract_apk_urls(["https://api.example.com/v1/data",
                                      "http://evil.example.org/x", "sem url"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["domains"]["api.example.com"], 1)

    def test_parse_smali_output(self):
        smali = """.class public Lcom/example/App;
.super Ljava/lang/Object;
.source "App.java"
.field private static TAG:Ljava/lang/String;
.method public static main([Ljava/lang/String;)V
    .locals 1
    return-void
.end method
"""
        result = dx.parse_smali_output(smali)
        self.assertEqual(result["total_classes"], 1)
        self.assertEqual(result["classes"][0]["super"], "Ljava/lang/Object;")
        self.assertEqual(result["total_methods"], 1)
        self.assertEqual(result["classes"][0]["methods"][0]["instructions"], 1)

    def test_parse_smali_output_invalid(self):
        with self.assertRaises(ValidationError):
            dx.parse_smali_output("   ")

    def test_detect_flutter_app(self):
        result = dx.detect_flutter_app(["lib/arm64-v8a/libflutter.so",
                                        "lib/arm64-v8a/libapp.so",
                                        "assets/flutter_assets/fonts/MaterialIcons-Regular.otf"])
        self.assertTrue(result["is_flutter"])
        self.assertIn("libflutter.so", result["found_markers"])

    def test_detect_flutter_app_negative(self):
        result = dx.detect_flutter_app(["lib/armeabi-v7a/libnative.so"])
        self.assertFalse(result["is_flutter"])


class DotnetDeepTests(unittest.TestCase):
    def test_parse_dotnet_metadata_streams(self):
        streams = dn.parse_dotnet_metadata_streams(build_metadata_root())
        names = [s["name"] for s in streams]
        self.assertEqual(names, ["#~", "#Strings"])
        self.assertTrue(all(s["size"] > 0 for s in streams))

    def test_parse_dotnet_metadata_streams_invalid(self):
        with self.assertRaises(ValidationError):
            dn.parse_dotnet_metadata_streams(b"\x00" * 64)

    def test_parse_dotnet_tables(self):
        tables = dn.parse_dotnet_tables(build_tilde_stream())
        self.assertEqual(len(tables["TypeDef"]), 1)
        self.assertEqual(tables["TypeDef"][0]["name"], 1)
        self.assertEqual(tables["TypeDef"][0]["extends"], ("TypeDef", 0))
        self.assertEqual(len(tables["MethodDef"]), 1)
        self.assertEqual(tables["MethodDef"][0]["rva"], 0x1000)
        self.assertEqual(len(tables["AssemblyRef"]), 1)
        self.assertEqual(tables["AssemblyRef"][0]["major"], 4)
        self.assertEqual(len(tables["ManifestResource"]), 1)

    def test_parse_dotnet_tables_truncated(self):
        with self.assertRaises(ValidationError):
            dn.parse_dotnet_tables(b"\x00" * 10)

    def test_parse_dotnet_assembly_ref(self):
        refs = dn.parse_dotnet_assembly_ref(build_metadata_root())
        self.assertEqual(len(refs), 1)
        self.assertEqual(refs[0]["name"], "mscorlib")
        self.assertEqual(refs[0]["version"], (4, 0, 0, 0))

    def test_parse_dotnet_method_bodies_tiny(self):
        bodies = dn.parse_dotnet_method_bodies({"Main": bytes([0x0A, 0x2A, 0x2A])})
        self.assertEqual(bodies[0]["header_type"], "tiny")
        self.assertEqual(bodies[0]["code_size"], 2)
        self.assertEqual(bodies[0]["il"], "2a2a")

    def test_parse_dotnet_method_bodies_fat(self):
        fat = struct.pack("<HHII", 0x3003, 8, 2, 0) + bytes([0x00, 0x2A])
        bodies = dn.parse_dotnet_method_bodies([fat])
        self.assertEqual(bodies[0]["header_type"], "fat")
        self.assertEqual(bodies[0]["max_stack"], 8)
        self.assertEqual(bodies[0]["il"], "002a")

    def test_parse_dotnet_method_bodies_invalid(self):
        with self.assertRaises(ValidationError):
            dn.parse_dotnet_method_bodies({"X": bytes([0x01])})

    def test_parse_dotnet_il_instructions(self):
        insns = dn.parse_dotnet_il_instructions(bytes([0x00, 0x16, 0x28, 0x01, 0x00, 0x00, 0x0A, 0x2A]))
        self.assertEqual([i["mnemonic"] for i in insns],
                         ["nop", "ldc.i4.0", "call", "ret"])
        self.assertEqual(insns[2]["operand"], 0x0A000001)

    def test_parse_dotnet_il_instructions_empty(self):
        with self.assertRaises(ValidationError):
            dn.parse_dotnet_il_instructions(b"")

    def test_detect_dotnet_obfuscator(self):
        result = dn.detect_dotnet_obfuscator(["ConfuserEx.Runtime", "MyApp.Main", "a", "b"])
        self.assertTrue(result["detected"])
        self.assertIn("ConfuserEx", result["obfuscators"])

    def test_detect_dotnet_obfuscator_clean(self):
        result = dn.detect_dotnet_obfuscator(["MyApp.Main", "System.Console"])
        self.assertFalse(result["detected"])

    def test_detect_dotnet_string_encryption(self):
        result = dn.detect_dotnet_string_encryption(
            ["DecryptString", "Convert.FromBase64String", "NormalMethod"])
        self.assertTrue(result["detected"])
        self.assertIn("decryptor", result["kinds"])
        self.assertIn("base64", result["kinds"])

    def test_extract_dotnet_user_strings(self):
        heap = b"\x00\x04A\x00B\x00\x00\x02C\x00\x00"
        strings = dn.extract_dotnet_user_strings(heap)
        self.assertEqual(strings[0]["value"], "")
        self.assertEqual(strings[1]["value"], "AB")
        self.assertEqual(strings[2]["value"], "C")

    def test_parse_dotnet_resources(self):
        resources = dn.parse_dotnet_resources(build_metadata_root())
        self.assertEqual(len(resources), 1)
        self.assertEqual(resources[0]["name"], "MyApp")
        self.assertTrue(resources[0]["public"])

    def test_detect_dotnet_embedded_assembly(self):
        result = dn.detect_dotnet_embedded_assembly(
            [{"name": "payload.dll"}, {"name": "icon.png"}])
        self.assertTrue(result["detected"])
        self.assertEqual(result["embedded"][0]["kind"], "assembly")

    def test_parse_dotnet_strong_name(self):
        key = b"fake-public-key-1234"
        result = dn.parse_dotnet_strong_name({"public_key": key})
        expected = hashlib.sha1(key).digest()[-8:][::-1].hex()
        self.assertEqual(result["public_key_token"], expected)
        self.assertEqual(result["key_size"], len(key))

    def test_parse_dotnet_strong_name_empty(self):
        result = dn.parse_dotnet_strong_name({"public_key": b""})
        self.assertFalse(result["has_strong_name"])
        self.assertIsNone(result["public_key_token"])

    def test_detect_dotnet_native_image(self):
        result = dn.detect_dotnet_native_image(
            {"has_metadata": False, "has_il": False, "has_native_header": True})
        self.assertTrue(result["is_native_image"])
        result2 = dn.detect_dotnet_native_image(
            {"has_metadata": True, "has_il": True, "has_native_header": False})
        self.assertFalse(result2["is_native_image"])

    def test_parse_dotnet_custom_attributes(self):
        attrs = dn.parse_dotnet_custom_attributes([
            {"parent": ("TypeDef", 1), "type": ("MethodDef", 1),
             "value": bytes([0x01, 0x00, 0x00, 0x00])}])
        self.assertEqual(attrs[0]["prolog"], 1)
        self.assertEqual(attrs[0]["num_named"], 0)

    def test_detect_dotnet_pinvoke(self):
        result = dn.detect_dotnet_pinvoke([
            {"mapping_flags": 0x02, "member_forwarded": ("MethodDef", 3),
             "import_name": "MessageBoxW", "import_scope": "user32.dll"}])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["entry_point"], "MessageBoxW")
        self.assertEqual(result[0]["charset"], "unicode")

    def test_extract_dotnet_entry_point(self):
        cli = bytearray(72)
        struct.pack_into("<I", cli, 0, 72)
        struct.pack_into("<I", cli, 68, 0x06000001)
        result = dn.extract_dotnet_entry_point(bytes(cli))
        self.assertEqual(result["table"], "MethodDef")
        self.assertEqual(result["row"], 1)
        self.assertTrue(result["has_entry_point"])

    def test_extract_dotnet_entry_point_none(self):
        result = dn.extract_dotnet_entry_point({"entry_point_token": 0})
        self.assertFalse(result["has_entry_point"])

    def test_parse_dotnet_type_hierarchy(self):
        tables = {
            "TypeDef": [
                {"name": "Animal", "extends": ("", 0)},
                {"name": "Dog", "extends": ("TypeDef", 1)},
            ],
            "InterfaceImpl": [{"class": 2, "interface": ("TypeRef", 1)}],
            "NestedClass": [],
        }
        hierarchy = dn.parse_dotnet_type_hierarchy(tables)
        self.assertEqual(hierarchy[1]["name"], "Dog")
        self.assertEqual(hierarchy[1]["base"], {"table": "TypeDef", "row": 1})
        self.assertEqual(hierarchy[1]["interfaces"], [("TypeRef", 1)])
        self.assertIn(2, hierarchy[0]["children"])

    def test_detect_dotnet_reflection_usage(self):
        result = dn.detect_dotnet_reflection_usage(
            ["System.Reflection.Assembly.Load", "Activator.CreateInstance"])
        self.assertTrue(result["detected"])
        self.assertIn("assembly_load", result["kinds"])

    def test_detect_dotnet_anti_debug(self):
        result = dn.detect_dotnet_anti_debug(
            ["System.Diagnostics.Debugger.IsAttached", "IsDebuggerPresent"])
        self.assertTrue(result["detected"])

    def test_dotnet_method_call_graph(self):
        il_a = bytes([0x28, 0x01, 0x00, 0x00, 0x0A, 0x2A])
        graph = dn.dotnet_method_call_graph({"A": il_a, "B": bytes([0x2A])},
                                            {0x0A000001: "B"})
        self.assertEqual(graph["nodes"], ["A", "B"])
        self.assertEqual(graph["edges"][0]["from"], "A")
        self.assertEqual(graph["edges"][0]["to"], "B")

    def test_compare_dotnet_assemblies(self):
        a = {"types": ["Animal"], "methods": ["Main", "Old"], "resources": ["icon.png"]}
        b = {"types": ["Animal", "Dog"], "methods": ["Main"], "resources": ["icon.png"]}
        result = dn.compare_dotnet_assemblies(a, b)
        self.assertEqual(result["added_types"], ["Dog"])
        self.assertEqual(result["removed_methods"], ["Old"])
        self.assertFalse(result["identical"])


class DisassemblyTests(unittest.TestCase):
    OBJDUMP = """0000000000401000 <main>:
  401000:\t55                    \tpush   %rbp
  401001:\t48 89 e5              \tmov    %rsp,%rbp
  401004:\tb8 2a 00 00 00        \tmov    $0x2a,%eax
  401009:\t5d                    \tpop    %rbp
  40100a:\tc3                    \tret
"""
    IDA = """; Function: sub_401000
.text:00401000 55                 push    ebp
.text:00401001 8B EC              mov     ebp, esp
.text:00401003 C3                 retn
"""
    GHIDRA = """Function: main
  00401000 55  push rbp
  00401001 48 89 e5  mov rsp,rbp
  00401004 c3  ret
"""

    def test_parse_objdump_disassembly(self):
        result = dis.parse_objdump_disassembly(self.OBJDUMP)
        self.assertEqual(result["total_functions"], 1)
        self.assertEqual(result["total_instructions"], 5)
        self.assertEqual(result["functions"][0]["name"], "main")
        self.assertEqual(result["functions"][0]["instructions"][0]["mnemonic"], "push")
        self.assertEqual(result["functions"][0]["instructions"][2]["bytes"], "b82a000000")

    def test_parse_objdump_disassembly_invalid(self):
        with self.assertRaises(ValidationError):
            dis.parse_objdump_disassembly("")

    def test_parse_radare2_disassembly(self):
        data = {"name": "main", "addr": 0x401000, "ops": [
            {"offset": 0x401000, "bytes": "55", "disasm": "push rbp"},
            {"offset": 0x401001, "bytes": "c3", "disasm": "ret", "jump": 0x402000},
        ]}
        result = dis.parse_radare2_disassembly(data)
        self.assertEqual(result["total_instructions"], 2)
        self.assertEqual(result["instructions"][1]["jump"], 0x402000)
        self.assertEqual(result["functions"][0]["name"], "main")

    def test_parse_radare2_disassembly_json_string(self):
        result = dis.parse_radare2_disassembly('[{"offset": 4194304, "disasm": "nop"}]')
        self.assertEqual(result["total_instructions"], 1)

    def test_parse_radare2_disassembly_invalid_json(self):
        with self.assertRaises(ValidationError):
            dis.parse_radare2_disassembly("{invalid")

    def test_parse_ida_listing(self):
        result = dis.parse_ida_listing(self.IDA)
        self.assertEqual(result["total_functions"], 1)
        self.assertEqual(result["functions"][0]["name"], "sub_401000")
        self.assertEqual(result["total_instructions"], 3)
        self.assertEqual(result["functions"][0]["instructions"][1]["mnemonic"], "mov")

    def test_parse_ghidra_asm_export(self):
        result = dis.parse_ghidra_asm_export(self.GHIDRA)
        self.assertEqual(result["total_functions"], 1)
        self.assertEqual(result["total_instructions"], 3)
        self.assertEqual(result["functions"][0]["instructions"][2]["mnemonic"], "ret")

    def test_parse_x64dbg_trace(self):
        trace = """0000000000401000 | 55 | push rbp
0000000000401001 | 48 89 e5 | mov rsp, rbp
0000000000401000 | 55 | push rbp
"""
        result = dis.parse_x64dbg_trace(trace)
        self.assertEqual(result["total_steps"], 3)
        self.assertEqual(result["unique_addresses"], 2)
        self.assertEqual(result["visits"]["0x401000"], 2)

    def test_x86_instruction_length(self):
        self.assertEqual(dis.x86_instruction_length(bytes([0x55])), 1)
        self.assertEqual(dis.x86_instruction_length(bytes([0x48, 0x89, 0xE5])), 3)
        self.assertEqual(dis.x86_instruction_length(bytes([0xB8, 0x2A, 0x00, 0x00, 0x00])), 5)
        self.assertEqual(dis.x86_instruction_length(bytes([0xE8, 0x00, 0x00, 0x00, 0x00])), 5)
        self.assertEqual(dis.x86_instruction_length(bytes([0x0F, 0x1F, 0x44, 0x00, 0x00])), 5)
        self.assertEqual(dis.x86_instruction_length(bytes([0xEB, 0xFE])), 2)
        self.assertEqual(dis.x86_instruction_length(bytes([0x48, 0x83, 0xC0, 0x01])), 4)

    def test_x86_instruction_length_errors(self):
        with self.assertRaises(ValidationError):
            dis.x86_instruction_length(b"")
        with self.assertRaises(ValidationError):
            dis.x86_instruction_length(bytes([0x48]))  # só prefixo REX

    def test_opcode_histogram(self):
        result = dis.opcode_histogram([{"mnemonic": "mov"}, {"mnemonic": "mov"},
                                       {"mnemonic": "ret"}, "push rbp"])
        self.assertEqual(result["histogram"]["mov"], 2)
        self.assertEqual(result["total"], 4)
        self.assertEqual(result["unique"], 3)

    def test_instruction_mix_profile(self):
        result = dis.instruction_mix_profile(["mov eax, ebx", "add eax, 1",
                                              "jmp 0x401000", "push rbp"])
        self.assertEqual(result["categories"]["memory"], 2)
        self.assertEqual(result["categories"]["arithmetic"], 1)
        self.assertEqual(result["categories"]["control"], 1)
        self.assertEqual(result["total"], 4)

    def test_opcode_ngram_profile(self):
        result = dis.opcode_ngram_profile(["mov", "add", "mov", "add", "ret"])
        self.assertEqual(result["ngrams"]["mov add"], 2)
        self.assertEqual(result["n"], 2)

    def test_opcode_ngram_profile_invalid_n(self):
        with self.assertRaises(ValidationError):
            dis.opcode_ngram_profile(["mov"], n=5)

    def test_split_basic_blocks(self):
        insns = [
            {"address": 0x1000, "mnemonic": "push", "operands": "rbp"},
            {"address": 0x1001, "mnemonic": "jz", "operands": "0x1005"},
            {"address": 0x1003, "mnemonic": "mov", "operands": "eax, 1"},
            {"address": 0x1005, "mnemonic": "ret", "operands": ""},
        ]
        result = dis.split_basic_blocks(insns)
        self.assertEqual(result["total_blocks"], 3)
        self.assertEqual(result["blocks"][0]["terminator"], "jz")
        self.assertIn(0x1005, result["blocks"][0]["successors"])

    def test_split_basic_blocks_empty(self):
        self.assertEqual(dis.split_basic_blocks([]), {"blocks": [], "total_blocks": 0})


if __name__ == "__main__":
    unittest.main()
