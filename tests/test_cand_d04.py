"""Testes do lote D04 (grupo D): forense de hosts e sistemas.

Fixtures sintéticas em memória; nenhuma requisição sai para a
rede e nenhum disco real é acessado: todos os parsers recebem
bytes, texto ou registros inventados.
"""

import struct
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import macos_artifacts_cand_d1 as ma
from garbage_intel.modules import macos_inventory_cand_d1 as mi
from garbage_intel.modules import memory_forensics as mem
from garbage_intel.modules import mobile_artifacts_cand_d1 as mob


class MacosArtifactsTest(unittest.TestCase):
    def test_sip_status_enabled(self):
        text = (
            "System Integrity Protection status: enabled.\n"
            "Apple Internal: disabled\n"
            "Kext Signing: enabled\n"
            "Filesystem Protections: enabled\n"
        )
        result = ma.parse_sip_status(text)
        self.assertTrue(result["enabled"])
        self.assertEqual(result["status"], "enabled")
        self.assertFalse(result["configuration"]["Apple Internal"])
        self.assertTrue(result["configuration"]["Kext Signing"])

    def test_sip_status_disabled_and_empty(self):
        result = ma.parse_sip_status("System Integrity Protection status: disabled.")
        self.assertFalse(result["enabled"])
        with self.assertRaises(ValidationError):
            ma.parse_sip_status("")
        with self.assertRaises(ValidationError):
            ma.parse_sip_status("nada a ver com sip")

    def test_gatekeeper_history(self):
        text = (
            "2024-01-01 10:00:00 Gatekeeper allowed /Applications/App.app\n"
            "2024-01-01 11:00:00 Gatekeeper denied /Downloads/Malware.dmg\n"
        )
        result = ma.parse_gatekeeper_history(text)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["by_decision"], {"allowed": 1, "denied": 1})
        self.assertEqual(result["decisions"][0]["timestamp"], "2024-01-01 10:00:00")

    def test_gatekeeper_history_empty(self):
        with self.assertRaises(ValidationError):
            ma.parse_gatekeeper_history("sem decisões aqui")

    def test_xprotect_remediation(self):
        text = (
            "2024-01-02 09:00:00 XProtect removed threat: Adware.Foo at /tmp/foo\n"
            "2024-01-02 09:05:00 XProtect quarantined threat: Adware.Foo\n"
        )
        result = ma.parse_xprotect_remediation(text)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["by_threat"]["Adware.Foo"], 2)

    def test_xprotect_remediation_empty(self):
        with self.assertRaises(ValidationError):
            ma.parse_xprotect_remediation("log vazio de eventos")

    def test_mrt_logs(self):
        text = (
            "2024-01-03 08:00:00 MRT scan started\n"
            "2024-01-03 08:01:00 MRT removal complete\n"
        )
        result = ma.parse_mrt_logs(text)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["by_event"]["scan"], 1)

    def test_mrt_logs_empty(self):
        with self.assertRaises(ValidationError):
            ma.parse_mrt_logs("log sem eventos relevantes")

    def test_unified_log_filters(self):
        text = (
            "2024-01-01 10:00:00.000000-0300 0x123 Default 0x0 1 0 kernel: boot ok\n"
            "2024-01-01 10:01:00.000000-0300 0x124 Error 0x0 2 0 Safari: falha ao carregar\n"
        )
        result = ma.parse_unified_log_filters(text)
        self.assertEqual(result["total"], 2)
        filtered = ma.parse_unified_log_filters(text, {"level": "error"})
        self.assertEqual(filtered["total"], 1)
        self.assertEqual(filtered["entries"][0]["level"], "error")
        filtered = ma.parse_unified_log_filters(text, {"message_contains": "boot"})
        self.assertEqual(filtered["total"], 1)

    def test_unified_log_filters_bad_filters(self):
        with self.assertRaises(ValidationError):
            ma.parse_unified_log_filters("linha", filters="level=error")

    def test_kernel_panic_logs(self):
        text = (
            "panic(cpu 0 caller 0xffffff8001234567): Kernel trap at 0xffffff8001234567\n"
            "Process name: kernel_task\n"
            "Kernel Extensions in backtrace:\n"
            "com.apple.driver.AppleACPIPlatform(1.0)\n"
            "com.example.driver(2.0)\n"
        )
        result = ma.parse_kernel_panic_logs(text)
        self.assertEqual(result["total"], 1)
        panic = result["panics"][0]
        self.assertEqual(panic["cpu"], 0)
        self.assertEqual(panic["process"], "kernel_task")
        self.assertIn("com.apple.driver.AppleACPIPlatform(1.0)", panic["backtrace"])

    def test_kernel_panic_logs_empty(self):
        with self.assertRaises(ValidationError):
            ma.parse_kernel_panic_logs("log sem panic")

    def test_sleep_wake_events(self):
        text = (
            "2024-01-01 22:00:00 -0300 Sleep\n"
            "2024-01-02 07:00:00 -0300 Wake\n"
            "2024-01-02 07:05:00 -0300 DarkWake\n"
        )
        result = ma.parse_sleep_wake_events(text)
        self.assertEqual(result["total"], 3)
        self.assertEqual(result["by_type"], {"sleep": 1, "wake": 1, "darkwake": 1})

    def test_power_events(self):
        text = (
            "2024-01-01 10:00:00 -0300 Using AC Power\n"
            "2024-01-01 11:00:00 -0300 Using Batt Power 85%\n"
            "2024-01-01 12:00:00 -0300 Low Battery Warning\n"
        )
        result = ma.parse_power_events(text)
        self.assertEqual(result["total"], 3)
        self.assertEqual(result["by_type"]["battery_power"], 1)
        self.assertEqual(result["events"][1]["battery_percent"], 85)

    def test_thermal_events(self):
        text = (
            "2024-01-01 10:00:00 thermal pressure nominal 45.5 C\n"
            "2024-01-01 11:00:00 CPU throttling started at 95 C\n"
        )
        result = ma.parse_thermal_events(text)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["events"][1]["type"], "throttle")
        self.assertEqual(result["events"][1]["temperature_c"], 95.0)

    def test_battery_health_text_and_dict(self):
        text = (
            "Cycle Count: 250\n"
            "Condition: Normal\n"
            "Maximum Capacity: 5000 mAh\n"
            "Design Capacity: 6000 mAh\n"
        )
        result = ma.parse_battery_health(text)
        self.assertEqual(result["cycle_count"], 250)
        self.assertEqual(result["condition"], "Normal")
        self.assertAlmostEqual(result["health_percent"], 83.3, places=1)
        result = ma.parse_battery_health({"cycle_count": 10, "condition": "Normal"})
        self.assertEqual(result["cycle_count"], 10)
        self.assertIsNone(result["health_percent"])

    def test_battery_health_empty(self):
        with self.assertRaises(ValidationError):
            ma.parse_battery_health("")
        with self.assertRaises(ValidationError):
            ma.parse_battery_health({})

    def test_filevault_recovery(self):
        text = "FileVault is On.\nUser1, 11111111-2222-3333-4444-555555555555\n"
        result = ma.parse_filevault_recovery(text)
        self.assertTrue(result["enabled"])
        self.assertEqual(result["users"], ["User1"])
        result = ma.parse_filevault_recovery(
            {"enabled": False, "users": [], "recovery_key_registered": True}
        )
        self.assertFalse(result["enabled"])
        self.assertTrue(result["recovery_key_registered"])

    def test_firmware_password(self):
        result = ma.parse_firmware_password("Password Enabled: Yes\nMode: full\n")
        self.assertTrue(result["enabled"])
        self.assertEqual(result["mode"], "full")
        with self.assertRaises(ValidationError):
            ma.parse_firmware_password("nada aqui")

    def test_secure_enclave(self):
        text = "Secure Enclave: Enabled\nTouch ID: available\nFace ID: available\n"
        result = ma.parse_secure_enclave(text)
        self.assertTrue(result["present"])
        self.assertIn("Touch ID", result["features"])
        with self.assertRaises(ValidationError):
            ma.parse_secure_enclave("texto sem menção ao enclave")

    def test_activation_lock(self):
        result = ma.parse_activation_lock("Activation Lock: Enabled\n")
        self.assertTrue(result["enabled"])
        result = ma.parse_activation_lock("Activation Lock: Disabled\n")
        self.assertFalse(result["enabled"])
        with self.assertRaises(ValidationError):
            ma.parse_activation_lock("sem campo")

    def test_mdm_enrollment(self):
        text = (
            "Enrolled via DEP: Yes\n"
            "MDM Server: https://mdm.exemplo.com\n"
            "Profile: Perfil Corporativo\n"
        )
        result = ma.parse_mdm_enrollment(text)
        self.assertTrue(result["enrolled"])
        self.assertEqual(result["dep"], True)
        self.assertEqual(result["mdm_server"], "https://mdm.exemplo.com")
        self.assertEqual(result["profiles"], ["Perfil Corporativo"])
        result = ma.parse_mdm_enrollment({"enrolled": False, "profiles": []})
        self.assertFalse(result["enrolled"])


class MacosInventoryTest(unittest.TestCase):
    def test_safari_history(self):
        rows = [
            {"url": "https://exemplo.com/a", "title": "A", "visit_time": 700000000, "visit_count": 3},
            {"url": "https://exemplo.com/b", "title": "B", "visit_time": 700000100},
        ]
        result = mi.parse_safari_history(rows)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["by_domain"], {"exemplo.com": 2})
        self.assertEqual(result["visits"][0]["url"], "https://exemplo.com/b")
        self.assertTrue(result["visits"][0]["visit_time"].startswith("2023-"))

    def test_safari_history_empty(self):
        with self.assertRaises(ValidationError):
            mi.parse_safari_history([])
        with self.assertRaises(ValidationError):
            mi.parse_safari_history([{"title": "sem url"}])

    def test_safari_downloads_plist(self):
        plist = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
            '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">'
            '<plist version="1.0"><dict><key>DownloadHistory</key><array>'
            '<dict><key>DownloadURL</key><string>https://exemplo.com/f.zip</string>'
            '<key>DownloadPath</key><string>/Downloads/f.zip</string>'
            '<key>DownloadBytes</key><integer>1234</integer>'
            '<key>state</key><string>finished</string></dict>'
            '</array></dict></plist>'
        )
        result = mi.parse_safari_downloads(plist)
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["downloads"][0]["bytes"], 1234)

    def test_mail_app_mailboxes(self):
        result = mi.parse_mail_app_mailboxes(
            [{"name": "INBOX", "message_count": 10}, {"name": "Sent", "message_count": 5}]
        )
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["total_messages"], 15)
        result = mi.parse_mail_app_mailboxes("INBOX\nSent\n")
        self.assertEqual(result["total"], 2)

    def test_apple_mail_emlx(self):
        text = (
            "1234\n"
            "From: remetente@exemplo.com\n"
            "To: destino@exemplo.com\n"
            "Subject: Olá\n"
            "Date: Mon, 01 Jan 2024 10:00:00 -0300\n"
            "\n"
            "Corpo da mensagem.\n"
        )
        result = mi.parse_apple_mail_emlx(text)
        self.assertEqual(result["declared_bytes"], 1234)
        self.assertEqual(result["from"], "remetente@exemplo.com")
        self.assertEqual(result["subject"], "Olá")
        self.assertEqual(result["body_snippet"], "Corpo da mensagem.")

    def test_apple_mail_emlx_empty(self):
        with self.assertRaises(ValidationError):
            mi.parse_apple_mail_emlx("")
        with self.assertRaises(ValidationError):
            mi.parse_apple_mail_emlx("só corpo sem cabeçalho: mas sem dois-pontos válidos\n\nx")

    def test_messages_db(self):
        rows = [
            {"text": "oi", "handle_id": "123", "date": 700000000, "is_from_me": 1, "service": "iMessage"},
            {"text": "tudo bem?", "handle_id": "123", "date": 700000100, "is_from_me": 0},
        ]
        result = mi.parse_messages_db(rows)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["by_handle"], {"123": 2})
        self.assertTrue(result["messages"][0]["is_from_me"])

    def test_call_history_db(self):
        rows = [
            {"address": "5511999999999", "date": 700000000, "duration": 120, "type": "outgoing"},
            {"address": "5511888888888", "date": 700000100, "duration": 0, "type": "missed"},
        ]
        result = mi.parse_call_history_db(rows)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["total_duration_seconds"], 120)
        self.assertEqual(result["by_type"]["missed"], 1)

    def test_contacts_db(self):
        rows = [
            {"first_name": "Ana", "last_name": "Silva", "phones": ["5511999999999"], "emails": ["ana@exemplo.com"]},
            {"organization": "Empresa X"},
        ]
        result = mi.parse_contacts_db(rows)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["contacts"][0]["phone_count"], 1)

    def test_calendar_db(self):
        rows = [
            {"title": "Reunião", "start": 700000000, "end": 700000600, "calendar": "Trabalho"},
            {"title": "Aniversário", "start": 700001000, "calendar": "Pessoal"},
        ]
        result = mi.parse_calendar_db(rows)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["by_calendar"]["Trabalho"], 1)
        self.assertLess(result["events"][0]["start"], result["events"][1]["start"])

    def test_reminders_db(self):
        rows = [
            {"title": "Comprar pão", "list": "Casa", "completed": False},
            {"title": "Pagar conta", "list": "Casa", "completed": True},
        ]
        result = mi.parse_reminders_db(rows)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["completed"], 1)
        self.assertEqual(result["pending"], 1)

    def test_notes_db(self):
        rows = [{"title": "Nota 1", "body": "conteúdo da nota", "folder": "Notas"}]
        result = mi.parse_notes_db(rows)
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["notes"][0]["body_snippet"], "conteúdo da nota")

    def test_photos_sqlite(self):
        rows = [
            {"filename": "IMG_001.jpg", "created": 700000000, "favorite": True, "latitude": -22.8, "longitude": -43.0},
            {"filename": "IMG_002.jpg", "created": 730000000},
        ]
        result = mi.parse_photos_sqlite(rows)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["favorites"], 1)
        self.assertEqual(result["by_year"]["2023"], 1)

    def test_location_consolidated(self):
        rows = [
            {"latitude": -22.8, "longitude": -43.0, "timestamp": 700000000},
            {"latitude": -22.9, "longitude": -43.1, "timestamp": 700000100},
        ]
        result = mi.parse_location_consolidated(rows)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["bounding_box"]["min_latitude"], -22.9)
        self.assertEqual(result["bounding_box"]["max_longitude"], -43.0)

    def test_location_consolidated_empty(self):
        with self.assertRaises(ValidationError):
            mi.parse_location_consolidated([{"latitude": None, "longitude": None}])

    def test_knowledge_db(self):
        rows = [
            {"app": "com.apple.Safari", "start": 700000000, "end": 700000600, "stream": "app"},
            {"app": "com.apple.Safari", "start": 700001000, "end": 700001100},
        ]
        result = mi.parse_knowledge_db(rows)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["time_by_app_seconds"]["com.apple.Safari"], 700.0)

    def test_powerlog(self):
        rows = [
            {"process": "Safari", "energy": 10.5},
            {"process": "Safari", "energy": 5.0},
            {"process": "Mail", "energy": 2.0},
        ]
        result = mi.parse_powerlog(rows)
        self.assertEqual(result["total"], 3)
        self.assertEqual(result["energy_by_process"]["Safari"], 15.5)
        result = mi.parse_powerlog("process: Safari energy: 3.0\n")
        self.assertEqual(result["total"], 1)

    def test_siri_history(self):
        rows = [
            {"query": "que horas são?", "response_type": "answer"},
            {"query": "abrir safari", "response_type": "action"},
        ]
        result = mi.parse_siri_history(rows)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["by_response_type"]["answer"], 1)
        result = mi.parse_siri_history("que horas são?\n")
        self.assertEqual(result["total"], 1)

class MemoryForensicsTest(unittest.TestCase):
    def test_memory_image_header_raw_and_lime(self):
        result = mem.parse_memory_image_header(b"\x00" * 64)
        self.assertEqual(result["format"], "raw")
        self.assertEqual(result["size_bytes"], 64)
        lime = b"LiME" + struct.pack("<IQQ", 1, 0x1000, 0x2000) + b"\x00" * 32
        result = mem.parse_memory_image_header(lime)
        self.assertEqual(result["format"], "lime")
        self.assertEqual(result["page_size"], 4096)
        ewf = b"EVF\x09\x0d\x0a\xff\x00" + b"\x00" * 32
        self.assertEqual(mem.parse_memory_image_header(ewf)["format"], "ewf")
        dump = b"PAGEDUMP" + b"\x00" * 32
        self.assertEqual(mem.parse_memory_image_header(dump)["format"], "crashdump")

    def test_memory_image_header_empty(self):
        with self.assertRaises(ValidationError):
            mem.parse_memory_image_header(b"")
        with self.assertRaises(ValidationError):
            mem.parse_memory_image_header("texto")

    def test_process_list_memory(self):
        rows = [
            {"pid": 4, "ppid": 0, "name": "System", "create_time": "2024-01-01T00:00:00Z"},
            {"pid": 100, "ppid": 4, "name": "smss.exe", "threads": 5},
            {"pid": 200, "ppid": 100, "name": "csrss.exe"},
        ]
        result = mem.parse_process_list_memory(rows)
        self.assertEqual(result["total"], 3)
        self.assertEqual(result["processes"][0]["pid"], 4)
        self.assertEqual(result["by_name"]["System"], 1)

    def test_process_list_memory_empty(self):
        with self.assertRaises(ValidationError):
            mem.parse_process_list_memory([])
        with self.assertRaises(ValidationError):
            mem.parse_process_list_memory([{"name": "sem pid"}])

    def test_process_tree_memory(self):
        rows = [
            {"pid": 4, "ppid": 0, "name": "System"},
            {"pid": 100, "ppid": 4, "name": "smss.exe"},
            {"pid": 200, "ppid": 100, "name": "csrss.exe"},
            {"pid": 300, "ppid": 9999, "name": "orfao.exe"},
        ]
        result = mem.parse_process_tree_memory(rows)
        self.assertEqual(result["total"], 4)
        self.assertEqual(result["orphan_count"], 1)
        system = result["tree"][0]
        self.assertEqual(system["children"][0]["name"], "smss.exe")
        self.assertEqual(system["children"][0]["children"][0]["name"], "csrss.exe")

    def test_memory_dlls(self):
        rows = [
            {"pid": 100, "path": "C:\\Windows\\System32\\ntdll.dll", "base": "0x7ff800000000", "size": 123456},
            {"pid": 100, "path": "C:\\Windows\\System32\\kernel32.dll", "base": "0x7ff801000000"},
            {"pid": 200, "path": "C:\\Windows\\System32\\ntdll.dll", "base": "0x7ff800000000"},
        ]
        result = mem.parse_memory_dlls(rows)
        self.assertEqual(result["total"], 3)
        self.assertEqual(result["by_dll"]["C:\\Windows\\System32\\ntdll.dll"], 2)
        self.assertEqual(len(result["by_pid"]["100"]), 2)

    def test_memory_handles(self):
        rows = [
            {"pid": 100, "handle": "0x4", "type": "File", "object_name": "C:\\temp\\a.txt"},
            {"pid": 100, "handle": "0x8", "type": "Process"},
            {"pid": 200, "handle": "0xc", "type": "File"},
        ]
        result = mem.parse_memory_handles(rows)
        self.assertEqual(result["total"], 3)
        self.assertEqual(result["by_type"]["File"], 2)

    def test_memory_network(self):
        rows = [
            {"local_address": "192.168.1.10:1234", "remote_address": "10.0.0.1:443", "pid": 100, "state": "ESTABLISHED", "protocol": "TCP"},
            {"local_address": "192.168.1.10:53", "remote_address": "8.8.8.8:53", "pid": 200, "state": "CLOSED", "protocol": "UDP"},
        ]
        result = mem.parse_memory_network(rows)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["by_state"]["ESTABLISHED"], 1)
        self.assertEqual(result["by_protocol"]["UDP"], 1)

    def test_memory_registry_hives(self):
        rows = [
            {"name": "SYSTEM", "path": "\\SystemRoot\\System32\\config\\SYSTEM", "offset": "0x1234"},
            {"name": "SOFTWARE", "path": "\\SystemRoot\\System32\\config\\SOFTWARE"},
        ]
        result = mem.parse_memory_registry_hives(rows)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["by_name"]["SYSTEM"], 1)

    def test_memory_kernel_modules(self):
        rows = [
            {"name": "ntoskrnl.exe", "base": "0xfffff80000000000", "size": 1000000},
            {"name": "hal.dll", "base": "0xfffff80000100000", "size": 50000},
        ]
        result = mem.parse_memory_kernel_modules(rows)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["modules"][0]["name"], "ntoskrnl.exe")

    def test_memory_vad_tree(self):
        rows = [
            {"pid": 100, "start": "0x1000", "end": "0x5000", "protection": "PAGE_READONLY", "tag": "Vad"},
            {"pid": 100, "start": "0x2000", "end": "0x3000", "protection": "PAGE_EXECUTE_READ", "tag": "VadS"},
            {"pid": 100, "start": "0x6000", "end": "0x7000", "protection": "PAGE_READWRITE", "tag": "Vad"},
        ]
        result = mem.parse_memory_vad_tree(rows)
        self.assertEqual(result["total"], 3)
        self.assertEqual(len(result["tree"]["100"]), 2)
        self.assertEqual(result["tree"]["100"][0]["children"][0]["start"], 0x2000)

    def test_memory_vad_tree_invalid(self):
        with self.assertRaises(ValidationError):
            mem.parse_memory_vad_tree([{"pid": 1, "start": "0x5000", "end": "0x1000"}])

    def test_memory_sections(self):
        rows = [
            {"name": ".text", "base": "0x140001000", "size": 4096, "file": "app.exe"},
            {"name": ".data", "base": "0x140002000", "size": 2048},
        ]
        result = mem.parse_memory_sections(rows)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["by_name"][".text"], 1)

    def test_detect_process_hollowing(self):
        rows = [
            {"pid": 100, "name": "explorer.exe", "peb_image_base": "0x140000000", "vad_image_base": "0x140000000", "disk_path": "C:\\Windows\\explorer.exe"},
            {"pid": 200, "name": "malware.exe", "peb_image_base": "0x140000000", "vad_image_base": "0x200000000", "disk_path": "C:\\temp\\malware.exe"},
        ]
        result = mem.detect_process_hollowing(rows)
        self.assertEqual(result["checked"], 2)
        self.assertEqual(result["total_suspicious"], 1)
        self.assertEqual(result["findings"][0]["pid"], 200)

    def test_detect_process_hollowing_empty(self):
        with self.assertRaises(ValidationError):
            mem.detect_process_hollowing([])

    def test_detect_code_injection(self):
        rows = [
            {"pid": 100, "start": "0x1000", "end": "0x2000", "protection": "PAGE_EXECUTE_READWRITE", "file": None},
            {"pid": 100, "start": "0x3000", "end": "0x4000", "protection": "PAGE_READONLY", "file": "app.exe"},
            {"pid": 100, "start": "0x5000", "end": "0x6000", "protection": "PAGE_EXECUTE_READ", "file": "app.exe"},
        ]
        result = mem.detect_code_injection(rows)
        self.assertEqual(result["checked"], 3)
        self.assertEqual(result["total_suspicious"], 1)
        self.assertEqual(result["findings"][0]["start"], 0x1000)

    def test_detect_ssdt_hooks(self):
        rows = [
            {"index": 0, "service": "NtCreateFile", "address": "0xfffff80000010000", "kernel_base": "0xfffff80000000000", "kernel_size": 0x1000000},
            {"index": 1, "service": "NtOpenProcess", "address": "0x7ff000000000", "kernel_base": "0xfffff80000000000", "kernel_size": 0x1000000},
        ]
        result = mem.detect_ssdt_hooks(rows)
        self.assertEqual(result["checked"], 2)
        self.assertEqual(result["total_suspicious"], 1)
        self.assertEqual(result["findings"][0]["service"], "NtOpenProcess")

    def test_detect_inline_hooks(self):
        rows = [
            {"function": "NtCreateFile", "module": "ntoskrnl.exe", "current_bytes": "48 89 5c 24 08", "expected_bytes": "48 89 5c 24 08"},
            {"function": "NtOpenProcess", "module": "ntoskrnl.exe", "current_bytes": "e9 12 34 56 78", "expected_bytes": "48 89 5c 24 08"},
        ]
        result = mem.detect_inline_hooks(rows)
        self.assertEqual(result["checked"], 2)
        self.assertEqual(result["total_suspicious"], 1)
        self.assertIn("salto", result["findings"][0]["reasons"][1])

    def test_memory_strings(self):
        data = b"\x00\x00hello world\x00\x00test1234\x00\x00" + "teste utf16".encode("utf-16-le") + b"\x00\x00"
        result = mem.parse_memory_strings(data)
        values = [s["value"] for s in result["strings"]]
        self.assertIn("hello world", values)
        self.assertIn("test1234", values)
        self.assertIn("teste utf16", values)
        self.assertEqual(result["by_encoding"]["utf-16le"], 1)
        self.assertGreaterEqual(result["total"], 3)

    def test_memory_strings_min_length(self):
        result = mem.parse_memory_strings(b"ab\x00cd\x00efgh", min_length=4)
        self.assertEqual([s["value"] for s in result["strings"]], ["efgh"])
        with self.assertRaises(ValidationError):
            mem.parse_memory_strings(b"abc", min_length=0)
        with self.assertRaises(ValidationError):
            mem.parse_memory_strings(b"abc", min_length=2000)


class MobileArtifactsTest(unittest.TestCase):
    def test_logcat_export(self):
        text = (
            "01-01 10:00:00.000  1234  5678 D ActivityManager: Start proc\n"
            "01-01 10:00:01.000  1234  5678 E ActivityManager: Crash detected\n"
            "01-01 10:00:02.000  9999  9999 I System: boot completed\n"
        )
        result = mob.parse_logcat_export(text)
        self.assertEqual(result["total"], 3)
        self.assertEqual(result["by_priority"], {"debug": 1, "error": 1, "info": 1})
        self.assertEqual(result["entries"][0]["pid"], 1234)
        self.assertEqual(result["entries"][0]["tag"], "ActivityManager")

    def test_logcat_export_empty(self):
        with self.assertRaises(ValidationError):
            mob.parse_logcat_export("linha sem formato de logcat")
        with self.assertRaises(ValidationError):
            mob.parse_logcat_export("")

    def test_tombstones(self):
        text = (
            "*** *** *** *** *** *** *** *** *** *** *** *** *** *** *** ***\n"
            "pid: 1234, tid: 1234, name: com.exemplo.app\n"
            "signal 11 (SIGSEGV), code 1 (SEGV_MAPERR)\n"
            "backtrace:\n"
            "    #00 pc 000000000001234  /system/lib/libc.so\n"
            "    #01 pc 000000000005678  /system/lib/libc.so\n"
        )
        result = mob.parse_tombstones(text)
        self.assertEqual(result["total"], 1)
        crash = result["crashes"][0]
        self.assertEqual(crash["pid"], 1234)
        self.assertEqual(crash["signal"], 11)
        self.assertEqual(crash["signal_name"], "SIGSEGV")
        self.assertEqual(len(crash["backtrace"]), 2)

    def test_tombstones_empty(self):
        with self.assertRaises(ValidationError):
            mob.parse_tombstones("texto sem crash")

    def test_anr_traces(self):
        text = (
            'Cmd line: com.exemplo.app\n'
            '----- pid 1234 at 2024-01-01 10:00:00 -----\n'
            '"main" prio=5 tid=1 Blocked\n'
            '  at com.exemplo.Main.onCreate(Main.java:10)\n'
            '  at android.app.Activity.performCreate(Activity.java:1)\n'
        )
        result = mob.parse_anr_traces(text)
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["anrs"][0]["process"], "com.exemplo.app")
        self.assertEqual(result["anrs"][0]["pid"], 1234)
        self.assertTrue(result["anrs"][0]["main_thread_stack"])

    def test_dropbox_entries_text_and_rows(self):
        text = (
            "2024-01-01 10:00:00 SYSTEM_BOOT size: 1024\n"
            "2024-01-01 10:05:00 SYSTEM_TOMBSTONE size: 2048\n"
        )
        result = mob.parse_dropbox_entries(text)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["by_tag"]["SYSTEM_BOOT"], 1)
        result = mob.parse_dropbox_entries([{"tag": "DATA_APP_CRASH", "timestamp": "2024-01-01", "size": 512}])
        self.assertEqual(result["total"], 1)

    def test_batterystats(self):
        text = "uid: 10123 package: com.exemplo.app energy: 12.5 mAh\n"
        result = mob.parse_batterystats(text)
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["total_energy_mah"], 12.5)
        result = mob.parse_batterystats([{"package": "com.a", "energy_mah": 1.0}, {"package": "com.b", "energy_mah": 2.0}])
        self.assertEqual(result["total_energy_mah"], 3.0)

    def test_usagestats(self):
        rows = [
            {"package": "com.a", "last_used": 1700000000, "total_time_foreground": 60000, "launch_count": 5},
            {"package": "com.b", "last_used": 1700000100, "total_time_foreground": 120000, "launch_count": 2},
        ]
        result = mob.parse_usagestats(rows)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["total_foreground_ms"], 180000)
        self.assertEqual(result["usage"][0]["package"], "com.b")

    def test_appops_history(self):
        rows = [
            {"package": "com.a", "op": "CAMERA", "mode": "allow", "last_time": 1700000000},
            {"package": "com.a", "op": "LOCATION", "mode": "deny"},
            {"package": "com.b", "op": "CAMERA", "mode": "allow"},
        ]
        result = mob.parse_appops_history(rows)
        self.assertEqual(result["total"], 3)
        self.assertEqual(result["by_op"]["CAMERA"], 2)

    def test_keystore_inventory(self):
        rows = [
            {"alias": "chave1", "type": "secret", "algorithm": "AES", "key_size": 256, "hardware_backed": True},
            {"alias": "chave2", "type": "keypair", "algorithm": "RSA", "key_size": 2048},
        ]
        result = mob.parse_keystore_inventory(rows)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["by_algorithm"]["AES"], 1)
        self.assertTrue(result["keys"][0]["hardware_backed"])

    def test_verified_boot(self):
        text = (
            "Verified Boot State: green\n"
            "AVB Version: 1.2\n"
            "Rollback Index: 3\n"
            "Bootloader locked: yes\n"
        )
        result = mob.parse_verified_boot(text)
        self.assertEqual(result["state"], "green")
        self.assertTrue(result["verified"])
        self.assertEqual(result["avb_version"], "1.2")
        self.assertEqual(result["rollback_index"], 3)
        self.assertTrue(result["locked"])
        result = mob.parse_verified_boot("Verified Boot State: orange\n")
        self.assertFalse(result["verified"])

    def test_verified_boot_empty(self):
        with self.assertRaises(ValidationError):
            mob.parse_verified_boot("texto sem informação de boot")

    def test_apex_inventory(self):
        text = "com.android.art 1.0 active\ncom.android.media 2.0 inactive\n"
        result = mob.parse_apex_inventory(text)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["by_state"]["active"], 1)
        result = mob.parse_apex_inventory([{"name": "com.android.art", "version": "1.0", "active": True}])
        self.assertEqual(result["total"], 1)

    def test_dex_profiles(self):
        text = "com.exemplo.app entries: 42\n"
        result = mob.parse_dex_profiles(text)
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["profiles"][0]["profile_entries"], 42)
        result = mob.parse_dex_profiles([{"package": "com.a", "dex_files": ["base.dex"], "profile_entries": 10}])
        self.assertEqual(result["total"], 1)

    def test_content_providers_manifest(self):
        xml = (
            '<manifest><application>'
            '<provider android:name=".MeuProvider" android:authorities="com.exemplo.provider" android:exported="true" />'
            '<provider android:name=".OutroProvider" android:authorities="com.exemplo.outro" android:exported="false" />'
            '</application></manifest>'
        )
        result = mob.parse_content_providers(xml)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["exported"], 1)
        result = mob.parse_content_providers([{"authority": "com.a", "exported": True, "package": "com.a"}])
        self.assertEqual(result["exported"], 1)

    def test_intent_filters_manifest(self):
        xml = (
            '<manifest><activity><intent-filter>'
            '<action android:name="android.intent.action.MAIN" />'
            '<category android:name="android.intent.category.LAUNCHER" />'
            '</intent-filter></activity></manifest>'
        )
        result = mob.parse_intent_filters(xml)
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["by_action"]["android.intent.action.MAIN"], 1)
        self.assertEqual(result["filters"][0]["categories"], ["android.intent.category.LAUNCHER"])

    def test_device_admin(self):
        text = "com.exemplo.app/.AdminReceiver active\n"
        result = mob.parse_device_admin(text)
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["active"], 1)
        result = mob.parse_device_admin([{"component": "com.a/.Admin", "active": False}])
        self.assertEqual(result["active"], 0)

    def test_accessibility_services(self):
        text = "com.exemplo.app/.Acessibilidade enabled\n"
        result = mob.parse_accessibility_services(text)
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["enabled"], 1)
        result = mob.parse_accessibility_services([{"service": "com.a/.Svc", "package": "com.a", "enabled": True}])
        self.assertEqual(result["enabled"], 1)


if __name__ == "__main__":
    unittest.main()
