"""Testes do módulo W3-03C: G-0135 a G-0150 (área 03 do catálogo).

Somente dados sintéticos e exportações simuladas. Nenhum arquivo é lido ou
gravado, nenhum processo é iniciado e nenhuma rede é acessada.
"""

import json
import unittest

from garbage_intel import windows_artifacts as wa
from garbage_intel import windows_artifacts_advanced as wxa


class VersioningTests(unittest.TestCase):
    def test_all_parsers_are_versioned(self):
        versions = wxa.parser_versions()
        self.assertEqual(len(versions), 14)
        self.assertTrue(all(value == "1.0.0" for value in versions.values()))
        self.assertNotIn("parser_versions", versions)

    def test_results_carry_parser_identity(self):
        results = [
            wxa.analyse_service_changes([]),
            wxa.parse_audit_policy_snapshot(""),
            wxa.analyse_forwarded_events([]),
            wxa.import_bitlocker_inventory([]),
            wxa.inspect_paging_files([]),
            wxa.parse_wer_reports([]),
            wxa.parse_reliability_report("<Root/>"),
            wxa.analyse_secure_boot(),
            wxa.parse_appx_inventory([]),
            wxa.analyse_notification_metadata(),
            wxa.build_completeness_profile([]),
            wxa.build_evtx_triage_queries([]),
            wxa.import_evtx_bookmarks([]),
            wxa.export_evtx_bookmarks([]),
            wxa.build_synthetic_evtx(event_count=1),
        ]
        for result in results:
            with self.subTest(parser=result["parser_id"]):
                self.assertTrue(result["parser_id"].startswith("windows_artifacts_advanced:"))
                self.assertEqual(result["parser_version"], "1.0.0")

    def test_stamping_external_result_rejects_unknown_parser(self):
        stamped = wxa.stamp_parser_version({"value": 1}, "wer")
        self.assertEqual(stamped["parser_id"], "windows_artifacts_advanced:wer")
        with self.assertRaises(ValueError):
            wxa.stamp_parser_version({}, "inexistente")


class ServiceChangeTests(unittest.TestCase):
    def test_inventories_installs_and_change_events(self):
        result = wxa.analyse_service_changes(
            [
                {
                    "event_id": 7045,
                    "event_record_id": 12,
                    "service_name": "WidgetSvc",
                    "image_path": r"C:\Program Files\Contoso\widget.exe",
                    "start_type": "auto",
                    "channel": "System",
                    "account": "DOMAIN\\someone",
                },
                {"event_id": 7040, "event_record_id": 10, "service_name": "WidgetSvc", "start_type": "manual"},
                {"event_id": 4697, "event_record_id": 11, "service_name": "OldSvc", "image_path": "old.exe"},
                {"event_id": 1234, "event_record_id": 9},
            ]
        )
        self.assertEqual(result["counts"]["total"], 3)
        self.assertEqual(result["counts"]["installed"], 2)
        self.assertEqual(result["counts"]["start_type_changed"], 1)
        self.assertEqual(result["counts"]["ignored"], 1)
        self.assertEqual([c["event_record_id"] for c in result["changes"]], [10, 11, 12])
        self.assertEqual(result["by_service"]["widgetsvc"][-1]["image_basename"], "widget.exe")
        self.assertNotIn("account", json.dumps(result))

    def test_reads_json_export(self):
        payload = json.dumps([{"EventID": 7045, "ServiceName": "Svc", "EventRecordID": 1}])
        result = wxa.analyse_service_changes(payload)
        self.assertEqual(result["counts"]["total"], 1)
        self.assertEqual(result["changes"][0]["service_name"], "Svc")


class AuditPolicyTests(unittest.TestCase):
    BEFORE = """Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\\SECURITY\\Policy\\PolAdtEv]
"Audit"=dword:00000001
"Options"=hex(2):41,00,42,00
"Password"=dword:00000002

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Other]
"Value"="keep"
"""
    AFTER = """Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\\SECURITY\\Policy\\PolAdtEv]
"Audit"=dword:00000003
"Options"=hex(2):41,00,42,00
"NewAudit"=dword:00000001

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Other]
"Value"="changed"
"""

    def test_diff_detects_added_removed_modified_and_ignores_other_keys(self):
        result = wxa.diff_audit_policy(self.BEFORE, self.AFTER)
        pairs = {(item["value_name"], item["change"]) for item in result["changes"]}
        self.assertIn(("Audit", "modified"), pairs)
        self.assertIn(("Password", "removed"), pairs)
        self.assertIn(("NewAudit", "added"), pairs)
        self.assertEqual(result["counts"], {"added": 1, "removed": 1, "modified": 1})
        self.assertNotIn("SOFTWARE\\Other", json.dumps(result))
        self.assertNotIn("00000002", json.dumps(result))

    def test_snapshot_redacts_secret_names_and_joins_multiline_hex(self):
        text = (
            "Windows Registry Editor Version 5.00\n\n"
            "[HKEY_LOCAL_MACHINE\\SECURITY\\Policy\\PolAdtEv]\n"
            '"Audit"=dword:00000001\n'
            '"Options"=hex(2):41,00,42,00\n'
            '"Password"=dword:00000002\n'
            '"Blob"=hex(2):41,\\\n  42,00\n'
        )
        result = wxa.parse_audit_policy_snapshot(text)
        values = result["keys"]["HKEY_LOCAL_MACHINE\\SECURITY\\Policy\\PolAdtEv"]
        self.assertTrue(values["Password"]["redacted"])
        self.assertEqual(values["Blob"]["length_bytes"], 3)
        self.assertEqual(values["Options"]["length_bytes"], 4)


class EventForwardingTests(unittest.TestCase):
    XML = """<Subscriptions>
      <Subscription>
        <SubscriptionId>sub-1</SubscriptionId>
        <Enabled>true</Enabled>
        <DestinationLog>ForwardedEvents</DestinationLog>
        <QueryList><Query Channel="Security">
          <QueryString>*[System[(EventID=7045)]]</QueryString>
        </Query></QueryList>
        <EventSource><Name>host-a</Name><Address>10.0.0.1</Address></EventSource>
      </Subscription>
    </Subscriptions>"""

    def test_reads_subscription_metadata_only(self):
        result = wxa.parse_wef_subscriptions(self.XML)
        subscription = result["subscriptions"][0]
        self.assertEqual(subscription["subscription_id"], "sub-1")
        self.assertEqual(subscription["enabled"], "true")
        self.assertEqual(subscription["destination_log"], "ForwardedEvents")
        self.assertEqual(subscription["channels"], ["Security"])
        self.assertEqual(subscription["event_ids"], [7045])
        self.assertEqual(subscription["event_sources"][0]["name"], "host-a")

    def test_rejects_doctype(self):
        with self.assertRaises(ValueError):
            wxa.parse_wef_subscriptions("<!DOCTYPE x SYSTEM 'file:///etc/passwd'><Subscription/>")

    def test_groups_forwarded_events_by_recorded_host(self):
        result = wxa.analyse_forwarded_events(
            [
                {"computer": "host-a", "channel": "Security", "event_id": 7045, "provider": "SCM"},
                {"computer": "host-a", "channel": "Security", "event_id": 4697},
                {"computer": "host-b", "channel": "System", "event_id": 7040},
                {"channel": "System"},
            ]
        )
        self.assertEqual(result["total_events"], 3)
        self.assertEqual(result["sources"][0]["source_computer"], "host-a")
        self.assertEqual(result["sources"][0]["event_count"], 2)
        self.assertEqual(result["sources"][0]["event_ids"], [4697, 7045])
        self.assertTrue(any("sem host" in note for note in result["notes"]))


class BitLockerTests(unittest.TestCase):
    TEXT = """Volume: C:
    Encryption Method:  AES 256
    Protection Status:  Protection On
    Lock Status:  Unlocked
    Key Protectors:
        TPM
        Numerical Password
Volume: D:
    Encryption Method:  None
    Protection Status:  Protection Off
    Recovery Key: 123456789012345678901234567890123456789012345678
"""

    def test_text_import_keeps_state_but_drops_recovery_material(self):
        result = wxa.import_bitlocker_inventory(self.TEXT)
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["volumes"][0]["encryption_method"], "AES 256")
        self.assertTrue(result["volumes"][0]["protection_on"])
        self.assertEqual(result["volumes"][0]["key_protector_types"], ["TPM", "Numerical Password"])
        self.assertFalse(result["volumes"][1]["protection_on"])
        self.assertGreaterEqual(result["dropped_secret_lines"], 1)
        self.assertNotIn("12345678901234567890", json.dumps(result))
        self.assertFalse(any(volume["secrets_stored"] for volume in result["volumes"]))

    def test_reads_csv_export(self):
        csv_text = (
            'Volume,EncryptionMethod,ProtectionStatus,RecoveryKey\n'
            'F:,AES 256,Protection On,123456789012345678901234567890123456789012345678\n'
        )
        result = wxa.import_bitlocker_inventory(csv_text)
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["volumes"][0]["volume"], "F:")
        self.assertTrue(result["volumes"][0]["protection_on"])
        self.assertNotIn("12345678901234567890", json.dumps(result))

    def test_record_import_uses_allowlist(self):
        result = wxa.import_bitlocker_inventory(
            [
                {
                    "Volume": "E:",
                    "ProtectionStatus": "Protection On",
                    "RecoveryKey": "1234567890",
                    "EncryptionMethod": "AES 128",
                }
            ]
        )
        volume = result["volumes"][0]
        self.assertEqual(volume["volume"], "E:")
        self.assertEqual(volume["encryption_method"], "AES 128")
        self.assertNotIn("RecoveryKey", json.dumps(result))


class PagingFileTests(unittest.TestCase):
    def test_detects_files_without_reading_content(self):
        result = wxa.inspect_paging_files(
            [
                {
                    "name": "C:\\hiberfil.sys",
                    "path": "C:\\hiberfil.sys",
                    "size_bytes": 4096,
                    "attributes": "Hidden,System",
                    "content": b"secret bytes",
                },
                {"name": "pagefile.sys", "size_bytes": 1024, "modified": "2026-01-01T00:00:00Z"},
                {"name": "regular.txt", "size_bytes": 10},
            ]
        )
        self.assertTrue(result["hiberfil_present"])
        self.assertTrue(result["pagefile_present"])
        self.assertEqual(result["files"][0]["kind"], "hiberfil")
        self.assertEqual(result["files"][0]["attributes"], ["Hidden", "System"])
        self.assertFalse(result["files"][0]["content_read"])
        self.assertFalse(result["files"][0]["secrets_extracted"])
        self.assertEqual(result["dropped_content_fields"], 1)
        self.assertNotIn("secret bytes", json.dumps(result, default=str))

    def test_absence_does_not_claim_absence_of_activity(self):
        result = wxa.inspect_paging_files([{"name": "other.sys"}])
        self.assertFalse(result["hiberfil_present"])
        self.assertFalse(result["pagefile_present"])
        self.assertTrue(any("ausência não implica" in note for note in result["notes"]))


class WerTests(unittest.TestCase):
    REPORT = """[Chronology]
EventType=ApplicationCrash
EventTime=130000000000000000
[Fault]
FaultingModule=C:\\Program Files\\Contoso\\widget.dll
FaultingModuleVersion=1.2.3.4
ExceptionCode=0xc0000005
[Application]
ApplicationName=widget.exe
ApplicationVersion=2.0.0.0
UserName=someone
"""

    def test_groups_by_module_and_version(self):
        parsed = wxa.parse_wer_reports(self.REPORT)
        self.assertEqual(parsed["reports"][0]["faulting_module"], "widget.dll")
        self.assertTrue(parsed["reports"][0]["timestamp"].startswith("20"))
        self.assertIn("T", parsed["reports"][0]["timestamp"])
        self.assertGreaterEqual(parsed["dropped_fields"], 1)
        self.assertNotIn("someone", json.dumps(parsed))

        grouped = wxa.group_wer_failures(
            [
                parsed["reports"][0],
                {
                    "FaultingModule": "widget.dll",
                    "FaultingModuleVersion": "1.2.3.4",
                    "ApplicationName": "other.exe",
                },
                {"FaultingModule": "widget.dll", "FaultingModuleVersion": "2.0.0.0"},
                {"ApplicationName": "no-module.exe"},
            ]
        )
        self.assertEqual(grouped["group_count"], 2)
        self.assertEqual(grouped["groups"][0]["faulting_module_version"], "1.2.3.4")
        self.assertEqual(grouped["groups"][0]["count"], 2)
        self.assertEqual(grouped["groups"][0]["applications"], ["other.exe", "widget.exe"])
        self.assertEqual(grouped["ignored"], 1)


class ReliabilityTests(unittest.TestCase):
    XML = """<Reliability xmlns="urn:synthetic">
      <ReliabilityIndex>8</ReliabilityIndex>
      <Report Date="2026-01-02">
        <Type>ApplicationFailure</Type>
        <Name>widget.exe</Name>
        <Description>Informação pessoal não deve ser copiada</Description>
      </Report>
    </Reliability>"""

    def test_reads_metrics_and_technical_fields_only(self):
        result = wxa.parse_reliability_report(self.XML)
        self.assertEqual(result["metrics"], [{"metric": "reliabilityindex", "value": "8"}])
        self.assertEqual(result["reports"][0]["kind"], "report")
        self.assertEqual(result["reports"][0]["date"], "2026-01-02")
        self.assertEqual(result["reports"][0]["name"], "widget.exe")
        self.assertNotIn("pessoal", json.dumps(result, ensure_ascii=False))

    def test_rejects_doctype(self):
        with self.assertRaises(ValueError):
            wxa.parse_reliability_report("<!DOCTYPE x><Reliability/>")


class SecureBootTests(unittest.TestCase):
    def test_state_from_export_has_priority(self):
        result = wxa.analyse_secure_boot(
            [{"SecureBoot": 1}],
            [{"event_id": 1802, "event_record_id": 5}, {"event_id": 1801, "event_record_id": 6}],
        )
        self.assertEqual(result["state"], "enabled")
        self.assertEqual(result["state_source"], "exported_state")
        self.assertEqual([event["meaning"] for event in result["events"]], ["disabled", "enabled"])

    def test_conflicting_states_and_missing_data(self):
        conflict = wxa.analyse_secure_boot([{"SecureBoot": 1}, {"Name": "SecureBoot", "Value": "0"}])
        self.assertEqual(conflict["state"], "conflicting")
        self.assertTrue(any("conflitantes" in note for note in conflict["notes"]))
        missing = wxa.analyse_secure_boot()
        self.assertEqual(missing["state"], "unknown")
        self.assertEqual(missing["state_source"], "none")
        self.assertTrue(any("não significa" in note for note in missing["notes"]))

    def test_events_only_state_and_failure_count(self):
        result = wxa.analyse_secure_boot(
            events=[
                {"event_id": 1801, "event_record_id": 1},
                {"event_id": 1799, "event_record_id": 2},
                {"event_id": 1802, "event_record_id": 3},
            ]
        )
        self.assertEqual(result["state"], "disabled")
        self.assertEqual(result["state_source"], "event")
        self.assertEqual(result["failure_events"], 1)


class AppXTests(unittest.TestCase):
    BEFORE = [
        {
            "Name": "App.One",
            "Publisher": "CN=Contoso",
            "Version": "1.0",
            "Architecture": "x64",
            "PackageUserInformation": "someone",
        },
        {"Name": "App.Gone", "Publisher": "CN=Contoso", "Version": "2.0"},
    ]
    AFTER = [
        {"Name": "App.One", "Publisher": "CN=Contoso", "Version": "1.1", "Architecture": "x64"},
        {"Name": "App.New", "Publisher": "CN=Contoso", "Version": "1.0"},
    ]

    def test_parse_drops_user_fields(self):
        result = wxa.parse_appx_inventory(self.BEFORE)
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["dropped_user_fields"], 1)
        self.assertNotIn("PackageUserInformation", json.dumps(result))

    def test_diff_reports_added_removed_and_version_changes(self):
        result = wxa.diff_appx_inventories(json.dumps(self.BEFORE), self.AFTER)
        self.assertEqual([item["name"] for item in result["added"]], ["App.New"])
        self.assertEqual([item["name"] for item in result["removed"]], ["App.Gone"])
        self.assertEqual(result["version_changes"][0]["after"], "1.1")
        self.assertEqual(result["unchanged_count"], 0)


class NotificationTests(unittest.TestCase):
    XML = """<Notifications package="App.One">
      <toast launch="action" duration="short" scenario="reminder">
        <visual><text>Informação pessoal na notificação</text></visual>
      </toast>
    </Notifications>"""

    def test_notification_metadata_excludes_text(self):
        result = wxa.analyse_notification_metadata(
            self.XML,
            [
                {
                    "TaskName": "Cleanup",
                    "State": "Ready",
                    "LastRunTime": "2026-01-01T00:00:00Z",
                    "Author": "someone",
                    "User": "someone",
                }
            ],
        )
        notification = result["notifications"][0]
        self.assertEqual(notification["package"], "App.One")
        self.assertEqual(notification["scenario"], "reminder")
        self.assertNotIn("pessoal", json.dumps(result, ensure_ascii=False))
        self.assertEqual(result["maintenance_tasks"][0]["task_name"], "Cleanup")
        self.assertGreaterEqual(result["dropped_identity_fields"], 2)
        self.assertNotIn("someone", json.dumps(result))


class CompletenessTests(unittest.TestCase):
    CATALOGUE = {"evtx": ["System.evtx", "Security.evtx"], "misc": ["Prefetch"]}

    def test_profile_reports_collection_coverage(self):
        result = wxa.build_completeness_profile(["System.evtx"], self.CATALOGUE)
        evtx = next(item for item in result["families"] if item["family"] == "evtx")
        self.assertEqual(evtx["coverage"], 0.5)
        self.assertEqual(evtx["missing"], ["Security.evtx"])
        self.assertTrue(any("cobertura de coleta" in note for note in result["notes"]))

    def test_uncollected_sources_do_not_imply_inactivity(self):
        result = wxa.list_uncollected_sources([{"source": "System.evtx"}], self.CATALOGUE)
        self.assertEqual(
            result["missing"],
            [{"family": "evtx", "source": "Security.evtx"}, {"family": "misc", "source": "Prefetch"}],
        )
        self.assertTrue(any("não implica ausência de atividade" in note for note in result["notes"]))
        self.assertIn("event_logs", wxa.ARTIFACT_FAMILIES)


class TriageQueryTests(unittest.TestCase):
    def test_renders_xpath_with_provider_channel_and_ids(self):
        query = wxa.render_xpath_query(
            provider="Service Control Manager", channel="System", event_ids=[7045, "4697"]
        )
        self.assertEqual(
            query,
            "*[System[Channel='System' and Provider[@Name='Service Control Manager'] "
            "and (EventID=7045 or EventID=4697)]]",
        )

    def test_build_queries_skips_invalid_and_inert(self):
        result = wxa.build_evtx_triage_queries(
            [
                {"label": "serviços", "channel": "System", "event_ids": [7045]},
                {"label": "ruim", "channel": "System", "event_ids": ["abc"]},
                {"label": "injeção", "channel": "System' or 1=1"},
                {"label": "geral"},
            ]
        )
        self.assertEqual(len(result["queries"]), 2)
        self.assertEqual(len(result["skipped"]), 2)
        self.assertFalse(any(query["executed"] for query in result["queries"]))
        self.assertEqual(result["queries"][1]["xpath"], "*")
        self.assertNotEqual(result["queries"][0]["id"], result["queries"][1]["id"])


class BookmarkTests(unittest.TestCase):
    ENTRIES = [
        {
            "event_record_id": 42,
            "channel": "System",
            "source_file": "C:\\logs\\System.evtx",
            "label": "serviço",
            "note": "revisar",
        },
        {
            "event_record_id": 42,
            "channel": "System",
            "source_file": "C:\\logs\\System.evtx",
        },
        {"event_record_id": 0, "channel": "System", "source_file": "x.evtx"},
        {"event_record_id": 43, "channel": "Security"},
    ]

    def test_import_validates_deduplicates_and_exports(self):
        result = wxa.import_evtx_bookmarks(json.dumps(self.ENTRIES))
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["duplicates"], 1)
        self.assertEqual(result["skipped"], 2)
        bookmark = result["bookmarks"][0]
        self.assertEqual(bookmark["event_record_id"], 42)
        self.assertEqual(len(bookmark["bookmark_id"]), 16)
        exported = wxa.export_evtx_bookmarks(result)
        self.assertEqual(json.loads(exported["json"])[0]["bookmark_id"], bookmark["bookmark_id"])
        self.assertEqual(exported["count"], 1)

    def test_bookmark_id_is_deterministic(self):
        one = wxa.import_evtx_bookmarks([self.ENTRIES[0]])["bookmarks"][0]["bookmark_id"]
        two = wxa.import_evtx_bookmarks([self.ENTRIES[0]])["bookmarks"][0]["bookmark_id"]
        self.assertEqual(one, two)


class SyntheticEvtxTests(unittest.TestCase):
    def test_generated_bytes_are_deterministic_and_parseable(self):
        first = wxa.build_synthetic_evtx(seed=7, event_count=3, channel="Synthetic/Test")
        second = wxa.build_synthetic_evtx(seed=7, event_count=3, channel="Synthetic/Test")
        different = wxa.build_synthetic_evtx(seed=8, event_count=3, channel="Synthetic/Test")
        self.assertEqual(first["data"], second["data"])
        self.assertNotEqual(first["data"], different["data"])

        parsed = wa.extract_event_records(first["data"])
        self.assertEqual(parsed["chunks_read"], 1)
        self.assertEqual(parsed["notes"], [])
        self.assertEqual(len(parsed["records"]), 3)
        self.assertEqual(
            [record["event_record_id"] for record in parsed["records"]],
            [1000, 1001, 1002],
        )
        self.assertEqual(
            [record["timestamp"] for record in parsed["records"]],
            [item["timestamp"] for item in first["manifest"]["records"]],
        )
        for record in parsed["records"]:
            for invented in ("event_id", "provider", "message", "channel"):
                self.assertNotIn(invented, record)

    def test_corpus_is_named_and_has_no_personal_data(self):
        corpus = wxa.synthetic_evtx_corpus(
            {"alpha": {"seed": 1, "event_count": 2}, "beta": {"seed": 2, "event_count": 2}}
        )
        self.assertEqual(corpus["names"], ["alpha", "beta"])
        blob = json.dumps(corpus["manifest"] if "manifest" in corpus else corpus["names"])
        self.assertIn("alpha", blob)
        for name in corpus["names"]:
            manifest = corpus["corpora"][name]["manifest"]
            self.assertTrue(manifest["synthetic"])
            self.assertEqual(manifest["event_count"], 2)
            self.assertEqual(len(wa.extract_event_records(corpus["corpora"][name]["data"])["records"]), 2)

    def test_invalid_parameters_are_rejected(self):
        with self.assertRaises(ValueError):
            wxa.build_synthetic_evtx(event_count=0)
        with self.assertRaises(ValueError):
            wxa.build_synthetic_evtx(event_count=wxa.MAX_SYNTHETIC_EVENTS + 1)
        with self.assertRaises(ValueError):
            wxa.build_synthetic_evtx(seed="1337")
        with self.assertRaises(TypeError):
            wxa.synthetic_evtx_corpus([])


class GapClosureTests(unittest.TestCase):
    """Regressões das lacunas fechadas no bloco G-0135..G-0150."""

    def test_g0143_counts_every_dropped_person_field(self):
        result = wxa.parse_appx_inventory(
            [
                {
                    "Name": "App.One",
                    "Author": "Jane Doe",
                    "Owner": "Bob",
                    "Creator": "Carol",
                    "User": "someone",
                    "PackageUserInformation": "someone",
                }
            ]
        )
        self.assertEqual(result["dropped_user_fields"], 5)
        self.assertNotIn("Jane Doe", json.dumps(result))
        self.assertNotIn("Bob", json.dumps(result))

    def test_g0144_counts_notification_author_as_dropped(self):
        result = wxa.analyse_notification_metadata(
            [{"package": "App.One", "Author": "Jane Doe", "text": "conteúdo privado"}]
        )
        self.assertEqual(result["dropped_identity_fields"], 1)
        self.assertEqual(result["dropped_content_fields"], 1)
        self.assertNotIn("Jane Doe", json.dumps(result, ensure_ascii=False))
        self.assertNotIn("privado", json.dumps(result, ensure_ascii=False))

    def test_g0140_application_paths_are_reduced_to_basename(self):
        report = wxa.parse_wer_reports(
            [
                {
                    "FaultingModule": r"C:\Users\bobwidget\a.dll",
                    "ApplicationName": r"C:\Users\bob\app.exe",
                }
            ]
        )["reports"][0]
        self.assertEqual(report["application_name"], "app.exe")
        grouped = wxa.group_wer_failures([report])
        self.assertNotIn("bob", json.dumps(grouped))
        self.assertEqual(grouped["groups"][0]["applications"], ["app.exe"])

    def test_g0145_g0146_accept_mapping_of_collected_source_names(self):
        collected = {"System.evtx": True, "Prefetch": {"count": 1}}
        catalogue = {"evtx": ["System.evtx", "Security.evtx"], "misc": ["Prefetch"]}
        profile = wxa.build_completeness_profile(collected, catalogue)
        evtx = next(item for item in profile["families"] if item["family"] == "evtx")
        self.assertEqual(evtx["collected"], ["System.evtx"])
        self.assertEqual(evtx["missing"], ["Security.evtx"])
        missing = wxa.list_uncollected_sources(collected, {"evtx": ["System.evtx", "Security.evtx"]})
        self.assertEqual(missing["missing"], [{"family": "evtx", "source": "Security.evtx"}])

    def test_g0138_accepts_human_readable_export_keys(self):
        result = wxa.import_bitlocker_inventory(
            [
                {
                    "Volume": "C:",
                    "Protection Status": "Protection On",
                    "Encryption Method": "AES 256",
                    "Key Protectors": "TPM, Numerical Password",
                }
            ]
        )
        volume = result["volumes"][0]
        self.assertTrue(volume["protection_on"])
        self.assertEqual(volume["encryption_method"], "AES 256")
        self.assertEqual(volume["key_protector_types"], ["TPM", "Numerical Password"])

    def test_g0139_content_fields_are_case_insensitive(self):
        result = wxa.inspect_paging_files(
            [{"name": "hiberfil.sys", "Content": b"secret bytes", "RAW": b"secret bytes"}]
        )
        self.assertEqual(result["dropped_content_fields"], 2)
        self.assertNotIn("secret bytes", json.dumps(result, default=str))

    def test_g0148_import_accepts_exported_bookmarks(self):
        original = wxa.import_evtx_bookmarks(
            [{"event_record_id": 42, "channel": "System", "source_file": "x.evtx"}]
        )
        exported = wxa.export_evtx_bookmarks(original)
        round_trip = wxa.import_evtx_bookmarks(exported)
        self.assertEqual(round_trip["count"], 1)
        self.assertEqual(round_trip["bookmarks"][0]["bookmark_id"], original["bookmarks"][0]["bookmark_id"])
        self.assertEqual(wxa.import_evtx_bookmarks(original)["count"], 1)

    def test_g0147_triage_results_are_reusable_as_input(self):
        first = wxa.build_evtx_triage_queries(
            [{"label": "servicos", "channel": "System", "event_ids": [7045]}]
        )
        second = wxa.build_evtx_triage_queries(first)
        self.assertEqual(second["queries"][0]["xpath"], first["queries"][0]["xpath"])
        self.assertEqual(second["queries"][0]["id"], first["queries"][0]["id"])

    def test_g0135_service_results_are_reusable_as_input(self):
        first = wxa.analyse_service_changes(
            [{"event_id": 7045, "event_record_id": 1, "service_name": "Svc"}]
        )
        second = wxa.analyse_service_changes(first)
        self.assertEqual(second["counts"]["installed"], 1)


if __name__ == "__main__":
    unittest.main()
