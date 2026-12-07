"""Testes do lote G01 (grupo G — hunting, resposta a incidentes e monitoramento).

Fixtures sintéticas em memória, sem rede e sem acesso a disco.
"""

import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import (
    hunt_baseline as baseline,
    hunt_monitor as monitor,
    hunt_workbench_cand_g1 as workbench,
)

NOW = "2026-12-06T12:00:00Z"

ALERTS = [
    {"id": "a1", "severity": "alta", "entity": "host1", "rule": "r1", "source": "edr",
     "status": "open", "created_at": "2026-12-06T06:00:00Z"},
    {"id": "a2", "severity": "critica", "entity": "host1", "rule": "r1", "source": "edr",
     "status": "open", "created_at": "2026-12-06T08:00:00Z"},
    {"id": "a3", "severity": "baixa", "entity": "host2", "rule": "r2", "source": "siem",
     "status": "false_positive", "created_at": "2026-12-05T10:00:00Z"},
    {"id": "a4", "severity": "media", "entity": "host2", "rule": "r2", "source": "siem",
     "status": "open", "created_at": "2026-12-01T00:00:00Z"},
]

PROCESSES = [
    {"pid": 1, "ppid": 0, "name": "init", "host": "h1", "timestamp": "2026-12-06T09:00:00Z"},
    {"pid": 2, "ppid": 1, "name": "sshd", "host": "h1", "timestamp": "2026-12-06T09:01:00Z"},
    {"pid": 3, "ppid": 2, "name": "bash", "host": "h1", "timestamp": "2026-12-06T09:02:00Z"},
    {"pid": 4, "ppid": 2, "name": "evil", "host": "h1", "command_line": "evil --x",
     "timestamp": "2026-12-06T09:03:00Z"},
]

USER_EVENTS = [
    {"user": "ana", "type": "logon", "host": "host1", "location": "São Paulo",
     "timestamp": "2026-12-01T09:00:00Z", "bytes": 1000, "roles": ["dev"]},
    {"user": "ana", "type": "logon", "host": "host1", "location": "São Paulo",
     "timestamp": "2026-12-02T10:00:00Z", "bytes": 2000, "roles": ["dev"]},
    {"user": "ana", "type": "file_access", "host": "host2", "location": "São Paulo",
     "timestamp": "2026-12-03T09:30:00Z", "bytes": 500},
    {"user": "bruno", "type": "logon", "host": "host1", "location": "Rio",
     "timestamp": "2026-12-01T09:00:00Z", "bytes": 3000},
]


class TestHuntMonitorCreate(unittest.TestCase):
    def test_threshold_monitor(self):
        spec = monitor.create_threshold_monitor("cpu alto", "cpu_pct", 90, operator=">", severity="alta")
        self.assertEqual(spec["type"], "threshold")
        self.assertEqual(spec["metric"], "cpu_pct")
        self.assertEqual(spec["threshold"], 90)
        self.assertEqual(spec["operator"], ">")
        self.assertTrue(spec["enabled"])
        self.assertIn("id", spec)
        with self.assertRaises(ValidationError):
            monitor.create_threshold_monitor("x", "m", 1, operator="~=")
        with self.assertRaises(ValidationError):
            monitor.create_threshold_monitor("", "m", 1)
        with self.assertRaises(ValidationError):
            monitor.create_threshold_monitor("x", "m", "alto")
        with self.assertRaises(ValidationError):
            monitor.create_threshold_monitor("x", "m", 1, severity="gravissima")

    def test_absence_monitor(self):
        spec = monitor.create_absence_monitor("heartbeat sumiu", "heartbeat", 300, grace_seconds=60)
        self.assertEqual(spec["type"], "absence")
        self.assertEqual(spec["expected_interval_seconds"], 300)
        self.assertEqual(spec["grace_seconds"], 60)
        with self.assertRaises(ValidationError):
            monitor.create_absence_monitor("x", "e", 0)
        with self.assertRaises(ValidationError):
            monitor.create_absence_monitor("x", "e", 60, grace_seconds=-1)

    def test_first_seen_monitor(self):
        spec = monitor.create_first_seen_monitor("binário novo", "process_name", known_values=["bash", "sshd", "bash"])
        self.assertEqual(spec["type"], "first_seen")
        self.assertEqual(spec["known_values"], ["bash", "sshd"])
        with self.assertRaises(ValidationError):
            monitor.create_first_seen_monitor("x", "")

    def test_rate_monitor(self):
        spec = monitor.create_rate_monitor("rajada de logon", "logon_failed", 10, 60)
        self.assertEqual(spec["type"], "rate")
        self.assertEqual(spec["max_events"], 10)
        self.assertEqual(spec["window_seconds"], 60)
        with self.assertRaises(ValidationError):
            monitor.create_rate_monitor("x", "e", 0, 60)
        with self.assertRaises(ValidationError):
            monitor.create_rate_monitor("x", "e", 5, -10)


class TestHuntMonitorDiff(unittest.TestCase):
    def test_diff_monitor_results(self):
        run_a = {"m1": {"triggered": False, "value": 5}}
        run_b = {"m1": {"triggered": True, "value": 15}, "m2": {"triggered": False, "value": 1}}
        result = monitor.diff_monitor_results(run_a, run_b)
        self.assertEqual(result["added"], ["m2"])
        self.assertEqual(result["removed"], [])
        self.assertEqual(len(result["changed"]), 1)
        self.assertEqual(result["changed"][0]["monitor"], "m1")
        self.assertEqual(result["changed"][0]["changes"]["triggered"], {"old": False, "new": True})
        same = monitor.diff_monitor_results(run_a, run_a)
        self.assertEqual(same["unchanged"], ["m1"])
        with self.assertRaises(ValidationError):
            monitor.diff_monitor_results("não é lista", run_b)

    def test_diff_host_inventory_snapshots(self):
        old = [{"hostname": "h1", "os": "linux"}, {"hostname": "h2", "os": "linux"}]
        new = [{"hostname": "h1", "os": "windows"}, {"hostname": "h3", "os": "linux"}]
        result = monitor.diff_host_inventory_snapshots(old, new)
        self.assertEqual([h["hostname"] for h in result["added"]], ["h3"])
        self.assertEqual([h["hostname"] for h in result["removed"]], ["h2"])
        self.assertEqual(len(result["changed"]), 1)
        self.assertEqual(result["changed"][0]["host"], "h1")
        self.assertEqual(result["changed"][0]["changes"]["os"], {"old": "linux", "new": "windows"})
        with self.assertRaises(ValidationError):
            monitor.diff_host_inventory_snapshots([{"os": "linux"}], new)

    def test_diff_user_inventory_snapshots(self):
        old = [{"username": "ana", "groups": ["dev"]}, {"username": "bruno", "groups": ["ops"]}]
        new = [{"username": "ana", "groups": ["dev", "admin"]}, {"username": "carla", "groups": ["dev"]}]
        result = monitor.diff_user_inventory_snapshots(old, new)
        self.assertEqual([u["username"] for u in result["added"]], ["carla"])
        self.assertEqual([u["username"] for u in result["removed"]], ["bruno"])
        self.assertEqual(result["changed"][0]["username"], "ana")
        with self.assertRaises(ValidationError):
            monitor.diff_user_inventory_snapshots([{"groups": []}], new)

    def test_diff_process_inventory_snapshots(self):
        old = [{"host": "h1", "pid": 1, "name": "a", "user": "root"}]
        new = [{"host": "h1", "pid": 1, "name": "b", "user": "root"},
               {"host": "h1", "pid": 2, "name": "c", "user": "root"}]
        result = monitor.diff_process_inventory_snapshots(old, new)
        self.assertEqual(len(result["added"]), 1)
        self.assertEqual(result["changed"][0]["pid"], 1)
        self.assertEqual(result["changed"][0]["changes"]["name"], {"old": "a", "new": "b"})
        with self.assertRaises(ValidationError):
            monitor.diff_process_inventory_snapshots([{"host": "h1"}], new)

    def test_diff_dns_resolutions(self):
        old = {"a.example.com": ["1.1.1.1"]}
        new = {"a.example.com": ["1.1.1.1", "2.2.2.2"], "b.example.com": ["3.3.3.3"]}
        result = monitor.diff_dns_resolutions(old, new)
        self.assertEqual(result["added_domains"], ["b.example.com"])
        self.assertEqual(result["removed_domains"], [])
        self.assertEqual(result["changed"][0]["domain"], "a.example.com")
        self.assertEqual(result["changed"][0]["added_ips"], ["2.2.2.2"])
        listed = monitor.diff_dns_resolutions(
            [{"domain": "a.example.com", "ips": ["1.1.1.1"]}], [])
        self.assertEqual(listed["removed_domains"], ["a.example.com"])

    def test_diff_open_ports_snapshot(self):
        old = {"h1": [22, 80]}
        new = {"h1": [22, 443], "h2": [22]}
        result = monitor.diff_open_ports_snapshot(old, new)
        self.assertEqual(result["added_hosts"], ["h2"])
        self.assertEqual(result["changed"][0]["opened_ports"], [443])
        self.assertEqual(result["changed"][0]["closed_ports"], [80])
        listed = monitor.diff_open_ports_snapshot(
            [{"host": "h1", "port": 22, "service": "ssh"}],
            [{"host": "h1", "port": 22, "service": "http"}])
        self.assertEqual(listed["changed"][0]["service_changes"],
                         [{"port": 22, "old": "ssh", "new": "http"}])

    def test_diff_installed_software(self):
        old = [{"host": "h1", "name": "app", "version": "1.0"}]
        new = [{"host": "h1", "name": "app", "version": "2.0"},
               {"host": "h1", "name": "novo", "version": "1.0"}]
        result = monitor.diff_installed_software(old, new)
        self.assertEqual(len(result["added"]), 1)
        self.assertEqual(result["changed"][0]["name"], "app")
        self.assertEqual(result["changed"][0]["changes"]["version"], {"old": "1.0", "new": "2.0"})

    def test_diff_running_services(self):
        old = [{"host": "h1", "name": "svc", "state": "running"}]
        new = [{"host": "h1", "name": "svc", "state": "stopped"}]
        result = monitor.diff_running_services(old, new)
        self.assertEqual(result["changed"][0]["changes"]["state"], {"old": "running", "new": "stopped"})
        with self.assertRaises(ValidationError):
            monitor.diff_running_services([{"host": "h1"}], new)

    def test_diff_registry_snapshot(self):
        old = {"HKLM\\Run\\app": "C:\\app.exe", "HKLM\\Run\\old": "x"}
        new = {"HKLM\\Run\\app": "C:\\evil.exe", "HKLM\\Run\\new": "y"}
        result = monitor.diff_registry_snapshot(old, new)
        self.assertEqual(result["added"], ["HKLM\\Run\\new"])
        self.assertEqual(result["removed"], ["HKLM\\Run\\old"])
        self.assertEqual(result["changed"][0]["key"], "HKLM\\Run\\app")
        listed = monitor.diff_registry_snapshot(
            [{"key": "K1", "value": 1, "type": "REG_SZ"}],
            [{"key": "K1", "value": 2, "type": "REG_SZ"}])
        self.assertEqual(listed["changed_count"], 1)

    def test_diff_file_listing_snapshot(self):
        old = [{"path": "/a.txt", "size": 10, "sha256": "aa"}]
        new = [{"path": "/a.txt", "size": 12, "sha256": "bb"}, {"path": "/b.txt", "size": 1}]
        result = monitor.diff_file_listing_snapshot(old, new)
        self.assertEqual(len(result["added"]), 1)
        self.assertEqual(result["changed"][0]["path"], "/a.txt")
        self.assertIn("sha256", result["changed"][0]["changes"])


class TestHuntMonitorAlerts(unittest.TestCase):
    def test_suppress_known_noise_alert(self):
        record = monitor.suppress_known_noise_alert(
            "a1", "r1", "falso positivo conhecido de backup", "ana",
            expires_at="2026-12-31T00:00:00Z", now=NOW)
        self.assertEqual(record["status"], "active")
        self.assertEqual(record["analyst"], "ana")
        self.assertIn("suppression_id", record)
        with self.assertRaises(ValidationError):
            monitor.suppress_known_noise_alert("a1", "r1", "", "ana")
        with self.assertRaises(ValidationError):
            monitor.suppress_known_noise_alert("a1", "r1", "motivo", "ana",
                                               expires_at="2026-12-01T00:00:00Z", now=NOW)

    def test_tune_alert_threshold(self):
        history = [{"value": v, "false_positive": v < 60} for v in range(10, 110, 10)]
        result = monitor.tune_alert_threshold(history, 50, target_false_positive_rate=0.10)
        self.assertEqual(result["suggested_threshold"], 60)
        self.assertTrue(result["changed"])
        self.assertAlmostEqual(result["suggested_false_positive_rate"], 0.0)
        few = monitor.tune_alert_threshold(history[:3], 50)
        self.assertFalse(few["changed"])
        self.assertEqual(few["reason"], "amostras insuficientes")
        with self.assertRaises(ValidationError):
            monitor.tune_alert_threshold(history, 50, target_false_positive_rate=2.0)

    def test_group_alerts_by_root_cause(self):
        groups = monitor.group_alerts_by_root_cause(ALERTS)
        self.assertEqual(len(groups), 2)
        self.assertEqual(groups[0]["count"], 2)
        self.assertEqual(groups[0]["max_severity"], "critica")
        self.assertEqual(groups[0]["group_key"], {"entity": "host1", "rule": "r1"})
        with self.assertRaises(ValidationError):
            monitor.group_alerts_by_root_cause(ALERTS, group_by=())

    def test_prioritize_alert_queue(self):
        ordered = monitor.prioritize_alert_queue(ALERTS, now=NOW)
        self.assertEqual([a["id"] for a in ordered], ["a2", "a1", "a4", "a3"])
        self.assertEqual(ordered[0]["priority_rank"], 1)
        self.assertGreater(ordered[0]["priority_score"], ordered[1]["priority_score"])
        self.assertEqual(ALERTS[0].get("priority_rank"), None)  # entrada não mutada

    def test_age_alert_queue(self):
        aged = monitor.age_alert_queue(ALERTS, NOW, stale_after_seconds=86400)
        self.assertEqual(aged[0]["id"], "a4")  # mais antigo primeiro
        self.assertTrue(aged[0]["stale"])
        self.assertTrue(aged[1]["stale"])  # a3 tem 26h, acima de 24h
        self.assertFalse(aged[2]["stale"])
        self.assertAlmostEqual(aged[2]["age_seconds"], 6 * 3600)
        no_ts = monitor.age_alert_queue([{"id": "x"}], NOW)
        self.assertIsNone(no_ts[0]["age_seconds"])
        self.assertFalse(no_ts[0]["stale"])

    def test_escalate_stale_alerts(self):
        escalations = monitor.escalate_stale_alerts(ALERTS, NOW, stale_after_seconds=86400)
        self.assertEqual([e["alert_id"] for e in escalations], ["a4"])
        self.assertEqual(escalations[0]["to_level"], "tier2")
        with self.assertRaises(ValidationError):
            monitor.escalate_stale_alerts(ALERTS, NOW, from_level="tier1", to_level="tier1")

    def test_acknowledge_alert_batch(self):
        result = monitor.acknowledge_alert_batch(ALERTS, ["a1", "a2", "zz"], "ana", note="em análise", now=NOW)
        self.assertEqual(result["acknowledged"], ["a1", "a2"])
        self.assertEqual(result["not_found"], ["zz"])
        self.assertEqual(result["updated_alerts"][0]["status"], "acknowledged")
        self.assertEqual(result["updated_alerts"][0]["acknowledged_by"], "ana")
        self.assertEqual(ALERTS[0]["status"], "open")  # entrada não mutada
        with self.assertRaises(ValidationError):
            monitor.acknowledge_alert_batch(ALERTS, [], "ana")

    def test_route_alert_to_owner(self):
        routed = monitor.route_alert_to_owner(ALERTS[0], {"host1": {"owner": "Ana", "contact": "ana@exemplo.com"}})
        self.assertTrue(routed["routed"])
        self.assertEqual(routed["owner"], "Ana")
        missing = monitor.route_alert_to_owner(ALERTS[0], {"host9": {"owner": "Zé"}})
        self.assertFalse(missing["routed"])
        listed = monitor.route_alert_to_owner(ALERTS[0], [{"asset": "host1", "owner": "Ana"}])
        self.assertTrue(listed["routed"])
        with self.assertRaises(ValidationError):
            monitor.route_alert_to_owner({"id": "x"}, {})

    def test_render_alert_digest(self):
        digest = monitor.render_alert_digest(ALERTS, "2026-12-06", now=NOW)
        self.assertEqual(digest["total"], 4)
        self.assertEqual(digest["by_severity"]["critica"], 1)
        self.assertEqual(digest["by_source"]["edr"], 2)
        self.assertEqual(digest["top_entities"][0]["entity"], "host1")
        self.assertIn("Resumo de alertas", digest["text"])
        self.assertIn("critica: 1", digest["text"])

    def test_export_alert_history(self):
        exported = monitor.export_alert_history(ALERTS, "2026-12-05T00:00:00Z", "2026-12-06T23:59:59Z",
                                                severities=["alta"])
        self.assertEqual(exported["count"], 1)
        self.assertEqual(exported["alerts"][0]["id"], "a1")
        with self.assertRaises(ValidationError):
            monitor.export_alert_history(ALERTS, "2026-12-06T00:00:00Z", "2026-12-05T00:00:00Z")
        with self.assertRaises(ValidationError):
            monitor.export_alert_history(ALERTS, "2026-12-05T00:00:00Z", "2026-12-06T00:00:00Z",
                                         severities=["gravissima"])

    def test_compute_alert_noise_ratio(self):
        result = monitor.compute_alert_noise_ratio(ALERTS)
        self.assertEqual(result["total"], 4)
        self.assertEqual(result["noisy"], 1)
        self.assertAlmostEqual(result["noise_ratio"], 0.25)
        windowed = monitor.compute_alert_noise_ratio(
            ALERTS, start="2026-12-06T00:00:00Z", end="2026-12-06T23:59:59Z")
        self.assertEqual(windowed["total"], 2)
        self.assertEqual(windowed["noisy"], 0)
        empty = monitor.compute_alert_noise_ratio([])
        self.assertEqual(empty["noise_ratio"], 0.0)


class TestHuntWorkbenchProcesses(unittest.TestCase):
    def test_search_process_tree_ancestry(self):
        result = workbench.search_process_tree_ancestry(PROCESSES, 3)
        self.assertEqual([p["pid"] for p in result["chain"]], [3, 2, 1])
        self.assertEqual(result["depth"], 3)
        self.assertEqual(result["root_pid"], 1)
        self.assertFalse(result["cycle_detected"])
        with self.assertRaises(ValidationError):
            workbench.search_process_tree_ancestry(PROCESSES, 99)
        cyclic = [{"pid": 5, "ppid": 6}, {"pid": 6, "ppid": 5}]
        self.assertTrue(workbench.search_process_tree_ancestry(cyclic, 5)["cycle_detected"])

    def test_search_child_processes_of(self):
        children = workbench.search_child_processes_of(PROCESSES, 2)
        self.assertEqual([p["pid"] for p in children], [3, 4])
        windowed = workbench.search_child_processes_of(
            PROCESSES, 2, start="2026-12-06T09:02:30Z", end="2026-12-06T09:04:00Z")
        self.assertEqual([p["pid"] for p in windowed], [4])
        with self.assertRaises(ValidationError):
            workbench.search_child_processes_of(PROCESSES, "dois")

    def test_pivot_ip_to_sessions(self):
        sessions = [
            {"src_ip": "10.0.0.5", "user": "ana", "host": "h1", "started_at": "2026-12-06T09:00:00Z"},
            {"src_ip": "10.0.0.5", "user": "ana", "host": "h2", "started_at": "2026-12-06T10:00:00Z"},
            {"src_ip": "10.0.0.9", "user": "bruno", "host": "h1", "started_at": "2026-12-06T09:00:00Z"},
        ]
        result = workbench.pivot_ip_to_sessions(sessions, "10.0.0.5")
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["hosts"], ["h1", "h2"])
        self.assertEqual(result["first_seen"], "2026-12-06T09:00:00Z")
        with self.assertRaises(ValidationError):
            workbench.pivot_ip_to_sessions(sessions, "")

    def test_pivot_hash_to_hosts(self):
        obs = [
            {"sha256": "ABC123", "host": "h1", "path": "C:\\a.exe", "first_seen": "2026-12-01T00:00:00Z"},
            {"sha256": "abc123", "host": "h2", "path": "C:\\b.exe", "first_seen": "2026-12-02T00:00:00Z"},
            {"sha256": "zzz", "host": "h3", "path": "C:\\c.exe"},
        ]
        result = workbench.pivot_hash_to_hosts(obs, "AbC123")
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["hosts"], ["h1", "h2"])

    def test_pivot_user_to_assets(self):
        events = [
            {"user": "ana", "host": "h1", "type": "logon"},
            {"user": "ana", "host": "h2", "type": "file_access"},
            {"user": "bruno", "host": "h1", "type": "logon"},
        ]
        result = workbench.pivot_user_to_assets(events, "ana")
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["assets"], ["h1", "h2"])
        self.assertEqual(result["event_types"], ["file_access", "logon"])

    def test_pivot_domain_to_resolutions(self):
        resolutions = [
            {"domain": "Evil.Example.com", "ips": ["1.1.1.1"], "seen_at": "2026-12-06T09:00:00Z"},
            {"domain": "evil.example.com", "ip": "2.2.2.2", "seen_at": "2026-12-06T10:00:00Z"},
            {"domain": "ok.example.com", "ips": ["3.3.3.3"]},
        ]
        result = workbench.pivot_domain_to_resolutions(resolutions, "EVIL.EXAMPLE.COM")
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["ips"], ["1.1.1.1", "2.2.2.2"])

    def test_search_rare_process_names(self):
        procs = [{"name": "bash", "host": "h1"}, {"name": "bash", "host": "h2"},
                 {"name": "bash", "host": "h1"}, {"name": "evil", "host": "h1"}]
        rare = workbench.search_rare_process_names(procs, max_occurrences=1)
        self.assertEqual([r["value"] for r in rare], ["evil"])
        self.assertEqual(rare[0]["count"], 1)
        with self.assertRaises(ValidationError):
            workbench.search_rare_process_names(procs, max_occurrences=0)

    def test_search_rare_command_lines(self):
        procs = [{"command_line": "ls -la"}, {"command_line": "ls -la"},
                 {"command_line": "curl http://x"}]
        rare = workbench.search_rare_command_lines(procs)
        self.assertEqual([r["value"] for r in rare], ["curl http://x"])

    def test_search_first_seen_binaries(self):
        executions = [
            {"path": "C:\\a.exe", "sha256": "aaa", "host": "h1"},
            {"path": "C:\\b.exe", "sha256": "bbb", "host": "h1"},
        ]
        fresh = workbench.search_first_seen_binaries(
            executions, known_hashes=["aaa", "bbb"], known_paths=["C:\\a.exe", "C:\\b.exe"])
        self.assertEqual(len(fresh), 0)
        fresh = workbench.search_first_seen_binaries(executions, known_hashes=["aaa"])
        self.assertEqual([f["path"] for f in fresh], ["C:\\b.exe"])
        self.assertIn("hash desconhecido", fresh[0]["reason"])
        fresh = workbench.search_first_seen_binaries(executions, known_paths=["C:\\a.exe"])
        self.assertEqual([f["path"] for f in fresh], ["C:\\b.exe"])
        self.assertIn("caminho desconhecido", fresh[0]["reason"])


class TestHuntWorkbenchPersistence(unittest.TestCase):
    EVENTS = [
        {"type": "service_install", "host": "h1", "timestamp": "2026-12-06T09:00:00Z", "service": "svc1"},
        {"type": "4698", "host": "h1", "timestamp": "2026-12-06T09:05:00Z", "task": "t1"},
        {"type": "registry_change", "key": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
         "host": "h1", "timestamp": "2026-12-06T09:10:00Z"},
        {"type": "file_create", "path": "C:\\Users\\ana\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\evil.lnk",
         "host": "h1", "timestamp": "2026-12-06T09:15:00Z"},
        {"type": "wmi_event", "description": "Criado __EventFilter malicioso", "host": "h1",
         "timestamp": "2026-12-06T09:20:00Z"},
        {"type": "logon", "host": "h1", "timestamp": "2026-12-06T09:25:00Z"},
    ]

    def test_search_new_service_installs(self):
        found = workbench.search_new_service_installs(self.EVENTS)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["service"], "svc1")
        windowed = workbench.search_new_service_installs(
            self.EVENTS, start="2026-12-06T09:01:00Z")
        self.assertEqual(windowed, [])
        with self.assertRaises(ValidationError):
            workbench.search_new_service_installs(self.EVENTS, start="2026-12-06T10:00:00Z",
                                                  end="2026-12-06T09:00:00Z")

    def test_search_scheduled_task_creations(self):
        found = workbench.search_scheduled_task_creations(self.EVENTS)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["task"], "t1")

    def test_search_registry_persistence_keys(self):
        found = workbench.search_registry_persistence_keys(self.EVENTS)
        self.assertEqual(len(found), 1)
        self.assertIn("run", found[0]["signal"])

    def test_search_startup_folder_entries(self):
        found = workbench.search_startup_folder_entries(self.EVENTS)
        self.assertEqual(len(found), 1)
        self.assertIn("startup", found[0]["signal"])

    def test_search_wmi_persistence(self):
        found = workbench.search_wmi_persistence(self.EVENTS)
        self.assertEqual(len(found), 1)
        self.assertIn("__eventfilter", found[0]["signal"])


class TestHuntWorkbenchAttack(unittest.TestCase):
    def test_search_lateral_movement_signs(self):
        events = [
            {"type": "logon", "logon_type": 3, "host": "h1"},
            {"type": "process", "description": "psexec \\\\h2 cmd", "host": "h1"},
            {"type": "logon", "logon_type": 2, "host": "h1"},
        ]
        found = workbench.search_lateral_movement_signs(events)
        self.assertEqual(len(found), 2)
        self.assertEqual(found[0]["signal"], "logon type 3")

    def test_search_credential_dumping_signs(self):
        events = [
            {"type": "process_access", "description": "Acesso ao processo lsass.exe", "host": "h1"},
            {"type": "file_access", "path": "C:\\Windows\\ntds\\ntds.dit", "host": "h1"},
            {"type": "logon", "host": "h1"},
        ]
        found = workbench.search_credential_dumping_signs(events)
        self.assertEqual(len(found), 2)

    def test_search_data_staging_paths(self):
        events = [
            {"type": "file_write", "path": "C:\\Users\\Public\\a.txt"},
            {"type": "file_write", "path": "C:\\Users\\Public\\b.zip"},
            {"type": "file_write", "path": "C:\\Users\\Public\\c.txt"},
            {"type": "file_write", "path": "C:\\Docs\\d.txt"},
        ]
        found = workbench.search_data_staging_paths(events, min_files=2)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["directory"], "C:\\Users\\Public")
        self.assertEqual(found[0]["archive_count"], 1)
        with self.assertRaises(ValidationError):
            workbench.search_data_staging_paths(events, min_files=0)

    def test_search_large_outbound_transfers(self):
        flows = [
            {"host": "h1", "dst": "1.1.1.1", "bytes_out": 200 * 1024 * 1024},
            {"host": "h1", "dst": "2.2.2.2", "bytes_out": 1024},
            {"host": "h2", "dst": "3.3.3.3", "bytes_sent": 500 * 1024 * 1024},
        ]
        found = workbench.search_large_outbound_transfers(flows)
        self.assertEqual([f["host"] for f in found], ["h2", "h1"])
        self.assertEqual(found[0]["mb_out"], 500.0)
        with self.assertRaises(ValidationError):
            workbench.search_large_outbound_transfers(flows, min_bytes=0)

    def test_search_dns_tunneling_patterns(self):
        queries = [{"domain": "a" * 40 + ".evil.example.com"}] + [
            {"domain": f"q{i}.data.example.com"} for i in range(25)]
        found = workbench.search_dns_tunneling_patterns(queries)
        self.assertEqual([f["domain"] for f in found], ["example.com"])
        self.assertEqual(found[0]["max_label_length"], 40)
        long_queries = [{"domain": "a" * 16 + "." + "b" * 16 + ".example.com"} for _ in range(25)]
        found = workbench.search_dns_tunneling_patterns(
            long_queries, min_label_length=20, min_queries_per_domain=20)
        self.assertEqual(len(found), 1)
        self.assertIn("consultas com rótulos longos", found[0]["reason"])

    def test_search_off_hours_logons(self):
        logons = [
            {"user": "ana", "timestamp": "2026-12-07T10:00:00Z"},
            {"user": "ana", "timestamp": "2026-12-07T23:00:00Z"},
            {"user": "ana", "timestamp": "2026-12-05T10:00:00Z"},
        ]
        found = workbench.search_off_hours_logons(logons)
        self.assertEqual(len(found), 2)
        self.assertIn("23", found[0]["reason"])
        custom = workbench.search_off_hours_logons(
            logons, user_hours={"ana": (0, 24)}, weekend_off=False)
        self.assertEqual(custom, [])
        with self.assertRaises(ValidationError):
            workbench.search_off_hours_logons(logons, work_start=18, work_end=8)

    def test_search_impossible_travel_logons(self):
        logons = [
            {"user": "ana", "timestamp": "2026-12-06T10:00:00Z", "lat": -23.55, "lon": -46.63,
             "location": "São Paulo"},
            {"user": "ana", "timestamp": "2026-12-06T11:00:00Z", "lat": 35.68, "lon": 139.69,
             "location": "Tóquio"},
            {"user": "bruno", "timestamp": "2026-12-06T10:00:00Z", "lat": -23.55, "lon": -46.63},
            {"user": "bruno", "timestamp": "2026-12-06T11:00:00Z", "lat": -22.90, "lon": -43.17},
        ]
        found = workbench.search_impossible_travel_logons(logons)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["user"], "ana")
        self.assertGreater(found[0]["speed_kmh"], 900)
        with self.assertRaises(ValidationError):
            workbench.search_impossible_travel_logons(logons, max_speed_kmh=0)

    def test_search_privilege_escalation_events(self):
        events = [
            {"type": "process", "description": "sudo su -", "host": "h1"},
            {"type": "event", "description": "SeDebugPrivilege atribuído", "host": "h1"},
            {"type": "logon", "host": "h1"},
        ]
        self.assertEqual(len(workbench.search_privilege_escalation_events(events)), 2)

    def test_search_defense_evasion_events(self):
        events = [
            {"type": "process", "command_line": "wevtutil clear-log Security", "host": "h1"},
            {"type": "event", "description": "Evento 1102: log de segurança limpo", "host": "h1"},
            {"type": "logon", "host": "h1"},
        ]
        self.assertEqual(len(workbench.search_defense_evasion_events(events)), 2)

    def test_search_living_off_land_binaries(self):
        events = [
            {"process_name": "powershell.exe", "command_line": "powershell -enc aGVsbG8=", "host": "h1"},
            {"process_name": "powershell.exe", "command_line": "powershell Get-Date", "host": "h1"},
            {"process_name": "rundll32.exe", "command_line": "rundll32 javascript:alert(1)",
             "parent_name": "outlook.exe", "host": "h1"},
            {"process_name": "notepad.exe", "command_line": "notepad a.txt", "host": "h1"},
        ]
        found = workbench.search_living_off_land_binaries(events)
        self.assertEqual(len(found), 2)
        self.assertIn("argumento suspeito", found[0]["signal"])

    def test_search_unsigned_executables(self):
        procs = [
            {"name": "a.exe", "signed": False, "host": "h1"},
            {"name": "b.exe", "signature_status": "unsigned", "host": "h1"},
            {"name": "c.exe", "signed": True, "host": "h1"},
            {"name": "d.exe", "signature": "invalid", "host": "h1"},
        ]
        found = workbench.search_unsigned_executables(procs)
        self.assertEqual([p["name"] for p in found], ["a.exe", "b.exe", "d.exe"])
        with self.assertRaises(ValidationError):
            workbench.search_unsigned_executables(["não é dict"])


class TestHuntBaselineBuild(unittest.TestCase):
    def test_build_user_behavior_baseline(self):
        result = baseline.build_user_behavior_baseline(USER_EVENTS, "ana")
        self.assertEqual(result["user"], "ana")
        self.assertEqual(result["logon_count"], 2)
        self.assertEqual(result["logon_hours"], [9, 10])
        self.assertEqual(result["hosts"], ["host1", "host2"])
        self.assertEqual(result["locations"], ["São Paulo"])
        self.assertEqual(result["roles"], ["dev"])
        self.assertEqual(result["total_bytes"], 3500)
        self.assertEqual(result["first_seen"], "2026-12-01T09:00:00Z")
        with self.assertRaises(ValidationError):
            baseline.build_user_behavior_baseline(USER_EVENTS, "ninguem")
        with self.assertRaises(ValidationError):
            baseline.build_user_behavior_baseline("não é lista", "ana")

    def test_build_host_behavior_baseline(self):
        result = baseline.build_host_behavior_baseline(USER_EVENTS, "host1")
        self.assertEqual(result["host"], "host1")
        self.assertEqual(result["event_count"], 3)
        self.assertEqual(result["users"], ["ana", "bruno"])
        with self.assertRaises(ValidationError):
            baseline.build_host_behavior_baseline(USER_EVENTS, "host9")

    def test_build_process_baseline(self):
        executions = [
            {"host": "h1", "process_name": "bash", "user": "ana", "timestamp": "2026-12-01T09:00:00Z"},
            {"host": "h1", "process_name": "bash", "user": "ana", "timestamp": "2026-12-02T09:00:00Z"},
            {"host": "h1", "process_name": "sshd", "user": "root", "timestamp": "2026-12-01T09:00:00Z"},
            {"host": "h2", "process_name": "bash", "user": "ana"},
        ]
        result = baseline.build_process_baseline(executions, "h1")
        self.assertEqual(result["total_executions"], 3)
        self.assertEqual(result["distinct_processes"], 2)
        self.assertEqual(result["processes"]["bash"]["count"], 2)
        self.assertEqual(result["processes"]["bash"]["users"], ["ana"])

    def test_build_network_baseline_profile(self):
        flows = [
            {"host": "h1", "dst": "1.1.1.1", "bytes_out": 1000, "port": 443},
            {"host": "h1", "dst": "1.1.1.1", "bytes_out": 2000, "port": 443},
            {"host": "h1", "dst": "2.2.2.2", "bytes_out": 500, "port": 80},
        ]
        result = baseline.build_network_baseline_profile(flows, "h1")
        self.assertEqual(result["flow_count"], 3)
        self.assertEqual(result["total_bytes"], 3500)
        self.assertEqual(result["destinations"]["1.1.1.1"]["count"], 2)
        self.assertEqual(result["destinations"]["1.1.1.1"]["ports"], [443])
        with self.assertRaises(ValidationError):
            baseline.build_network_baseline_profile(flows, "h9")

    def test_compare_logon_baseline(self):
        base = baseline.build_user_behavior_baseline(USER_EVENTS, "ana")
        logons = [
            {"user": "ana", "host": "host1", "location": "São Paulo", "timestamp": "2026-12-04T09:00:00Z"},
            {"user": "ana", "host": "host9", "location": "Rio", "timestamp": "2026-12-04T03:00:00Z"},
        ]
        result = baseline.compare_logon_baseline(base, logons)
        self.assertEqual(result["checked"], 2)
        self.assertEqual(result["conforming"], 1)
        self.assertEqual(result["deviation_count"], 1)
        self.assertEqual(len(result["deviations"][0]["deviations"]), 3)

    def test_detect_new_logon_location(self):
        base = baseline.build_user_behavior_baseline(USER_EVENTS, "ana")
        logons = [
            {"user": "ana", "location": "São Paulo", "timestamp": "2026-12-04T09:00:00Z"},
            {"user": "ana", "location": "Curitiba", "timestamp": "2026-12-04T10:00:00Z"},
        ]
        found = baseline.detect_new_logon_location(base, logons)
        self.assertEqual(len(found), 1)
        self.assertIn("Curitiba", found[0]["reason"])

    def test_detect_unusual_working_hours(self):
        base = baseline.build_user_behavior_baseline(USER_EVENTS, "ana")
        events = [
            {"user": "ana", "timestamp": "2026-12-04T09:00:00Z"},
            {"user": "ana", "timestamp": "2026-12-04T02:00:00Z"},
            {"user": "ana", "description": "sem timestamp"},
        ]
        found = baseline.detect_unusual_working_hours(base, events)
        self.assertEqual(len(found), 1)
        self.assertIn("02", found[0]["reason"])

    def test_peer_group_profile_and_deviation(self):
        peers = [
            {"user": f"u{i}", "logons_per_day": v, "hosts": ["h1", "h2"], "total_bytes": 1000}
            for i, v in enumerate([2, 3, 2, 4, 3])
        ]
        profile = baseline.build_peer_group_profile(peers)
        self.assertEqual(profile["member_count"], 5)
        self.assertAlmostEqual(profile["avg_logons_per_day"], 2.8)
        self.assertGreater(profile["std_logons_per_day"], 0)
        self.assertEqual(profile["common_hosts"], ["h1", "h2"])
        normal = baseline.detect_peer_group_deviation(
            {"user": "ana", "logons_per_day": 3, "hosts": ["h1", "h2"], "total_bytes": 1000}, profile)
        self.assertFalse(normal["anomalous"])
        outlier = baseline.detect_peer_group_deviation(
            {"user": "ana", "logons_per_day": 20, "hosts": ["h1", "h2"], "total_bytes": 1000}, profile)
        self.assertTrue(outlier["anomalous"])
        self.assertEqual(outlier["deviations"][0]["metric"], "logons_per_day")
        with self.assertRaises(ValidationError):
            baseline.build_peer_group_profile([])
        with self.assertRaises(ValidationError):
            baseline.detect_peer_group_deviation(peers[0], profile, z_threshold=0)

    def test_detect_role_change_anomaly(self):
        base = {"user": "ana", "roles": ["dev"], "groups": ["time-a"]}
        result = baseline.detect_role_change_anomaly(base, ["dev", "admin"], current_groups=["time-a", "time-b"])
        self.assertTrue(result["anomalous"])
        self.assertEqual(result["added_roles"], ["admin"])
        self.assertEqual(result["added_groups"], ["time-b"])
        clean = baseline.detect_role_change_anomaly(base, ["dev"], current_groups=["time-a"])
        self.assertFalse(clean["anomalous"])

    def test_track_baseline_drift_score(self):
        scores = [
            {"date": "2026-12-01T00:00:00Z", "score": 0.10},
            {"date": "2026-12-02T00:00:00Z", "score": 0.20},
            {"date": "2026-12-03T00:00:00Z", "score": 0.35},
        ]
        result = baseline.track_baseline_drift_score(scores)
        self.assertEqual(result["current_score"], 0.35)
        self.assertEqual(result["previous_score"], 0.20)
        self.assertAlmostEqual(result["delta"], 0.15)
        self.assertEqual(result["trend"], "subindo")
        self.assertAlmostEqual(result["moving_average_3"], 0.2167, places=3)
        with self.assertRaises(ValidationError):
            baseline.track_baseline_drift_score([])
        with self.assertRaises(ValidationError):
            baseline.track_baseline_drift_score([{"date": "2026-12-01T00:00:00Z", "score": "alto"}])

    def test_refresh_baseline_window(self):
        events = [
            {"timestamp": "2026-12-05T10:00:00Z"},
            {"timestamp": "2026-12-01T10:00:00Z"},
            {"description": "sem timestamp"},
        ]
        result = baseline.refresh_baseline_window(events, 2, now=NOW)
        self.assertEqual(result["event_count"], 1)
        self.assertEqual(result["total_count"], 3)
        self.assertEqual(result["undated_count"], 1)
        self.assertEqual(result["window_start"], "2026-12-04T12:00:00Z")
        with self.assertRaises(ValidationError):
            baseline.refresh_baseline_window(events, 0)

    def test_expire_old_baseline(self):
        bases = [
            {"user": "ana", "last_updated": "2026-12-05T00:00:00Z"},
            {"user": "bruno", "last_updated": "2026-01-01T00:00:00Z"},
            {"user": "carla"},
        ]
        result = baseline.expire_old_baseline(bases, 30, now=NOW)
        self.assertEqual(result["active_count"], 1)
        self.assertEqual(result["expired_count"], 2)
        self.assertEqual([b["user"] for b in result["active"]], ["ana"])

    def test_compare_baseline_versions(self):
        old = {"a": 1, "hosts": ["h1"], "x": 1}
        new = {"a": 2, "hosts": ["h1", "h2"], "y": 3}
        result = baseline.compare_baseline_versions(old, new)
        self.assertEqual(result["added"], {"y": 3})
        self.assertEqual(result["removed"], {"x": 1})
        self.assertEqual(set(result["changed"]), {"a", "hosts"})
        self.assertEqual(result["changed"]["a"], {"old": 1, "new": 2})


class TestHuntBaselineDrift(unittest.TestCase):
    def test_detect_config_drift_events(self):
        base = {"a": 1, "b": 2}
        current = {"a": 1, "b": 3, "c": 4}
        found = baseline.detect_config_drift_events(current, base)
        kinds = {f["key"]: f["kind"] for f in found}
        self.assertEqual(kinds, {"b": "changed", "c": "added"})
        removed = baseline.detect_config_drift_events({"a": 1}, base)
        self.assertEqual(removed[0]["kind"], "removed")

    def test_detect_software_inventory_drift(self):
        base = [{"host": "h1", "name": "app", "version": "1.0"}]
        current = [{"host": "h1", "name": "app", "version": "2.0"},
                   {"host": "h1", "name": "novo", "version": "1.0"}]
        result = baseline.detect_software_inventory_drift(current, base)
        self.assertEqual(result["added_count"], 1)
        self.assertEqual(result["changed"][0]["name"], "app")

    def test_detect_account_inventory_drift(self):
        base = [{"username": "ana", "status": "active"}, {"username": "bruno", "status": "active"}]
        current = [{"username": "ana", "status": "disabled"}, {"username": "carla", "status": "active"}]
        result = baseline.detect_account_inventory_drift(current, base)
        self.assertEqual([a["username"] for a in result["added"]], ["carla"])
        self.assertEqual([a["username"] for a in result["removed"]], ["bruno"])
        self.assertEqual(result["changed"][0]["username"], "ana")

    def test_detect_firewall_rule_drift(self):
        base = [{"name": "r1", "action": "allow", "port": 80}]
        current = [{"name": "r1", "action": "deny", "port": 80}, {"name": "r2", "action": "allow", "port": 443}]
        result = baseline.detect_firewall_rule_drift(current, base)
        self.assertEqual(result["added_count"], 1)
        self.assertEqual(result["changed"][0]["name"], "r1")
        with self.assertRaises(ValidationError):
            baseline.detect_firewall_rule_drift([{"action": "allow"}], base)

    def test_detect_gpo_drift(self):
        base = [{"name": "g1", "settings": {"a": 1, "b": 2}}]
        current = [{"name": "g1", "settings": {"a": 2, "b": 2}}]
        result = baseline.detect_gpo_drift(current, base)
        self.assertEqual(result["changed_count"], 1)
        self.assertEqual(result["changed"][0]["changes"]["settings"]["new"], {"a": 2, "b": 2})
        removed = baseline.detect_gpo_drift([], base)
        self.assertEqual(removed["removed_count"], 1)

    def test_summarize_drift_findings(self):
        findings = [
            {"category": "config", "severity": "media", "key": "k1"},
            {"category": "config", "severity": "critica", "key": "k2"},
            {"category": "contas", "severity": "alta", "key": "ana"},
        ]
        result = baseline.summarize_drift_findings(findings)
        self.assertEqual(result["total"], 3)
        self.assertEqual(result["by_category"], {"config": 2, "contas": 1})
        self.assertEqual(result["by_severity"]["critica"], 1)
        self.assertEqual(result["top_findings"][0]["key"], "k2")
        self.assertIn("Resumo de deriva", result["text"])
        self.assertEqual(baseline.summarize_drift_findings([])["total"], 0)


if __name__ == "__main__":
    unittest.main()

