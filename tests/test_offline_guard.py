import unittest

from garbage_intel.net import fetch, tls_peer_certificate
from garbage_intel.offline_guard import (
    CAPABILITIES,
    DEFAULT_MAX_EGRESS_ENTRIES,
    OfflineGuard,
    OfflineModeError,
    assert_network_allowed,
    capability_labels,
    disable,
    egress_log,
    egress_report,
    enable,
    get_guard,
    is_enabled,
)


class FakeResponse:
    status = 200

    def getheaders(self):
        return [("Content-Type", "text/plain")]

    def read(self, amount=-1):
        return b"ok"


class FakeConnection:
    def __init__(self, log, scheme, host, address, port, timeout):
        self.log = log
        self.log.append({"scheme": scheme, "host": host, "address": address})

    def request(self, method, target, body=None, headers=None):
        self.log[-1]["method"] = method

    def getresponse(self):
        return FakeResponse()

    def close(self):
        pass


def connection_factory(log):
    def build(scheme, host, address, port, timeout):
        return FakeConnection(log, scheme, host, address, port, timeout)

    return build


def recording_resolver(log, mapping=None):
    def resolve(host, port):
        log.append(host)
        return (mapping or {}).get(host, ["93.184.216.34"])

    return resolve


class SingletonTests(unittest.TestCase):
    def setUp(self):
        self.guard = get_guard()
        self.guard.reset()

    def tearDown(self):
        self.guard.reset()

    def test_one_instance_with_module_level_helpers(self):
        self.assertIs(OfflineGuard(), self.guard)
        self.assertIs(get_guard(), self.guard)
        self.assertFalse(is_enabled())
        report = egress_report()
        self.assertFalse(report["offline_mode"])
        self.assertEqual(report["entries"], [])
        self.assertEqual(report["max_entries"], DEFAULT_MAX_EGRESS_ENTRIES)

    def test_enable_disable_through_both_interfaces(self):
        enable()
        self.assertTrue(is_enabled())
        self.assertTrue(self.guard.is_enabled())
        self.guard.disable()
        self.assertFalse(is_enabled())
        self.guard.enable()
        disable()
        self.assertFalse(self.guard.is_enabled())

    def test_reset_clears_state(self):
        self.guard.enable()
        egress_log("connectors", "api.example", "lookup")
        with self.assertRaises(OfflineModeError):
            assert_network_allowed("plugins")
        self.guard.reset()
        report = egress_report()
        self.assertFalse(report["offline_mode"])
        self.assertEqual(report["entries"], [])
        self.assertEqual(report["recorded"], 0)
        self.assertEqual(report["blocked_attempts"], 0)


class OfflineModeTests(unittest.TestCase):
    def setUp(self):
        self.guard = get_guard()
        self.guard.reset()

    def tearDown(self):
        self.guard.reset()

    def test_assert_blocks_before_network_and_records_refusal(self):
        self.guard.enable()
        with self.assertRaises(OfflineModeError) as context:
            assert_network_allowed("connectors")
        self.assertEqual(context.exception.code, "OFFLINE_MODE")
        self.assertEqual(context.exception.label, "connectors")
        self.assertIn("connectors", str(context.exception))
        report = egress_report()
        self.assertEqual(report["blocked_attempts"], 1)
        self.assertEqual(
            [(item["label"], item["allowed"]) for item in report["entries"]],
            [("connectors", False)],
        )

    def test_assert_is_silent_when_online(self):
        self.assertIsNone(assert_network_allowed("connectors"))
        self.assertEqual(egress_report()["recorded"], 0)

    def test_egress_log_never_sends_but_records_metadata_only(self):
        egress_log(
            "connectors",
            "https://user:secret@api.example/v1?key=abc",
            "consulta\nexterna",
        )
        entry = egress_report()["entries"][0]
        self.assertEqual(entry["label"], "connectors")
        self.assertEqual(entry["host"], "api.example")
        self.assertEqual(entry["purpose"], "consulta externa")
        self.assertTrue(entry["allowed"])
        self.assertNotIn("secret", repr(egress_report()))
        self.assertNotIn("key=abc", repr(egress_report()))

    def test_egress_log_during_offline_is_flagged(self):
        self.guard.enable()
        egress_log("plugins", "api.example", "lookup")
        self.assertFalse(egress_report()["entries"][0]["allowed"])

    def test_report_is_detached_and_counts_are_stable(self):
        egress_log("connectors", "api.example", "lookup")
        egress_log("ai_assistant", "openrouter.ai", "chat")
        egress_log("connectors", "api.example", "lookup")
        report = egress_report()
        self.assertEqual(report["recorded"], 3)
        self.assertEqual(report["dropped"], 0)
        self.assertEqual(report["by_label"], {"connectors": 2, "ai_assistant": 1})
        self.assertEqual(report["by_host"], {"api.example": 2, "openrouter.ai": 1})
        self.assertEqual([item["seq"] for item in report["entries"]], [1, 2, 3])
        report["entries"].clear()
        report["by_label"]["connectors"] = 99
        fresh = egress_report()
        self.assertEqual(len(fresh["entries"]), 3)
        self.assertEqual(fresh["by_label"]["connectors"], 2)

    def test_log_is_bounded_and_keeps_newest(self):
        self.guard.configure(max_entries=2)
        for index in range(3):
            egress_log("connectors", "api.example", f"lookup {index}")
        report = egress_report()
        self.assertEqual([item["seq"] for item in report["entries"]], [2, 3])
        self.assertEqual(report["dropped"], 1)
        self.guard.configure(max_entries=1)
        self.assertEqual([item["seq"] for item in egress_report()["entries"]], [3])
        with self.assertRaises(ValueError):
            self.guard.configure(max_entries=0)
        with self.assertRaises(ValueError):
            self.guard.configure(max_entries=True)


class CapabilityLabelTests(unittest.TestCase):
    def setUp(self):
        self.guard = get_guard()
        self.guard.reset()

    def tearDown(self):
        self.guard.reset()

    def test_labels_are_permanent_and_cover_transmitting_features(self):
        labels = capability_labels()
        self.assertEqual(len(labels), len(CAPABILITIES))
        keys = {label["key"] for label in labels}
        self.assertTrue(
            {"connectors", "live_url_check", "misp_opencti", "ai_assistant", "taxii_cti", "plugins"}
            <= keys
        )
        for label in labels:
            self.assertTrue(label["always_visible"])
            self.assertTrue(label["text"])
            self.assertTrue(label["description"])
        self.guard.enable()
        self.assertEqual(capability_labels(), labels)
        self.guard.disable()
        self.assertEqual(capability_labels(), labels)

    def test_labels_are_fresh_copies(self):
        first = capability_labels()
        first[0]["text"] = "changed"
        self.assertNotEqual(capability_labels()[0]["text"], "changed")


class NetworkIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.guard = get_guard()
        self.guard.reset()

    def tearDown(self):
        self.guard.reset()

    def test_fetch_still_works_and_reports_egress_when_online(self):
        calls = []
        result = fetch(
            "https://api.example/v1",
            resolver=recording_resolver(calls),
            connection_factory=connection_factory(calls),
        )
        self.assertEqual(result.status, 200)
        self.assertEqual(result.body, b"ok")
        self.assertEqual(calls[0], "api.example")
        report = egress_report()
        self.assertEqual(report["by_label"], {"net.fetch": 1})
        self.assertEqual(report["by_host"], {"api.example": 1})
        self.assertTrue(report["entries"][0]["allowed"])

    def test_fetch_is_refused_offline_without_dns_or_http(self):
        calls = []
        self.guard.enable()
        with self.assertRaises(OfflineModeError):
            fetch(
                "https://api.example/v1",
                resolver=recording_resolver(calls),
                connection_factory=connection_factory(calls),
            )
        self.assertEqual(calls, [])
        self.assertEqual(egress_report()["by_label"], {"net.fetch": 1})
        self.assertEqual(egress_report()["blocked_attempts"], 1)

    def test_tls_certificate_lookup_is_refused_offline_without_dns(self):
        calls = []
        self.guard.enable()
        with self.assertRaises(OfflineModeError):
            tls_peer_certificate("api.example", resolver=recording_resolver(calls))
        self.assertEqual(calls, [])
        self.assertEqual(egress_report()["by_label"], {"net.tls_peer_certificate": 1})


if __name__ == "__main__":
    unittest.main()
