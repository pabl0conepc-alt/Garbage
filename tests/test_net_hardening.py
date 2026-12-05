"""Network hardening tests: no DNS lookup, socket or HTTP call is performed.

Every request is driven by an injected resolver and connection factory. The
offline-guard singleton is reset around each test so the module can be run on
its own or as part of the suite.
"""

from __future__ import annotations

import ipaddress
import unittest
from unittest import mock

from garbage_intel import net
from garbage_intel.net import (
    NetworkError,
    NetworkPolicyError,
    fetch,
    is_public_address,
    validate_url,
)
from garbage_intel.offline_guard import OfflineModeError, get_guard

PUBLIC_IP = "93.184.216.34"


class NetTestCase(unittest.TestCase):
    def setUp(self) -> None:
        get_guard().reset()

    def tearDown(self) -> None:
        get_guard().reset()


class FakeResponse:
    def __init__(self, status: int, headers: list[tuple[str, str]] | dict[str, str], body: bytes = b"") -> None:
        self.status = status
        self._headers = list(headers.items()) if isinstance(headers, dict) else list(headers)
        self._body = body

    def getheaders(self) -> list[tuple[str, str]]:
        return list(self._headers)

    def read(self, amount: int = -1) -> bytes:
        if amount is None or amount < 0:
            chunk, self._body = self._body, b""
            return chunk
        chunk, self._body = self._body[:amount], self._body[amount:]
        return chunk


class FakeSocket:
    def __init__(self) -> None:
        self.timeouts: list[float] = []

    def settimeout(self, value: float) -> None:
        self.timeouts.append(value)


class FakeConnection:
    def __init__(self, script: list[FakeResponse], log: list[dict], scheme: str, host: str, address: str, port: int, timeout: float) -> None:
        self.script = script
        self.log = log
        self.entry: dict = {
            "scheme": scheme,
            "host": host,
            "address": address,
            "port": port,
            "initial_timeout": timeout,
        }
        self.sock = FakeSocket()
        self.on_request = None
        self.closed = False

    def request(self, method: str, target: str, body: bytes | None = None, headers: dict[str, str] | None = None) -> None:
        if self.on_request is not None:
            self.on_request(self)
        self.entry.update({"method": method, "target": target, "body": body, "headers": dict(headers or {})})
        self.log.append(self.entry)

    def getresponse(self) -> FakeResponse:
        return self.script.pop(0)

    def close(self) -> None:
        self.closed = True


def factory(script: list[FakeResponse], log: list[dict], hooks: list | None = None):
    def build(scheme: str, host: str, address: str, port: int, timeout: float) -> FakeConnection:
        connection = FakeConnection(script, log, scheme, host, address, port, timeout)
        if hooks is not None:
            for hook in hooks:
                hook(connection)
        return connection

    return build


def resolver(mapping: dict[str, list[str]]):
    def resolve(host: str, port: int) -> list[str]:
        return mapping[host]

    return resolve


class AddressPolicyTests(NetTestCase):
    def test_public_literals_and_embedded_ipv4(self):
        self.assertTrue(is_public_address("8.8.8.8"))
        self.assertTrue(is_public_address("2606:4700:4700::1111"))
        self.assertTrue(is_public_address("::ffff:8.8.8.8"))
        for value in (
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "::ffff:7f00:1",
            "::ffff:0:7f00:1",       # IPv4-translated 127.0.0.1
            "64:ff9b::7f00:1",       # NAT64 127.0.0.1
            "2002:7f00:1::",         # 6to4 127.0.0.1
            "not-an-ip",
        ):
            self.assertFalse(is_public_address(value), value)

    def test_scoped_and_encoded_addresses_are_refused(self):
        self.assertFalse(is_public_address("2606:4700:4700::1111%eth0"))
        self.assertFalse(net._private_ok("127.0.0.1%lo"))
        with self.assertRaises(NetworkPolicyError):
            net._resolve_public("api.example", 443, resolver({"api.example": ["8.8.8.8%eth0"]}))
        with self.assertRaises(NetworkPolicyError):
            net._resolve_public("api.example", 443, resolver({"api.example": ["api.example"]}))

    def test_every_dns_answer_is_checked_and_pinned_canonically(self):
        log: list[dict] = []
        script = [FakeResponse(200, {}, b"ok")]
        result = fetch(
            "https://api.example/",
            resolver=resolver({"api.example": ["8.8.8.8", "::ffff:8.8.8.8"]}),
            connection_factory=factory(script, log),
        )
        self.assertEqual(result.address, str(ipaddress.ip_address("8.8.8.8")))
        self.assertEqual(log[0]["address"], result.address)

        canonical = str(ipaddress.ip_address("::ffff:8.8.8.8"))
        log.clear()
        script.append(FakeResponse(200, {}, b"ok"))
        result = fetch(
            "https://api.example/",
            resolver=resolver({"api.example": ["::ffff:8.8.8.8"]}),
            connection_factory=factory(script, log),
        )
        self.assertEqual(result.address, canonical)
        self.assertEqual(log[0]["address"], canonical)

        with self.assertRaises(NetworkPolicyError):
            fetch(
                "https://api.example/",
                resolver=resolver({"api.example": [PUBLIC_IP, "10.0.0.5"]}),
                connection_factory=factory([], []),
            )

    def test_resolver_answer_count_is_bounded(self):
        answers = [f"8.8.{index // 256}.{index % 256}" for index in range(80)]
        with self.assertRaises(NetworkPolicyError):
            net._resolve_public("api.example", 443, resolver({"api.example": answers}))


class UrlValidationTests(NetTestCase):
    def test_malformed_urls_raise_policy_errors(self):
        for url in (
            "https://[8.8.8.8]evil.com/",
            "https://api.example:0/",
            "https://api.example:99999/",
            "https://%31%32%37.0.0.1/",
            "https://api.example\\.127.0.0.1/",
            "https://api.example/\x7fhidden",
            "https://api.example/\x85hidden",
            "https://127.0.0.1/",
            "https://localhost/",
            "https://printer.local/",
            "https://user:pass@api.example/",
        ):
            with self.assertRaises(NetworkPolicyError, msg=url):
                validate_url(url)

    def test_default_ports_and_explicit_port_allowlist(self):
        self.assertEqual(validate_url("https://api.example:443/x")[2], 443)
        self.assertEqual(validate_url("http://api.example:80/", allow_http=True)[2], 80)
        with self.assertRaises(NetworkPolicyError):
            validate_url("https://api.example:8443/")
        validate_url("https://api.example:8443/", allow_private=True, allowed_hosts=["api.example"])
        validate_url("https://api.example:8443/", allow_private=True, allowed_hosts=["api.example"], allowed_ports=[8443])
        with self.assertRaises(NetworkPolicyError):
            validate_url("https://api.example:8443/", allow_private=True, allowed_hosts=["api.example"], allowed_ports=[443])

    def test_host_normalization_and_allowlist(self):
        self.assertEqual(
            validate_url("HTTPS://Example.com./a?b=1"),
            ("https", "example.com", 443, "/a?b=1"),
        )
        self.assertEqual(validate_url("https://bücher.example/")[1], "xn--bcher-kva.example")
        validate_url("https://bücher.example/", allowed_hosts=["BÜCHER.example."])
        validate_url("https://api.example/", allowed_hosts=["API.example"])
        with self.assertRaises(NetworkPolicyError):
            validate_url("https://api.example/", allowed_hosts=["*"])  # invalid entries never match
        with self.assertRaises(NetworkPolicyError):
            validate_url("https://other.example/", allowed_hosts=["api.example"])


class RequestHeaderTests(NetTestCase):
    def test_client_owned_headers_cannot_be_replaced(self):
        for header in (
            "Host",
            "host",
            "Content-Length",
            "Transfer-Encoding",
            "Expect",
            "Proxy-Authorization",
            "Connection",
            "Accept-Encoding",
        ):
            with self.assertRaises(NetworkPolicyError, msg=header):
                fetch("https://api.example/", headers={header: "evil"}, resolver=resolver({}), connection_factory=factory([], []))

    def test_header_names_and_values_are_bounded(self):
        cases = (
            {"X\r\nY": "z"},
            {"X (bad)": "z"},
            {"X": "a\x00b"},
            {"X": "a\x7fb"},
            {"X": "a" * 9000},
            {f"X-{index}": "1" for index in range(70)},
        )
        for headers in cases:
            with self.assertRaises(NetworkPolicyError):
                fetch("https://api.example/", headers=headers, resolver=resolver({}), connection_factory=factory([], []))

    def test_valid_headers_keep_the_validated_origin_and_safe_defaults(self):
        log: list[dict] = []
        script = [FakeResponse(200, {}, b"ok")]
        fetch(
            "https://api.example/v1",
            headers={"Authorization": "Bearer secret", "User-Agent": "analyst/1", "Accept": "application/json"},
            resolver=resolver({"api.example": [PUBLIC_IP]}),
            connection_factory=factory(script, log),
        )
        sent = log[0]
        self.assertEqual(sent["host"], "api.example")  # Host/SNI come from the validated host
        self.assertEqual(sent["address"], PUBLIC_IP)
        self.assertEqual(sent["headers"]["Authorization"], "Bearer secret")
        self.assertEqual(sent["headers"]["User-Agent"], "analyst/1")
        self.assertEqual(sent["headers"]["Accept-Encoding"], "identity")
        self.assertEqual(sent["headers"]["Connection"], "close")


class RedirectTests(NetTestCase):
    def _fetch_with_redirect(self, location: str | list[tuple[str, str]], log: list[dict], **kwargs):
        script = [
            FakeResponse(302, {"Location": location} if isinstance(location, str) else location, b""),
            FakeResponse(200, {}, b"ok"),
        ]
        return fetch(
            "https://api.example/start",
            resolver=resolver({"api.example": [PUBLIC_IP], "cdn.example": [PUBLIC_IP]}),
            connection_factory=factory(script, log),
            **kwargs,
        )

    def test_redirect_hops_are_revalidated_and_logged(self):
        log: list[dict] = []
        result = self._fetch_with_redirect("https://cdn.example/final", log)
        self.assertEqual(result.final_url, "https://cdn.example/final")
        self.assertEqual(result.redirects, ["https://cdn.example/final"])
        self.assertEqual([entry["host"] for entry in log], ["api.example", "cdn.example"])
        report = get_guard().egress_report()
        self.assertEqual([entry["host"] for entry in report["entries"]], ["api.example", "cdn.example"])

    def test_malformed_redirect_target_is_a_policy_error(self):
        # urllib raises a bare ValueError for these; callers must see the net error types.
        log: list[dict] = []
        for location in ("https://[#::15]/", "https://[fe820::1%25x@]//"):
            with self.subTest(location=location):
                with self.assertRaises(NetworkPolicyError):
                    self._fetch_with_redirect(location, log)

    def test_ambiguous_or_overlong_location_is_refused(self):
        log: list[dict] = []
        with self.assertRaises(NetworkPolicyError):
            self._fetch_with_redirect([("Location", "/a"), ("Location", "/b")], log)
        with self.assertRaises(NetworkPolicyError):
            self._fetch_with_redirect("https://api.example/" + "a" * 5000, log)
        self.assertEqual(len(log), 2)  # no new connection after a refused hop

    def test_credentials_are_dropped_only_on_cross_origin_redirect(self):
        same_origin: list[dict] = []
        self._fetch_with_redirect("/step", same_origin, headers={"Authorization": "Bearer s", "Accept": "application/json"})
        self.assertEqual(same_origin[1]["headers"]["Authorization"], "Bearer s")

        cross_origin: list[dict] = []
        self._fetch_with_redirect("https://cdn.example/final", cross_origin, headers={"Authorization": "Bearer s", "Accept": "application/json"})
        self.assertEqual(cross_origin[0]["headers"]["Authorization"], "Bearer s")
        self.assertNotIn("Authorization", cross_origin[1]["headers"])
        self.assertEqual(cross_origin[1]["headers"]["Accept"], "application/json")

    def test_credentials_are_dropped_on_cross_port_redirect_in_private_mode(self):
        log: list[dict] = []
        script = [
            FakeResponse(302, {"Location": "https://internal.example:9443/x"}, b""),
            FakeResponse(200, {}, b"ok"),
        ]
        fetch(
            "https://internal.example:8443/x",
            headers={"Authorization": "Bearer s"},
            resolver=resolver({"internal.example": ["127.0.0.1"]}),
            connection_factory=factory(script, log),
            allowed_hosts=["internal.example"],
            allow_private=True,
            allowed_ports=(port for port in (8443, 9443)),
        )
        self.assertEqual([entry["port"] for entry in log], [8443, 9443])
        self.assertNotIn("Authorization", log[1]["headers"])

    def test_allowlist_downgrade_and_redirect_limit(self):
        log: list[dict] = []
        with self.assertRaises(NetworkPolicyError):
            fetch(
                "https://api.example/",
                resolver=resolver({"api.example": [PUBLIC_IP], "cdn.example": [PUBLIC_IP]}),
                connection_factory=factory([FakeResponse(302, {"Location": "https://cdn.example/"}, b"")], log),
                allowed_hosts=["api.example"],
            )
        self.assertEqual(len(log), 1)

        with self.assertRaises(NetworkPolicyError):
            fetch(
                "https://api.example/",
                allow_http=True,
                resolver=resolver({"api.example": [PUBLIC_IP]}),
                connection_factory=factory([FakeResponse(302, {"Location": "http://api.example/"}, b"")], []),
            )

        with self.assertRaises(NetworkError):
            fetch(
                "https://api.example/",
                max_redirects=0,
                resolver=resolver({"api.example": [PUBLIC_IP]}),
                connection_factory=factory([FakeResponse(302, {"Location": "/loop"}, b"")], []),
            )

    def test_manual_redirect_chain_keeps_location_header(self):
        result = fetch(
            "https://api.example/start",
            follow_redirects=False,
            keep_all_headers=True,
            resolver=resolver({"api.example": [PUBLIC_IP]}),
            connection_factory=factory([FakeResponse(301, {"Location": "/moved"}, b"")], []),
        )
        self.assertEqual(result.headers["location"], "/moved")
        self.assertEqual(result.redirects, [])


class LimitTests(NetTestCase):
    def test_invalid_limits_are_refused_before_network(self):
        for value in (0, -1, float("nan"), float("inf"), "10", True, 301):
            with self.assertRaises(NetworkPolicyError, msg=str(value)):
                fetch("https://api.example/", timeout=value, resolver=resolver({}), connection_factory=factory([], []))
        for value in (-1, 21, True):
            with self.assertRaises(NetworkPolicyError, msg=str(value)):
                fetch("https://api.example/", max_redirects=value, resolver=resolver({}), connection_factory=factory([], []))
        for value in (0, -1, True, 96 * 1024 * 1024 + 1):
            with self.assertRaises(NetworkPolicyError, msg=str(value)):
                fetch("https://api.example/", max_bytes=value, resolver=resolver({}), connection_factory=factory([], []))

    def test_shared_deadline_is_enforced(self):
        log: list[dict] = []
        with mock.patch.object(net.time, "monotonic", side_effect=[0.0, 10.0]):
            with self.assertRaises(NetworkError):
                fetch(
                    "https://api.example/",
                    timeout=10.0,
                    resolver=resolver({"api.example": [PUBLIC_IP]}),
                    connection_factory=factory([], log),
                )
        self.assertEqual(log, [])

    def test_socket_timeout_is_refreshed_with_remaining_budget(self):
        connection = FakeConnection([], [], "https", "api.example", PUBLIC_IP, 443, 10.0)
        with mock.patch.object(net.time, "monotonic", side_effect=[4.0]):
            remaining = net._require_budget(10.0, connection)
        self.assertAlmostEqual(remaining, 6.0)
        self.assertAlmostEqual(connection.timeout, 6.0)
        self.assertEqual(connection.sock.timeouts, [6.0])

    def test_body_and_declared_length_limits(self):
        for headers in ({}, {"Content-Length": "999"}):
            with self.assertRaises(NetworkError):
                fetch(
                    "https://api.example/",
                    max_bytes=100,
                    resolver=resolver({"api.example": [PUBLIC_IP]}),
                    connection_factory=factory([FakeResponse(200, headers, b"x" * 101)], []),
                )


class OfflineGuardIntegrationTests(NetTestCase):
    def test_offline_mode_blocks_before_resolution_and_is_reported(self):
        calls: list[str] = []

        def forbidden_resolution(host: str, port: int) -> list[str]:
            calls.append(host)
            raise AssertionError("no DNS lookup may happen offline")

        get_guard().enable()
        with self.assertRaises(OfflineModeError):
            fetch(
                "https://api.example/",
                resolver=forbidden_resolution,
                connection_factory=factory([], []),
            )
        self.assertEqual(calls, [])
        report = get_guard().egress_report()
        self.assertEqual(report["blocked_attempts"], 1)
        self.assertEqual(report["entries"][0]["label"], "net.fetch")

    def test_offline_mode_enabled_mid_redirect_stops_the_second_hop(self):
        guard = get_guard()
        log: list[dict] = []
        script = [FakeResponse(302, {"Location": "https://cdn.example/"}, b"")]
        hooks = [lambda connection: setattr(connection, "on_request", lambda _: guard.enable())]
        with self.assertRaises(OfflineModeError):
            fetch(
                "https://api.example/",
                resolver=resolver({"api.example": [PUBLIC_IP], "cdn.example": [PUBLIC_IP]}),
                connection_factory=factory(script, log, hooks),
            )
        self.assertEqual([entry["host"] for entry in log], ["api.example"])
        self.assertEqual(guard.egress_report()["blocked_attempts"], 1)

    def test_certificate_lookup_is_guarded_and_bounded(self):
        guard = get_guard()

        def forbidden_resolution(host: str, port: int) -> list[str]:
            raise AssertionError("no DNS lookup may happen offline")

        guard.enable()
        with self.assertRaises(OfflineModeError):
            net.tls_peer_certificate("api.example", resolver=forbidden_resolution)
        guard.disable()
        with self.assertRaises(NetworkPolicyError):
            net.tls_peer_certificate("api.example", port=8443, resolver=forbidden_resolution)
        with self.assertRaises(NetworkPolicyError):
            net.tls_peer_certificate("localhost", resolver=forbidden_resolution)


if __name__ == "__main__":
    unittest.main()
