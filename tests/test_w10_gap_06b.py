"""Regression tests for the G-0268..G-0284 gap closure (W10-GAP-06B).

Covers the privacy defects found while auditing ``w3-06b``: credentials
embedded in favicon URLs, VPN secret/identity directives that escaped
redaction, and path-like values accepted under whitelisted diagnostic keys.
All fixtures are synthetic and live in a temporary directory.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from garbage_intel.browser_profile_artifacts import (
    favicon_origins,
    import_browser_diagnostics,
    vpn_config_profile,
)


class Gap06BPrivacyRegressionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def write(self, name: str, content: str | bytes, *, binary: bool = False) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if binary:
            path.write_bytes(content if isinstance(content, bytes) else content.encode())
        else:
            path.write_text(content if isinstance(content, str) else content.decode(), encoding="utf-8")
        return path

    @staticmethod
    def digest(path: Path) -> tuple[str, int]:
        return hashlib.sha256(path.read_bytes()).hexdigest(), path.stat().st_size

    def favicon_db(self) -> Path:
        path = self.root / "Favicons"
        with closing(sqlite3.connect(path)) as connection:
            connection.executescript(
                "CREATE TABLE icon_mapping (icon_id INTEGER, page_url TEXT);"
                "CREATE TABLE favicons (id INTEGER, url TEXT);"
            )
            connection.executemany(
                "INSERT INTO icon_mapping VALUES (?, ?)",
                [
                    (1, "https://alice:supersecret@fav.example.org/path?token=abc"),
                    (1, "https://fav.example.org/other"),
                    (2, "http://admin.internal:8080/x"),
                    (3, "https://[::1]:8443/y"),
                ],
            )
            connection.commit()
        return path

    # G-0276: userinfo (user:password@host) must never reach an origin inventory.
    def test_g0276_favicon_origins_discard_userinfo(self):
        path = self.favicon_db()
        before = self.digest(path)
        report = favicon_origins(path)
        dump = json.dumps(report, ensure_ascii=False)
        self.assertEqual(
            [item["origin"] for item in report["origins"]],
            [
                "http://admin.internal:8080",
                "https://[::1]:8443",
                "https://fav.example.org",
            ],
        )
        self.assertEqual(report["mapping_count"], 4)
        for secret in ("alice", "supersecret", "token=abc", "/path"):
            self.assertNotIn(secret, dump)
        self.assertEqual(before, self.digest(path))
        self.assertFalse(any(Path(str(path) + suffix).exists() for suffix in ("-wal", "-shm", "-journal")))

    # G-0283: every secret/identity directive is replaced by its field name,
    # regardless of underscores/hyphens in the operator's spelling.
    def test_g0283_vpn_identity_directives_are_redacted(self):
        config = self.write(
            "client.ovpn",
            "client\nremote vpn.example.org 1194 udp\n"
            "auth-user-pass /home/alice/.vpn/alice-creds.txt\n"
            "http-proxy-user alice@corp.example\n"
            "http-proxy-pass SECRET-HTTP-PASS\n"
            "remote-cert-tls server\n"
            "tls-crypt-v1 SECRET-V1\n"
            "pkcs12 SECRET-P12\n"
            "<ca>\nSECRET-CA\n</ca>\n",
        )
        report = vpn_config_profile(config)
        dump = json.dumps(report, ensure_ascii=False)
        self.assertEqual(report["kind"], "openvpn")
        self.assertEqual(report["remotes"][0]["host"], "vpn.example.org")
        for field in (
            "auth_user_pass",
            "http_proxy_user",
            "http_proxy_pass",
            "remote_cert_tls",
            "tls_crypt_v1",
            "pkcs12",
            "ca",
        ):
            self.assertIn(field, report["redacted_fields"])
        for secret in (
            "SECRET-HTTP-PASS",
            "SECRET-V1",
            "SECRET-P12",
            "SECRET-CA",
            "alice@corp.example",
            "alice-creds.txt",
        ):
            self.assertNotIn(secret, dump)
        self.assertFalse(report["secrets_exposed"])
        self.assertEqual(report["settings"], {"client": "[empty]"})

    def test_g0283_public_metadata_is_still_reported(self):
        config = self.write(
            "wg0.conf",
            "[Interface]\nPrivateKey = SECRET-WG\nAddress = 10.7.0.2/32\nDNS = 10.7.0.1\n"
            "[Peer]\nPublicKey = PUBLIC-KEY\nEndpoint = vpn.example.net:51820\n"
            "AllowedIPs = 0.0.0.0/0, ::/0\nPresharedKey = SECRET-PSK\n",
        )
        report = vpn_config_profile(config)
        self.assertEqual(report["public_keys_present"], 1)
        self.assertEqual(report["peers"], ["vpn.example.net:51820"])
        self.assertEqual(report["dns"], ["10.7.0.1"])
        self.assertEqual(len(report["allowed_ips"]), 2)
        dump = json.dumps(report)
        self.assertNotIn("SECRET-WG", dump)
        self.assertNotIn("SECRET-PSK", dump)

    # G-0275: text and JSON diagnostics apply the same whitelist of values.
    def test_g0275_diagnostic_path_values_are_not_published(self):
        text = self.write(
            "about-support.txt",
            "Application Basics\n"
            "  Version: /home/alice/.secret-profile\n"
            "  Build ID: 2026010203\n"
            "  Update Channel: release\n",
        )
        report = import_browser_diagnostics(text)[0]
        dump = json.dumps(report, ensure_ascii=False)
        self.assertNotIn("/home/alice", dump)
        self.assertNotIn("secret-profile", dump)
        self.assertEqual(report["fields"]["build id"], "2026010203")
        self.assertEqual(report["fields"]["update channel"], "release")
        self.assertNotIn("version", report["fields"])

        payload = self.write(
            "diagnostic.json",
            json.dumps({"version": "/home/alice/.secret-profile", "build_id": "42"}),
        )
        json_report = import_browser_diagnostics(payload)[0]
        json_dump = json.dumps(json_report, ensure_ascii=False)
        self.assertNotIn("/home/alice", json_dump)
        self.assertEqual(json_report["fields"]["build_id"], "42")


if __name__ == "__main__":
    unittest.main()
