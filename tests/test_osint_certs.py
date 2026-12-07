"""Testes do grupo G6 (certificados e CT): fixtures sintéticas em memória.

Os certificados de teste são montados aqui mesmo com um codificador DER
mínimo (só stdlib): a assinatura é fictícia porque o parser do projeto
nunca valida assinatura, só lê a estrutura. Nenhum teste usa rede ao vivo:
as funções de crt.sh recebem um FETCH falso.
"""

import base64
import hashlib
import json
import unittest
from datetime import datetime, timezone

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_certs
from garbage_intel.net import FetchResult, NetworkError

UTC = timezone.utc


# ---------------------------------------------------------------------------
# Codificador DER mínimo para montar certificados sintéticos


def _length(n):
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _tlv(tag, content):
    return bytes([tag]) + _length(len(content)) + content


def _seq(*parts):
    return _tlv(0x30, b"".join(parts))


def _int(value):
    body = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
    if body[0] & 0x80:
        body = b"\x00" + body
    return _tlv(0x02, body)


def _oid(dotted):
    parts = [int(p) for p in dotted.split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for part in parts[2:]:
        stack = [part & 0x7F]
        part >>= 7
        while part:
            stack.append(0x80 | (part & 0x7F))
            part >>= 7
        out.extend(reversed(stack))
    return _tlv(0x06, bytes(out))


def _utf8(text):
    return _tlv(0x0C, text.encode("utf-8"))


def _name(cn):
    return _seq(_tlv(0x31, _seq(_oid("2.5.4.3"), _utf8(cn))))


def _time(moment):
    return _tlv(0x17, moment.strftime("%y%m%d%H%M%SZ").encode("ascii"))


def _rsa_spki(bits, exponent=65537):
    modulus = (1 << (bits - 1)) | 0x12345
    key = _seq(_int(modulus), _int(exponent))
    return _seq(
        _seq(_oid("1.2.840.113549.1.1.1"), _tlv(0x05, b"")),
        _tlv(0x03, b"\x00" + key),
    )


def _ec_spki(curve_oid, point_len=65):
    point = b"\x04" + b"\x11" * (point_len - 1)
    return _seq(
        _seq(_oid("1.2.840.10045.2.1"), _oid(curve_oid)),
        _tlv(0x03, b"\x00" + point),
    )


def _san_extension(dns_names):
    inner = _seq(*[_tlv(0x82, name.encode("ascii")) for name in dns_names])
    return _seq(_oid("2.5.29.17"), _tlv(0x04, inner))


def make_cert(subject_cn, issuer_cn, not_before, not_after, *, sans=(),
              key="rsa2048", exponent=65537, sig="1.2.840.113549.1.1.11",
              serial=1):
    """Monta um certificado DER/PEm sintético e devolve (pem, der, spki)."""
    if key == "rsa2048":
        spki = _rsa_spki(2048, exponent)
    elif key == "rsa1024":
        spki = _rsa_spki(1024, exponent)
    elif key == "ec256":
        spki = _ec_spki("1.2.840.10045.3.1.7")
    elif key == "ec192":
        spki = _ec_spki("1.2.840.10045.3.1.1")
    else:  # pragma: no cover - defesa
        raise ValueError(f"chave desconhecida: {key}")
    tbs_parts = [
        _tlv(0xA0, _int(2)),
        _int(serial),
        _seq(_oid(sig), _tlv(0x05, b"")),
        _name(issuer_cn),
        _seq(_time(not_before), _time(not_after)),
        _name(subject_cn),
        spki,
    ]
    if sans:
        tbs_parts.append(_tlv(0xA3, _seq(_san_extension(sans))))
    tbs = _seq(*tbs_parts)
    cert = _seq(tbs, _seq(_oid(sig), _tlv(0x05, b"")), _tlv(0x03, b"\x00" + b"\xde\xad"))
    pem = (
        "-----BEGIN CERTIFICATE-----\n"
        + base64.encodebytes(cert).decode("ascii")
        + "-----END CERTIFICATE-----\n"
    )
    return pem, cert, spki


def fake_fetch(url, **options):
    """FETCH falso que devolve linhas do crt.sh a partir de fake_fetch.rows."""
    body = json.dumps(fake_fetch.rows).encode("utf-8")
    fake_fetch.calls.append((url, options))
    return FetchResult(url, url, fake_fetch.status, {}, body,
                       hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [])


fake_fetch.rows = []
fake_fetch.calls = []
fake_fetch.status = 200


CRTSH_ROWS = [
    {"id": 3, "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
     "not_before": "2026-03-01T00:00:00", "not_after": "2026-05-30T00:00:00",
     "common_name": "www.example.com",
     "name_value": "www.example.com\napi.example.com"},
    {"id": 1, "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
     "not_before": "2025-01-10T00:00:00", "not_after": "2025-04-09T00:00:00",
     "common_name": "example.com",
     "name_value": "example.com\n*.example.com\noutro.com\nbadexample.com"},
    {"id": 1, "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
     "not_before": "2025-01-10T00:00:00", "not_after": "2025-04-09T00:00:00",
     "common_name": "example.com", "name_value": "example.com"},
    {"id": 2, "issuer_name": "C=US, O=DigiCert Inc, CN=DigiCert TLS RSA SHA256 2020 CA1",
     "not_before": "2025-06-15T00:00:00", "not_after": "2026-06-15T00:00:00",
     "common_name": "mail.example.com",
     "name_value": "mail.example.com\nWWW.EXAMPLE.COM\n"},
]


class SanSubdomainsTests(unittest.TestCase):
    def test_extracao_san_ordena_normaliza_e_remove_duplicatas(self):
        pem, _, _ = make_cert(
            "www.example.com", "AC Teste",
            datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC),
            sans=["www.example.com", "api.example.com", "*.static.example.com",
                  "WWW.EXAMPLE.COM"],
        )
        self.assertEqual(
            osint_certs.san_subdomains(pem),
            ["*.static.example.com", "api.example.com", "www.example.com"],
        )

    def test_sem_san_devolve_lista_vazia(self):
        pem, _, _ = make_cert(
            "example.com", "AC Teste",
            datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC),
        )
        self.assertEqual(osint_certs.san_subdomains(pem), [])

    def test_aceita_bytes(self):
        pem, _, _ = make_cert(
            "example.com", "AC Teste",
            datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC),
            sans=["api.example.com"],
        )
        self.assertEqual(osint_certs.san_subdomains(pem.encode("ascii")), ["api.example.com"])

    def test_pem_invalido_levanta_validation_error(self):
        with self.assertRaises(ValidationError):
            osint_certs.san_subdomains("não é um PEM")
        with self.assertRaises(ValidationError):
            osint_certs.san_subdomains("")
        with self.assertRaises(ValidationError):
            osint_certs.san_subdomains(123)


class CertChainBuildTests(unittest.TestCase):
    def setUp(self):
        self.root, _, _ = make_cert(
            "AC Raiz", "AC Raiz",
            datetime(2025, 1, 1, tzinfo=UTC), datetime(2035, 1, 1, tzinfo=UTC),
            serial=1)
        self.intermediate, _, _ = make_cert(
            "AC Intermediária", "AC Raiz",
            datetime(2025, 1, 1, tzinfo=UTC), datetime(2030, 1, 1, tzinfo=UTC),
            serial=2)
        self.leaf, _, _ = make_cert(
            "www.example.com", "AC Intermediária",
            datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC),
            serial=3)

    def test_ordena_folha_intermediaria_raiz(self):
        bundle = self.root + self.leaf + self.intermediate  # fora de ordem
        chain = osint_certs.cert_chain_build(bundle)
        self.assertEqual(
            [item["subject"] for item in chain],
            ["CN=www.example.com", "CN=AC Intermediária", "CN=AC Raiz"],
        )
        self.assertEqual(chain[0]["issuer"], "CN=AC Intermediária")
        self.assertEqual(chain[-1]["issuer"], "CN=AC Raiz")
        self.assertTrue(chain[-1]["self_signed"])
        self.assertFalse(chain[0]["self_signed"])
        self.assertIn("-----BEGIN CERTIFICATE-----", chain[0]["pem"])
        self.assertEqual(len(chain[0]["sha256"]), 64)

    def test_certificado_unico(self):
        chain = osint_certs.cert_chain_build(self.leaf)
        self.assertEqual(len(chain), 1)
        self.assertEqual(chain[0]["subject"], "CN=www.example.com")

    def test_bundle_vazio_ou_invalido(self):
        with self.assertRaises(ValidationError):
            osint_certs.cert_chain_build("")
        with self.assertRaises(ValidationError):
            osint_certs.cert_chain_build("-----BEGIN CERTIFICATE-----\n@@@\n-----END CERTIFICATE-----\n")


class SpkiHashTests(unittest.TestCase):
    def test_hash_igual_ao_sha256_base64_do_spki(self):
        pem, _, spki = make_cert(
            "example.com", "AC Teste",
            datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC),
        )
        expected = base64.b64encode(hashlib.sha256(spki).digest()).decode("ascii")
        self.assertEqual(osint_certs.spki_hash(pem), expected)

    def test_chaves_diferentes_tem_hashes_diferentes(self):
        pem_rsa, _, _ = make_cert(
            "example.com", "AC Teste",
            datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC),
            key="rsa2048")
        pem_ec, _, _ = make_cert(
            "example.com", "AC Teste",
            datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC),
            key="ec256")
        self.assertNotEqual(osint_certs.spki_hash(pem_rsa), osint_certs.spki_hash(pem_ec))


class CertExpiryReportTests(unittest.TestCase):
    def _cert(self, not_after, not_before=datetime(2026, 1, 1, tzinfo=UTC)):
        pem, _, _ = make_cert("example.com", "AC Teste", not_before, not_after)
        return pem

    def test_ok_quando_faltam_mais_de_30_dias(self):
        now = datetime(2026, 6, 1, tzinfo=UTC)
        report = osint_certs.cert_expiry_report(self._cert(datetime(2027, 1, 1, tzinfo=UTC)), now=now)
        self.assertEqual(report["days_left"], 214)
        self.assertEqual(report["status"], "ok")
        self.assertEqual(report["not_after"], "2027-01-01T00:00:00Z")
        self.assertEqual(report["subject"], "CN=example.com")

    def test_warning_entre_8_e_30_dias(self):
        now = datetime(2026, 6, 1, tzinfo=UTC)
        report = osint_certs.cert_expiry_report(self._cert(datetime(2026, 6, 21, tzinfo=UTC)), now=now)
        self.assertEqual(report["days_left"], 20)
        self.assertEqual(report["status"], "warning")

    def test_critical_com_7_dias_ou_menos(self):
        now = datetime(2026, 6, 1, tzinfo=UTC)
        report = osint_certs.cert_expiry_report(self._cert(datetime(2026, 6, 6, tzinfo=UTC)), now=now)
        self.assertEqual(report["days_left"], 5)
        self.assertEqual(report["status"], "critical")

    def test_expired_quando_vencido(self):
        now = datetime(2026, 6, 1, tzinfo=UTC)
        report = osint_certs.cert_expiry_report(self._cert(datetime(2026, 5, 1, tzinfo=UTC)), now=now)
        self.assertEqual(report["status"], "expired")
        self.assertLess(report["days_left"], 0)


class WeakKeyCheckTests(unittest.TestCase):
    def _cert(self, **kwargs):
        pem, _, _ = make_cert(
            "example.com", "AC Teste",
            datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC),
            **kwargs)
        return pem

    def test_rsa_2048_e_65537_e_sha256_sem_problemas(self):
        self.assertEqual(osint_certs.weak_key_check(self._cert()), [])

    def test_rsa_1024_eh_critico(self):
        issues = osint_certs.weak_key_check(self._cert(key="rsa1024"))
        kinds = {item["issue"]: item for item in issues}
        self.assertIn("rsa_key_too_short", kinds)
        self.assertEqual(kinds["rsa_key_too_short"]["severity"], "critical")

    def test_rsa_expoente_3_eh_problema(self):
        issues = osint_certs.weak_key_check(self._cert(exponent=3))
        kinds = {item["issue"]: item for item in issues}
        self.assertIn("rsa_small_exponent", kinds)
        self.assertEqual(kinds["rsa_small_exponent"]["severity"], "medium")

    def test_curva_p256_sem_problemas(self):
        self.assertEqual(osint_certs.weak_key_check(self._cert(key="ec256")), [])

    def test_curva_fraca_p192_eh_problema(self):
        issues = osint_certs.weak_key_check(self._cert(key="ec192"))
        kinds = {item["issue"]: item for item in issues}
        self.assertIn("ec_unknown_curve", kinds)
        self.assertEqual(kinds["ec_unknown_curve"]["severity"], "high")

    def test_assinatura_sha1_eh_problema(self):
        issues = osint_certs.weak_key_check(
            self._cert(sig="1.2.840.113549.1.1.5"))  # sha1WithRSAEncryption
        kinds = {item["issue"]: item for item in issues}
        self.assertIn("weak_signature_algorithm", kinds)
        self.assertEqual(kinds["weak_signature_algorithm"]["severity"], "high")

    def test_pem_invalido_levanta_validation_error(self):
        with self.assertRaises(ValidationError):
            osint_certs.weak_key_check("lixo")


class CtLogListTests(unittest.TestCase):
    def test_lista_curada_com_nome_e_url_https(self):
        logs = osint_certs.ct_log_list()
        self.assertGreaterEqual(len(logs), 4)
        for entry in logs:
            self.assertTrue(entry["name"])
            self.assertTrue(entry["url"].startswith("https://"))
        names = [entry["name"] for entry in logs]
        self.assertEqual(len(names), len(set(names)))

    def test_devolve_copia_mutavel_independente(self):
        first = osint_certs.ct_log_list()
        first[0]["name"] = "alterado"
        self.assertNotEqual(osint_certs.ct_log_list()[0]["name"], "alterado")


class CrtshTests(unittest.TestCase):
    def setUp(self):
        fake_fetch.rows = [dict(row) for row in CRTSH_ROWS]
        fake_fetch.calls = []
        fake_fetch.status = 200

    def test_subdomains_filtra_normaliza_e_remove_duplicatas(self):
        names = osint_certs.crtsh_subdomains("example.com", fetcher=fake_fetch)
        self.assertEqual(
            names,
            ["api.example.com", "example.com", "mail.example.com", "www.example.com"],
        )

    def test_subdomains_usa_crtsh_com_allowed_hosts(self):
        osint_certs.crtsh_subdomains("example.com", fetcher=fake_fetch)
        url, options = fake_fetch.calls[0]
        self.assertIn("crt.sh", url)
        self.assertIn("output=json", url)
        self.assertIn("%25.example.com", url)
        self.assertEqual(options["allowed_hosts"], ("crt.sh",))

    def test_timeline_ordena_por_not_before_e_remove_duplicatas(self):
        timeline = osint_certs.cert_transparency_timeline("example.com", fetcher=fake_fetch)
        self.assertEqual([item["id"] for item in timeline], [1, 2, 3])
        self.assertEqual(timeline[0]["not_before"], "2025-01-10T00:00:00")
        self.assertEqual(timeline[0]["issuer"], "C=US, O=Let's Encrypt, CN=R3")
        self.assertEqual(timeline[0]["common_name"], "example.com")
        self.assertEqual(timeline[1]["not_after"], "2026-06-15T00:00:00")

    def test_dominio_invalido_levanta_validation_error(self):
        for bad in ("", "não é domínio", "example", "-example.com", "exa mple.com"):
            with self.assertRaises(ValidationError, msg=bad):
                osint_certs.crtsh_subdomains(bad, fetcher=fake_fetch)
            with self.assertRaises(ValidationError, msg=bad):
                osint_certs.cert_transparency_timeline(bad, fetcher=fake_fetch)
        self.assertEqual(fake_fetch.calls, [])

    def test_erro_http_vira_network_error(self):
        fake_fetch.status = 500
        with self.assertRaises(NetworkError):
            osint_certs.crtsh_subdomains("example.com", fetcher=fake_fetch)

    def test_json_invalido_vira_network_error(self):
        def bad_fetch(url, **options):
            return FetchResult(url, url, 200, {}, "não-json".encode("utf-8"),
                               "x" * 64, "192.0.2.1", 1, [])

        with self.assertRaises(NetworkError):
            osint_certs.crtsh_subdomains("example.com", fetcher=bad_fetch)

    def test_404_devolve_vazio(self):
        def missing(url, **options):
            return FetchResult(url, url, 404, {}, b"[]",
                               "x" * 64, "192.0.2.1", 1, [])

        self.assertEqual(osint_certs.crtsh_subdomains("example.com", fetcher=missing), [])
        self.assertEqual(osint_certs.cert_transparency_timeline("example.com", fetcher=missing), [])


if __name__ == "__main__":
    unittest.main()
