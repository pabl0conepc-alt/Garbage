"""Testes do lote B04 (ASN e certificados): fixtures sintéticas em memória.

Os certificados de teste são montados aqui mesmo com um codificador DER
mínimo (só stdlib). Nenhum teste usa rede ao vivo: as funções de rede
recebem FETCH falsos que devolvem payloads fixos do RIPEstat, do
PeeringDB, do RDAP e do crt.sh.
"""

import base64
import hashlib
import json
import unittest
from datetime import datetime, timezone

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_asn
from garbage_intel.modules import osint_certs_cand_b1 as osint_certs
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


def _name(cn, org=None):
    sets = [_tlv(0x31, _seq(_oid("2.5.4.3"), _utf8(cn)))]
    if org:
        sets.append(_tlv(0x31, _seq(_oid("2.5.4.10"), _utf8(org))))
    return _seq(*sets)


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


def _san_extension(dns_names=(), ips=(), emails=(), uris=()):
    items = [_tlv(0x82, name.encode("ascii")) for name in dns_names]
    items += [_tlv(0x87, bytes(ip)) for ip in ips]
    items += [_tlv(0x81, addr.encode("ascii")) for addr in emails]
    items += [_tlv(0x86, uri.encode("ascii")) for uri in uris]
    inner = _seq(*items)
    return _seq(_oid("2.5.29.17"), _tlv(0x04, inner))


def _ext(oid, value, critical=False):
    parts = [_oid(oid)]
    if critical:
        parts.append(_tlv(0x01, b"\xff"))
    parts.append(_tlv(0x04, value))
    return _seq(*parts)


def _ku_ext(bits_byte):
    return _ext("2.5.29.15", _tlv(0x03, b"\x00" + bytes([bits_byte])))


def _eku_ext(oids):
    return _ext("2.5.29.37", _seq(*[_oid(item) for item in oids]))


def _aia_ext(ocsp_urls=(), ca_issuer_urls=()):
    accesses = []
    for url in ocsp_urls:
        accesses.append(_seq(_oid("1.3.6.1.5.5.7.48.1"), _tlv(0x86, url.encode("ascii"))))
    for url in ca_issuer_urls:
        accesses.append(_seq(_oid("1.3.6.1.5.5.7.48.2"), _tlv(0x86, url.encode("ascii"))))
    return _ext("1.3.6.1.5.5.7.1.1", _seq(*accesses))


def _crl_ext(urls):
    points = []
    for url in urls:
        points.append(_seq(_tlv(0xA0, _tlv(0xA0, _tlv(0x86, url.encode("ascii"))))))
    return _ext("2.5.29.31", _seq(*points))


def _bc_ext(ca=True):
    return _ext("2.5.29.19", _seq(_tlv(0x01, b"\xff" if ca else b"\x00")), critical=True)


def _sct_entry(log_byte, timestamp_ms, sig=b"sig!"):
    return (
        bytes([0])
        + bytes([log_byte]) * 32
        + timestamp_ms.to_bytes(8, "big")
        + (0).to_bytes(2, "big")
        + bytes([4, 3])
        + len(sig).to_bytes(2, "big")
        + sig
    )


def _sct_ext(entries):
    body = b"".join(entries)
    return _ext("1.3.6.1.4.1.11129.2.4.2", len(body).to_bytes(2, "big") + body)


def make_cert(subject_cn, issuer_cn, not_before, not_after, *, sans=(),
              san_ips=(), key="rsa2048", exponent=65537,
              sig="1.2.840.113549.1.1.11", serial=1, issuer_org=None,
              exts=()):
    """Monta um certificado DER/PEM sintético e devolve (pem, der, spki)."""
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
        _name(issuer_cn, issuer_org),
        _seq(_time(not_before), _time(not_after)),
        _name(subject_cn),
        spki,
    ]
    all_exts = list(exts)
    if sans or san_ips:
        all_exts.append(_san_extension(sans, ips=san_ips))
    if all_exts:
        tbs_parts.append(_tlv(0xA3, _seq(*all_exts)))
    tbs = _seq(*tbs_parts)
    cert = _seq(tbs, _seq(_oid(sig), _tlv(0x05, b"")), _tlv(0x03, b"\x00" + b"\xde\xad"))
    pem = (
        "-----BEGIN CERTIFICATE-----\n"
        + base64.encodebytes(cert).decode("ascii")
        + "-----END CERTIFICATE-----\n"
    )
    return pem, cert, spki


def leaf_pem(**overrides):
    """Certificado folha típico: LE, RSA 2048, 90 dias, com SANs e extensões."""
    kwargs = {
        "subject_cn": "www.example.com",
        "issuer_cn": "R3",
        "issuer_org": "Let's Encrypt",
        "not_before": datetime(2026, 1, 1, tzinfo=UTC),
        "not_after": datetime(2026, 4, 1, tzinfo=UTC),
        "sans": ["www.example.com", "api.example.com", "*.static.example.com"],
        "san_ips": [(192, 0, 2, 1)],
        "exts": [
            _ku_ext(0xA0),
            _eku_ext(["1.3.6.1.5.5.7.3.1"]),
            _aia_ext(
                ocsp_urls=["http://ocsp.example.com"],
                ca_issuer_urls=["http://ca.example.com/cert.cer"],
            ),
            _crl_ext(["http://crl.example.com/ca.crl"]),
            _sct_ext([
                _sct_entry(0xAA, 1767225600000),
                _sct_entry(0xBB, 1767225600000),
            ]),
        ],
    }
    kwargs.update(overrides)
    pem, _, _ = make_cert(
        kwargs.pop("subject_cn"), kwargs.pop("issuer_cn"),
        kwargs.pop("not_before"), kwargs.pop("not_after"), **kwargs)
    return pem


# ---------------------------------------------------------------------------
# FETCH falsos


def _result(url, payload, status=200):
    body = json.dumps(payload).encode("utf-8")
    return FetchResult(url, url, status, {}, body,
                       hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [])


def fake_fetch_asn(url, **options):
    """FETCH falso do RIPEstat/PeeringDB/RDAP com payloads fixos."""
    fake_fetch_asn.calls.append(url)
    if "as-overview" in url and "AS64500" in url:
        return _result(url, {}, status=404)
    if "as-overview" in url:
        return _result(url, {"status": "ok", "data": {
            "asn": 13335, "holder": "Cloudflare, Inc.", "type": "transit",
            "country": "US", "announced": True}})
    if "announced-prefixes" in url:
        if "AS64500" in url:
            prefixes = [{"prefix": "203.0.113.0/24", "timelines": []}]
        elif "AS15169" in url:
            prefixes = [{"prefix": "104.16.0.0/13", "timelines": []}]
        elif "AS174" in url:
            prefixes = [{"prefix": "192.0.2.0/24", "timelines": []}]
        else:
            prefixes = [
                {"prefix": "104.16.0.0/12", "timelines": []},
                {"prefix": "172.64.0.0/13", "timelines": []},
                {"prefix": "2606:4700::/32", "timelines": []},
            ]
        return _result(url, {"status": "ok", "data": {"prefixes": prefixes}})
    if "customer-cone" in url:
        if "AS174" in url:
            asns = [174] + list(range(1000, 1100))
        elif "AS64500" in url:
            asns = [64500]
        else:
            asns = [13335, 20940, 395954]
        return _result(url, {"status": "ok", "data": {"asns": asns}})
    if "asn-neighbours" in url:
        if "AS174" in url:
            neighbours = []
        else:
            neighbours = [{"asn": 174, "type": "left"}, {"asn": 3356, "type": "right"}]
        return _result(url, {"status": "ok", "data": {"neighbours": neighbours}})
    if "as-routing-consistency" in url:
        return _result(url, {"status": "ok", "data": {"prefixes": [
            {"prefix": "104.16.0.0/12", "in_bgp": True, "in_whois": True},
            {"prefix": "172.64.0.0/13", "in_bgp": True, "in_whois": False},
        ]}})
    if "prefix-overview" in url:
        if "203.0.113.0" in url:
            asns = [{"asn": 13335}, {"asn": 15169}]
        elif "198.51.100.0" in url:
            asns = [{"asn": 64512}]
        elif "192.0.2.0" in url:
            asns = []
        else:
            asns = [{"asn": 13335}]
        return _result(url, {"status": "ok", "data": {"asns": asns, "announced": bool(asns)}})
    if "rpki-validation" in url:
        if "203.0.113.0" in url:
            return _result(url, {"status": "ok", "data": {"status": "invalid", "roas": []}})
        if "104.16.0.0" in url:
            return _result(url, {"status": "ok", "data": {
                "status": "valid",
                "roas": [{"prefix": "104.16.0.0/12", "asn": 13335}]}})
        return _result(url, {"status": "ok", "data": {"status": "not_found", "roas": []}})
    if "rpki-roas" in url:
        if "AS13335" in url:
            roas = [
                {"prefix": "104.16.0.0/12", "asn": 13335, "max_length": 12, "source": "ripe"},
                {"prefix": "172.64.0.0/13", "asn": 13335, "max_length": 13, "source": "ripe"},
            ]
        elif "104.16.0.0" in url:
            roas = [{"prefix": "104.16.0.0/12", "asn": 13335, "max_length": 12, "source": "ripe"}]
        else:
            roas = []
        return _result(url, {"status": "ok", "data": {"roas": roas}})
    if "bgp-state" in url:
        return _result(url, {"status": "ok", "data": {"bgp_state": [
            {"path": [13335, 174, 3356]},
            {"path": [13335, 1299]},
            {"path": [13335, 174, 3356]},
        ]}})
    if "routing-history" in url:
        return _result(url, {"status": "ok", "data": {"by_date": [
            {"date": "2026-01-01", "announcements": 5, "withdrawals": 0},
            {"date": "2026-01-02", "announcements": 2, "withdrawals": 3},
        ]}})
    if "whois" in url:
        if "172.64.0.0" in url:
            records = [{"key": "country", "value": "BR"}]
        elif "104.16.0.0" in url or "2606" in url:
            records = [{"key": "country", "value": "US"}]
        else:
            records = []
        return _result(url, {"status": "ok", "data": {"records": records}})
    if "peeringdb.com/api/net?asn=13335" in url:
        return _result(url, {"data": [{
            "id": 1234, "name": "Cloudflare, Inc.", "aka": "CF", "org_id": 1,
            "info_prefixes4": 100, "info_prefixes6": 50, "info_traffic": "1 Tbps",
            "policy_general": "Open", "policy_locations": "All", "policy_ratio": "Balanced",
            "policy_contracts": "None", "irr_as_set": "AS-CLOUDFLARE",
            "website": "https://www.cloudflare.com"}]})
    if "peeringdb.com/api/net?asn=" in url:
        return _result(url, {"data": []})
    if "peeringdb.com/api/net?org_id=1" in url:
        return _result(url, {"data": [
            {"asn": 13335}, {"asn": 132892}, {"asn": 20940}]})
    if "peeringdb.com/api/netixlan" in url:
        return _result(url, {"data": [
            {"ix_id": 1, "ipaddr4": "192.0.2.10", "ipaddr6": "2001:db8::10",
             "speed": 10000, "status": "ok"},
            {"ix_id": 2, "ipaddr4": "198.51.100.10", "ipaddr6": None,
             "speed": 1000, "status": "ok"}]})
    if "peeringdb.com/api/ix" in url:
        return _result(url, {"data": [
            {"id": 1, "name": "IX.br São Paulo"},
            {"id": 2, "name": "DE-CIX Frankfurt"}]})
    if "rdap.org/autnum" in url:
        return _result(url, {
            "handle": "AS13335", "name": "CLOUDFLARENET",
            "entities": [
                {"roles": ["registrant"], "handle": "CF-1",
                 "vcardArray": ["vcard", [
                     ["fn", {}, "text", "Cloudflare, Inc."],
                     ["org", {}, "text", "Cloudflare, Inc."]]]},
                {"roles": ["abuse"], "handle": "CF-ABUSE",
                 "vcardArray": ["vcard", [
                     ["fn", {}, "text", "Cloudflare Abuse"],
                     ["email", {}, "text", "abuse@cloudflare.com"]]]},
            ]})
    return _result(url, {"status": "ok", "data": {}})


fake_fetch_asn.calls = []


def fake_fetch_error(url, **options):
    """FETCH falso que devolve HTTP 429 (para testar erro de rede)."""
    body = b"{}"
    return FetchResult(url, url, 429, {}, body,
                       hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [])


CRTSH_ROWS = [
    {"id": 3, "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
     "not_before": "2026-03-01T00:00:00", "not_after": "2026-05-30T00:00:00",
     "common_name": "www.example.com",
     "name_value": "www.example.com\napi.example.com"},
    {"id": 1, "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
     "not_before": "2025-01-10T00:00:00", "not_after": "2025-04-09T00:00:00",
     "common_name": "example.com",
     "name_value": "example.com\n*.example.com\noutro.com"},
    {"id": 2, "issuer_name": "C=US, O=DigiCert Inc, CN=DigiCert TLS RSA SHA256 2020 CA1",
     "not_before": "2025-06-15T00:00:00", "not_after": "2026-06-15T00:00:00",
     "common_name": "mail.example.com",
     "name_value": "mail.example.com"},
]


def fake_fetch_crtsh(url, **options):
    """FETCH falso do crt.sh com linhas fixas."""
    body = json.dumps(fake_fetch_crtsh.rows).encode("utf-8")
    return FetchResult(url, url, fake_fetch_crtsh.status, {}, body,
                       hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [])


fake_fetch_crtsh.rows = CRTSH_ROWS
fake_fetch_crtsh.status = 200


# ---------------------------------------------------------------------------
# ASN: informação básica, prefixos e cone


class AsnInfoTests(unittest.TestCase):
    def test_info_lookup(self):
        info = osint_asn.asn_info_lookup("AS13335", fake_fetch_asn)
        self.assertEqual(info["asn"], 13335)
        self.assertEqual(info["holder"], "Cloudflare, Inc.")
        self.assertEqual(info["country"], "US")
        self.assertEqual(info["type"], "transit")
        self.assertTrue(info["found"])

    def test_info_lookup_int_e_404(self):
        self.assertEqual(osint_asn.asn_info_lookup(13335, fake_fetch_asn)["asn"], 13335)
        info = osint_asn.asn_info_lookup(64500, fake_fetch_asn)
        self.assertFalse(info["found"])
        self.assertIsNone(info["holder"])

    def test_info_lookup_invalido(self):
        for bad in (0, -1, 4294967296, "banana", "AS", None, True):
            with self.assertRaises(ValidationError, msg=repr(bad)):
                osint_asn.asn_info_lookup(bad, fake_fetch_asn)

    def test_prefix_list_e_count(self):
        listed = osint_asn.asn_prefix_list(13335, fake_fetch_asn)
        self.assertEqual(listed["total"], 3)
        self.assertEqual(listed["v4_count"], 2)
        self.assertEqual(listed["v6_count"], 1)
        self.assertIn("104.16.0.0/12", listed["v4"])
        self.assertIn("2606:4700::/32", listed["v6"])
        count = osint_asn.asn_prefix_count("AS13335", fake_fetch_asn)
        self.assertEqual(count, {"asn": 13335, "v4": 2, "v6": 1, "total": 3})

    def test_prefix_list_asn_invalido(self):
        with self.assertRaises(ValidationError):
            osint_asn.asn_prefix_list("xx", fake_fetch_asn)


class AsnConeTests(unittest.TestCase):
    def test_customer_cone(self):
        cone = osint_asn.asn_customer_cone(13335, fake_fetch_asn)
        self.assertEqual(cone["cone"], [13335, 20940, 395954])
        self.assertEqual(cone["cone_size"], 3)
        self.assertTrue(cone["includes_self"])

    def test_customer_cone_size(self):
        self.assertEqual(
            osint_asn.asn_customer_cone_size(13335, fake_fetch_asn),
            {"asn": 13335, "cone_size": 3})


class AsnPeeringDbTests(unittest.TestCase):
    def test_peering_db_info(self):
        info = osint_asn.asn_peering_db_info(13335, fake_fetch_asn)
        self.assertTrue(info["found"])
        self.assertEqual(info["name"], "Cloudflare, Inc.")
        self.assertEqual(info["net_id"], 1234)
        self.assertEqual(info["policy_general"], "Open")
        self.assertEqual(info["irr_as_set"], "AS-CLOUDFLARE")

    def test_peering_db_info_nao_encontrado(self):
        info = osint_asn.asn_peering_db_info(64500, fake_fetch_asn)
        self.assertFalse(info["found"])
        self.assertIsNone(info["name"])

    def test_ixp_membership(self):
        membership = osint_asn.asn_ixp_membership(13335, fake_fetch_asn)
        self.assertEqual(membership["count"], 2)
        self.assertEqual(membership["ixps"][0]["name"], "IX.br São Paulo")
        self.assertEqual(membership["ixps"][1]["name"], "DE-CIX Frankfurt")
        self.assertEqual(membership["ixps"][0]["ipv4"], "192.0.2.10")

    def test_ixp_membership_sem_cadastro(self):
        membership = osint_asn.asn_ixp_membership(64500, fake_fetch_asn)
        self.assertFalse(membership["found"])
        self.assertEqual(membership["ixps"], [])


class AsnRoutingTests(unittest.TestCase):
    def test_routing_consistency(self):
        result = osint_asn.asn_routing_consistency(13335, fake_fetch_asn)
        self.assertEqual(result["consistent_count"], 1)
        self.assertEqual(result["in_bgp_only"], ["172.64.0.0/13"])
        self.assertEqual(result["consistency_ratio"], 0.5)

    def test_hijack_indicator_moas_e_rpki_invalido(self):
        result = osint_asn.asn_hijack_indicator("203.0.113.0/24", fake_fetch_asn)
        self.assertTrue(result["moas"])
        self.assertTrue(result["suspicious"])
        self.assertEqual(result["rpki_status"], "invalid")
        self.assertEqual(len(result["hijack_indicators"]), 2)

    def test_hijack_indicator_limpo(self):
        result = osint_asn.asn_hijack_indicator("104.16.0.0/12", fake_fetch_asn)
        self.assertFalse(result["suspicious"])
        self.assertEqual(result["rpki_status"], "valid")

    def test_hijack_indicator_prefixo_invalido(self):
        with self.assertRaises(ValidationError):
            osint_asn.asn_hijack_indicator("não é prefixo", fake_fetch_asn)

    def test_moas_detect(self):
        self.assertTrue(osint_asn.asn_moas_detect("203.0.113.0/24", fake_fetch_asn)["moas"])
        result = osint_asn.asn_moas_detect("104.16.0.0/12", fake_fetch_asn)
        self.assertFalse(result["moas"])
        self.assertEqual(result["origins"], [13335])

    def test_origin_change_detect(self):
        old = {"104.16.0.0/12": 13335, "203.0.113.0/24": 64500}
        new = [{"prefix": "104.16.0.0/12", "asn": 15169},
               {"prefix": "203.0.113.0/24", "asn": 64500},
               {"prefix": "192.0.2.0/24", "asn": 13335}]
        result = osint_asn.asn_origin_change_detect(old, new)
        self.assertEqual(result["changed"],
                         [{"prefix": "104.16.0.0/12", "old_asn": 13335, "new_asn": 15169}])
        self.assertEqual(result["added"], ["192.0.2.0/24"])
        self.assertEqual(result["removed"], [])
        self.assertEqual(result["unchanged_count"], 1)

    def test_origin_change_detect_entrada_invalida(self):
        with self.assertRaises(ValidationError):
            osint_asn.asn_origin_change_detect("não é snapshot", {})
        with self.assertRaises(ValidationError):
            osint_asn.asn_origin_change_detect({"104.16.0.0/12": "xx"}, {})

    def test_bogon_origin(self):
        result = osint_asn.asn_bogon_origin("198.51.100.0/24", fake_fetch_asn)
        self.assertTrue(result["bogon"])
        self.assertEqual(result["bogon_origins"][0]["asn"], 64512)
        self.assertTrue(result["prefix_bogon"])

    def test_bogon_origin_limpo(self):
        result = osint_asn.asn_bogon_origin("104.16.0.0/12", fake_fetch_asn)
        self.assertFalse(result["bogon"])


class AsnRpkiTests(unittest.TestCase):
    def test_rpki_status_valido(self):
        result = osint_asn.asn_rpki_status("104.16.0.0/12", asn=13335, fetcher=fake_fetch_asn)
        self.assertEqual(result["status"], "valid")
        self.assertTrue(result["valid"])
        self.assertEqual(result["asn"], 13335)

    def test_rpki_status_invalido_e_nao_encontrado(self):
        self.assertEqual(
            osint_asn.asn_rpki_status("203.0.113.0/24", fetcher=fake_fetch_asn)["status"], "invalid")
        self.assertEqual(
            osint_asn.asn_rpki_status("192.0.2.0/24", fetcher=fake_fetch_asn)["status"], "not_found")

    def test_roa_lookup_por_asn_e_por_prefixo(self):
        by_asn = osint_asn.asn_roa_lookup(asn=13335, fetcher=fake_fetch_asn)
        self.assertEqual(by_asn["count"], 2)
        self.assertEqual(by_asn["roas"][0]["prefix"], "104.16.0.0/12")
        by_prefix = osint_asn.asn_roa_lookup(prefix="104.16.0.0/12", fetcher=fake_fetch_asn)
        self.assertEqual(by_prefix["count"], 1)

    def test_roa_lookup_sem_parametro(self):
        with self.assertRaises(ValidationError):
            osint_asn.asn_roa_lookup(fetcher=fake_fetch_asn)

    def test_roa_coverage(self):
        result = osint_asn.asn_roa_coverage(13335, fake_fetch_asn)
        self.assertEqual(result["covered_count"], 2)
        self.assertEqual(result["uncovered"], ["2606:4700::/32"])
        self.assertAlmostEqual(result["coverage_ratio"], 2 / 3)

    def test_rov_enforcement_hint(self):
        hint = osint_asn.asn_rov_enforcement_hint("203.0.113.0/24", fake_fetch_asn)
        self.assertEqual(hint["rov_hint"], "rov_not_enforced_visible")
        self.assertTrue(hint["announced"])
        unknown = osint_asn.asn_rov_enforcement_hint("192.0.2.0/24", fake_fetch_asn)
        self.assertEqual(unknown["rov_hint"], "unknown")


class AsnLeakPathTimelineTests(unittest.TestCase):
    def test_prefix_leak_detect(self):
        result = osint_asn.asn_prefix_leak_detect(64500, fake_fetch_asn)
        self.assertTrue(result["has_leak"])
        self.assertEqual(result["leak_count"], 1)
        self.assertEqual(result["leaked"][0]["prefix"], "203.0.113.0/24")
        self.assertEqual(result["leaked"][0]["foreign_origins"], [13335, 15169])

    def test_prefix_leak_detect_sem_vazamento(self):
        result = osint_asn.asn_prefix_leak_detect(13335, fake_fetch_asn)
        self.assertFalse(result["has_leak"])
        self.assertEqual(result["checked_prefixes"], 3)

    def test_path_diversity(self):
        result = osint_asn.asn_path_diversity("104.16.0.0/12", fake_fetch_asn)
        self.assertEqual(result["path_count"], 2)
        self.assertEqual(result["unique_paths"], 2)
        self.assertEqual(result["first_hop_asns"], [13335])
        self.assertAlmostEqual(result["avg_path_length"], 8 / 3)

    def test_announcement_timeline(self):
        result = osint_asn.asn_announcement_timeline("104.16.0.0/12", fake_fetch_asn)
        self.assertEqual(result["event_count"], 2)
        self.assertEqual(result["total_announcements"], 7)
        self.assertEqual(result["total_withdrawals"], 3)
        self.assertEqual(result["first_seen"], "2026-01-01")
        self.assertEqual(result["last_seen"], "2026-01-02")

    def test_withdrawal_detect(self):
        result = osint_asn.asn_withdrawal_detect("104.16.0.0/12", fake_fetch_asn)
        self.assertTrue(result["has_withdrawals"])
        self.assertEqual(result["withdrawal_events"], 1)
        self.assertEqual(result["total_withdrawals"], 3)

    def test_new_prefix_detect(self):
        result = osint_asn.asn_new_prefix_detect(13335, ["104.16.0.0/12"], fake_fetch_asn)
        self.assertEqual(result["new_prefixes"], ["172.64.0.0/13", "2606:4700::/32"])
        self.assertEqual(result["removed_prefixes"], [])
        self.assertEqual(result["current_count"], 3)

    def test_new_prefix_detect_entrada_invalida(self):
        with self.assertRaises(ValidationError):
            osint_asn.asn_new_prefix_detect(13335, "104.16.0.0/12", fake_fetch_asn)


class AsnOrgTests(unittest.TestCase):
    def test_country_profile(self):
        result = osint_asn.asn_country_profile(13335, fake_fetch_asn)
        self.assertEqual(result["countries"], {"US": 2, "BR": 1})
        self.assertEqual(result["top_country"], "US")
        self.assertEqual(result["unknown"], 0)

    def test_organisation_link(self):
        result = osint_asn.asn_organisation_link(13335, fake_fetch_asn)
        self.assertEqual(result["holder"], "Cloudflare, Inc.")
        self.assertEqual(result["organisation"], "Cloudflare, Inc.")
        self.assertEqual(result["rdap_handle"], "AS13335")

    def test_sibling_asns(self):
        result = osint_asn.asn_sibling_asns(13335, fake_fetch_asn)
        self.assertEqual(result["siblings"], [20940, 132892])
        self.assertEqual(result["count"], 2)

    def test_sibling_asns_sem_cadastro(self):
        result = osint_asn.asn_sibling_asns(64500, fake_fetch_asn)
        self.assertFalse(result["found"])
        self.assertEqual(result["siblings"], [])

    def test_abuse_contact(self):
        result = osint_asn.asn_abuse_contact(13335, fake_fetch_asn)
        self.assertTrue(result["found"])
        self.assertEqual(result["abuse_email"], "abuse@cloudflare.com")
        self.assertEqual(result["abuse_emails"], ["abuse@cloudflare.com"])

    def test_reputation_hint(self):
        listed = osint_asn.asn_reputation_hint(9009)
        self.assertTrue(listed["listed"])
        self.assertEqual(listed["risk"], "high")
        clean = osint_asn.asn_reputation_hint(13335)
        self.assertFalse(clean["listed"])
        self.assertEqual(clean["risk"], "low")
        with self.assertRaises(ValidationError):
            osint_asn.asn_reputation_hint("xx")

    def test_cloud_provider_map(self):
        self.assertEqual(osint_asn.asn_cloud_provider_map(13335)["provider"], "Cloudflare")
        self.assertEqual(osint_asn.asn_cloud_provider_map(16509)["provider"], "Amazon Web Services")
        self.assertFalse(osint_asn.asn_cloud_provider_map(64500)["known"])

    def test_tier_classify(self):
        self.assertEqual(osint_asn.asn_tier_classify(174, fake_fetch_asn)["tier"], "tier1")
        self.assertEqual(osint_asn.asn_tier_classify(13335, fake_fetch_asn)["tier"], "hosting")
        self.assertEqual(osint_asn.asn_tier_classify(64500, fake_fetch_asn)["tier"], "tier3")

    def test_ipv6_adoption(self):
        result = osint_asn.asn_ipv6_adoption(13335, fake_fetch_asn)
        self.assertEqual((result["v4"], result["v6"]), (2, 1))
        self.assertAlmostEqual(result["ipv6_ratio"], 1 / 3)
        self.assertTrue(result["has_ipv6"])

    def test_prefix_overlap(self):
        result = osint_asn.asn_prefix_overlap(15169, 13335, fake_fetch_asn)
        self.assertEqual(result["overlap_count"], 1)
        self.assertEqual(result["overlapping"][0]["relation"], "a_within_b")
        clean = osint_asn.asn_prefix_overlap(13335, 64500, fake_fetch_asn)
        self.assertEqual(clean["overlap_count"], 0)

    def test_prefix_overlap_mesmo_asn(self):
        with self.assertRaises(ValidationError):
            osint_asn.asn_prefix_overlap(13335, "AS13335", fake_fetch_asn)

    def test_prefix_origin_map(self):
        result = osint_asn.asn_prefix_origin_map(13335, fake_fetch_asn)
        self.assertEqual(result["origins"]["104.16.0.0/12"], 13335)
        self.assertEqual(result["total"], 3)
        self.assertEqual((result["v4"], result["v6"]), (2, 1))

    def test_fetch_429_vira_network_error(self):
        with self.assertRaises(NetworkError):
            osint_asn.asn_info_lookup(13335, fake_fetch_error)


# ---------------------------------------------------------------------------
# Certificados: campos, validade, emissor e chave


class CertFieldsTests(unittest.TestCase):
    def test_field_extract(self):
        fields = osint_certs.cert_field_extract(leaf_pem())
        self.assertEqual(fields["subject_cn"], "www.example.com")
        self.assertEqual(fields["issuer_cn"], "R3")
        self.assertEqual(fields["issuer_org"], "Let's Encrypt")
        self.assertEqual(fields["validity_days"], 90)
        self.assertEqual(fields["serial"], "01")
        self.assertFalse(fields["self_signed"])
        self.assertEqual(len(fields["sha256"]), 64)

    def test_field_extract_pem_invalido(self):
        for bad in ("não é um PEM", "", 123):
            with self.assertRaises(ValidationError, msg=repr(bad)):
                osint_certs.cert_field_extract(bad)

    def test_validity_window(self):
        window = osint_certs.cert_validity_window(
            leaf_pem(), now=datetime(2026, 2, 1, tzinfo=UTC))
        self.assertEqual(window["validity_days"], 90)
        self.assertEqual(window["duration_days"], 90)
        self.assertEqual(window["days_remaining"], 59)
        self.assertFalse(window["expired"])
        self.assertFalse(window["not_yet_valid"])

    def test_validity_window_expirado(self):
        window = osint_certs.cert_validity_window(
            leaf_pem(), now=datetime(2026, 5, 1, tzinfo=UTC))
        self.assertTrue(window["expired"])

    def test_short_lived_detect(self):
        short = osint_certs.cert_short_lived_detect(leaf_pem())
        self.assertTrue(short["short_lived"])
        self.assertTrue(short["acme_like"])
        long_pem, _, _ = make_cert(
            "example.com", "AC Longa",
            datetime(2025, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC))
        result = osint_certs.cert_short_lived_detect(long_pem)
        self.assertFalse(result["short_lived"])
        self.assertFalse(result["acme_like"])

    def test_short_lived_detect_limiar_invalido(self):
        with self.assertRaises(ValidationError):
            osint_certs.cert_short_lived_detect(leaf_pem(), threshold_days=0)

    def test_issuer_identify(self):
        identified = osint_certs.cert_issuer_identify(leaf_pem())
        self.assertEqual(identified["ca"], "Let's Encrypt")
        self.assertEqual(identified["caa_domain"], "letsencrypt.org")
        self.assertTrue(identified["free_ca"])
        self.assertTrue(identified["known_ca"])

    def test_issuer_identify_desconhecido(self):
        pem, _, _ = make_cert(
            "example.com", "AC Teste",
            datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC))
        identified = osint_certs.cert_issuer_identify(pem)
        self.assertFalse(identified["known_ca"])
        self.assertIsNone(identified["ca"])

    def test_ca_type_classify(self):
        self.assertEqual(osint_certs.cert_ca_type_classify(leaf_pem())["ca_type"], "free")
        pem, _, _ = make_cert(
            "example.com", "DigiCert CA",
            datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC))
        self.assertEqual(osint_certs.cert_ca_type_classify(pem)["ca_type"], "public")
        root, _, _ = make_cert(
            "AC Raiz", "AC Raiz",
            datetime(2025, 1, 1, tzinfo=UTC), datetime(2035, 1, 1, tzinfo=UTC))
        self.assertEqual(osint_certs.cert_ca_type_classify(root)["ca_type"], "private")
        unknown, _, _ = make_cert(
            "example.com", "AC Teste",
            datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC))
        self.assertEqual(osint_certs.cert_ca_type_classify(unknown)["ca_type"], "unknown")


class CertKeyAuditTests(unittest.TestCase):
    def test_key_algorithm_audit_rsa_ok(self):
        audit = osint_certs.cert_key_algorithm_audit(leaf_pem())
        self.assertEqual(audit["algorithm"], "RSA")
        self.assertEqual(audit["bits"], 2048)
        self.assertEqual(audit["assessment"], "ok")

    def test_key_algorithm_audit_rsa_fraco(self):
        pem, _, _ = make_cert(
            "example.com", "AC Teste",
            datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC),
            key="rsa1024")
        audit = osint_certs.cert_key_algorithm_audit(pem)
        self.assertEqual(audit["assessment"], "weak")
        self.assertEqual(audit["bits"], 1024)

    def test_key_algorithm_audit_ec(self):
        pem, _, _ = make_cert(
            "example.com", "AC Teste",
            datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC),
            key="ec256")
        self.assertEqual(osint_certs.cert_key_algorithm_audit(pem)["assessment"], "ok")
        pem192, _, _ = make_cert(
            "example.com", "AC Teste",
            datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC),
            key="ec192")
        self.assertEqual(osint_certs.cert_key_algorithm_audit(pem192)["assessment"], "weak")

    def test_signature_algorithm_audit(self):
        ok = osint_certs.cert_signature_algorithm_audit(leaf_pem())
        self.assertEqual(ok["assessment"], "ok")
        self.assertFalse(ok["weak"])
        pem, _, _ = make_cert(
            "example.com", "AC Teste",
            datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC),
            sig="1.2.840.113549.1.1.5")
        weak = osint_certs.cert_signature_algorithm_audit(pem)
        self.assertTrue(weak["weak"])
        self.assertTrue(weak["deprecated"])
        self.assertIn("sha1", weak["algorithm"].lower())


class CertExtensionTests(unittest.TestCase):
    def test_extension_inventory(self):
        inventory = osint_certs.cert_extension_inventory(leaf_pem())
        self.assertEqual(inventory["count"], 6)
        self.assertIn("subjectAltName", inventory["present"])
        self.assertIn("signedCertificateTimestampList", inventory["present"])
        self.assertIn("keyUsage", inventory["present"])
        self.assertFalse(inventory["is_ca"])
        self.assertEqual(inventory["key_usage"], ["digitalSignature", "keyEncipherment"])
        self.assertEqual(inventory["extended_key_usage"], ["serverAuth"])

    def test_key_usage_audit_folha_ok(self):
        audit = osint_certs.cert_key_usage_audit(
            leaf_pem(), expected=["digitalSignature", "keyEncipherment"])
        self.assertTrue(audit["ok"])
        self.assertTrue(audit["matches_expected"])
        self.assertEqual(audit["missing_expected"], [])

    def test_key_usage_audit_ca_ok_e_folha_sem_assinatura(self):
        root, _, _ = make_cert(
            "AC Raiz", "AC Raiz",
            datetime(2025, 1, 1, tzinfo=UTC), datetime(2035, 1, 1, tzinfo=UTC),
            exts=[_bc_ext(True), _ku_ext(0x86)])
        audit = osint_certs.cert_key_usage_audit(root)
        self.assertTrue(audit["is_ca"])
        self.assertTrue(audit["ok"])
        pem, _, _ = make_cert(
            "example.com", "AC Teste",
            datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC),
            exts=[_ku_ext(0x20)])
        audit = osint_certs.cert_key_usage_audit(pem, expected=["digitalSignature"])
        self.assertFalse(audit["ok"])
        self.assertEqual(audit["missing_expected"], ["digitalSignature"])

    def test_key_usage_audit_expected_invalido(self):
        with self.assertRaises(ValidationError):
            osint_certs.cert_key_usage_audit(leaf_pem(), expected="digitalSignature")


class CertSanTests(unittest.TestCase):
    def test_san_inventory(self):
        inventory = osint_certs.cert_san_inventory(leaf_pem())
        self.assertEqual(inventory["by_type"], {"dns": 3, "ip": 1, "email": 0, "uri": 0})
        self.assertEqual(inventory["total"], 4)
        self.assertIn("192.0.2.1", inventory["ip"])

    def test_san_wildcard_count(self):
        result = osint_certs.cert_san_wildcard_count(leaf_pem())
        self.assertEqual(result["wildcard_count"], 1)
        self.assertEqual(result["wildcards"], ["*.static.example.com"])
        self.assertAlmostEqual(result["wildcard_ratio"], 1 / 3)

    def test_san_depth_profile(self):
        profile = osint_certs.cert_san_depth_profile(leaf_pem())
        self.assertEqual(profile["max_depth"], 3)
        self.assertEqual(profile["min_depth"], 3)
        self.assertEqual(profile["depths"], {"3": 3})
        self.assertAlmostEqual(profile["avg_depth"], 3.0)

    def test_san_sem_san(self):
        pem, _, _ = make_cert(
            "example.com", "AC Teste",
            datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC))
        self.assertEqual(osint_certs.cert_san_inventory(pem)["total"], 0)
        self.assertEqual(osint_certs.cert_san_wildcard_count(pem)["wildcard_count"], 0)
        self.assertEqual(osint_certs.cert_san_depth_profile(pem)["max_depth"], 0)


class CertCtTests(unittest.TestCase):
    def test_transparency_scts(self):
        result = osint_certs.cert_transparency_scts(leaf_pem())
        self.assertEqual(result["count"], 2)
        self.assertTrue(result["embedded"])
        self.assertEqual(result["distinct_logs"], 2)
        self.assertEqual(result["scts"][0]["log_id"], "aa" * 32)
        self.assertEqual(result["scts"][0]["timestamp"], "2026-01-01T00:00:00+00:00")

    def test_transparency_scts_sem_extensao(self):
        pem, _, _ = make_cert(
            "example.com", "AC Teste",
            datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC))
        result = osint_certs.cert_transparency_scts(pem)
        self.assertEqual(result["count"], 0)
        self.assertFalse(result["embedded"])

    def test_ct_log_coverage(self):
        coverage = osint_certs.cert_ct_log_coverage(leaf_pem())
        self.assertEqual(coverage["coverage"], "multiple")
        self.assertTrue(coverage["meets_minimum"])
        single, _, _ = make_cert(
            "example.com", "AC Teste",
            datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC),
            exts=[_sct_ext([_sct_entry(0xAA, 1767225600000)])])
        coverage = osint_certs.cert_ct_log_coverage(single)
        self.assertEqual(coverage["coverage"], "single")
        self.assertFalse(coverage["meets_minimum"])


class CertRevocationFingerprintTests(unittest.TestCase):
    def test_revocation_status_hint(self):
        self.assertEqual(
            osint_certs.cert_revocation_status_hint({"ocsp_status": "revoked"})["status"], "revoked")
        self.assertEqual(
            osint_certs.cert_revocation_status_hint({"ocsp_status": "good"})["status"], "good")
        self.assertEqual(
            osint_certs.cert_revocation_status_hint({})["status"], "unknown")
        result = osint_certs.cert_revocation_status_hint(
            {"serial": "ab12", "crl_revoked_serials": ["AB12"]})
        self.assertEqual(result["status"], "revoked")

    def test_revocation_status_hint_entrada_invalida(self):
        with self.assertRaises(ValidationError):
            osint_certs.cert_revocation_status_hint("revogado")
        with self.assertRaises(ValidationError):
            osint_certs.cert_revocation_status_hint({"crl_revoked_serials": "ab12"})

    def test_ocsp_e_crl_url_extract(self):
        self.assertEqual(
            osint_certs.cert_ocsp_url_extract(leaf_pem())["ocsp_urls"],
            ["http://ocsp.example.com"])
        self.assertEqual(
            osint_certs.cert_crl_url_extract(leaf_pem())["crl_urls"],
            ["http://crl.example.com/ca.crl"])
        pem, _, _ = make_cert(
            "example.com", "AC Teste",
            datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC))
        self.assertEqual(osint_certs.cert_ocsp_url_extract(pem)["count"], 0)

    def test_fingerprints(self):
        pem, der, _ = make_cert(
            "example.com", "AC Teste",
            datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC))
        sha1 = osint_certs.cert_fingerprint_sha1(pem)
        self.assertEqual(sha1["sha1"], hashlib.sha1(der).hexdigest())
        self.assertEqual(len(sha1["fingerprint"]), 40)
        md5 = osint_certs.cert_fingerprint_md5(pem)
        self.assertEqual(md5["md5"], hashlib.md5(der).hexdigest())
        self.assertEqual(len(md5["fingerprint"]), 32)


# ---------------------------------------------------------------------------
# Certificados: crt.sh, cobertura, cadeia, CAA, entrada CT e reuso


class CertCrtshTests(unittest.TestCase):
    def test_issuer_change_detect(self):
        result = osint_certs.cert_issuer_change_detect("example.com", fake_fetch_crtsh)
        self.assertEqual(result["change_count"], 2)
        self.assertEqual(result["changes"][0]["from"], "C=US, O=Let's Encrypt, CN=R3")
        self.assertTrue("DigiCert" in result["changes"][0]["to"])
        self.assertEqual(result["total_certificates"], 3)

    def test_issuer_change_detect_dominio_invalido(self):
        with self.assertRaises(ValidationError):
            osint_certs.cert_issuer_change_detect("não é domínio", fake_fetch_crtsh)

    def test_renewal_pattern(self):
        result = osint_certs.cert_renewal_pattern("example.com", fake_fetch_crtsh)
        self.assertEqual(result["intervals_days"], [156, 259])
        self.assertAlmostEqual(result["avg_interval_days"], 207.5)
        self.assertEqual(result["overlap_count"], 1)
        self.assertEqual(result["overlaps"][0]["overlap_days"], 106)

    def test_overlap_detect(self):
        result = osint_certs.cert_overlap_detect("example.com", fake_fetch_crtsh)
        self.assertTrue(result["has_overlap"])
        self.assertEqual(result["overlap_count"], 1)
        self.assertEqual(result["overlapping_pairs"][0]["overlap_days"], 90)
        self.assertEqual(result["overlapping_pairs"][0]["id_a"], 2)
        self.assertEqual(result["overlapping_pairs"][0]["id_b"], 3)

    def test_misissuance_hint_com_esperados(self):
        result = osint_certs.cert_misissuance_hint(
            "example.com", expected_issuers=["Let's Encrypt"], fetcher=fake_fetch_crtsh)
        self.assertEqual(result["suspicious_count"], 2)
        self.assertIn("outro.com", result["foreign_names"])
        self.assertTrue(any("DigiCert" in name for name in result["unexpected_issuers"]))

    def test_misissuance_hint_sem_esperados(self):
        result = osint_certs.cert_misissuance_hint("example.com", fetcher=fake_fetch_crtsh)
        self.assertEqual(result["suspicious_count"], 1)
        self.assertEqual(result["suspicious"][0]["id"], 1)

    def test_misissuance_hint_esperados_invalidos(self):
        with self.assertRaises(ValidationError):
            osint_certs.cert_misissuance_hint(
                "example.com", expected_issuers="Let's Encrypt", fetcher=fake_fetch_crtsh)

    def test_domain_coverage_map(self):
        result = osint_certs.cert_domain_coverage_map(
            leaf_pem(),
            ["www.example.com", "api.example.com", "x.static.example.com",
             "a.b.static.example.com", "outro.com"])
        self.assertEqual(result["covered"],
                         ["www.example.com", "api.example.com", "x.static.example.com"])
        self.assertEqual(result["uncovered"], ["a.b.static.example.com", "outro.com"])
        self.assertAlmostEqual(result["coverage_ratio"], 0.6)

    def test_domain_coverage_map_hostnames_invalidos(self):
        with self.assertRaises(ValidationError):
            osint_certs.cert_domain_coverage_map(leaf_pem(), "www.example.com")

    def test_ct_volume_profile(self):
        result = osint_certs.cert_ct_volume_profile("example.com", fake_fetch_crtsh)
        self.assertEqual(result["by_month"], {"2025-01": 1, "2025-06": 1, "2026-03": 1})
        self.assertEqual(result["total"], 3)
        self.assertEqual(result["months"], 3)
        self.assertEqual(result["peak_count"], 1)

    def test_crtsh_429_vira_network_error(self):
        fake_fetch_crtsh.status = 429
        try:
            with self.assertRaises(NetworkError):
                osint_certs.cert_issuer_change_detect("example.com", fake_fetch_crtsh)
        finally:
            fake_fetch_crtsh.status = 200


class CertChainCaaTests(unittest.TestCase):
    def test_wildcard_scope_audit(self):
        result = osint_certs.cert_wildcard_scope_audit(
            leaf_pem(),
            ["x.static.example.com", "a.b.static.example.com", "static.example.com"])
        self.assertEqual(result["wildcards"], ["*.static.example.com"])
        self.assertEqual(result["covered"], ["x.static.example.com"])
        self.assertEqual(result["uncovered"],
                         ["a.b.static.example.com", "static.example.com"])
        self.assertFalse(result["scope"][0]["covers_apex"])

    def test_expired_chain_detect(self):
        expired, _, _ = make_cert(
            "www.example.com", "AC Raiz",
            datetime(2025, 1, 1, tzinfo=UTC), datetime(2025, 6, 1, tzinfo=UTC))
        root, _, _ = make_cert(
            "AC Raiz", "AC Raiz",
            datetime(2025, 1, 1, tzinfo=UTC), datetime(2035, 1, 1, tzinfo=UTC))
        result = osint_certs.cert_expired_chain_detect(
            expired + root, now=datetime(2026, 1, 1, tzinfo=UTC))
        self.assertTrue(result["has_expired"])
        self.assertFalse(result["chain_valid"])
        self.assertEqual(result["expired_count"], 1)
        self.assertEqual(result["expired"][0]["subject"], "CN=www.example.com")
        ok = osint_certs.cert_expired_chain_detect(
            leaf_pem() + root, now=datetime(2026, 2, 1, tzinfo=UTC))
        self.assertTrue(ok["chain_valid"])

    def test_self_signed_detect(self):
        root, _, _ = make_cert(
            "AC Raiz", "AC Raiz",
            datetime(2025, 1, 1, tzinfo=UTC), datetime(2035, 1, 1, tzinfo=UTC))
        self.assertTrue(osint_certs.cert_self_signed_detect(root)["self_signed"])
        self.assertFalse(osint_certs.cert_self_signed_detect(leaf_pem())["self_signed"])

    def test_caa_mismatch_detect(self):
        ok = osint_certs.cert_caa_mismatch_detect(
            "example.com", ['0 issue "letsencrypt.org"'], cert_pem=leaf_pem())
        self.assertFalse(ok["mismatch"])
        self.assertTrue(ok["allowed"])
        bad = osint_certs.cert_caa_mismatch_detect(
            "example.com", ['0 issue "digicert.com"'], cert_pem=leaf_pem())
        self.assertTrue(bad["mismatch"])
        self.assertFalse(bad["allowed"])
        self.assertEqual(bad["issuer_caa_domain"], "letsencrypt.org")

    def test_caa_mismatch_detect_sem_caa_e_dict(self):
        result = osint_certs.cert_caa_mismatch_detect(
            "example.com", [], cert_pem=leaf_pem())
        self.assertFalse(result["mismatch"])
        self.assertTrue(result["allowed"])
        result = osint_certs.cert_caa_mismatch_detect(
            "example.com",
            [{"tag": "issue", "value": "letsencrypt.org"}],
            cert_pem=leaf_pem())
        self.assertFalse(result["mismatch"])
        self.assertEqual(result["caa_issue"], ["letsencrypt.org"])

    def test_caa_mismatch_detect_registro_invalido(self):
        with self.assertRaises(ValidationError):
            osint_certs.cert_caa_mismatch_detect("example.com", ["invalido"], cert_pem=leaf_pem())

    def test_ct_log_entry_parse(self):
        pem, der, _ = make_cert(
            "www.example.com", "AC Teste",
            datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC))
        timestamp_ms = 1768435200000
        leaf_input = (
            bytes([0, 0])
            + timestamp_ms.to_bytes(8, "big")
            + (0).to_bytes(2, "big")
            + len(der).to_bytes(3, "big")
            + der
        )
        entry = {"leaf_input": base64.b64encode(leaf_input).decode("ascii")}
        result = osint_certs.cert_ct_log_entry_parse(entry)
        self.assertEqual(result["leaf_type_name"], "x509_entry")
        self.assertEqual(result["timestamp"], "2026-01-15T00:00:00+00:00")
        self.assertEqual(result["certificate_sha256"], hashlib.sha256(der).hexdigest())
        self.assertEqual(result["subject"], "CN=www.example.com")

    def test_ct_log_entry_parse_invalida(self):
        with self.assertRaises(ValidationError):
            osint_certs.cert_ct_log_entry_parse({})
        with self.assertRaises(ValidationError):
            osint_certs.cert_ct_log_entry_parse({"leaf_input": "@@@ não é base64"})
        with self.assertRaises(ValidationError):
            osint_certs.cert_ct_log_entry_parse(b"\x00\x00\x00")

    def test_key_reuse_detect(self):
        pem_a, _, _ = make_cert(
            "www.example.com", "AC Teste",
            datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC),
            key="rsa2048")
        pem_b, _, _ = make_cert(
            "api.example.com", "AC Teste",
            datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC),
            key="rsa2048")
        result = osint_certs.cert_key_reuse_detect([pem_a, pem_b])
        self.assertTrue(result["reuse_detected"])
        self.assertEqual(result["unique_keys"], 1)
        self.assertEqual(len(result["reused"][0]["subjects"]), 2)
        pem_ec, _, _ = make_cert(
            "api.example.com", "AC Teste",
            datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC),
            key="ec256")
        result = osint_certs.cert_key_reuse_detect([pem_a, pem_ec])
        self.assertFalse(result["reuse_detected"])
        self.assertEqual(result["unique_keys"], 2)

    def test_key_reuse_detect_lista_vazia(self):
        with self.assertRaises(ValidationError):
            osint_certs.cert_key_reuse_detect([])


if __name__ == "__main__":
    unittest.main()
