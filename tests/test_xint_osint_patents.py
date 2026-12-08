"""Testes de xint_osint_patents — patentes e marcas.

Fixtures sintéticas em memória, sem rede ao vivo: o FETCH do módulo é
trocado por stubs que devolvem FetchResult prontos.
"""

from __future__ import annotations

import io
import json
import unittest
import zipfile

from garbage_intel.errors import ValidationError
from garbage_intel.modules import xint_osint_patents as patents
from garbage_intel.net import FetchResult, NetworkError


def _result(status: int = 200, body: bytes = b"{}", headers: dict | None = None) -> FetchResult:
    """Monta um FetchResult sintético."""
    return FetchResult(
        url="https://exemplo.test/",
        final_url="https://exemplo.test/",
        status=status,
        headers=headers or {},
        body=body,
        sha256="",
        address="127.0.0.1",
        elapsed_ms=1,
    )


def _json_body(payload) -> bytes:
    """Serializa um payload JSON para bytes."""
    return json.dumps(payload).encode("utf-8")


class _RouteStub:
    """Stub de fetcher: escolhe a resposta pela substring da URL."""

    def __init__(self, routes: dict[str, FetchResult]):
        self.routes = routes
        self.calls: list[dict] = []

    def __call__(self, url, **kwargs):
        self.calls.append({"url": url, **kwargs})
        for needle, result in self.routes.items():
            if needle in url:
                return result
        raise AssertionError(f"URL sem fixture: {url}")


_WIPO = {
    "results": [
        {
            "mark": "MARCA TESTE",
            "holder": "Empresa Teste Ltda",
            "country": "BR",
            "status": "Registered",
            "classes": ["9", "42"],
            "number": "123456",
        }
    ]
}

_EUIPO = {
    "results": [
        {
            "mark": "MARCA UE",
            "holder": "Titular UE",
            "status": "Registered",
            "classes": ["25"],
            "filing_date": "2020-01-10",
            "registration_date": "2020-08-15",
            "number": "018123456",
        }
    ]
}

_CKAN = {
    "result": {
        "results": [
            {
                "resources": [
                    {"format": "CSV", "url": "https://dados.gov.br/inpi/marcas.csv"},
                ]
            }
        ]
    }
}

_INPI_CSV = (
    "numero;marca;titular;status;tipo\n"
    "123;MARCA TESTE;Empresa Teste Ltda;Vigente;Marca\n"
    "456;OUTRA;Outra Empresa;Extinta;Marca\n"
).encode("utf-8")


def _zip_csv() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("marcas.csv", _INPI_CSV.decode("utf-8"))
    return buf.getvalue()


class WipoTest(unittest.TestCase):
    """Busca de marcas no WIPO Global Brand Database."""

    def test_search_ok(self):
        stub = _RouteStub({"branddb.wipo.int": _result(body=_json_body(_WIPO))})
        out = patents.osint_patent_wipo_brand_search("marca teste", pais="BR", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["marcas"][0]["marca"], "MARCA TESTE")
        self.assertEqual(out["marcas"][0]["pais"], "BR")
        self.assertEqual(out["marcas"][0]["classes"], ["9", "42"])
        self.assertEqual(stub.calls[0]["method"], "POST")

    def test_pais_invalido(self):
        with self.assertRaises(ValidationError):
            patents.osint_patent_wipo_brand_search("x", pais="BRA")

    def test_404(self):
        stub = _RouteStub({"branddb.wipo.int": _result(status=404, body=b"")})
        out = patents.osint_patent_wipo_brand_search("x", fetcher=stub)
        self.assertFalse(out["ok"])


class EuipoTest(unittest.TestCase):
    """Busca de marcas da UE no EUIPO."""

    def test_search_ok(self):
        stub = _RouteStub({"euipo.europa.eu": _result(body=_json_body(_EUIPO))})
        out = patents.osint_patent_euipo_tm_search(
            "marca ue", titular="Titular UE", status="Registered", fetcher=stub,
        )
        self.assertTrue(out["ok"])
        self.assertEqual(out["marcas"][0]["marca"], "MARCA UE")
        self.assertEqual(out["marcas"][0]["data_registro"], "2020-08-15")
        self.assertIn("holder=Titular+UE", stub.calls[0]["url"])

    def test_rede_falha(self):
        class _Raising:
            def __call__(self, url, **kwargs):
                raise NetworkError("tempo esgotado")

        out = patents.osint_patent_euipo_tm_search("x", fetcher=_Raising())
        self.assertFalse(out["ok"])
        self.assertIn("erro de rede", out["error"])


class InpiTest(unittest.TestCase):
    """Busca no dataset aberto do INPI."""

    def test_url_direta_csv(self):
        stub = _RouteStub({"marcas.csv": _result(body=_INPI_CSV)})
        out = patents.osint_patent_inpi_br_dataset(
            "marca teste", url_recurso="https://dados.gov.br/inpi/marcas.csv", fetcher=stub,
        )
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["registros"][0]["titular"], "Empresa Teste Ltda")
        self.assertEqual(out["registros"][0]["status"], "Vigente")

    def test_url_direta_zip(self):
        stub = _RouteStub({"marcas.zip": _result(body=_zip_csv())})
        out = patents.osint_patent_inpi_br_dataset(
            "outra", url_recurso="https://dados.gov.br/inpi/marcas.zip", fetcher=stub,
        )
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["registros"][0]["marca"], "OUTRA")

    def test_descoberta_ckan(self):
        stub = _RouteStub({
            "package_search": _result(body=_json_body(_CKAN)),
            "marcas.csv": _result(body=_INPI_CSV),
        })
        out = patents.osint_patent_inpi_br_dataset("marca teste", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)

    def test_sem_resultado(self):
        stub = _RouteStub({"marcas.csv": _result(body=_INPI_CSV)})
        out = patents.osint_patent_inpi_br_dataset(
            "inexistente", url_recurso="https://dados.gov.br/inpi/marcas.csv", fetcher=stub,
        )
        self.assertTrue(out["ok"])
        self.assertEqual(out["registros"], [])

    def test_ckan_sem_recurso(self):
        stub = _RouteStub({"package_search": _result(body=_json_body({"result": {"results": []}}))})
        out = patents.osint_patent_inpi_br_dataset("x", fetcher=stub)
        self.assertFalse(out["ok"])


if __name__ == "__main__":
    unittest.main()
