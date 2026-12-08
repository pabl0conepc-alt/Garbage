"""Testes de xint_polint — fontes parlamentares e de democracia (POLINT).

Fixtures sintéticas em memória, sem rede ao vivo: o fetcher é passado
por parâmetro (stubs que devolvem FetchResult prontos).
"""

from __future__ import annotations

import io
import json
import unittest
import zipfile

from garbage_intel.errors import ValidationError
from garbage_intel.modules import xint_polint as pol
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


class _Stub:
    """Stub de fetcher: devolve sempre o mesmo FetchResult e grava a chamada."""

    def __init__(self, result: FetchResult):
        self.result = result
        self.calls: list[dict] = []

    def __call__(self, url, **kwargs):
        self.calls.append({"url": url, **kwargs})
        return self.result


def _vdem_zip_bytes() -> bytes:
    """Monta um ZIP sintético do dataset V-Dem Country-Year Core."""
    csv_text = (
        "country_text_id,country_name,year,v2x_polyarchy,v2x_libdem,v2x_partipdem,v2x_delibdem,v2x_egaldem\n"
        "BRA,Brazil,2023,0.65,0.55,0.40,0.50,0.45\n"
        "BRA,Brazil,2024,0.66,0.56,0.41,0.51,0.46\n"
        "USA,United States of America,2024,0.85,0.80,0.60,0.70,0.65\n"
    )
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("V-Dem-CY-Core-v16.csv", csv_text)
    return buffer.getvalue()


_BILL = {
    "number": "C-6",
    "session": "44-1",
    "name": "An Act to amend the Aeronautics Act",
    "short_title": "Aeronautics Act amendments",
    "sponsor": {"name": "Lawrence Cannon", "url": "/politicians/lawrence-cannon/"},
    "status": "Royal Assent",
    "introduced": "2021-11-22",
    "url": "/bills/44-1/C-6/",
}

_PARLINE_HTML = """<html><head><title>Chamber</title></head><body>
<div class="content">
Parliament name National Congress
Chamber name Chamber of Deputies
Structure of parliament Bicameral
Chamber status Official
Parliamentary term (years) 4
Statutory number of members 513
Current number of members 513
Percentage of women 17.7%
Speaker Arthur Lira
</div></body></html>""".encode("utf-8")


class OpenParliamentTests(unittest.TestCase):
    def test_bill_por_numero_e_sessao(self):
        stub = _Stub(_result(200, _json_body(_BILL)))
        out = pol.polint_openparliament_bill("C-6", session="44-1", fetcher=stub)
        self.assertTrue(out["ok"])
        bill = out["bills"][0]
        self.assertEqual(bill["number"], "C-6")
        self.assertEqual(bill["sponsor"], "Lawrence Cannon")
        self.assertEqual(bill["status"], "Royal Assent")
        self.assertIn("api.openparliament.ca/bills/44-1/C-6/", stub.calls[0]["url"])

    def test_bill_por_termo_filtra_lista(self):
        payload = {
            "objects": [
                _BILL,
                {
                    "number": "C-10",
                    "session": "44-1",
                    "name": "An Act respecting broadcasting",
                    "sponsor": {"name": "Outra Pessoa"},
                    "status": "Second reading",
                    "introduced": "2022-01-01",
                    "url": "/bills/44-1/C-10/",
                },
            ]
        }
        stub = _Stub(_result(200, _json_body(payload)))
        out = pol.polint_openparliament_bill("aeronautics", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["bills"]), 1)
        self.assertEqual(out["bills"][0]["number"], "C-6")

    def test_bill_sessao_invalida(self):
        with self.assertRaises(ValidationError):
            pol.polint_openparliament_bill("C-6", session="44")

    def test_bill_404(self):
        stub = _Stub(_result(404, b"{}"))
        out = pol.polint_openparliament_bill("C-999", session="44-1", fetcher=stub)
        self.assertFalse(out["ok"])
        self.assertIn("404", out["error"])

    def test_mp_por_nome(self):
        payload = {
            "objects": [
                {
                    "name": "Justin Trudeau",
                    "slug": "justin-trudeau",
                    "party": "Liberal",
                    "riding": "Papineau",
                    "province": "QC",
                    "url": "/politicians/justin-trudeau/",
                    "current_member": True,
                    "memberships": [
                        {"label": "MP", "start_date": "2008-10-14", "end_date": None}
                    ],
                }
            ]
        }
        stub = _Stub(_result(200, _json_body(payload)))
        out = pol.polint_openparliament_mp("Trudeau", fetcher=stub)
        self.assertTrue(out["ok"])
        mp = out["politicians"][0]
        self.assertEqual(mp["name"], "Justin Trudeau")
        self.assertEqual(mp["party"], "Liberal")
        self.assertEqual(mp["riding"], "Papineau")
        self.assertEqual(mp["memberships"][0]["label"], "MP")
        self.assertIn("api.openparliament.ca/politicians/", stub.calls[0]["url"])
        self.assertEqual(stub.calls[0]["allowed_hosts"], ("api.openparliament.ca",))


class ParlineTests(unittest.TestCase):
    def test_chamber_sucesso(self):
        stub = _Stub(_result(200, _PARLINE_HTML))
        out = pol.polint_ipu_parline_chamber("BR-LC01", fetcher=stub)
        self.assertTrue(out["ok"])
        chamber = out["chamber"]
        self.assertEqual(chamber["parliament_name"], "National Congress")
        self.assertEqual(chamber["chamber_name"], "Chamber of Deputies")
        self.assertEqual(chamber["structure"], "Bicameral")
        self.assertEqual(chamber["term_years"], 4)
        self.assertEqual(chamber["statutory_members"], 513)
        self.assertEqual(chamber["current_members"], 513)
        self.assertEqual(chamber["women_percentage"], 17.7)
        self.assertEqual(chamber["speaker"], "Arthur Lira")
        self.assertIn("data.ipu.org/parliament/BR/BR-LC01/", stub.calls[0]["url"])

    def test_chamber_codigo_invalido(self):
        with self.assertRaises(ValidationError):
            pol.polint_ipu_parline_chamber("BR-1")

    def test_chamber_pagina_sem_campos(self):
        stub = _Stub(_result(200, b"<html><body><p>Nothing here</p></body></html>"))
        out = pol.polint_ipu_parline_chamber("BR-LC01", fetcher=stub)
        self.assertFalse(out["ok"])

    def test_chamber_erro_rede(self):
        class _Raising:
            def __call__(self, url, **kwargs):
                raise NetworkError("tempo esgotado")

        out = pol.polint_ipu_parline_chamber("BR-LC01", fetcher=_Raising())
        self.assertFalse(out["ok"])


class VDemTests(unittest.TestCase):
    def test_indicators_por_pais_e_ano(self):
        stub = _Stub(_result(200, _vdem_zip_bytes()))
        out = pol.polint_vdem_indicators("BRA", year=2024, fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["version"], 16)
        self.assertEqual(len(out["rows"]), 1)
        self.assertEqual(out["rows"][0]["year"], 2024)
        self.assertEqual(out["rows"][0]["indicators"]["v2x_polyarchy"], 0.66)
        self.assertIn("v-dem.net/media/datasets/V-Dem-CY-Core-v16.zip", stub.calls[0]["url"])

    def test_indicators_todos_os_anos(self):
        stub = _Stub(_result(200, _vdem_zip_bytes()))
        out = pol.polint_vdem_indicators("BRA", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual([r["year"] for r in out["rows"]], [2023, 2024])

    def test_indicators_por_nome_do_pais(self):
        stub = _Stub(_result(200, _vdem_zip_bytes()))
        out = pol.polint_vdem_indicators("Brazil", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["rows"]), 2)

    def test_indicators_indicador_invalido(self):
        with self.assertRaises(ValidationError):
            pol.polint_vdem_indicators("BRA", indicators=["v2x_polyarchy; DROP"])

    def test_indicators_zip_invalido(self):
        stub = _Stub(_result(200, b"nao e zip"))
        out = pol.polint_vdem_indicators("BRA", fetcher=stub)
        self.assertFalse(out["ok"])


class SourcesTests(unittest.TestCase):
    def test_sources_cobrem_funcoes(self):
        listed = {fn for info in pol.SOURCES.values() for fn in info["functions"]}
        self.assertEqual(listed, set(pol.__all__))


if __name__ == "__main__":
    unittest.main()
