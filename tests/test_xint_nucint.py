"""Testes de xint_nucint — fontes nucleares (NUCINT).

Fixtures sintéticas em memória, sem rede ao vivo: o fetcher é passado
por parâmetro (stubs que devolvem FetchResult prontos).
"""

from __future__ import annotations

import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import xint_nucint as nuc
from garbage_intel.net import FetchResult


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


_INIS_RECORD = {
    "id": "9ste1-5bp20",
    "metadata": {
        "title": "Nuclear fuel research",
        "creators": [
            {"person_or_org": {"type": "personal", "name": "D'Hondt, P"}},
            {"person_or_org": {"type": "organizational", "name": "SCK-CEN, Mol (Belgium)"}},
        ],
        "description": "Various aspects related to nuclear fuel.",
        "publication_date": "1998",
        "publisher": "Belgian Nuclear Research Center SCK-CEN, Mol",
        "resource_type": {"id": "other", "title": {"en": "Miscellaneous"}},
        "custom_fields": {
            "iaea:country": {"id": "be", "title": {"en": "Belgium"}},
            "iaea:subject_category": [{"id": "S21", "title": {"en": "SPECIFIC NUCLEAR REACTORS AND ASSOCIATED PLANTS"}}],
            "iaea:report_number": "INIS-BE--0005",
            "iaea:rn": "32053241",
        },
    },
    "files": {
        "count": 1,
        "entries": {"32053241.pdf": {"size": 131764}},
    },
    "links": {"self_html": "https://inis.iaea.org/records/9ste1-5bp20"},
}

_PRIS_HTML = """<html><body><table>
<tr><th>Country</th><th>Reactor</th><th>Type</th><th>Model</th><th>Status</th><th>Reference Unit Power [MW]</th></tr>
<tr><td>Brazil</td><td>ANGRA-1</td><td>PWR</td><td>WH 2LP (DRYAMB)</td><td>Operational</td><td>640</td></tr>
<tr><td>Brazil</td><td>ANGRA-2</td><td>PWR</td><td>KWU</td><td>Operational</td><td>1275</td></tr>
<tr><td>Brazil</td><td>ANGRA-3</td><td>PWR</td><td>KWU</td><td>Under Construction</td><td>1275</td></tr>
<tr><td>France</td><td>FLAMANVILLE-3</td><td>PWR</td><td>EPR</td><td>Operational</td><td>1600</td></tr>
</table></body></html>""".encode("utf-8")

_SAFECAST = [
    {
        "id": 1,
        "value": 0.12,
        "unit": "usv",
        "latitude": -22.91,
        "longitude": -43.21,
        "captured_at": "2026-12-06T10:00:00Z",
        "device_id": 42,
        "location_name": "Rio de Janeiro",
        "height": 1.0,
    },
    {
        "id": 2,
        "value": 0.15,
        "unit": "usv",
        "latitude": -22.95,
        "longitude": -43.30,
        "captured_at": "2026-12-06T11:00:00Z",
        "device_id": 43,
        "location_name": "Niterói",
        "height": 1.0,
    },
]


class INISTests(unittest.TestCase):
    def test_search_sucesso(self):
        payload = {"hits": {"total": 1, "hits": [_INIS_RECORD]}}
        stub = _Stub(_result(200, _json_body(payload)))
        out = nuc.nucint_inis_search("nuclear fuel", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        record = out["records"][0]
        self.assertEqual(record["id"], "9ste1-5bp20")
        self.assertEqual(record["title"], "Nuclear fuel research")
        self.assertEqual(record["creators"], ["D'Hondt, P", "SCK-CEN, Mol (Belgium)"])
        self.assertEqual(record["country"], "Belgium")
        self.assertEqual(record["report_number"], "INIS-BE--0005")
        self.assertEqual(record["file_count"], 1)
        self.assertIn("inis.iaea.org/api/records", stub.calls[0]["url"])
        self.assertEqual(stub.calls[0]["allowed_hosts"], ("inis.iaea.org",))

    def test_record_sucesso(self):
        stub = _Stub(_result(200, _json_body(_INIS_RECORD)))
        out = nuc.nucint_inis_record("9ste1-5bp20", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["record"]["inis_rn"], "32053241")
        self.assertEqual(
            out["record"]["subjects"],
            ["SPECIFIC NUCLEAR REACTORS AND ASSOCIATED PLANTS"],
        )
        self.assertEqual(out["record"]["files"], [{"key": "32053241.pdf", "size": 131764}])
        self.assertIn("inis.iaea.org/api/records/9ste1-5bp20", stub.calls[0]["url"])

    def test_record_id_invalido(self):
        with self.assertRaises(ValidationError):
            nuc.nucint_inis_record("abc")

    def test_search_404(self):
        stub = _Stub(_result(404, b"{}"))
        out = nuc.nucint_inis_search("x", fetcher=stub)
        self.assertFalse(out["ok"])


class PRISTests(unittest.TestCase):
    def test_reactors_por_pais(self):
        stub = _Stub(_result(200, _PRIS_HTML))
        out = nuc.nucint_pris_reactors("Brazil", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["reactors"]), 3)
        self.assertEqual(out["reactors"][0]["reactor"], "ANGRA-1")
        self.assertEqual(out["reactors"][0]["type"], "PWR")
        self.assertEqual(out["reactors"][0]["reference_power_mwe"], 640.0)
        self.assertIn("pris.iaea.org", stub.calls[0]["url"])

    def test_reactors_com_status(self):
        stub = _Stub(_result(200, _PRIS_HTML))
        out = nuc.nucint_pris_reactors("Brazil", status="Operational", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["reactors"]), 2)
        self.assertEqual(
            [r["reactor"] for r in out["reactors"]], ["ANGRA-1", "ANGRA-2"]
        )

    def test_reactors_por_codigo(self):
        stub = _Stub(_result(200, _PRIS_HTML))
        out = nuc.nucint_pris_reactors("BR", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["reactors"]), 3)

    def test_reactors_sem_tabela(self):
        stub = _Stub(_result(200, b"<html><body><p>sem tabela</p></body></html>"))
        out = nuc.nucint_pris_reactors("Brazil", fetcher=stub)
        self.assertFalse(out["ok"])


class SafecastTests(unittest.TestCase):
    def test_measurements_sucesso(self):
        stub = _Stub(_result(200, _json_body(_SAFECAST)))
        out = nuc.nucint_safecast_measurements(-22.9, -43.2, distance_km=25, fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["measurements"]), 2)
        self.assertEqual(out["measurements"][0]["value"], 0.12)
        self.assertEqual(out["measurements"][0]["unit"], "usv")
        self.assertIn("api.safecast.org/measurements.json", stub.calls[0]["url"])
        self.assertIn("distance=25.0", stub.calls[0]["url"])

    def test_measurements_coordenada_invalida(self):
        with self.assertRaises(ValidationError):
            nuc.nucint_safecast_measurements(100, -43.2)

    def test_near_ordena_por_distancia(self):
        stub = _Stub(_result(200, _json_body(_SAFECAST)))
        out = nuc.nucint_safecast_near(-22.9, -43.2, distance_km=25, fetcher=stub)
        self.assertTrue(out["ok"])
        nearest = out["nearest"]
        self.assertEqual(len(nearest), 2)
        # A primeira medição está a ~1 km; a segunda, a ~10 km.
        self.assertEqual(nearest[0]["id"], 1)
        self.assertLess(nearest[0]["distance_km"], 2.0)
        self.assertGreater(nearest[1]["distance_km"], 5.0)
        self.assertLess(nearest[0]["distance_km"], nearest[1]["distance_km"])

    def test_near_distancia_invalida(self):
        with self.assertRaises(ValidationError):
            nuc.nucint_safecast_near(-22.9, -43.2, distance_km=0)


class SourcesTests(unittest.TestCase):
    def test_sources_cobrem_funcoes(self):
        listed = {fn for info in nuc.SOURCES.values() for fn in info["functions"]}
        self.assertEqual(listed, set(nuc.__all__))


if __name__ == "__main__":
    unittest.main()
