"""HUMINT (fase *INT): Sessionize, Joind.in, Mobilizon, SpeakerDeck,
Papercall, ROR, HAL, The Org, Wellfound, Jusbrasil, CNJ, Reclame Aqui e
cruzamento de participantes — todos contra transportes simulados em
memória (sem rede ao vivo)."""

import hashlib
import json
import unittest
from unittest.mock import patch

from garbage_intel.errors import ValidationError
from garbage_intel.modules import xint_humint as humint
from garbage_intel.net import FetchResult, NetworkError


def result(url, status, body, headers=None):
    if isinstance(body, str):
        body = body.encode()
    return FetchResult(url, url, status, headers or {}, body, hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [])


def json_result(url, status, payload, headers=None):
    return result(url, status, json.dumps(payload), {"content-type": "application/json", **(headers or {})})


class Router:
    """Simula o FETCH: cada rota é (substring da URL, status, corpo).

    O corpo pode ser dict/list/str ou um callable(url, options) que
    devolve (status, corpo) — usado nos endpoints POST/GraphQL.
    """

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def __call__(self, url, **options):
        self.calls.append((url, options))
        for route in self.routes:
            needle, status, body = route[0], route[1], route[2]
            if needle in url:
                if callable(body):
                    status, body = body(url, options)
                if isinstance(body, (dict, list)):
                    return json_result(url, status, body)
                return result(url, status, body)
        return result(url, 404, b"")


SESSIONIZE_SPEAKER = {
    "id": "sp1", "fullName": "Fulana da Silva", "firstName": "Fulana",
    "lastName": "da Silva", "tagLine": "Engenheira de software",
    "bio": "Bio pública", "profilePicture": "https://example.com/foto.jpg",
    "links": [{"url": "https://example.com"}],
    "sessions": [{"id": "s1"}],
}

SESSIONIZE_SESSION = {
    "id": "s1", "title": "Palestra de teste", "description": "Descrição",
    "startsAt": "2024-06-01T10:00:00Z", "endsAt": "2024-06-01T11:00:00Z",
    "room": "Sala A", "roomId": 1, "category": {"name": "Tech"},
    "speakers": [{"id": "sp1"}], "isServiceSession": False,
    "isPlenumSession": False,
}

JOINDIN_EVENT = {
    "id": 10, "name": "Evento de teste", "description": "Descrição",
    "start_date": "2024-06-01", "end_date": "2024-06-02",
    "location": "São Paulo", "latitude": -23.5, "longitude": -46.6,
    "tags": ["php"], "talks_count": 5, "attendee_count": 100,
    "hosts": [{"host_name": "Fulano"}], "uri": "https://joind.in/event/10",
}

JOINDIN_TALK = {
    "id": 20, "talk_title": "Palestra de teste", "talk_description": "Descrição",
    "type": "Talk", "language": "pt", "duration": "45 min",
    "start_date": "2024-06-01T10:00:00", "slides_link": "https://example.com/slides",
    "average_rating": 4.5, "comments_count": 3,
    "speakers": [{"speaker_name": "Fulana da Silva"}],
}

SPEAKERDECK_PAGE = """<html><head><title>fulano (SpeakerDeck)</title></head><body>
<a href="/fulano/primeiro-deck">Primeiro Deck</a>
<a href="/fulano/segundo-deck">Segundo Deck</a>
</body></html>"""

PAPERCALL_PAGE = """<html><head><title>CFPs abertos</title></head><body>
<a href="/cfps/evento-a">Evento A</a>
<a href="/cfps/evento-b">Evento B</a>
</body></html>"""

ROR_ORG = {
    "id": "https://ror.org/02mhbdp94", "types": ["Education"],
    "names": [{"value": "Universidade de Teste", "types": ["ror_display", "preferred"]},
              {"value": "Test University", "types": ["alias"]}],
    "locations": [{"geonames_details": {"country_name": "Brasil"}}],
    "domains": ["teste.edu.br"], "links": ["https://teste.edu.br"],
    "status": "active", "established": 1960,
    "external_ids": {"GRID": {"preferred": "grid.123", "all": ["grid.123"]}},
}

HAL_DOC = {
    "docid": 12345, "halId_s": "hal-01234567", "title_s": "Documento de teste",
    "authFullName_s": ["Fulana da Silva"], "authIdHal_s": ["fulana-silva"],
    "producedDate_s": "2024-01-15", "docType_s": "ART",
    "abstract_s": "Resumo do documento", "uri_s": "https://hal.science/hal-01234567",
    "doiId_s": "10.1234/teste", "fileMain_s": "https://hal.science/hal-01234567/document.pdf",
    "instStructName_s": ["Universidade de Teste"],
}


def _mobilizon_route(url, options):
    body = options.get("body") or b""
    text = body.decode("utf-8", errors="replace")
    if "SearchEvents" in text:
        return 200, {"data": {"searchEvents": {"total": 1, "elements": [{
            "id": 1, "uuid": "uuid-1", "title": "Evento de teste",
            "description": "Descrição", "beginsOn": "2024-06-01T10:00:00Z",
            "endsOn": "2024-06-01T12:00:00Z", "status": "CONFIRMED",
            "physicalAddress": {"locality": "São Paulo", "country": "Brasil"},
            "organizerActor": {"preferredUsername": "org"},
            "participantStats": {"participant": 25}}]}}}
    if "SearchGroups" in text:
        return 200, {"data": {"searchGroups": {"total": 1, "elements": [{
            "id": 2, "preferredUsername": "grupo", "name": "Grupo de teste",
            "summary": "Resumo", "domain": "mobilizon.fr",
            "members": {"total": 30}}]}}}
    if "event(uuid" in text:
        return 200, {"data": {"event": {
            "id": 1, "uuid": "uuid-1", "title": "Evento de teste",
            "description": "Descrição", "beginsOn": "2024-06-01T10:00:00Z",
            "endsOn": "2024-06-01T12:00:00Z", "status": "CONFIRMED",
            "url": "https://mobilizon.fr/events/uuid-1", "onlineAddress": "",
            "physicalAddress": {"locality": "São Paulo", "country": "Brasil"},
            "organizerActor": {"preferredUsername": "org"},
            "participantStats": {"participant": 25, "going": 20},
            "tags": [{"slug": "tech", "title": "Tech"}]}}}
    return 200, {"data": {}}


EVENT_ID = "a" * 32

ROUTES = [
    # Sessionize — a view "All" devolve o documento completo.
    ("/view/All", 200, {"sessions": [SESSIONIZE_SESSION],
                        "speakers": [SESSIONIZE_SPEAKER],
                        "rooms": [{"id": 1, "name": "Sala A", "sort": 1}]}),
    ("/view/Speakers", 200, [SESSIONIZE_SPEAKER]),
    ("/view/Sessions", 200, [SESSIONIZE_SESSION]),
    ("/view/GridSmart", 200, [{"date": "2024-06-01", "rooms": [
        {"id": 1, "name": "Sala A", "sessions": [SESSIONIZE_SESSION]}]}]),
    # Joind.in
    ("api.joind.in/v2.1/events?", 200, {"events": [JOINDIN_EVENT]}),
    ("api.joind.in/v2.1/events/10/talks", 200, {"talks": [JOINDIN_TALK]}),
    ("api.joind.in/v2.1/events/10", 200, {"events": [JOINDIN_EVENT]}),
    ("api.joind.in/v2.1/talks/20/comments", 200, {"comments": [
        {"id": 1, "comment": "Ótima palestra", "rating": 5,
         "created_date": "2024-06-01", "user": {"username": "fulano"}}]}),
    ("api.joind.in/v2.1/talks/20", 200, {"talks": [JOINDIN_TALK]}),
    ("api.joind.in/v2.1/users/5/talks", 200, {"talks": [JOINDIN_TALK]}),
    ("api.joind.in/v2.1/users/5/hosted", 200, {"events": [JOINDIN_EVENT]}),
    # Mobilizon (POST GraphQL — o callable escolhe pela query)
    ("mobilizon.fr/api", 200, _mobilizon_route),
    ("instances.mobilizon.org/api/instances", 200, {"instances": [
        {"domain": "mobilizon.fr", "name": "Mobilizon FR", "users": 1000,
         "events": 50, "version": "4.0", "openRegistrations": True}]}),
    # SpeakerDeck / Papercall
    ("speakerdeck.com/fulano", 200, SPEAKERDECK_PAGE),
    ("speakerdeck.com/oembed.json", 200, {"title": "Deck de teste",
                                          "author_name": "Fulano",
                                          "author_url": "https://speakerdeck.com/fulano",
                                          "provider_name": "SpeakerDeck",
                                          "width": 640, "height": 360,
                                          "html": "<iframe></iframe>"}),
    ("www.papercall.io/cfps", 200, PAPERCALL_PAGE),
    # ROR
    ("api.ror.org/v2/organizations?query=", 200, {"number_of_results": 1,
                                                  "items": [ROR_ORG]}),
    ("api.ror.org/v2/organizations?affiliation=", 200, {"chosen": ROR_ORG,
                                                        "items": [ROR_ORG]}),
    ("api.ror.org/v2/organizations/02mhbdp94", 200, ROR_ORG),
    # HAL
    ("api.archives-ouvertes.fr/search/hal/?q=authFullName_s", 200, {
        "facet_counts": {"facet_fields": {"authFullName_s": ["Fulana da Silva", 12]}}}),
    ("api.archives-ouvertes.fr/search/hal/?q=halId_s", 200, {
        "response": {"numFound": 1, "docs": [HAL_DOC]}}),
    ("api.archives-ouvertes.fr/search/hal/?q=authIdHal_s", 200, {
        "response": {"numFound": 1, "docs": [HAL_DOC]}}),
]

CASES = [
    ("humint_sessionize_event_all", (EVENT_ID,), {}, {"ok": True, "sessions_count": 1, "speakers_count": 1, "rooms_count": 1}),
    ("humint_sessionize_event_speakers", (EVENT_ID,), {}, {"ok": True, "count": 1, "speakers.0.full_name": "Fulana da Silva"}),
    ("humint_sessionize_event_sessions", (EVENT_ID,), {}, {"ok": True, "count": 1, "sessions.0.title": "Palestra de teste"}),
    ("humint_sessionize_event_schedule_grid", (EVENT_ID,), {}, {"ok": True, "count": 1, "days.0.date": "2024-06-01"}),
    ("humint_sessionize_endpoint_url", (EVENT_ID, "GridSmart"), {}, {"ok": True, "url": f"https://sessionize.com/api/v2/{EVENT_ID}/view/GridSmart"}),
    ("humint_sessionize_speaker_profile_url", ("fulana-da-silva",), {}, {"ok": True, "url": "https://sessionize.com/fulana-da-silva"}),
    ("humint_joindin_events_list", (), {"filter": "hot"}, {"ok": True, "count": 1, "events.0.name": "Evento de teste"}),
    ("humint_joindin_event_detail", (10,), {}, {"ok": True, "name": "Evento de teste", "location": "São Paulo"}),
    ("humint_joindin_event_talks", (10,), {}, {"ok": True, "count": 1, "talks.0.average_rating": 4.5}),
    ("humint_joindin_talk_detail", (20,), {}, {"ok": True, "title": "Palestra de teste", "slides_link": "https://example.com/slides"}),
    ("humint_joindin_talk_comments", (20,), {}, {"ok": True, "count": 1, "comments.0.rating": 5}),
    ("humint_joindin_user_talks", (5,), {}, {"ok": True, "count": 1}),
    ("humint_joindin_user_events_hosted", (5,), {}, {"ok": True, "count": 1}),
    ("humint_mobilizon_events_search", (), {"term": "tech"}, {"ok": True, "count": 1, "total": 1, "events.0.title": "Evento de teste"}),
    ("humint_mobilizon_event_detail", ("uuid-1",), {}, {"ok": True, "title": "Evento de teste", "going": 20}),
    ("humint_mobilizon_groups_search", (), {"term": "grupo"}, {"ok": True, "count": 1, "groups.0.members": 30}),
    ("humint_mobilizon_instances_list", (), {}, {"ok": True, "count": 1, "instances.0.domain": "mobilizon.fr"}),
    ("humint_speakerdeck_profile_decks", ("fulano",), {}, {"ok": True, "count": 2, "decks.0.title": "Primeiro Deck"}),
    ("humint_speakerdeck_deck_oembed", ("https://speakerdeck.com/fulano/primeiro-deck",), {}, {"ok": True, "title": "Deck de teste"}),
    ("humint_papercall_cfps_open", (), {}, {"ok": True, "count": 2, "cfps.0.title": "Evento A"}),
    ("humint_ror_organization_search", ("Universidade de Teste",), {}, {"ok": True, "count": 1, "total": 1, "organizations.0.country": "Brasil"}),
    ("humint_ror_organization_detail", ("02mhbdp94",), {}, {"ok": True, "name": "Universidade de Teste", "status": "active"}),
    ("humint_ror_affiliation_match", ("Universidade de Teste, Brasil",), {}, {"ok": True, "count": 2, "best.name": "Universidade de Teste"}),
    ("humint_hal_author_search", ("Fulana da Silva",), {}, {"ok": True, "count": 1, "authors.0.documents": 12}),
    ("humint_hal_author_documents", ("fulana-silva",), {}, {"ok": True, "count": 1, "total": 1, "documents.0.hal_id": "hal-01234567"}),
    ("humint_hal_document_by_id", ("hal-01234567",), {}, {"ok": True, "title": "Documento de teste", "doi": "10.1234/teste"}),
    ("humint_theorg_profile_url", ("company", "empresa-teste"), {}, {"ok": True, "url": "https://theorg.com/org/empresa-teste"}),
    ("humint_theorg_org_chart_url", ("empresa-teste",), {}, {"ok": True, "url": "https://theorg.com/org/empresa-teste/org-chart"}),
    ("humint_wellfound_company_url", ("empresa-teste",), {}, {"ok": True, "url": "https://wellfound.com/company/empresa-teste"}),
    ("humint_jusbrasil_search_url", ("Fulana da Silva",), {}, {"ok": True, "url": "https://www.jusbrasil.com.br/busca?q=Fulana+da+Silva"}),
    ("humint_cnj_process_url", ("1234567-89.2024.8.19.0001",), {}, {"ok": True, "cnj_digits": "12345678920248190001"}),
    ("humint_reclameaqui_company_url", ("empresa-teste",), {}, {"ok": True, "url": "https://www.reclameaqui.com.br/empresa/empresa-teste/"}),
    ("humint_event_actor_overlap",
     ([{"name": "Evento A", "actors": ["Fulana", "Ciclano"]},
       {"name": "Evento B", "actors": ["Fulana", "Beltrano"]},
       {"name": "Evento C", "actors": ["Ciclano"]}],), {},
     {"ok": True, "overlapping_count": 2, "overlapping.0.actor": "Ciclano"}),
]


def _get(result, path):
    current = result
    for part in path.split("."):
        if part.isdigit():
            current = current[int(part)]
        else:
            current = current[part]
    return current


def _make_test(name, args, kwargs, assertions):
    def test(self):
        router = Router(ROUTES)
        with patch.object(humint, "FETCH", router):
            result = getattr(humint, name)(*args, **kwargs)
        self.assertIsInstance(result, dict)
        for path, expected in assertions.items():
            actual = _get(result, path)
            if callable(expected):
                self.assertTrue(expected(actual), f"{name}: {path}={actual!r}")
            else:
                self.assertEqual(actual, expected, f"{name}: {path}")
    return test


class TestHumint(unittest.TestCase):
    """Um teste por função do módulo HUMINT, com FETCH mockado."""

    def test_sources_cobrem_todas_as_funcoes(self):
        listed = {fn for entry in humint.SOURCES.values() for fn in entry["functions"]}
        module_fns = {name for name in dir(humint) if name.startswith("humint_")}
        self.assertEqual(listed, module_fns)

    def test_erro_remoto_vira_envelope(self):
        router = Router([])
        with patch.object(humint, "FETCH", router):
            result = humint.humint_joindin_events_list()
        self.assertFalse(result["ok"])
        self.assertEqual(result["source"], "joindin")

    def test_network_error_vira_envelope(self):
        def boom(url, **options):
            raise NetworkError("sem rede")
        with patch.object(humint, "FETCH", boom):
            result = humint.humint_papercall_cfps_open()
        self.assertFalse(result["ok"])

    def test_validacao_de_entrada(self):
        with self.assertRaises(ValidationError):
            humint.humint_joindin_event_detail(0)
        with self.assertRaises(ValidationError):
            humint.humint_sessionize_endpoint_url(EVENT_ID, "Invalida")
        with self.assertRaises(ValidationError):
            humint.humint_jusbrasil_search_url("123.456.789-09")
        with self.assertRaises(ValidationError):
            humint.humint_cnj_process_url("12345")
        with self.assertRaises(ValidationError):
            humint.humint_theorg_profile_url("outro", "empresa")
        with self.assertRaises(ValidationError):
            humint.humint_ror_organization_detail("id-invalido!")
        with self.assertRaises(ValidationError):
            humint.humint_event_actor_overlap([{"name": "Só um", "actors": ["Fulana"]}])


for _name, _args, _kwargs, _assertions in CASES:
    setattr(TestHumint, f"test_{_name}", _make_test(_name, _args, _kwargs, _assertions))


if __name__ == "__main__":
    unittest.main()
