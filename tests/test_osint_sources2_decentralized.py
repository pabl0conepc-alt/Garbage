"""Testes dos conectores OSINT de redes descentralizadas — sem rede ao vivo.

Todas as fixtures são sintéticas e em memória. As consultas HTTP usam um
FETCH mockado (``osint_sources2_decentralized.FETCH`` trocado por stub).
O npub de teste é gerado no próprio teste a partir de bytes fixos.
"""

from __future__ import annotations

import json
import os
import unittest
from unittest import mock

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources2_decentralized as dec
from garbage_intel.net import FetchResult

# --- Fixtures ---------------------------------------------------------------
HEX_PUBKEY = "3bf0c63fcb93463407af97a5e5ee64fa883d107ef5c7330a4a6f3c0f9f5b3a1b"
HEX_PUBKEY_2 = "7e7e9c42a91bfef19fa9296a662c2b8eef4cf6b4e5d5c6b7a8f9e0d1c2b3a4c5"
EVM_ADDRESS = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
CAST_HASH = "0x" + "ab" * 20

_BECH32_ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)


def _bech32_polymod(values):
    check = 1
    for value in values:
        top = check >> 25
        check = ((check & 0x1FFFFFF) << 5) ^ value
        for index, generator in enumerate(_BECH32_GEN):
            if (top >> index) & 1:
                check ^= generator
    return check


def _bech32_encode(hrp: str, payload: bytes) -> str:
    """Codifica Bech32 (só para gerar a fixture npub de teste)."""
    data = []
    bits = 0
    bit_count = 0
    for byte in payload:
        bits = (bits << 8) | byte
        bit_count += 8
        while bit_count >= 5:
            bit_count -= 5
            data.append((bits >> bit_count) & 31)
    if bit_count:
        data.append((bits << (5 - bit_count)) & 31)
    hrp_values = [ord(char) >> 5 for char in hrp] + [0] + [ord(char) & 31 for char in hrp]
    polymod = _bech32_polymod(hrp_values + data + [0, 0, 0, 0, 0, 0]) ^ 1
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32_ALPHABET[d] for d in data + checksum)


NPUB = _bech32_encode("npub", bytes.fromhex(HEX_PUBKEY))

ALL_KEYS = {"NEYNAR_API_KEY": "test-neynar-key"}


def _nostr_event(event_id, pubkey, content, hashtags=None, kind=1):
    tags = [["t", tag] for tag in (hashtags or [])]
    return {"id": event_id, "pubkey": pubkey, "created_at": 1700000000,
            "kind": kind, "tags": tags, "content": content, "sig": "sig"}


def _nostr_profile(pubkey, name, display_name):
    return {"pubkey": pubkey, "name": name, "display_name": display_name,
            "about": "bio de teste", "picture": "https://example.com/pic.png",
            "nip05": f"{name}@example.com",
            "stats": {"followers_count": 42, "following_count": 7}}


def _neynar_user(fid=3, username="dwr"):
    return {"fid": fid, "username": username, "display_name": "Dan Romero",
            "profile": {"bio": {"text": "bio farcaster"}},
            "pfp_url": "https://example.com/pfp.png",
            "custody_address": EVM_ADDRESS,
            "follower_count": 1000, "following_count": 50,
            "verifications": [EVM_ADDRESS], "active_status": "active",
            "power_badge": True}


def _neynar_cast(text="hello farcaster"):
    return {"hash": CAST_HASH, "text": text, "timestamp": "2024-01-01T00:00:00.000Z",
            "author": {"fid": 3, "username": "dwr", "display_name": "Dan Romero"},
            "reactions": {"likes_count": 5, "recasts_count": 2},
            "replies": {"count": 1}, "channel": {"id": "base"},
            "embeds": [], "url": "https://warpcast.com/dwr/0xabc"}


def _lens_account(username="stani", address=EVM_ADDRESS):
    return {"address": address,
            "username": {"localName": username, "value": f"{username}.lens"},
            "metadata": {"name": "Stani", "bio": "bio lens",
                         "picture": "https://example.com/lens.png"},
            "createdAt": "2024-01-01T00:00:00.000Z"}


# --- Stub de FETCH ----------------------------------------------------------

def _fake_result(url: str, status: int, payload, headers=None) -> FetchResult:
    if isinstance(payload, bytes):
        body = payload
    elif payload is None:
        body = b""
    else:
        body = json.dumps(payload).encode("utf-8")
    return FetchResult(
        url=url, final_url=url, status=status, headers=headers or {},
        body=body, sha256="0" * 64, address="127.0.0.1", elapsed_ms=1,
    )


class _StubFetch:
    """FETCH falso: casa prefixo de URL com (status, payload, headers).

    O valor da rota pode ser um callable ``(url, kwargs) -> (status, payload, headers)``
    para despachar por corpo ou parâmetro. URLs sem rota devolvem 404.
    """

    def __init__(self, routes: dict):
        # Copia rasa: um teste que troca uma rota não contamina os demais.
        self.routes = dict(routes)
        self.calls: list[tuple[str, dict]] = []

    def __call__(self, url: str, **kwargs):
        self.calls.append((url, kwargs))
        for prefix, response in self.routes.items():
            if url.startswith(prefix):
                if callable(response):
                    status, payload, headers = response(url, kwargs)
                else:
                    status, payload, headers = response
                return _fake_result(url, status, payload, headers)
        return _fake_result(url, 404, None)


class _DecTestCase(unittest.TestCase):
    """Base: instala o stub, a chave de API e restaura tudo ao fim."""

    routes: dict = {}

    def setUp(self):
        self._orig_fetch = dec.FETCH
        self.stub = _StubFetch(self.routes)
        dec.FETCH = self.stub
        self._env = mock.patch.dict(os.environ, ALL_KEYS)
        self._env.start()

    def tearDown(self):
        self._env.stop()
        dec.FETCH = self._orig_fetch


# --- Validadores ------------------------------------------------------------

class TestValidators(unittest.TestCase):
    def test_npub_decodifica_para_hex(self):
        self.assertTrue(NPUB.startswith("npub1"))
        self.assertEqual(dec._nostr_pubkey(NPUB), HEX_PUBKEY)

    def test_hex_aceito_e_normalizado(self):
        self.assertEqual(dec._nostr_pubkey(HEX_PUBKEY.upper()), HEX_PUBKEY)

    def test_pubkey_invalida_levanta(self):
        for bad in ("xyz", "a" * 63, "npub1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
                    "nprofile1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"):
            with self.assertRaises(ValidationError, msg=bad):
                dec._nostr_pubkey(bad)

    def test_lens_username_normaliza(self):
        self.assertEqual(dec._require_lens_username("@Stani.lens"), "stani")
        self.assertEqual(dec._require_lens_username("vitalik"), "vitalik")
        with self.assertRaises(ValidationError):
            dec._require_lens_username("nome com espaço")
        with self.assertRaises(ValidationError):
            dec._require_lens_username("")

    def test_evm_address_valido_e_invalido(self):
        self.assertEqual(dec._require_evm_address(EVM_ADDRESS), EVM_ADDRESS)
        with self.assertRaises(ValidationError):
            dec._require_evm_address("0x1234")

    def test_fid_invalido_levanta(self):
        for bad in (0, -1, True, "3"):
            with self.assertRaises(ValidationError, msg=str(bad)):
                dec._require_fid(bad)


# --- nostr.band -------------------------------------------------------------

class TestNostrbandSearch(_DecTestCase):
    routes = {
        "https://api.nostr.band/v0/search?type=notes": (
            200, [_nostr_event("e" * 64, HEX_PUBKEY, "bitcoin é liberdade",
                               hashtags=["bitcoin"])], {},
        ),
        "https://api.nostr.band/v0/search?type=profiles": (
            200, [_nostr_profile(HEX_PUBKEY, "alice", "Alice")], {},
        ),
        "https://api.nostr.band/v0/trending/notes": (
            200, [_nostr_event("f" * 64, HEX_PUBKEY_2, "nota em alta")], {},
        ),
        "https://api.nostr.band/v0/trending/profiles": (
            200, [_nostr_profile(HEX_PUBKEY_2, "bob", "Bob")], {},
        ),
        "https://api.nostr.band/v0/profile/": (
            200, _nostr_profile(HEX_PUBKEY, "alice", "Alice"), {},
        ),
    }

    def test_search_notes_sucesso(self):
        result = dec.nostrband_search_notes("bitcoin")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "nostrband")
        self.assertEqual(len(result["notes"]), 1)
        note = result["notes"][0]
        self.assertEqual(note["content"], "bitcoin é liberdade")
        self.assertEqual(note["hashtags"], ["bitcoin"])
        self.assertEqual(note["pubkey"], HEX_PUBKEY)
        url, kwargs = self.stub.calls[-1]
        self.assertIn("api.nostr.band", kwargs["allowed_hosts"])
        self.assertIn("type=notes", url)
        self.assertIn("query=bitcoin", url)

    def test_search_profiles_sucesso(self):
        result = dec.nostrband_search_profiles("alice")
        self.assertTrue(result["ok"])
        self.assertEqual(result["profiles"][0]["name"], "alice")
        self.assertEqual(result["profiles"][0]["followers"], 42)
        self.assertEqual(result["profiles"][0]["nip05"], "alice@example.com")

    def test_trending_notes_sucesso(self):
        result = dec.nostrband_trending_notes(limit=5)
        self.assertTrue(result["ok"])
        self.assertEqual(result["notes"][0]["content"], "nota em alta")
        self.assertIn("limit=5", self.stub.calls[-1][0])

    def test_trending_profiles_sucesso(self):
        result = dec.nostrband_trending_profiles()
        self.assertTrue(result["ok"])
        self.assertEqual(result["profiles"][0]["display_name"], "Bob")

    def test_profile_hex_sucesso(self):
        result = dec.nostrband_profile(HEX_PUBKEY)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["profile"]["name"], "alice")
        self.assertIn(HEX_PUBKEY, self.stub.calls[-1][0])

    def test_profile_npub_resolve_para_hex(self):
        result = dec.nostrband_profile(NPUB)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertIn(HEX_PUBKEY, self.stub.calls[-1][0])
        self.assertNotIn("npub", self.stub.calls[-1][0])

    def test_profile_com_content_string_json(self):
        # kind 0 com content como string JSON dentro do evento.
        self.stub.routes["https://api.nostr.band/v0/profile/"] = (
            200, {"pubkey": HEX_PUBKEY,
                  "content": json.dumps({"name": "carol", "about": "oi"})}, {},
        )
        result = dec.nostrband_profile(HEX_PUBKEY)
        self.assertTrue(result["ok"])
        self.assertEqual(result["profile"]["name"], "carol")

    def test_consulta_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            dec.nostrband_search_notes("   ")
        with self.assertRaises(ValidationError):
            dec.nostrband_search_profiles("")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            dec.nostrband_trending_notes(limit=0)
        with self.assertRaises(ValidationError):
            dec.nostrband_search_notes("x", limit=101)

    def test_pubkey_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            dec.nostrband_profile("nao-e-pubkey")


class TestNostrbandNotFound(_DecTestCase):
    routes = {}

    def test_profile_404_vira_found_false(self):
        result = dec.nostrband_profile(HEX_PUBKEY)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_search_404_vira_lista_vazia(self):
        result = dec.nostrband_search_notes("nada")
        self.assertTrue(result["ok"])
        self.assertEqual(result["notes"], [])


class TestNostrbandRateLimit(_DecTestCase):
    routes = {"https://api.nostr.band/v0/search": (
        429, {"error": "slow down"}, {"retry-after": "30"},
    )}

    def test_429_nao_levanta_e_registra_retry_after(self):
        result = dec.nostrband_search_notes("bitcoin")
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "30")
        self.assertEqual(result["status"], 429)


class TestNostrbandInvalidJson(_DecTestCase):
    routes = {"https://api.nostr.band/v0/trending/notes": (200, b"nao e json", {})}

    def test_json_invalido_nao_levanta(self):
        result = dec.nostrband_trending_notes()
        self.assertFalse(result["ok"])
        self.assertIn("JSON", result["error"])


# --- Neynar -----------------------------------------------------------------

def _neynar_dispatch(url: str, kwargs: dict):
    if "/user/by_username" in url:
        return 200, {"user": _neynar_user()}, {}
    if "/user/bulk" in url:
        return 200, {"users": [_neynar_user()]}, {}
    if "/user/search" in url:
        return 200, {"result": {"users": [_neynar_user()]}}, {}
    if "/cast/search" in url:
        return 200, {"result": {"casts": [_neynar_cast()]}}, {}
    if "/feed/user/casts" in url:
        return 200, {"casts": [_neynar_cast("segundo cast")]}, {}
    if "/feed/channels" in url:
        return 200, {"casts": [_neynar_cast("cast do canal")]}, {}
    if "/cast?" in url:
        return 200, {"cast": _neynar_cast()}, {}
    return 404, None, {}


class TestNeynar(_DecTestCase):
    routes = {"https://api.neynar.com/v2/farcaster": _neynar_dispatch}

    def test_user_by_username_sucesso(self):
        result = dec.neynar_user_by_username("@dwr")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "neynar")
        self.assertTrue(result["found"])
        self.assertEqual(result["user"]["fid"], 3)
        self.assertEqual(result["user"]["bio"], "bio farcaster")
        self.assertEqual(result["user"]["follower_count"], 1000)
        self.assertIn("username=dwr", self.stub.calls[-1][0])
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.neynar.com", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["headers"]["x-api-key"], "test-neynar-key")

    def test_user_by_fid_sucesso(self):
        result = dec.neynar_user_by_fid(3)
        self.assertTrue(result["ok"])
        self.assertEqual(result["user"]["username"], "dwr")
        self.assertIn("fids=3", self.stub.calls[-1][0])

    def test_search_users_sucesso_envelope_result(self):
        result = dec.neynar_search_users("dan")
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["users"]), 1)
        self.assertEqual(result["users"][0]["username"], "dwr")

    def test_search_casts_sucesso(self):
        result = dec.neynar_search_casts("ethereum")
        self.assertTrue(result["ok"])
        self.assertEqual(result["casts"][0]["text"], "hello farcaster")
        self.assertEqual(result["casts"][0]["likes"], 5)
        self.assertEqual(result["casts"][0]["channel_id"], "base")

    def test_user_casts_sucesso(self):
        result = dec.neynar_user_casts(3, limit=5)
        self.assertTrue(result["ok"])
        self.assertEqual(result["casts"][0]["text"], "segundo cast")
        self.assertIn("fid=3", self.stub.calls[-1][0])

    def test_channel_feed_sucesso(self):
        result = dec.neynar_channel_feed("base")
        self.assertTrue(result["ok"])
        self.assertEqual(result["casts"][0]["text"], "cast do canal")
        self.assertIn("channel_ids=base", self.stub.calls[-1][0])

    def test_cast_by_hash_sucesso(self):
        result = dec.neynar_cast_by_hash(CAST_HASH)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["cast"]["hash"], CAST_HASH)

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"NEYNAR_API_KEY": ""}):
            result = dec.neynar_user_by_username("dwr")
        self.assertFalse(result["ok"])
        self.assertIn("NEYNAR_API_KEY", result["error"])

    def test_username_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            dec.neynar_user_by_username("nome com espaço")
        with self.assertRaises(ValidationError):
            dec.neynar_search_users("   ")

    def test_fid_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            dec.neynar_user_by_fid(0)
        with self.assertRaises(ValidationError):
            dec.neynar_user_casts("3")

    def test_canal_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            dec.neynar_channel_feed("canal com espaço")

    def test_hash_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            dec.neynar_cast_by_hash("0x1234")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            dec.neynar_search_casts("x", limit=0)


class TestNeynarNotFound(_DecTestCase):
    routes = {}

    def test_user_404_vira_found_false(self):
        result = dec.neynar_user_by_username("ninguem")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_cast_404_vira_found_false(self):
        result = dec.neynar_cast_by_hash(CAST_HASH)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


class TestNeynarForbidden(_DecTestCase):
    routes = {"https://api.neynar.com/v2/farcaster": (403, {"message": "bad key"}, {})}

    def test_403_nao_levanta(self):
        result = dec.neynar_user_by_fid(3)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 403)


class TestNeynarServerError(_DecTestCase):
    routes = {"https://api.neynar.com/v2/farcaster": (500, {"error": "boom"}, {})}

    def test_500_nao_levanta(self):
        result = dec.neynar_search_users("dan")
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 500)


# --- Lens -------------------------------------------------------------------

def _lens_dispatch(url: str, kwargs: dict):
    body = json.loads(kwargs.get("body") or b"{}")
    query = body.get("query", "")
    if "account(request" in query:
        return 200, {"data": {"account": _lens_account()}}, {}
    if "accountsAvailable" in query:
        return 200, {"data": {"accountsAvailable": {"items": [
            {"__typename": "AccountOwned", "account": _lens_account()},
            {"__typename": "AccountManaged",
             "account": _lens_account("vitalik", "0x" + "11" * 20)},
        ]}}}, {}
    if "posts(request" in query:
        return 200, {"data": {"posts": {"items": [
            {"__typename": "Post", "id": "12345", "timestamp": "2024-01-01T00:00:00.000Z",
             "author": {"address": EVM_ADDRESS,
                        "username": {"localName": "stani", "value": "stani.lens"}},
             "metadata": {"content": "post lens de teste"},
             "stats": {"reactions": 10, "comments": 2, "reposts": 1,
                       "quotes": 0, "bookmarks": 3, "collects": 0}},
        ], "pageInfo": {"next": None}}}}, {}
    if "followers(request" in query:
        return 200, {"data": {"followers": {"items": [
            {"follower": _lens_account("ana", "0x" + "22" * 20)},
        ], "pageInfo": {"next": None}}}}, {}
    return 200, {"data": {}}, {}


class TestLens(_DecTestCase):
    routes = {"https://api.lens.xyz/graphql": _lens_dispatch}

    def test_account_by_username_sucesso(self):
        result = dec.lens_account_by_username("stani.lens")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "lens")
        self.assertTrue(result["found"])
        self.assertEqual(result["account"]["username"], "stani")
        self.assertEqual(result["account"]["full_handle"], "stani.lens")
        self.assertEqual(result["account"]["name"], "Stani")
        url, kwargs = self.stub.calls[-1]
        self.assertEqual(url, "https://api.lens.xyz/graphql")
        self.assertEqual(kwargs["method"], "POST")
        self.assertIn("api.lens.xyz", kwargs["allowed_hosts"])
        body = json.loads(kwargs["body"])
        self.assertIn("stani", body["query"])

    def test_accounts_by_address_sucesso(self):
        result = dec.lens_accounts_by_address(EVM_ADDRESS)
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["accounts"]), 2)
        self.assertEqual(result["accounts"][1]["username"], "vitalik")

    def test_account_posts_sucesso(self):
        result = dec.lens_account_posts(EVM_ADDRESS, limit=5)
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["posts"]), 1)
        post = result["posts"][0]
        self.assertEqual(post["content"], "post lens de teste")
        self.assertEqual(post["reactions"], 10)
        self.assertEqual(post["author_username"], "stani")
        body = json.loads(self.stub.calls[-1][1]["body"])
        self.assertIn("pageSize: 5", body["query"])

    def test_followers_sucesso(self):
        result = dec.lens_followers(EVM_ADDRESS)
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["followers"]), 1)
        self.assertEqual(result["followers"][0]["username"], "ana")

    def test_username_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            dec.lens_account_by_username("nome com espaço")

    def test_endereco_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            dec.lens_accounts_by_address("0x1234")
        with self.assertRaises(ValidationError):
            dec.lens_account_posts("nao-endereco")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            dec.lens_account_posts(EVM_ADDRESS, limit=0)
        with self.assertRaises(ValidationError):
            dec.lens_followers(EVM_ADDRESS, limit=101)


class TestLensAccountNotFound(_DecTestCase):
    routes = {"https://api.lens.xyz/graphql": (
        200, {"data": {"account": None}}, {},
    )}

    def test_account_null_vira_found_false(self):
        result = dec.lens_account_by_username("ninguem")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


class TestLensGraphqlError(_DecTestCase):
    routes = {"https://api.lens.xyz/graphql": (
        200, {"errors": [{"message": "field 'account' not found"}]}, {},
    )}

    def test_erro_graphql_nao_levanta(self):
        result = dec.lens_account_by_username("stani")
        self.assertFalse(result["ok"])
        self.assertIn("not found", result["error"])


class TestLensHttpError(_DecTestCase):
    routes = {"https://api.lens.xyz/graphql": (500, {"error": "boom"}, {})}

    def test_500_nao_levanta(self):
        result = dec.lens_followers(EVM_ADDRESS)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 500)


class TestLensInvalidJson(_DecTestCase):
    routes = {"https://api.lens.xyz/graphql": (200, b"nao e json", {})}

    def test_json_invalido_nao_levanta(self):
        result = dec.lens_account_by_username("stani")
        self.assertFalse(result["ok"])
        self.assertIn("JSON", result["error"])


# --- Catálogo de fontes -----------------------------------------------------

class TestSources(unittest.TestCase):
    def test_sources_cobre_todas_as_funcoes_publicas(self):
        listed = [name for source in dec.SOURCES.values()
                  for name in source["functions"]]
        self.assertEqual(sorted(listed), sorted(dec.__all__))
        self.assertEqual(len(dec.SOURCES), 3)

    def test_sources_tem_campos_obrigatorios(self):
        for key, source in dec.SOURCES.items():
            self.assertIn("name", source, key)
            self.assertIn("url", source, key)
            self.assertIsInstance(source["needs_key"], bool, key)
            self.assertIn("free_tier", source, key)
            self.assertTrue(source["functions"], key)
            for name in source["functions"]:
                self.assertTrue(callable(getattr(dec, name)), name)

    def test_fontes_sem_chave_marcadas(self):
        self.assertFalse(dec.SOURCES["nostrband"]["needs_key"])
        self.assertFalse(dec.SOURCES["lens"]["needs_key"])
        self.assertTrue(dec.SOURCES["neynar"]["needs_key"])

    def test_not_linked_explica_relays(self):
        self.assertIn("relays_publicos_nostr", dec.NOT_LINKED)
        motivo = dec.NOT_LINKED["relays_publicos_nostr"]
        self.assertIn("WebSocket", motivo)
        self.assertIn("nostr.band", motivo)


if __name__ == "__main__":
    unittest.main()
