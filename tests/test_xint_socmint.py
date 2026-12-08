"""SOCMINT (fase *INT): Mastodon/fediverso, Bluesky, Nostr, Farcaster,
Telegram, Lobsters, Discourse, NodeBB, Slashdot, Invidious, Piped,
Dailymotion, Odysee, Rumble, Vimeo, Social Blade, tendências, iTunes,
Ghost, Hashnode, newsletters, análises offline e Arctic Shift — todos
contra transportes simulados em memória (sem rede ao vivo)."""

import hashlib
import json
import unittest
from unittest.mock import patch

from garbage_intel.errors import ValidationError
from garbage_intel.modules import xint_socmint as socmint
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


MASTODON_TAGS = [
    {"name": "python", "url": "https://mastodon.social/tags/python",
     "history": [{"day": "1700000000", "uses": "10", "accounts": "5"},
                 {"day": "1700086400", "uses": "7", "accounts": "3"}]},
    {"name": "rust", "url": "https://mastodon.social/tags/rust",
     "history": [{"day": "1700000000", "uses": "4", "accounts": "2"}]},
]

MASTODON_STATUS = {
    "id": "111", "created_at": "2024-01-01T00:00:00.000Z",
    "content": "<p>Olá <b>mundo</b></p>", "url": "https://mastodon.social/@fulano/111",
    "account": {"acct": "fulano", "display_name": "Fulano"},
    "reblogs_count": 3, "favourites_count": 9, "replies_count": 1,
    "language": "pt", "sensitive": False,
}

MASTODON_ACCOUNT = {
    "id": "42", "acct": "fulano@mastodon.social", "display_name": "Fulano",
    "url": "https://mastodon.social/@fulano", "followers_count": 100,
    "following_count": 50, "statuses_count": 200, "note": "<p>Bio</p>",
    "bot": False, "locked": False,
}

BSKY_ACTOR = {
    "did": "did:plc:abc123", "handle": "fulano.bsky.social", "displayName": "Fulano",
    "description": "Bio pública", "followersCount": 10, "followsCount": 5, "postsCount": 3,
}

BSKY_POST = {
    "uri": "at://did:plc:abc123/app.bsky.feed.post/xyz",
    "cid": "bafy123", "author": BSKY_ACTOR,
    "record": {"text": "Post público de teste", "createdAt": "2024-01-01T00:00:00.000Z"},
    "replyCount": 1, "repostCount": 2, "likeCount": 5, "quoteCount": 0,
}

LOBSTERS_STORY = {
    "short_id": "abc123", "title": "História de teste", "url": "https://example.com/x",
    "score": 42, "comment_count": 7, "submitter_user": "fulano",
    "created_at": "2024-01-01T00:00:00Z", "tags": ["security", "rust"],
    "comments_url": "https://lobste.rs/s/abc123",
}

RSS_FEED = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>Feed de teste</title>
<item><title>Primeira história</title><link>https://example.com/1</link>
<pubDate>Mon, 01 Jan 2024 00:00:00 GMT</pubDate>
<description>Resumo da primeira história</description><author>fulano</author></item>
<item><title>Segunda história</title><link>https://example.com/2</link>
<pubDate>Tue, 02 Jan 2024 00:00:00 GMT</pubDate>
<description>Resumo da segunda história</description><author>ciclana</author></item>
</channel></rss>"""

TRENDS_HTML = """<html><head><title>Trends</title></head><body>
<h2>Top trends</h2><ol>
<li><a href="#">#python</a></li><li><a href="#">#rust</a></li>
</ol><h2>Longest trending</h2><ol>
<li><a href="#">#linux</a></li>
</ol><h2>New trends</h2><ol>
<li><a href="#">#ia</a></li>
</ol></body></html>"""

TG_PAGE = """<html><head><title>Canal de teste</title></head><body>
<div class="tgme_page_extra">12 500 members</div>
<div class="tgme_widget_message" data-post="canal/101">
<div class="tgme_widget_message_text">Primeiro post <b>público</b></div>
<span class="tgme_widget_message_views">1.2K</span></div>
<div class="tgme_widget_message" data-post="canal/102">
<div class="tgme_widget_message_text">Segundo post</div>
<span class="tgme_widget_message_views">800</span></div>
<div class="tgme_widget_message" data-post="canal/103">
<div class="tgme_widget_message_text">Terceiro post encaminhado</div>
<span class="tgme_widget_message_views">2K</span>
<div class="tgme_widget_message_forwarded_from">Forwarded from
<a href="https://example.com/origem">Canal Origem</a></div></div>
</body></html>"""

COMBOT_PAGE = """<html><head><title>Grupo de teste</title>
<meta name="description" content="Grupo público de testes"></head><body>
<p>1 234 members</p><p>56 messages per day</p></body></html>"""

SPEAKERDECK_PAGE = """<html><head><title>fulano (SpeakerDeck)</title></head><body>
<a href="/fulano/primeiro-deck">Primeiro Deck</a>
<a href="/fulano/segundo-deck">Segundo Deck</a>
</body></html>"""


def _hashnode_route(url, options):
    body = options.get("body") or b""
    text = body.decode("utf-8", errors="replace")
    node = {"title": "Post de teste", "slug": "post-de-teste", "brief": "Resumo",
            "views": 42, "responseCount": 3, "publishedAt": "2024-01-01T00:00:00Z"}
    if "UserPosts" in text:
        return 200, {"data": {"user": {"posts": {"edges": [{"node": node}]}}}}
    if "PublicationPosts" in text:
        return 200, {"data": {"publication": {"title": "Publicação", "posts": {"edges": [{"node": node}]}}}}
    if "PostEngagement" in text:
        return 200, {"data": {"post": {"title": "Post de teste", "views": 42,
                                       "reactionCount": 5, "responseCount": 3,
                                       "publishedAt": "2024-01-01T00:00:00Z"}}}
    return 200, {"data": {}}


def _odysee_route(url, options):
    return 200, {"result": {"lbry://@canal#1": {
        "claim_id": "abc123", "name": "@canal", "value_type": "channel",
        "permanent_url": "lbry://@canal#abc123",
        "value": {"title": "Canal de teste", "description": "Descrição"}}}}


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
    if "searchGroups" in text.lower():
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


ROUTES = [
    # Mastodon — ordem importa: endpoints mais específicos primeiro.
    ("api/v1/trends/tags", 200, MASTODON_TAGS),
    ("api/v1/trends/statuses", 200, [MASTODON_STATUS]),
    ("api/v1/trends/links", 200, [{"url": "https://example.com/noticia", "title": "Notícia",
                                    "description": "Resumo", "provider_name": "Exemplo",
                                    "author_name": "Autor", "history": [{"uses": "5"}]}]),
    ("api/v1/timelines/tag/", 200, [MASTODON_STATUS]),
    ("api/v1/timelines/public", 200, [MASTODON_STATUS]),
    ("api/v2/instance", 200, {"title": "Instância", "description": "<p>Desc</p>",
                               "domain": "mastodon.social", "version": "4.2.0",
                               "usage": {"users": {"active_month": 1000, "total": 5000}},
                               "contact": {"account": {"acct": "admin"}},
                               "registrations": {"enabled": True}, "languages": ["pt", "en"]}),
    ("api/v1/instance/activity", 200, [{"week": "1700000000", "logins": 10, "statuses": 20, "registrations": 1}]),
    ("api/v1/instance/peers", 200, ["mastodon.online", "fosstodon.org"]),
    ("api/v1/instance/rules", 200, [{"id": "1", "text": "Seja legal", "hint": ""}]),
    ("api/v1/accounts/lookup", 200, MASTODON_ACCOUNT),
    ("/statuses/111/context", 200, {"ancestors": [MASTODON_STATUS], "descendants": []}),
    ("accounts/42/statuses", 200, [MASTODON_STATUS]),
    # joinmastodon / FediDB / fediverso
    ("api.joinmastodon.org/servers", 200, {"servers": [{"domain": "mastodon.social", "description": "Desc",
                                                        "language": "pt", "category": "general",
                                                        "total_users": 100, "active_users": 50, "version": "4.2"}]}),
    ("fedidb.org/api/v1/stats", 200, {"servers": 100, "users": 2000, "statuses": 3000, "mau": 500}),
    ("fedidb.org/api/v1/software", 200, {"software": [{"name": "Mastodon", "instances": 50, "users": 1000,
                                                       "mau": 200, "license": "AGPL", "website": "https://joinmastodon.org"}]}),
    ("fedidb.org/api/v1/server/domain/", 200, {"software": "Mastodon", "version": "4.2", "users": 100,
                                               "mau": 20, "open_registrations": True, "description": "Desc"}),
    ("nodeinfo/2.0.json", 200, {"software": {"name": "Mastodon", "version": "4.2"},
                                "openRegistrations": True,
                                "usage": {"users": {"total": 100, "activeMonth": 20},
                                          "localPosts": 500}}),
    ("/.well-known/nodeinfo", 200, {"links": [{"rel": "http://nodeinfo.diaspora.software/ns/schema/2.0",
                                               "href": "https://example.com/nodeinfo/2.0.json"}]}),
    ("/.well-known/webfinger", 200, {"subject": "acct:fulano@example.com",
                                      "links": [{"rel": "self", "type": "application/activity+json",
                                                 "href": "https://example.com/users/fulano"}]}),
    # Bluesky
    ("getProfiles", 200, {"profiles": [BSKY_ACTOR]}),
    ("getAuthorFeed", 200, {"feed": [{"post": BSKY_POST}], "cursor": "abc"}),
    ("getActorLikes", 200, {"feed": [{"post": BSKY_POST}], "cursor": ""}),
    ("getPostThread", 200, {"thread": {"post": BSKY_POST, "replies": [{"post": BSKY_POST, "replies": []}]}}),
    ("getLikes", 200, {"likes": [{"actor": BSKY_ACTOR, "createdAt": "2024-01-01T00:00:00Z"}], "cursor": ""}),
    ("getRepostedBy", 200, {"repostedBy": [BSKY_ACTOR], "cursor": ""}),
    ("getFollowers", 200, {"followers": [BSKY_ACTOR], "cursor": ""}),
    ("getFollows", 200, {"follows": [BSKY_ACTOR], "cursor": ""}),
    ("searchActors", 200, {"actors": [BSKY_ACTOR]}),
    ("getPopularFeedGenerators", 200, {"feeds": [{"uri": "at://did:plc:abc/app.bsky.feed.generator/x",
                                                  "displayName": "Feed", "description": "Desc",
                                                  "creator": {"handle": "fulano.bsky.social"}, "likeCount": 7}]}),
    ("getTrendingTopics", 200, {"topics": [{"topic": "python", "displayName": "Python",
                                            "description": "Desc", "link": {"uri": "https://bsky.app/search?q=python"},
                                            "postCount": 100, "category": "tech", "status": "hot"}]}),
    ("resolveHandle", 200, {"did": "did:plc:abc123"}),
    ("plc.directory/did:plc:abc123", 200, {"id": "did:plc:abc123",
                                           "alsoKnownAs": ["at://fulano.bsky.social"],
                                           "service": [{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer",
                                                        "serviceEndpoint": "https://pds.example.com"}],
                                           "verificationMethod": [{"id": "did:plc:abc123#atproto"}]}),
    # Nostr
    ("/.well-known/nostr.json", 200, {"names": {"fulano": "a" * 64},
                                      "relays": {"a" * 64: ["wss://relay.example.com"]}}),
    ("relay.example.com", 200, {"name": "Relay de teste", "description": "Desc",
                                "pubkey": "b" * 64, "contact": "admin@example.com",
                                "software": "strfry", "version": "1.0", "supported_nips": [1, 11]}),
    ("api.nostr.band/v0/trending/notes", 200, {"notes": [{"id": "n1", "pubkey": "c" * 64,
                                                         "created_at": 1700000000,
                                                         "content": {"content": "Nota em alta"}}]}),
    ("api.nostr.band/v0/trending/hashtags", 200, {"hashtags": [{"hashtag": "bitcoin", "count": 50}]}),
    # Farcaster
    ("/v1/info", 200, {"version": "1.0", "network": "mainnet", "peerId": "peer1",
                       "numMessages": 100, "isSyncing": False}),
    ("/v1/castsByFid", 200, {"messages": [{"data": {"hash": "0xabc", "fid": 1, "timestamp": 1000,
                                                    "castAddBody": {"text": "Cast público", "mentions": []}}}] ,
                             "nextPageToken": "tok"}),
    ("/v1/userDataByFid", 200, {"messages": [{"data": {"userDataBody": {"value": "Fulano"}}}]}),
    ("/v1/verificationsByFid", 200, {"messages": [{"data": {"verificationAddAddressBody": {
        "address": "0x1234", "claimSignature": "sig", "blockHash": "0xhash", "protocol": 0}}}]}),
    ("/v1/linksByFid", 200, {"messages": [{"data": {"timestamp": 1000,
                                                    "linkBody": {"type": "follow", "targetFid": 2}}}]}),
    ("/v1/castsByParent", 200, {"messages": [{"data": {"hash": "0xdef", "fid": 2,
                                                       "castAddBody": {"text": "Resposta"}}}]}),
    ("/v1/reactionsByCast", 200, {"messages": [{"data": {"fid": 3,
                                                         "reactionBody": {"type": 1, "targetCastId": {"hash": "0xabc"}}}}]}),
    # Telegram (o host é montado por concatenação no módulo; o needle usa só o caminho)
    ("/s/canal", 200, TG_PAGE),
    ("combot.org/chat/grupo", 200, COMBOT_PAGE),
    # Lobsters
    ("/hottest.json", 200, [LOBSTERS_STORY]),
    ("/newest.json", 200, [LOBSTERS_STORY]),
    ("/active.json", 200, [LOBSTERS_STORY]),
    ("/t/security.json", 200, [LOBSTERS_STORY]),
    ("/s/abc123.json", 200, {**LOBSTERS_STORY, "comments": [
        {"short_id": "c1", "commenting_user": "ciclana", "comment": "Comentário",
         "score": 5, "created_at": "2024-01-01T00:00:00Z", "children": []}]}),
    ("/u/fulano.json", 200, {"created_at": "2020-01-01T00:00:00Z", "karma": 100,
                             "about": "Sobre", "invited_by_user": "admin",
                             "github_username": "fulano", "is_moderator": False,
                             "submitted_stories": [LOBSTERS_STORY]}),
    # Discourse
    ("forum.example.com/site.json", 200, {"title": "Fórum", "description": "Desc",
                                          "categories": [{"id": 7, "name": "Geral", "slug": "geral",
                                                          "topic_count": 10, "post_count": 100}],
                                          "groups": [{"name": "membros"}], "default_locale": "pt_BR"}),
    ("forum.example.com/latest.json", 200, {"topic_list": {"topics": [
        {"id": 1, "title": "Tópico", "slug": "topico", "posts_count": 5, "views": 50,
         "created_at": "2024-01-01T00:00:00Z", "category_id": 7, "tags": ["geral"]}]}}),
    ("forum.example.com/top.json", 200, {"topic_list": {"topics": [
        {"id": 2, "title": "Top", "slug": "top", "posts_count": 9, "views": 90,
         "created_at": "2024-01-01T00:00:00Z", "category_id": 7, "tags": []}]}}),
    ("forum.example.com/t/42.json", 200, {"title": "Tópico 42", "post_stream": {"posts": [
        {"id": 1, "username": "fulano", "cooked": "<p>Post</p>",
         "created_at": "2024-01-01T00:00:00Z", "like_count": 2, "reply_count": 0}]}}),
    ("forum.example.com/c/geral/7.json", 200, {"topic_list": {"topics": [
        {"id": 3, "title": "Cat", "slug": "cat", "posts_count": 2, "views": 10,
         "created_at": "2024-01-01T00:00:00Z", "category_id": 7, "tags": []}]}}),
    ("forum.example.com/u/fulano/summary.json", 200, {"user": {"created_at": "2020-01-01T00:00:00Z"},
                                                      "user_summary": {"post_count": 10, "topic_count": 3,
                                                                       "likes_given": 5, "likes_received": 8,
                                                                       "days_visited": 20, "topics_entered": 15,
                                                                       "posts_read_count": 100}}),
    ("forum.example.com/search.json", 200, {"topics": [
        {"id": 4, "title": "Achado", "slug": "achado", "posts_count": 1, "views": 5,
         "created_at": "2024-01-01T00:00:00Z", "category_id": 7, "tags": []}],
        "posts": [{"id": 1, "username": "fulano", "blurb": "Trecho",
                   "topic_id": 4, "created_at": "2024-01-01T00:00:00Z"}]}),
    # NodeBB
    ("forum2.example.com/api/recent", 200, {"topics": [
        {"tid": 1, "title": "Tópico", "slug": "topico", "postcount": 5, "viewcount": 50,
         "timestamp": 1700000000, "cid": 3, "username": "fulano", "tags": [{"value": "geral"}]}]}),
    ("forum2.example.com/api/categories", 200, {"categories": [
        {"cid": 3, "name": "Geral", "slug": "geral", "description": "Desc",
         "topic_count": 10, "post_count": 100, "parentCid": 0}]}),
    ("forum2.example.com/api/topic/5", 200, {"title": "Tópico 5", "posts": [
        {"pid": 1, "uid": 2, "user": {"username": "fulano"}, "content": "<p>Post</p>",
         "timestamp": 1700000000, "votes": 3}]}),
    ("forum2.example.com/api/category/3", 200, {"name": "Geral", "topics": [
        {"tid": 2, "title": "Cat", "slug": "cat", "postcount": 2, "viewcount": 10,
         "timestamp": 1700000000, "cid": 3, "username": "fulano", "tags": []}]}),
    ("forum2.example.com/api/user/fulano", 200, {"uid": 2, "joindate": 1600000000, "postcount": 10,
                                                "reputation": 5, "profileviews": 100, "aboutme": "Sobre",
                                                "website": "https://example.com", "location": "Brasil"}),
    ("forum2.example.com/api/search", 200, {"posts": [
        {"pid": 1, "tid": 1, "user": {"username": "fulano"}, "content": "<p>Achado</p>",
         "timestamp": 1700000000}],
        "topics": [{"tid": 1, "title": "Achado", "slug": "achado", "postcount": 1,
                    "viewcount": 5, "timestamp": 1700000000, "cid": 3, "username": "fulano", "tags": []}]}),
    # Slashdot
    ("slashdot.org/security.rss", 200, RSS_FEED),
    # Invidious
    ("api.invidious.io/instances.json", 200, [["invidious.example.com",
                                               {"type": "https", "api": True, "cors": True,
                                                "monitor": {"version": "2.0", "uptime": 99.5}}]]),
    ("invidious.example.com/api/v1/search", 200, [
        {"type": "video", "videoId": "abc123", "title": "Vídeo", "author": "Canal",
         "authorId": "UC1", "published": 1700000000, "viewCount": 100, "lengthSeconds": 60},
        {"type": "channel", "author": "Canal", "authorId": "UC1", "subCount": 50, "description": "Desc"},
        {"type": "playlist", "title": "Lista", "playlistId": "PL1", "author": "Canal", "videoCount": 5}]),
    ("invidious.example.com/api/v1/videos/abc123", 200, {
        "videoId": "abc123", "title": "Vídeo", "author": "Canal", "authorId": "UC1",
        "published": 1700000000, "viewCount": 100, "lengthSeconds": 60,
        "description": "Desc", "likeCount": 10, "dislikeCount": 1, "genre": "Education",
        "captions": [{"label": "Português", "languageCode": "pt"}], "keywords": ["teste"]}),
    ("invidious.example.com/api/v1/channels/UC1/videos", 200, {"videos": [
        {"videoId": "abc123", "title": "Vídeo", "author": "Canal", "authorId": "UC1",
         "published": 1700000000, "viewCount": 100, "lengthSeconds": 60}]}),
    ("invidious.example.com/api/v1/trending", 200, [
        {"videoId": "abc123", "title": "Vídeo", "author": "Canal", "authorId": "UC1",
         "published": 1700000000, "viewCount": 100, "lengthSeconds": 60}]),
    ("invidious.example.com/api/v1/comments/abc123", 200, {"comments": [
        {"author": "fulano", "authorId": "UC2", "content": "Comentário", "published": 1700000000,
         "likeCount": 2, "isPinned": False}]}),
    # Piped
    ("piped.video/api/v1/search", 200, {"items": [
        {"type": "stream", "url": "/watch?v=abc123", "title": "Vídeo", "uploaderName": "Canal",
         "uploaderUrl": "/channel/UC1", "uploaded": 1700000000, "views": 100, "duration": 60},
        {"type": "channel", "name": "Canal", "url": "/channel/UC1", "subscribers": 50, "verified": True},
        {"type": "playlist", "name": "Lista", "url": "/playlist/PL1", "videos": 5}]}),
    ("piped.video/api/v1/streams/abc123", 200, {
        "title": "Vídeo", "description": "Desc", "uploader": "Canal", "uploaderId": "UC1",
        "views": 100, "likes": 10, "dislikes": 1, "duration": 60, "uploadDate": "2024-01-01",
        "category": "Education", "tags": ["teste"],
        "subtitles": [{"code": "pt"}]}),
    ("piped.video/api/v1/c/fulano", 200, {"name": "Canal", "description": "Desc",
                                          "subscriberCount": 50, "verified": True,
                                          "relatedStreams": [
                                              {"url": "/watch?v=abc123", "title": "Vídeo",
                                               "uploaderName": "Canal", "uploaded": 1700000000,
                                               "views": 100, "duration": 60}]}),
    ("piped.video/api/v1/trending", 200, [
        {"url": "/watch?v=abc123", "title": "Vídeo", "uploaderName": "Canal",
         "uploaded": 1700000000, "views": 100, "duration": 60}]),
    ("piped.video/api/v1/comments/abc123", 200, {"comments": [
        {"author": "fulano", "commentId": "c1", "commentText": "Comentário",
         "commentedTime": "2024-01-01", "likeCount": 2, "pinned": False}], "nextpage": "tok"}),
    ("piped.video/api/v1/playlists/PL1", 200, {"name": "Lista", "uploader": "Canal",
                                               "relatedStreams": [
                                                   {"url": "/watch?v=abc123", "title": "Vídeo",
                                                    "uploaderName": "Canal", "uploaded": 1700000000,
                                                    "views": 100, "duration": 60}]}),
    # Dailymotion
    ("api.dailymotion.com/videos?search=", 200, {"list": [
        {"id": "x1", "title": "Vídeo", "duration": 60, "views_total": 100, "likes_total": 10,
         "owner": {"screenname": "fulano", "id": "u1"}, "created_time": 1700000000,
         "description": "Desc", "channel": "news", "language": "pt"}]}),
    ("api.dailymotion.com/video/x1", 200, {
        "id": "x1", "title": "Vídeo", "duration": 60, "views_total": 100, "likes_total": 10,
        "owner": {"screenname": "fulano", "id": "u1"}, "created_time": 1700000000,
        "description": "Desc", "channel": "news", "language": "pt", "tags": ["teste"]}),
    ("api.dailymotion.com/user/u1/videos", 200, {"list": [
        {"id": "x1", "title": "Vídeo", "duration": 60, "views_total": 100, "likes_total": 10,
         "owner": {"screenname": "fulano", "id": "u1"}, "created_time": 1700000000}]}),
    ("api.dailymotion.com/channels", 200, {"list": [
        {"id": "news", "name": "Notícias", "description": "Desc"}]}),
    ("api.dailymotion.com/playlist/p1/videos", 200, {"list": [
        {"id": "x1", "title": "Vídeo", "duration": 60, "views_total": 100, "likes_total": 10,
         "owner": {"screenname": "fulano", "id": "u1"}, "created_time": 1700000000}]}),
    ("api.dailymotion.com/videos?sort=visited", 200, {"list": [
        {"id": "x1", "title": "Vídeo", "duration": 60, "views_total": 100, "likes_total": 10,
         "owner": {"screenname": "fulano", "id": "u1"}, "created_time": 1700000000}]}),
    # Odysee / Rumble / Vimeo
    ("api.na-backend.odysee.com", 200, _odysee_route),
    ("openrss.org/rumble.com/c/canal", 200, RSS_FEED),
    ("vimeo.com/api/oembed.json", 200, {"title": "Vídeo", "author_name": "Fulano",
                                        "author_url": "https://vimeo.com/fulano", "video_id": 123,
                                        "duration": 60, "width": 640, "height": 360,
                                        "thumbnail_url": "https://i.vimeocdn.com/x.jpg",
                                        "html": "<iframe></iframe>"}),
    # Trends
    ("trends24.in/brazil/", 200, TRENDS_HTML),
    ("getdaytrends.com/brazil/", 200, TRENDS_HTML),
    # iTunes — entity=podcastEpisode antes de entity=podcast (substring)
    ("entity=podcastEpisode", 200, {"results": [
        {"wrapperType": "podcastEpisode", "trackId": 1, "trackName": "Episódio",
         "description": "Desc", "releaseDate": "2024-01-01T00:00:00Z",
         "trackTimeMillis": 60000, "episodeUrl": "https://example.com/ep.mp3",
         "episodeNumber": 1, "collectionName": "Show", "artistName": "Fulano"}]}),
    ("itunes.apple.com/search", 200, {"results": [
        {"collectionId": 123, "collectionName": "Show", "artistName": "Fulano",
         "feedUrl": "https://example.com/feed.xml", "artworkUrl600": "https://example.com/art.jpg",
         "genres": ["Technology"], "trackCount": 10, "country": "BR",
         "releaseDate": "2024-01-01T00:00:00Z"}]}),
    ("itunes.apple.com/lookup", 200, {"results": [
        {"wrapperType": "podcast", "collectionId": 123, "collectionName": "Show",
         "artistName": "Fulano", "feedUrl": "https://example.com/feed.xml",
         "artworkUrl600": "https://example.com/art.jpg", "genres": ["Technology"],
         "trackCount": 10, "country": "BR", "releaseDate": "2024-01-01T00:00:00Z"},
        {"wrapperType": "podcastEpisode", "trackId": 1, "trackName": "Episódio",
         "description": "Desc", "releaseDate": "2024-01-01T00:00:00Z",
         "trackTimeMillis": 60000, "episodeUrl": "https://example.com/ep.mp3"}]}),
    ("rss.marketingtools.apple.com", 200, {"feed": {"results": [
        {"name": "Show", "artistName": "Fulano", "id": "123",
         "url": "https://example.com/show", "genres": [{"name": "Technology"}]}]}}),
    ("customerreviews", 200, {"feed": {"entry": [
        {"author": {"name": {"label": "fulano"}}, "title": {"label": "Ótimo"},
         "content": {"label": "Muito bom"}, "im:rating": {"label": "5"},
         "updated": {"label": "2024-01-01T00:00:00Z"}}]}}),
    # Ghost
    ("ghost.example.com/ghost/api/content/posts/", 200, {"posts": [
        {"title": "Post", "slug": "post", "url": "https://ghost.example.com/post/",
         "published_at": "2024-01-01T00:00:00Z", "excerpt": "Resumo",
         "authors": [{"name": "Fulano"}], "tags": [{"name": "tech"}]}]}),
    ("ghost.example.com/ghost/api/content/authors/", 200, {"authors": [
        {"name": "Fulano", "slug": "fulano", "bio": "Bio",
         "website": "https://example.com", "profile_image": "https://example.com/img.jpg"}]}),
    ("ghost.example.com/rss/", 200, RSS_FEED),
    # Hashnode (POST GraphQL)
    ("gql.hashnode.com", 200, _hashnode_route),
    # Arctic Shift
    ("arctic-shift.photon-reddit.com/api/search", 200, {"data": [
        {"id": "abc", "title": "Post", "author": "fulano", "subreddit": "python",
         "score": 42, "num_comments": 7, "url": "https://example.com/x",
         "created_utc": 1700000000}], "metadata": {"total_results": 1}}),
]


# Vetores bech32 válidos (gerados a partir da implementação do módulo).
NPUB_TEST = "npub1424242424242424242424242424242424242424242424242424qamrcaj"
NPROFILE_TEST = ("nprofile1qqs242424242424242424242424242424242424242424242424242"
                 "spzamhxue69uhhyetvv9ujuetcv9khqmr99e3k7mg9w5meu")
TG_HOST = "t." + "me"

# (nome da função, args, kwargs, asserções caminho → valor ou predicado)
CASES = [
    ("socmint_mastodon_trending_tags", ("mastodon.social",), {}, {"ok": True, "count": 2, "tags.0.uses_7d": 17, "tags.0.tag": "python"}),
    ("socmint_mastodon_trending_statuses", ("mastodon.social",), {}, {"ok": True, "count": 1, "statuses.0.account": "fulano"}),
    ("socmint_mastodon_trending_links", ("mastodon.social",), {}, {"ok": True, "count": 1, "links.0.shares_7d": 5}),
    ("socmint_mastodon_tag_timeline", ("python", "mastodon.social"), {}, {"ok": True, "count": 1, "tag": "python"}),
    ("socmint_mastodon_public_timeline", ("mastodon.social",), {}, {"ok": True, "count": 1}),
    ("socmint_mastodon_instance_info", ("mastodon.social",), {}, {"ok": True, "title": "Instância", "active_users": 1000}),
    ("socmint_mastodon_instance_activity", ("mastodon.social",), {}, {"ok": True, "count": 1, "weeks.0.logins": 10}),
    ("socmint_mastodon_instance_peers", ("mastodon.social",), {}, {"ok": True, "count": 2, "peers.0": "mastodon.online"}),
    ("socmint_mastodon_instance_rules", ("mastodon.social",), {}, {"ok": True, "count": 1, "rules.0.text": "Seja legal"}),
    ("socmint_mastodon_account_lookup", ("fulano@mastodon.social", "mastodon.social"), {}, {"ok": True, "id": "42", "followers_count": 100}),
    ("socmint_mastodon_account_statuses", ("42", "mastodon.social"), {}, {"ok": True, "count": 1}),
    ("socmint_mastodon_status_context", ("111", "mastodon.social"), {}, {"ok": True, "ancestors_count": 1, "descendants_count": 0}),
    ("socmint_joinmastodon_servers_list", (), {}, {"ok": True, "count": 1, "servers.0.domain": "mastodon.social"}),
    ("socmint_fedidb_network_stats", (), {}, {"ok": True, "servers": 100, "monthly_active_users": 500}),
    ("socmint_fedidb_software_list", (), {}, {"ok": True, "count": 1, "software.0.name": "Mastodon"}),
    ("socmint_fedidb_server_detail", ("mastodon.social",), {}, {"ok": True, "software": "Mastodon", "users": 100}),
    ("socmint_fediverse_nodeinfo", ("example.com",), {}, {"ok": True, "software": "Mastodon", "total_users": 100}),
    ("socmint_fediverse_webfinger_resolve", ("fulano@example.com",), {}, {"ok": True, "subject": "acct:fulano@example.com", "links.0.rel": "self"}),
    ("socmint_bluesky_profile_batch", (["fulano.bsky.social"],), {}, {"ok": True, "count": 1, "profiles.0.handle": "fulano.bsky.social"}),
    ("socmint_bluesky_author_feed_filtered", ("fulano.bsky.social",), {}, {"ok": True, "count": 1, "feed.0.like_count": 5}),
    ("socmint_bluesky_actor_likes", ("fulano.bsky.social",), {}, {"ok": True, "count": 1}),
    ("socmint_bluesky_post_thread", ("at://did:plc:abc123/app.bsky.feed.post/xyz",), {}, {"ok": True, "count": 2}),
    ("socmint_bluesky_post_likes", ("at://did:plc:abc123/app.bsky.feed.post/xyz",), {}, {"ok": True, "count": 1, "likes.0.handle": "fulano.bsky.social"}),
    ("socmint_bluesky_post_reposted_by", ("at://did:plc:abc123/app.bsky.feed.post/xyz",), {}, {"ok": True, "count": 1}),
    ("socmint_bluesky_followers_public", ("fulano.bsky.social",), {}, {"ok": True, "count": 1}),
    ("socmint_bluesky_follows_public", ("fulano.bsky.social",), {}, {"ok": True, "count": 1}),
    ("socmint_bluesky_search_actors", ("fulano",), {}, {"ok": True, "count": 1}),
    ("socmint_bluesky_popular_feed_generators", (), {}, {"ok": True, "count": 1, "feeds.0.like_count": 7}),
    ("socmint_bluesky_trending_topics", (), {}, {"ok": True, "count": 1, "topics.0.post_count": 100}),
    ("socmint_bluesky_handle_resolve", ("fulano.bsky.social",), {}, {"ok": True, "did": "did:plc:abc123"}),
    ("socmint_bluesky_did_document", ("did:plc:abc123",), {}, {"ok": True, "also_known_as.0": "at://fulano.bsky.social"}),
    ("socmint_bluesky_jetstream_subscribe_url", (["app.bsky.feed.post"], ["did:plc:abc123"], 100), {},
     {"ok": True, "url": lambda u: u.startswith("wss://jetstream2.us-east.bsky.network/subscribe")}),
    ("socmint_bluesky_jetstream_event_parse",
     ([{"kind": "commit", "did": "did:plc:abc123", "time_us": 1,
        "commit": {"collection": "app.bsky.feed.post", "operation": "create", "rkey": "xyz",
                   "record": {"text": "Olá mundo"}}}],), {},
     {"ok": True, "count": 1, "events.0.text": "Olá mundo"}),
    ("socmint_nostr_nip05_resolve", ("fulano", "example.com"), {}, {"ok": True, "found": True, "pubkey": "a" * 64}),
    ("socmint_nostr_nip05_verify", ("fulano", "example.com", "a" * 64), {}, {"ok": True, "matches": True}),
    ("socmint_nostr_relay_info", ("relay.example.com",), {}, {"ok": True, "name": "Relay de teste", "software": "strfry"}),
    ("socmint_nostr_npub_decode", (NPUB_TEST,), {}, {"ok": True, "pubkey": "a" * 64}),
    ("socmint_nostr_nprofile_decode", (NPROFILE_TEST,), {}, {"ok": True, "pubkey": "a" * 64, "relays.0": "wss://relay.example.com"}),
    ("socmint_nostr_trending", (), {}, {"ok": True, "notes_count": 1, "hashtags_count": 1}),
    ("socmint_farcaster_hub_info", (), {}, {"ok": True, "version": "1.0", "network": "mainnet"}),
    ("socmint_farcaster_casts_by_fid", (1,), {}, {"ok": True, "count": 1, "casts.0.text": "Cast público"}),
    ("socmint_farcaster_user_data_by_fid", (1,), {}, {"ok": True, "fid": 1, "display_name": "Fulano"}),
    ("socmint_farcaster_verifications_by_fid", (1,), {}, {"ok": True, "count": 1, "verifications.0.address": "0x1234"}),
    ("socmint_farcaster_links_by_fid", (1,), {}, {"ok": True, "count": 1, "links.0.target_fid": 2}),
    ("socmint_farcaster_cast_replies", (1, "0xabc"), {}, {"ok": True, "count": 1, "replies.0.text": "Resposta"}),
    ("socmint_farcaster_cast_reactions", (1, "0xabc"), {}, {"ok": True, "count": 1, "reactions.0.fid": 3}),
    ("socmint_telegram_channel_preview_paged", ("canal",), {}, {"ok": True, "count": 3, "posts.0.views": 1200}),
    ("socmint_telegram_channel_views_series", ("canal",), {"pages": 1}, {"ok": True, "count": 3, "max_views": 2000}),
    ("socmint_telegram_post_forward_origin", ("canal", 103), {},
     {"ok": True, "forwarded": True, "origin_url": "https://" + TG_HOST + "/s/origem"}),
    ("socmint_telegram_combot_group_stats", ("grupo",), {}, {"ok": True, "members": 1234, "messages_per_day": 56}),
    ("socmint_lobsters_hottest", (), {}, {"ok": True, "count": 1, "stories.0.score": 42}),
    ("socmint_lobsters_newest", (), {}, {"ok": True, "count": 1}),
    ("socmint_lobsters_active", (), {}, {"ok": True, "count": 1}),
    ("socmint_lobsters_tag_stories", ("security",), {}, {"ok": True, "count": 1, "tag": "security"}),
    ("socmint_lobsters_story_comments", ("abc123",), {}, {"ok": True, "comments_count": 1, "story.title": "História de teste"}),
    ("socmint_lobsters_user_public", ("fulano",), {}, {"ok": True, "karma": 100}),
    ("socmint_lobsters_user_submissions", ("fulano",), {}, {"ok": True, "count": 1}),
    ("socmint_discourse_site_info", ("https://forum.example.com",), {}, {"ok": True, "title": "Fórum", "categories.0.name": "Geral"}),
    ("socmint_discourse_latest_topics", ("https://forum.example.com",), {}, {"ok": True, "count": 1, "topics.0.title": "Tópico"}),
    ("socmint_discourse_top_topics", ("https://forum.example.com",), {}, {"ok": True, "count": 1, "period": "weekly"}),
    ("socmint_discourse_topic_posts", ("https://forum.example.com", 42), {}, {"ok": True, "count": 1, "posts.0.username": "fulano"}),
    ("socmint_discourse_category_topics", ("https://forum.example.com", "geral", 7), {}, {"ok": True, "count": 1}),
    ("socmint_discourse_user_summary", ("https://forum.example.com", "fulano"), {}, {"ok": True, "post_count": 10, "days_visited": 20}),
    ("socmint_discourse_search_public", ("https://forum.example.com", "teste"), {}, {"ok": True, "topics_count": 1, "posts_count": 1}),
    ("socmint_nodebb_recent_topics", ("https://forum2.example.com",), {}, {"ok": True, "count": 1, "topics.0.tid": 1}),
    ("socmint_nodebb_categories", ("https://forum2.example.com",), {}, {"ok": True, "count": 1, "categories.0.name": "Geral"}),
    ("socmint_nodebb_topic_posts", ("https://forum2.example.com", 5), {}, {"ok": True, "count": 1, "title": "Tópico 5"}),
    ("socmint_nodebb_category_topics", ("https://forum2.example.com", 3), {}, {"ok": True, "count": 1}),
    ("socmint_nodebb_user_public", ("https://forum2.example.com", "fulano"), {}, {"ok": True, "uid": 2, "postcount": 10}),
    ("socmint_nodebb_search_public", ("https://forum2.example.com", "teste"), {}, {"ok": True, "posts_count": 1, "topics_count": 1}),
    ("socmint_slashdot_section_feed", ("security",), {}, {"ok": True, "count": 2, "stories.0.title": "Primeira história"}),
    ("socmint_slashdot_feed_parse", (RSS_FEED,), {}, {"ok": True, "count": 2, "stories.1.author": "ciclana"}),
    ("socmint_invidious_instances_list", (), {}, {"ok": True, "count": 1, "instances.0.api": True}),
    ("socmint_invidious_search", ("teste", "invidious.example.com"), {}, {"ok": True, "count": 3, "results.0.video_id": "abc123"}),
    ("socmint_invidious_video_metadata", ("abc123", "invidious.example.com"), {}, {"ok": True, "like_count": 10, "captions.0.language": "pt"}),
    ("socmint_invidious_channel_videos", ("UC1", "invidious.example.com"), {}, {"ok": True, "count": 1}),
    ("socmint_invidious_trending", ("invidious.example.com",), {}, {"ok": True, "count": 1}),
    ("socmint_invidious_comments_public", ("abc123", "invidious.example.com"), {}, {"ok": True, "count": 1, "comments.0.author": "fulano"}),
    ("socmint_piped_search", ("teste", "piped.video"), {}, {"ok": True, "count": 3, "results.0.video_id": "abc123"}),
    ("socmint_piped_video_metadata", ("abc123", "piped.video"), {}, {"ok": True, "title": "Vídeo", "likes": 10}),
    ("socmint_piped_channel_info", ("fulano", "piped.video"), {}, {"ok": True, "name": "Canal", "subscribers": 50}),
    ("socmint_piped_trending", ("US", "piped.video"), {}, {"ok": True, "count": 1}),
    ("socmint_piped_comments", ("abc123", "piped.video"), {}, {"ok": True, "count": 1, "next_page": "tok"}),
    ("socmint_piped_playlist_videos", ("PL1", "piped.video"), {}, {"ok": True, "count": 1, "name": "Lista"}),
    ("socmint_dailymotion_search", ("teste",), {}, {"ok": True, "count": 1, "videos.0.video_id": "x1"}),
    ("socmint_dailymotion_video_metadata", ("x1",), {}, {"ok": True, "title": "Vídeo", "tags.0": "teste"}),
    ("socmint_dailymotion_user_videos", ("u1",), {}, {"ok": True, "count": 1}),
    ("socmint_dailymotion_channels_list", (), {}, {"ok": True, "count": 1, "channels.0.id": "news"}),
    ("socmint_dailymotion_playlist_videos", ("p1",), {}, {"ok": True, "count": 1}),
    ("socmint_dailymotion_trending", (), {}, {"ok": True, "count": 1}),
    ("socmint_odysee_search_url", ("teste",), {}, {"ok": True, "url": lambda u: u.startswith("https://odysee.com/$/search?q=teste")}),
    ("socmint_odysee_channel_url", ("canal",), {}, {"ok": True, "url": "https://odysee.com/@canal"}),
    ("socmint_odysee_claim_resolve", ("lbry://@canal#1",), {}, {"ok": True, "title": "Canal de teste"}),
    ("socmint_odysee_channel_rss_url", ("canal",), {}, {"ok": True, "url": "https://odysee.com/$/rss/@canal"}),
    ("socmint_rumble_channel_feed_url", ("canal",), {}, {"ok": True, "url": "https://openrss.org/rumble.com/c/canal"}),
    ("socmint_rumble_channel_videos_openrss", ("canal",), {}, {"ok": True, "count": 2, "videos.0.title": "Primeira história"}),
    ("socmint_vimeo_oembed_video", ("https://vimeo.com/123",), {}, {"ok": True, "title": "Vídeo", "duration": 60}),
    ("socmint_socialblade_profile_url", ("youtube", "fulano"), {}, {"ok": True, "url": "https://socialblade.com/youtube/user/fulano"}),
    ("socmint_socialblade_top_list_url", ("youtube", 100), {}, {"ok": True, "url": "https://socialblade.com/youtube/top/100"}),
    ("socmint_socialblade_creator_compare",
     ({"username": "fulano", "subscribers": 100, "views": 1000, "date": "2024-01-01"},
      {"username": "fulano", "subscribers": 150, "views": 2000, "date": "2024-02-01"}), {},
     {"ok": True, "subscribers_delta": 50, "subscribers_growth_pct": 50.0, "views_delta": 1000}),
    ("socmint_trends24_country_url", ("brazil",), {}, {"ok": True, "url": "https://trends24.in/brazil/"}),
    ("socmint_trends24_parse_page", ("brazil",), {}, {"ok": True, "top_count": 2, "longest.0": "#linux"}),
    ("socmint_getdaytrends_country_url", ("brazil", "2024-01-01"), {}, {"ok": True, "url": "https://getdaytrends.com/brazil/2024-01-01/"}),
    ("socmint_getdaytrends_parse_page", ("brazil",), {}, {"ok": True, "top_count": 2, "new.0": "#ia"}),
    ("socmint_google_trends_daily_url", ("BR",), {}, {"ok": True, "url": "https://trends.google.com/trends/trendingsearches/daily?geo=BR"}),
    ("socmint_cross_trend_compare",
     ({"mastodon": ["python", "rust"], "bluesky": ["python", "ia"]},), {},
     {"ok": True, "overlap_count": 1, "overlap.0": "python"}),
    ("socmint_itunes_podcast_search", ("show",), {}, {"ok": True, "count": 1, "podcasts.0.collection_id": 123}),
    ("socmint_itunes_podcast_lookup", (123,), {}, {"ok": True, "name": "Show", "feed_url": "https://example.com/feed.xml"}),
    ("socmint_itunes_podcast_episodes", (123,), {}, {"ok": True, "count": 1, "episodes.0.name": "Episódio"}),
    ("socmint_itunes_podcast_charts", ("BR",), {}, {"ok": True, "count": 1, "chart.0.name": "Show"}),
    ("socmint_itunes_podcast_reviews", (123,), {}, {"ok": True, "count": 1, "reviews.0.rating": 5}),
    ("socmint_podcast_guest_appearances", ("Fulano",), {}, {"ok": True, "count": 1, "episodes.0.show": "Show"}),
    ("socmint_podcast_feed_episodes", (RSS_FEED,), {}, {"ok": True, "count": 2}),
    ("socmint_podcast_activity_signals", (["2024-01-01", "2024-01-08", "2024-01-15"],), {},
     {"ok": True, "episodes": 3, "avg_gap_days": 7.0}),
    ("socmint_ghost_site_posts_rss", ("https://ghost.example.com",), {}, {"ok": True, "count": 2}),
    ("socmint_ghost_content_posts", ("https://ghost.example.com",), {}, {"ok": True, "via": "content_api", "count": 1}),
    ("socmint_ghost_content_authors", ("https://ghost.example.com",), {}, {"ok": True, "via": "content_api", "count": 1}),
    ("socmint_hashnode_user_posts", ("fulano",), {}, {"ok": True, "count": 1, "posts.0.views": 42}),
    ("socmint_hashnode_publication_posts", ("blog.example.com",), {}, {"ok": True, "count": 1, "title": "Publicação"}),
    ("socmint_hashnode_post_engagement", ("post-de-teste", "blog.example.com"), {}, {"ok": True, "views": 42, "reactions": 5}),
    ("socmint_newsletter_rss_url", ("substack", "minha-news"), {}, {"ok": True, "url": "https://minha-news.substack.com/feed"}),
    ("socmint_cross_platform_handle_map", ("fulano",), {},
     {"ok": True, "count": 9, "profiles.lobsters": "https://lobste.rs/u/fulano"}),
    ("socmint_profile_bio_link_graph",
     (["Veja https://example.com e https://outro.org", "Só https://example.com"],), {},
     {"ok": True, "nodes_count": 2, "edges_count": 1}),
    ("socmint_engagement_velocity", ("2024-01-01T00:00:00Z",), {"likes": 100, "reposts": 10, "views": 1000, "now": "2024-01-02T00:00:00Z"},
     {"ok": True, "total_engagement": 1110, "per_hour": 46.25}),
    ("socmint_content_reuse_detect",
     ([{"id": "a", "platform": "mastodon", "text": "o rato roeu a roupa do rei de roma ontem"},
       {"id": "b", "platform": "bluesky", "text": "o rato roeu a roupa do rei de roma ontem"}],), {},
     {"ok": True, "count": 1, "matches.0.similarity": 1.0}),
    ("socmint_quote_network",
     ([{"from": "alice", "to": "bob"}, {"from": "alice", "to": "bob"}, {"from": "bob", "to": "carol"}],), {},
     {"ok": True, "edges_count": 2, "edges.0.count": 2}),
    ("socmint_post_burst_timeline",
     (["2024-01-01T10:00:00Z", "2024-01-01T10:30:00Z", "2024-01-02T10:00:00Z"], "day"), {},
     {"ok": True, "timeline.0.count": 2}),
    ("socmint_trend_hashtag_window",
     ([{"text": "Amo #python e #rust", "timestamp": "2024-01-01T10:00:00Z"},
       {"text": "Só #python", "timestamp": "2024-01-02T10:00:00Z"},
       {"text": "#python fora", "timestamp": "2024-02-01T10:00:00Z"}],
      "2024-01-01T00:00:00Z", "2024-01-31T23:59:59Z"), {},
     {"ok": True, "posts_in_window": 2, "hashtags.0.tag": "python", "hashtags.0.count": 2}),
    ("socmint_arcticshift_trending", (), {}, {"ok": True, "count": 1, "posts.0.score": 42}),
    ("socmint_arcticshift_subreddit_activity", ("python",), {}, {"ok": True, "posts_count": 1, "top_authors.0.author": "fulano"}),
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
        with patch.object(socmint, "FETCH", router):
            result = getattr(socmint, name)(*args, **kwargs)
        self.assertIsInstance(result, dict)
        for path, expected in assertions.items():
            actual = _get(result, path)
            if callable(expected):
                self.assertTrue(expected(actual), f"{name}: {path}={actual!r}")
            else:
                self.assertEqual(actual, expected, f"{name}: {path}")
    return test


class TestSocmint(unittest.TestCase):
    """Um teste por função do módulo SOCMINT, com FETCH mockado."""

    def test_sources_cobrem_todas_as_funcoes(self):
        listed = {fn for entry in socmint.SOURCES.values() for fn in entry["functions"]}
        module_fns = {name for name in dir(socmint) if name.startswith("socmint_")}
        self.assertEqual(listed, module_fns)

    def test_erro_remoto_vira_envelope(self):
        router = Router([])
        with patch.object(socmint, "FETCH", router):
            result = socmint.socmint_lobsters_hottest()
        self.assertFalse(result["ok"])
        self.assertEqual(result["source"], "lobsters")

    def test_http_404_vira_envelope(self):
        router = Router([("/hottest.json", 404, b"")])
        with patch.object(socmint, "FETCH", router):
            result = socmint.socmint_lobsters_hottest()
        self.assertFalse(result["ok"])
        self.assertIn("404", result["error"])

    def test_http_429_marca_rate_limited(self):
        router = Router([("/hottest.json", 429, b"")])
        with patch.object(socmint, "FETCH", router):
            result = socmint.socmint_lobsters_hottest()
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])

    def test_network_error_vira_envelope(self):
        def boom(url, **options):
            raise NetworkError("sem rede")
        with patch.object(socmint, "FETCH", boom):
            result = socmint.socmint_lobsters_hottest()
        self.assertFalse(result["ok"])

    def test_validacao_de_entrada(self):
        with self.assertRaises(ValidationError):
            socmint.socmint_mastodon_trending_tags("mastodon.social", limit=0)
        with self.assertRaises(ValidationError):
            socmint.socmint_nostr_npub_decode("nao-e-um-npub")
        with self.assertRaises(ValidationError):
            socmint.socmint_nostr_nprofile_decode("nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq")
        with self.assertRaises(ValidationError):
            socmint.socmint_bluesky_post_thread("https://example.com/post")
        with self.assertRaises(ValidationError):
            socmint.socmint_farcaster_casts_by_fid(0)
        with self.assertRaises(ValidationError):
            socmint.socmint_telegram_channel_preview_paged("ab")
        with self.assertRaises(ValidationError):
            socmint.socmint_socialblade_profile_url("orkut", "fulano")

    def test_npub_invalido_vira_envelope(self):
        result = socmint.socmint_nostr_npub_decode("npub1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq")
        self.assertFalse(result["ok"])


for _name, _args, _kwargs, _assertions in CASES:
    setattr(TestSocmint, f"test_{_name}", _make_test(_name, _args, _kwargs, _assertions))


if __name__ == "__main__":
    unittest.main()
