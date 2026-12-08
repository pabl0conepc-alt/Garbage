"""Testes de WEBINT — só fixtures sintéticas em memória.

Nenhum teste faz rede ao vivo: o FETCH do módulo é substituído por um
stub que devolve ``FetchResult`` construído em memória.
"""

from __future__ import annotations

import gzip
import io
import json
import unittest
import zipfile
from unittest import mock

from garbage_intel.errors import ValidationError
from garbage_intel.modules import xint_webint as webint
from garbage_intel.net import FetchResult


def _response(
    payload,
    status: int = 200,
    headers: dict | None = None,
    url: str = "https://example.invalid/x",
) -> FetchResult:
    body = json.dumps(payload).encode("utf-8")
    return FetchResult(
        url=url,
        final_url=url,
        status=status,
        headers=headers or {},
        body=body,
        sha256="0" * 64,
        address="127.0.0.1",
        elapsed_ms=1,
    )


def _text_response(
    text: str,
    status: int = 200,
    url: str = "https://example.invalid/x",
) -> FetchResult:
    return FetchResult(
        url=url,
        final_url=url,
        status=status,
        headers={},
        body=text.encode("utf-8"),
        sha256="0" * 64,
        address="127.0.0.1",
        elapsed_ms=1,
    )


def _bytes_response(
    body: bytes,
    status: int = 200,
    url: str = "https://example.invalid/x",
) -> FetchResult:
    return FetchResult(
        url=url,
        final_url=url,
        status=status,
        headers={},
        body=body,
        sha256="0" * 64,
        address="127.0.0.1",
        elapsed_ms=1,
    )


class _Router:
    """Fetcher falso que casa a URL com o primeiro trecho registrado."""

    def __init__(self) -> None:
        self.routes: list[tuple[str, FetchResult, str | None]] = []
        self.calls: list[str] = []

    def add(self, needle: str, result: FetchResult, body: str | None = None) -> "_Router":
        self.routes.append((needle, result, body))
        return self

    def __call__(self, url: str, **kwargs) -> FetchResult:
        self.calls.append(url)
        raw_body = kwargs.get("body") or b""
        body_text = raw_body.decode("utf-8", errors="replace") if isinstance(raw_body, (bytes, bytearray)) else str(raw_body)
        for needle, result, body_needle in self.routes:
            if needle in url and (body_needle is None or body_needle in body_text):
                return result
        raise AssertionError(f"fetch inesperado: {url}")


def _gh_router(tree: list[dict], files: dict[str, bytes]) -> _Router:
    """Roteador para api.github.com + raw.githubusercontent.com."""
    router = _Router()
    router.add("/git/trees/", _response({"tree": tree, "truncated": False}))
    router.add("api.github.com/repos/", _response({"default_branch": "main"}))
    for path, body in files.items():
        router.add(
            f"/main/{path}",
            _bytes_response(body, url=f"https://raw.githubusercontent.com/x/y/main/{path}"),
        )
    return router


class TestSupplyChain(unittest.TestCase):
    def test_deps_dev(self):
        payload = {
            "versions": [{"version": "1.0.0"}, {"version": "2.0.0"}],
            "defaultVersion": {"version": "2.0.0"},
            "advisories": [{"id": "GHSA-1"}],
        }
        fetch = _Router().add("api.deps.dev", _response(payload))
        out = webint.webint_lookup_deps_dev("npm", "lodash", fetcher=fetch)
        self.assertTrue(out["found"])
        self.assertEqual(out["default_version"], "2.0.0")
        self.assertEqual(out["advisories"], 1)

    def test_deps_dev_sistema_invalido(self):
        with self.assertRaises(ValidationError):
            webint.webint_lookup_deps_dev("xyz", "pkg", fetcher=_Router())

    def test_deps_dev_nao_encontrado(self):
        fetch = _Router().add("api.deps.dev", _response({}, status=404))
        out = webint.webint_lookup_deps_dev("npm", "naoexiste", fetcher=fetch)
        self.assertFalse(out["found"])

    def test_ecosystems(self):
        payload = {
            "description": "Pacote",
            "repository_url": "https://github.com/x/y",
            "latest_release_number": "1.2.3",
            "downloads": 100,
            "dependent_repos_count": 5,
            "versions": [{"number": "1.0"}],
        }
        fetch = _Router().add("packages.ecosyste.ms", _response(payload))
        out = webint.webint_lookup_ecosystems("pypi.org", "requests", fetcher=fetch)
        self.assertEqual(out["latest_version"], "1.2.3")
        self.assertEqual(out["versions_count"], 1)

    def test_scorecard(self):
        payload = {
            "score": 8.5,
            "date": "2024-01-01",
            "checks": [{"name": "Binary-Artifacts", "score": 10, "reason": "ok"}],
        }
        fetch = _Router().add("api.securityscorecards.dev", _response(payload))
        out = webint.webint_check_scorecard("octocat", "hello", fetcher=fetch)
        self.assertEqual(out["score"], 8.5)
        self.assertEqual(out["checks"][0]["name"], "Binary-Artifacts")

    def test_malicious_packages(self):
        tree = [
            {"path": "osv/pypi/PYSEC-1.json", "type": "blob"},
            {"path": "osv/npm/MAL-1.json", "type": "blob"},
        ]
        files = {
            "osv/pypi/PYSEC-1.json": json.dumps(
                {"id": "PYSEC-1", "summary": "Malicioso", "affected": [{"package": {"ecosystem": "PyPI"}}]}
            ).encode("utf-8"),
            "osv/npm/MAL-1.json": json.dumps(
                {"id": "MAL-1", "summary": "Malicioso", "affected": [{"package": {"ecosystem": "npm"}}]}
            ).encode("utf-8"),
        }
        out = webint.webint_sync_malicious_packages(fetcher=_gh_router(tree, files))
        self.assertEqual(out["total"], 2)
        self.assertEqual(out["by_ecosystem"], {"pypi": 1, "npm": 1})
        self.assertEqual(out["sample"][0]["id"], "PYSEC-1")

    def test_rekor_por_hash(self):
        digest = "a" * 64
        fetch = _Router().add("rekor.sigstore.dev", _response(["0", "1"]))
        out = webint.webint_lookup_rekor(file_hash=digest, fetcher=fetch)
        self.assertTrue(out["found"])
        self.assertEqual(out["log_indexes"], ["0", "1"])

    def test_rekor_por_indice(self):
        fetch = _Router().add("rekor.sigstore.dev", _response({"0": {"body": "x"}}))
        out = webint.webint_lookup_rekor(log_index=0, fetcher=fetch)
        self.assertTrue(out["found"])

    def test_rekor_sem_argumento(self):
        with self.assertRaises(ValidationError):
            webint.webint_lookup_rekor(fetcher=_Router())


class TestRegistries(unittest.TestCase):
    def test_pypi_download_stats(self):
        payload = {"data": [{"date": "2024-01-01", "downloads": 5}, {"date": "2024-01-02", "downloads": 7}]}
        fetch = _Router().add("pypistats.org", _response(payload))
        out = webint.webint_pypi_download_stats("requests", fetcher=fetch)
        self.assertEqual(out["downloads_total"], 12)

    def test_pypi_periodo_invalido(self):
        with self.assertRaises(ValidationError):
            webint.webint_pypi_download_stats("requests", period="ano", fetcher=_Router())

    def test_npm_search_scores(self):
        payload = {
            "results": [
                {
                    "package": {"name": "lodash", "version": "4.0.0", "description": "d"},
                    "score": {"final": 0.9, "detail": {"quality": 1, "popularity": 1, "maintenance": 1}},
                }
            ]
        }
        fetch = _Router().add("api.npms.io", _response(payload))
        out = webint.webint_npm_search_scores("lodash", fetcher=fetch)
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["packages"][0]["score_final"], 0.9)

    def test_npm_download_stats(self):
        payload = {"downloads": 123, "start": "2024-01-01", "end": "2024-01-07"}
        fetch = _Router().add("api.npmjs.org", _response(payload))
        out = webint.webint_npm_download_stats("lodash", fetcher=fetch)
        self.assertEqual(out["downloads"], 123)

    def test_rubygems(self):
        payload = {"version": "1.0", "downloads": 5, "homepage_uri": "https://x", "source_code_uri": "https://y", "dependencies": {}, "authors": "A"}
        fetch = _Router().add("rubygems.org", _response(payload))
        out = webint.webint_rubygems_lookup("rails", fetcher=fetch)
        self.assertTrue(out["found"])
        self.assertEqual(out["version"], "1.0")

    def test_packagist(self):
        payload = {"packages": {"vendor/pkg": [{"version": "1.0.0", "time": "2024-01-01", "dist": {"url": "x"}}]}}
        fetch = _Router().add("repo.packagist.org", _response(payload))
        out = webint.webint_packagist_lookup("vendor/pkg", fetcher=fetch)
        self.assertEqual(out["count"], 1)

    def test_packagist_sem_barra(self):
        with self.assertRaises(ValidationError):
            webint.webint_packagist_lookup("pkg", fetcher=_Router())

    def test_maven_central(self):
        payload = {"response": {"docs": [{"g": "org.x", "a": "y", "latestVersion": "1.0", "p": "jar", "timestamp": 1}]}}
        fetch = _Router().add("search.maven.org", _response(payload))
        out = webint.webint_maven_central_search("org.x:y", fetcher=fetch)
        self.assertEqual(out["artifacts"][0]["artifact_id"], "y")

    def test_nuget(self):
        payload = {"items": [{"items": [{"catalogEntry": {"version": "1.0", "published": "2024-01-01", "authors": "A", "description": "d"}}]}]}
        fetch = _Router().add("api.nuget.org", _response(payload))
        out = webint.webint_nuget_lookup("Newtonsoft.Json", fetcher=fetch)
        self.assertEqual(out["count"], 1)

    def test_go_proxy(self):
        fetch = (
            _Router()
            .add("/@latest", _response({"Version": "v1.1.0", "Time": "2024-01-01T00:00:00Z"}))
            .add("proxy.golang.org", _text_response("v1.0.0\nv1.1.0\n"))
        )
        out = webint.webint_go_proxy_lookup("example.com/mod", fetcher=fetch)
        self.assertEqual(out["versions"], ["v1.0.0", "v1.1.0"])
        self.assertEqual(out["latest"]["Version"], "v1.1.0")

    def test_hex(self):
        payload = {"meta": {"description": "d"}, "downloads": {"all": 10}, "releases": [{"version": "1.0", "inserted_at": "2024-01-01"}]}
        fetch = _Router().add("hex.pm", _response(payload))
        out = webint.webint_hex_lookup("phoenix", fetcher=fetch)
        self.assertEqual(out["count"], 1)

    def test_crates(self):
        payload = {
            "crate": {"description": "d", "downloads": 10, "homepage": "https://x", "repository": "https://y"},
            "versions": [{"num": "1.0", "downloads": 5, "created_at": "2024-01-01"}],
        }
        fetch = _Router().add("crates.io", _response(payload))
        out = webint.webint_crates_lookup("serde", fetcher=fetch)
        self.assertEqual(out["downloads"], 10)

    def test_dockerhub(self):
        payload = {"count": 1, "results": [{"name": "latest", "last_updated": "2024-01-01", "digest": "sha256:abc", "images": [{}]}]}
        fetch = _Router().add("hub.docker.com", _response(payload))
        out = webint.webint_dockerhub_image_tags("nginx", fetcher=fetch)
        self.assertEqual(out["image"], "library/nginx")
        self.assertEqual(out["tags"][0]["name"], "latest")

    def test_quay(self):
        payload = {"is_public": True, "description": "d", "tags": {"latest": {"last_modified": 123}}}
        fetch = _Router().add("quay.io", _response(payload))
        out = webint.webint_quay_repo_lookup("ns/img", fetcher=fetch)
        self.assertTrue(out["is_public"])
        self.assertEqual(out["tags"][0]["name"], "latest")

    def test_quay_sem_barra(self):
        with self.assertRaises(ValidationError):
            webint.webint_quay_repo_lookup("img", fetcher=_Router())


class TestTyposquat(unittest.TestCase):
    def test_suspeito_com_lista(self):
        out = webint.webint_check_package_typosquat("pypi", "reqeusts", popular=["requests", "numpy"])
        self.assertTrue(out["suspicious"])
        self.assertEqual(out["suspects"][0]["candidate"], "requests")
        self.assertEqual(out["suspects"][0]["distance"], 2)

    def test_limpo_com_lista(self):
        out = webint.webint_check_package_typosquat("pypi", "flask", popular=["requests", "numpy"])
        self.assertFalse(out["suspicious"])

    def test_pypi_top_list(self):
        payload = {"rows": [{"project": "requests", "download_count": 1000}, {"project": "numpy", "download_count": 900}]}
        fetch = _Router().add("hugovk.github.io", _response(payload))
        out = webint.webint_check_package_typosquat("pypi", "reqeusts", fetcher=fetch)
        self.assertTrue(out["suspicious"])

    def test_ecossistema_invalido(self):
        with self.assertRaises(ValidationError):
            webint.webint_check_package_typosquat("xyz", "pkg", popular=["a"])


def _gh_archive_bytes(events: list[dict]) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb") as gz:
        for event in events:
            gz.write((json.dumps(event) + "\n").encode("utf-8"))
    return buf.getvalue()


class TestGhArchive(unittest.TestCase):
    def test_sync_hora(self):
        events = [
            {"id": "1", "type": "PushEvent", "repo": {"name": "a/b"}, "actor": {"login": "u"}, "created_at": "2024-01-01T00:00:00Z"},
            {"id": "2", "type": "WatchEvent", "repo": {"name": "c/d"}, "actor": {"login": "v"}, "created_at": "2024-01-01T00:00:00Z"},
        ]
        fetch = _Router().add("data.gharchive.org", _bytes_response(_gh_archive_bytes(events)))
        out = webint.webint_sync_gh_archive_hour("2024-01-01", 0, fetcher=fetch)
        self.assertEqual(out["events_total"], 2)
        self.assertEqual(out["by_type"], {"PushEvent": 1, "WatchEvent": 1})

    def test_sync_hora_com_filtro(self):
        events = [
            {"id": "1", "type": "PushEvent", "repo": {"name": "a/b"}, "actor": {"login": "u"}, "created_at": "2024-01-01T00:00:00Z"},
            {"id": "2", "type": "WatchEvent", "repo": {"name": "c/d"}, "actor": {"login": "v"}, "created_at": "2024-01-01T00:00:00Z"},
        ]
        fetch = _Router().add("data.gharchive.org", _bytes_response(_gh_archive_bytes(events)))
        out = webint.webint_sync_gh_archive_hour("2024-01-01", 0, event_types=("PushEvent",), fetcher=fetch)
        self.assertEqual(out["count"], 1)

    def test_sync_data_invalida(self):
        with self.assertRaises(ValidationError):
            webint.webint_sync_gh_archive_hour("01/01/2024", 0, fetcher=_Router())

    def test_repo_events(self):
        events = [
            {"id": "1", "type": "PushEvent", "repo": {"name": "a/b"}, "actor": {"login": "u"}, "created_at": "2024-01-01T00:00:00Z", "payload": {"ref": "main"}},
            {"id": "2", "type": "WatchEvent", "repo": {"name": "c/d"}, "actor": {"login": "v"}, "created_at": "2024-01-01T00:00:00Z", "payload": {}},
        ]
        out = webint.webint_gh_archive_repo_events(_gh_archive_bytes(events), "a/b")
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["events"][0]["payload"], {"ref": "main"})

class TestInfra(unittest.TestCase):
    def test_zonemaster_concluido(self):
        fetch = (
            _Router()
            .add("zonemaster.net", _response({"result": [
                {"level": "ERROR", "module": "Basic", "message": "m1"},
                {"level": "INFO", "module": "Basic", "message": "m2"},
            ]}), body="get_test_results")
            .add("zonemaster.net", _response({"result": "test-id-1"}), body="start_domain_test")
        )
        out = webint.webint_check_zonemaster("exemplo.com", fetcher=fetch)
        self.assertEqual(out["status"], "finished")
        self.assertEqual(out["by_level"]["ERROR"], 1)
        self.assertEqual(len(out["problems"]), 1)

    def test_zonemaster_rodando(self):
        fetch = _Router().add("zonemaster.net", _response({"result": []}))
        out = webint.webint_check_zonemaster("exemplo.com", test_id="test-id-1", fetcher=fetch)
        self.assertEqual(out["status"], "running")
        self.assertEqual(out["test_id"], "test-id-1")

    def test_ssllabs_pronto(self):
        payload = {"status": "READY", "endpoints": [{"ipAddress": "1.2.3.4", "grade": "A+", "serverName": "exemplo.com", "details": {}}]}
        fetch = _Router().add("api.ssllabs.com", _response(payload))
        out = webint.webint_check_ssllabs("exemplo.com", fetcher=fetch)
        self.assertEqual(out["status"], "READY")
        self.assertEqual(out["endpoints"][0]["grade"], "A+")

    def test_ssllabs_em_andamento(self):
        fetch = _Router().add("api.ssllabs.com", _response({"status": "IN_PROGRESS"}))
        out = webint.webint_check_ssllabs("exemplo.com", fetcher=fetch)
        self.assertEqual(out["status"], "IN_PROGRESS")

    def test_ssllabs_erro(self):
        fetch = _Router().add("api.ssllabs.com", _response({"status": "ERROR", "statusMessage": "falha"}))
        out = webint.webint_check_ssllabs("exemplo.com", fetcher=fetch)
        self.assertFalse(out["ok"])

    def test_observatory_concluido(self):
        fetch = (
            _Router()
            .add("getScanResults", _response({
                "state": "FINISHED", "grade": "A+", "score": 100,
                "tests": {
                    "content-security-policy": {"pass": True},
                    "x-frame-options": {"pass": False, "result": "bad", "score_modifier": -25},
                },
            }))
            .add("/scan?", _response({"scan_id": "s1"}))
        )
        out = webint.webint_check_observatory("exemplo.com", fetcher=fetch)
        self.assertEqual(out["grade"], "A+")
        self.assertEqual(len(out["failed_tests"]), 1)

    def test_observatory_pendente(self):
        fetch = _Router().add("observatory-api.mdn.mozilla.net", _response({"state": "PENDING"}))
        out = webint.webint_check_observatory("exemplo.com", scan_id="s1", fetcher=fetch)
        self.assertEqual(out["status"], "pending")

    def test_w3c_validator(self):
        payload = {"messages": [
            {"type": "error", "message": "e", "lastLine": 1, "lastColumn": 2},
            {"type": "warning", "message": "w", "lastLine": 3, "lastColumn": 4},
        ]}
        fetch = _Router().add("validator.w3.org", _response(payload))
        out = webint.webint_check_w3c_validator("https://exemplo.com", fetcher=fetch)
        self.assertEqual(out["error_count"], 1)
        self.assertEqual(out["warning_count"], 1)

    def test_google_ct_lista(self):
        payload = {"operators": [{"name": "Google", "logs": [{"description": "Argon", "url": "https://ct.googleapis.com/logs/argon2026/", "state": {"usable": True}}]}]}
        fetch = _Router().add("gstatic.com", _response(payload))
        out = webint.webint_check_google_ct_logs(fetcher=fetch)
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["logs"][0]["description"], "Argon")

    def test_google_ct_com_log(self):
        payload = {"operators": [{"name": "Google", "logs": [{"description": "Argon", "url": "https://ct.googleapis.com/logs/argon2026/", "state": {"usable": True}}]}]}
        fetch = (
            _Router()
            .add("ct/v1/get-sth", _response({"tree_size": 123, "timestamp": 456}))
            .add("gstatic.com", _response(payload))
        )
        out = webint.webint_check_google_ct_logs(log_url="https://ct.googleapis.com/logs/argon2026/", fetcher=fetch)
        self.assertTrue(out["reachable"])
        self.assertEqual(out["tree_size"], 123)

    def test_ioda_alerts(self):
        payload = {"data": [{"entity": "AS123", "level": "critical", "from": 1000, "until": 2000, "datasource": "bgp", "condition": "x"}]}
        fetch = _Router().add("api.ioda.inetintel.cc.gatech.edu", _response(payload))
        out = webint.webint_ioda_alerts(from_ts=1000, until_ts=2000, entity_type="asn", entity_code="123", fetcher=fetch)
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["alerts"][0]["level"], "critical")

    def test_ioda_janela_invalida(self):
        with self.assertRaises(ValidationError):
            webint.webint_ioda_alerts(from_ts=2000, until_ts=1000, fetcher=_Router())

    def test_ioda_signals(self):
        payload = {"data": [{"datasource": "bgp", "entity": "AS123", "values": [[1000, 5]], "unit": "Visible /24s"}]}
        fetch = _Router().add("api.ioda.inetintel.cc.gatech.edu", _response(payload))
        out = webint.webint_ioda_signals("asn", "123", from_ts=1000, until_ts=2000, datasource="bgp", fetcher=fetch)
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["signals"][0]["unit"], "Visible /24s")

    def test_ioda_datasource_invalido(self):
        with self.assertRaises(ValidationError):
            webint.webint_ioda_signals("asn", "123", from_ts=1000, until_ts=2000, datasource="xyz", fetcher=_Router())

    def test_ripe_atlas(self):
        meta = {"type": "ping", "description": "d", "status": {"name": "Ongoing"}, "target": "8.8.8.8", "creation_time": 123, "probes": [1, 2]}
        results = [{"prb_id": 1, "result": [{"rtt": 10.0}]}]
        fetch = (
            _Router()
            .add("/results/", _response(results))
            .add("atlas.ripe.net", _response(meta))
        )
        out = webint.webint_ripe_atlas_measurement(12345, fetcher=fetch)
        self.assertTrue(out["found"])
        self.assertEqual(out["type"], "ping")
        self.assertEqual(out["results_count"], 1)

    def test_ripe_atlas_nao_encontrado(self):
        fetch = _Router().add("atlas.ripe.net", _response({}, status=404))
        out = webint.webint_ripe_atlas_measurement(99999, fetcher=fetch)
        self.assertFalse(out["found"])

    def test_tranco_rank(self):
        payload = {"domain": "exemplo.com", "ranks": [{"date": "2026-12-01", "rank": 123}]}
        fetch = _Router().add("tranco-list.eu", _response(payload))
        out = webint.webint_tranco_rank("exemplo.com", fetcher=fetch)
        self.assertTrue(out["listed"])
        self.assertEqual(out["latest_rank"], 123)

    def test_tranco_top_list(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("top-1m.csv", "1,google.com\n2,youtube.com\n")
        fetch = (
            _Router()
            .add("tranco-list.eu/top-1m.csv.zip", _bytes_response(buf.getvalue()))
            .add("tranco-list.eu/api", _response({"list_id": "abc", "date": "2026-12-01", "download": "https://tranco-list.eu/top-1m.csv.zip"}))
        )
        out = webint.webint_tranco_top_list(fetcher=fetch)
        self.assertEqual(out["count"], 2)
        self.assertEqual(out["entries"][0]["domain"], "google.com")


class TestArchivesCensorship(unittest.TestCase):
    def test_wayback_cdx(self):
        payload = [
            ["timestamp", "original", "statuscode", "mimetype", "digest"],
            ["20240101000000", "https://exemplo.com/", "200", "text/html", "abc"],
        ]
        fetch = _Router().add("web.archive.org", _response(payload))
        out = webint.webint_wayback_cdx_search("https://exemplo.com/", fetcher=fetch)
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["snapshots"][0]["statuscode"], "200")

    def test_wayback_cdx_match_invalido(self):
        with self.assertRaises(ValidationError):
            webint.webint_wayback_cdx_search("https://exemplo.com/", match_type="xyz", fetcher=_Router())

    def test_wayback_available(self):
        payload = {"archived_snapshots": {"closest": {"url": "https://web.archive.org/web/2024/https://exemplo.com/", "timestamp": "20240101", "status": "200"}}}
        fetch = _Router().add("archive.org", _response(payload))
        out = webint.webint_wayback_available("https://exemplo.com/", fetcher=fetch)
        self.assertTrue(out["available"])

    def test_wayback_available_vazio(self):
        fetch = _Router().add("archive.org", _response({"archived_snapshots": {}}))
        out = webint.webint_wayback_available("https://exemplo.com/", fetcher=fetch)
        self.assertFalse(out["available"])

    def test_ukgwa_cdx(self):
        payload = [
            ["timestamp", "original", "statuscode", "mimetype"],
            ["20240101000000", "https://gov.uk/", "200", "text/html"],
        ]
        fetch = _Router().add("webarchive.nationalarchives.gov.uk", _response(payload))
        out = webint.webint_ukgwa_cdx_search("https://gov.uk/", fetcher=fetch)
        self.assertEqual(out["count"], 1)

    def test_ooni(self):
        payload = {"results": [{"measurement_uid": "u1", "probe_cc": "BR", "test_name": "web_connectivity", "input": "https://exemplo.com", "measurement_start_time": "2024-01-01", "anomaly": True, "confirmed": False, "failure": None, "scores": {}}]}
        fetch = _Router().add("api.ooni.io", _response(payload))
        out = webint.webint_ooni_measurements(probe_cc="BR", fetcher=fetch)
        self.assertEqual(out["count"], 1)
        self.assertTrue(out["measurements"][0]["anomaly"])

    def test_ooni_cc_invalido(self):
        with self.assertRaises(ValidationError):
            webint.webint_ooni_measurements(probe_cc="BRA", fetcher=_Router())

    def test_censored_planet(self):
        payload = {"data": {"measurements": {"edges": [{"node": {"domain": "exemplo.com", "country": "BR", "blocked": True}}]}}}
        fetch = _Router().add("data.censoredplanet.org", _response(payload))
        out = webint.webint_censored_planet_query(country="BR", fetcher=fetch)
        self.assertEqual(out["count"], 1)
        self.assertTrue(out["measurements"][0]["blocked"])

    def test_censored_planet_erro_graphql(self):
        fetch = _Router().add("data.censoredplanet.org", _response({"errors": [{"message": "bad query"}]}))
        out = webint.webint_censored_planet_query(country="BR", fetcher=fetch)
        self.assertFalse(out["ok"])

    def test_voidly_pais(self):
        payload = {"incidents": [{"id": "1", "country": "IR"}]}
        fetch = _Router().add("api.voidly.ai", _response(payload))
        out = webint.webint_voidly_atlas_query(country="IR", fetcher=fetch)
        self.assertEqual(out["count"], 1)

    def test_voidly_stats(self):
        payload = {"total": 100, "citable_censorship": 10, "citable_with_evidence": 8, "total_evidence": 1000, "evidence_by_source": {"ooni": 500}}
        fetch = _Router().add("api.voidly.ai", _response(payload))
        out = webint.webint_voidly_atlas_query(fetcher=fetch)
        self.assertEqual(out["total"], 100)
        self.assertEqual(out["evidence_by_source"]["ooni"], 500)


class TestErrorHandling(unittest.TestCase):
    def test_http_429(self):
        fetch = _Router().add(
            "api.deps.dev",
            _response({}, status=429, headers={"retry-after": "15"}),
        )
        out = webint.webint_lookup_deps_dev("npm", "lodash", fetcher=fetch)
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["retry_after"], 15)

    def test_json_invalido(self):
        fetch = _Router().add("api.deps.dev", _text_response("nao-json"))
        out = webint.webint_lookup_deps_dev("npm", "lodash", fetcher=fetch)
        self.assertFalse(out["ok"])

    def test_sources_cobrem_funcoes(self):
        import json as _json

        with open("/home/hatch/workspace/garbeige-funcoes/xint/xint-manifest.json") as _f:
            manifest = _json.load(_f)
        wanted = {f["name"] for f in manifest["functions"] if f["module"] == "xint_webint"}
        wanted.discard("webint_mlab_data")  # exige BigQuery com conta Google
        wanted.discard("webint_http_archive_query")  # exige BigQuery com conta Google
        covered = set()
        for entry in webint.SOURCES.values():
            covered.update(entry["functions"])
        self.assertEqual(wanted, covered)


if __name__ == "__main__":
    unittest.main()
