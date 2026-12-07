"""Testes do lote C04 (OSINT conteúdo e contexto) — fixtures sintéticas, sem rede."""

import base64
import hashlib
import json
import unittest
from urllib.parse import urlsplit

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_breaches_cand_c1 as breaches
from garbage_intel.modules import osint_code_cand_c1 as code
from garbage_intel.net import FetchResult


def result(url, status, body, headers=None):
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
    elif isinstance(body, str):
        body = body.encode()
    return FetchResult(url, url, status, headers or {}, body, hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [])


def b64(text):
    return base64.b64encode(text.encode()).decode()


REPO_META = {
    "full_name": "fulano/projeto",
    "default_branch": "main",
    "stargazers_count": 42,
}

TREE = {
    "truncated": False,
    "tree": [
        {"path": "src/main.py", "type": "blob", "size": 1200},
        {"path": "src/util.py", "type": "blob", "size": 800},
        {"path": "README.md", "type": "blob", "size": 500},
        {"path": "docs/guia.md", "type": "blob", "size": 300},
        {"path": "src", "type": "tree"},
    ],
}

README_TEXT = """# Projeto Exemplo

Um projeto de exemplo para testes. Veja a documentação em
https://docs.exemplo.test/guia e o site https://exemplo.test.

Contato: fulano@exemplo.test e @fulano no GitHub
(https://github.com/fulano) e no Twitter https://twitter.com/fulano_dev.

[Guia](https://docs.exemplo.test/guia) e [seção](#instalacao).
"""

README_PT = """# Projeto Exemplo

Este é um projeto de exemplo para testes de idioma. O objetivo é
verificar como o detector identifica o português a partir das palavras
mais comuns da língua, como por exemplo "de", "que", "para", "com" e
"uma". Este texto tem muitas palavras em português para que o teste
funcione bem com uma boa margem de acerto."""

README_EN = """# Example Project

This is an example project for testing the language detection. The
purpose is to check how the detector identifies English from the most
common words in the language, such as "the", "and", "for", "with" and
"this". This text has many words in English so that the test works
well with a good margin."""

COMMITS = [
    {"message": "feat: adiciona login", "date": "2026-01-05T09:15:00-03:00",
     "author": {"name": "Fulano de Tal", "email": "fulano@exemplo.test"}, "files": ["src/main.py", "src/util.py"]},
    {"message": "fix: corrige bug", "date": "2026-01-05T14:30:00-03:00",
     "author": {"name": "Fulano de Tal", "email": "fulano@exemplo.test"}, "files": ["src/main.py"]},
    {"message": "Merge pull request #3", "date": "2026-01-06T22:45:00-03:00",
     "author": {"name": "Fulano", "email": "fulano.tal@exemplo.test"}, "files": ["README.md"]},
    {"message": "WIP: rascunho", "date": "2026-01-10T03:00:00-03:00",
     "author": {"name": "Beltrana", "email": "beltrana@exemplo.test"}, "files": ["docs/guia.md"]},
    {"message": "docs: atualiza readme", "date": "2026-02-20T10:00:00-03:00",
     "author": {"name": "Fulano de Tal", "email": "fulano@exemplo.test"}, "files": ["README.md"]},
]

DIFF_WITH_SECRET = """diff --git a/config.py b/config.py
--- a/config.py
+++ b/config.py
@@ -1,2 +1,3 @@
+AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
+password = "segredo123"
 old = 1
-token = "ghp_abcdefghij1234567890"
"""

CORPUS = [
    {"email": "ana@exemplo.test", "password": "Senha123!", "date": "2023-05-01"},
    {"email": "bruno@exemplo.test", "password": "Senha123!", "date": "2024-01-15"},
    {"email": "ana@outro.test", "password": "qwerty123", "date": "2025-11-20"},
    {"email": "carla@exemplo.test", "password": "X9$kL2mQw8!zP", "date": "2026-02-01"},
]


def make_fetch(routes):
    """Mock de FETCH: ``routes`` mapeia URL exata -> (status, body, headers)."""

    def fetch(url, **options):
        if url in routes:
            status, body, headers = routes[url]
            return result(url, status, body, headers)
        return result(url, 404, {"message": "Not Found"})

    return fetch


GITHUB = "https://api.github.com"


class TestLanguageProfile(unittest.TestCase):
    def test_counts_by_extension(self):
        profile = code.code_repo_language_profile(["a.py", "b.py", "c.js", "README.md"])
        self.assertEqual(profile["total_files"], 4)
        self.assertEqual(profile["dominant_language"], "Python")
        self.assertEqual(profile["languages"]["Python"]["files"], 2)
        self.assertEqual(profile["languages"]["JavaScript"]["files"], 1)

    def test_sizes_and_unknown(self):
        profile = code.code_repo_language_profile(
            [{"path": "a.py", "size": 100}, {"path": "x.zzz", "size": 5}]
        )
        self.assertEqual(profile["languages"]["Python"]["bytes"], 100)
        self.assertEqual(profile["unknown_files"], 1)

    def test_empty_and_invalid(self):
        self.assertEqual(code.code_repo_language_profile([])["total_files"], 0)
        with self.assertRaises(ValidationError):
            code.code_repo_language_profile("nao-e-lista")


class TestCommitProfiles(unittest.TestCase):
    def test_message_profile(self):
        profile = code.code_repo_commit_message_profile(COMMITS)
        self.assertEqual(profile["total"], 5)
        self.assertEqual(profile["conventional_types"], {"feat": 1, "fix": 1, "docs": 1})
        self.assertEqual(profile["merge_commits"], 1)
        self.assertEqual(profile["wip_commits"], 1)
        self.assertAlmostEqual(profile["conventional_share"], 0.6)

    def test_message_profile_empty(self):
        profile = code.code_repo_commit_message_profile([])
        self.assertEqual(profile["total"], 0)
        self.assertEqual(profile["conventional_share"], 0.0)

    def test_hour_heatmap(self):
        heat = code.code_repo_commit_hour_heatmap(COMMITS)
        self.assertEqual(heat["total"], 5)
        # As datas têm offset -03:00 e o mapa usa UTC: 09:15 -> 12h, 03:00 -> 06h.
        self.assertEqual(heat["hours"]["12"], 1)
        self.assertEqual(heat["hours"]["6"], 1)
        self.assertEqual(heat["peak_count"], 1)
        self.assertEqual(heat["hours"]["0"], 0)

    def test_weekday_profile(self):
        profile = code.code_repo_commit_weekday_profile(COMMITS)
        self.assertEqual(profile["total"], 5)
        # 2026-01-05 é segunda-feira; 2026-01-06 terça; 2026-01-10 sábado.
        self.assertEqual(profile["weekdays"]["segunda-feira"], 2)
        self.assertEqual(profile["weekdays"]["sábado"], 1)
        self.assertEqual(profile["peak_day"], "segunda-feira")

    def test_alias_cluster(self):
        clusters = code.code_repo_author_alias_cluster(COMMITS)
        self.assertEqual(clusters["total_authors"], 2)
        fulano = next(c for c in clusters["clusters"] if "Fulano de Tal" in c["names"])
        self.assertEqual(fulano["commits"], 4)
        self.assertEqual(len(fulano["emails"]), 2)

    def test_timezone_infer(self):
        result_ = code.code_repo_author_timezone_infer(COMMITS)
        self.assertEqual(result_["dominant_offset"], "-03:00")
        self.assertIn("America/Sao_Paulo", result_["likely_timezones"])
        self.assertEqual(result_["total"], 5)

    def test_timezone_infer_no_dates(self):
        result_ = code.code_repo_author_timezone_infer([{"message": "x"}])
        self.assertIsNone(result_["dominant_offset"])

    def test_activity_gaps(self):
        gaps = code.code_repo_activity_gaps(COMMITS, min_gap_days=30)
        self.assertEqual(gaps["total"], 1)
        self.assertEqual(gaps["gaps"][0]["days"], 41)
        self.assertEqual(gaps["longest_gap_days"], 41)

    def test_activity_gaps_invalid_threshold(self):
        with self.assertRaises(ValidationError):
            code.code_repo_activity_gaps(COMMITS, min_gap_days=0)

    def test_blame_signals(self):
        blame = code.code_git_history_file_blame_signals(COMMITS)
        self.assertEqual(blame["total_files"], 4)
        main = next(f for f in blame["files"] if f["path"] == "src/main.py")
        self.assertEqual(main["top_author"], "Fulano de Tal")
        self.assertEqual(main["commits"], 2)

    def test_gpg_key_info(self):
        commit = {"commit": {"verification": {"verified": True, "reason": "valid", "signature": "sig", "payload": "pay"}}}
        info = code.code_git_commit_gpg_key_info(commit)
        self.assertTrue(info["verified"])
        self.assertTrue(info["signature_present"])
        self.assertEqual(info["reason"], "valid")
        with self.assertRaises(ValidationError):
            code.code_git_commit_gpg_key_info("nao-e-dict")


class TestReadmeOffline(unittest.TestCase):
    def test_link_extract(self):
        links = code.code_repo_readme_link_extract(readme=README_TEXT)
        self.assertGreaterEqual(links["total"], 4)
        # O link markdown e a URL nua iguais são deduplicados.
        self.assertEqual(links["domains"]["docs.exemplo.test"], 1)
        kinds = {link["kind"] for link in links["links"]}
        self.assertIn("markdown", kinds)
        self.assertIn("bare", kinds)

    def test_link_extract_empty(self):
        links = code.code_repo_readme_link_extract(readme="sem links aqui")
        self.assertEqual(links["total"], 0)

    def test_contact_extract(self):
        contacts = code.code_repo_readme_contact_extract(readme=README_TEXT)
        self.assertIn("fulano@exemplo.test", contacts["emails"])
        self.assertIn("fulano", contacts["github"])
        self.assertIn("fulano_dev", contacts["twitter"])
        self.assertGreater(contacts["total"], 0)

    def test_language_detect_pt(self):
        detected = code.code_repo_readme_language_detect(readme=README_PT)
        self.assertEqual(detected["language"], "pt")
        self.assertGreater(detected["confidence"], 0)

    def test_language_detect_en(self):
        detected = code.code_repo_readme_language_detect(readme=README_EN)
        self.assertEqual(detected["language"], "en")

    def test_language_detect_too_short(self):
        detected = code.code_repo_readme_language_detect(readme="oi tudo bem")
        self.assertEqual(detected["language"], "unknown")

    def test_readme_requires_input(self):
        with self.assertRaises(ValidationError):
            code.code_repo_readme_link_extract()


class TestSecretSignals(unittest.TestCase):
    def test_detects_aws_and_password(self):
        signals = code.code_repo_secret_history_signals(DIFF_WITH_SECRET)
        self.assertGreaterEqual(signals["total"], 2)
        self.assertIn("aws_access_key", signals["by_type"])
        self.assertIn("password_assignment", signals["by_type"])
        # O valor nunca volta inteiro.
        for finding in signals["findings"]:
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", finding["preview"])
            self.assertNotIn("segredo123", finding["preview"])

    def test_ignores_removed_and_context_lines(self):
        signals = code.code_repo_secret_history_signals("-token = \"ghp_abcdefghij1234567890\"\n contexto\n")
        self.assertEqual(signals["total"], 0)

    def test_empty_diff(self):
        self.assertEqual(code.code_repo_secret_history_signals("diff vazio")["total"], 0)


class TestTyposquat(unittest.TestCase):
    def test_hint_close_name(self):
        hints = code.code_repo_dependency_typosquat_hint(
            [{"name": "request", "ecosystem": "pypi", "version": "2.0"}]
        )
        self.assertEqual(hints["hint_count"], 1)
        self.assertEqual(hints["hints"][0]["popular"], "requests")

    def test_no_hint_for_exact_and_unrelated(self):
        hints = code.code_repo_dependency_typosquat_hint(
            [{"name": "requests", "ecosystem": "pypi"}, {"name": "meu-pacote-xyz", "ecosystem": "pypi"}]
        )
        self.assertEqual(hints["hint_count"], 0)

    def test_invalid_ecosystem(self):
        with self.assertRaises(ValidationError):
            code.code_repo_dependency_typosquat_hint([{"name": "x", "ecosystem": "rubygems"}])


class TestGiteaUrl(unittest.TestCase):
    def test_builds_urls(self):
        urls = code.code_gitea_instance_repo_search_url("gitea.exemplo.test", "garbeige")
        self.assertEqual(urls["api_url"], "https://gitea.exemplo.test/api/v1/repos/search?q=garbeige")
        self.assertIn("/explore/repos?", urls["web_url"])

    def test_invalid_instance(self):
        with self.assertRaises(ValidationError):
            code.code_gitea_instance_repo_search_url("não é host!!", "x")


# ---------------------------------------------------------------------------
# GitHub API (mock)


class TestRepoTreeAndLicense(unittest.TestCase):
    def test_file_tree_profile(self):
        fetch = make_fetch({
            f"{GITHUB}/repos/fulano/projeto": (200, REPO_META, {}),
            f"{GITHUB}/repos/fulano/projeto/git/trees/main?recursive=1": (200, TREE, {}),
        })
        profile = code.code_repo_file_tree_profile("fulano/projeto", fetcher=fetch)
        self.assertEqual(profile["total_files"], 4)
        self.assertEqual(profile["total_bytes"], 2800)
        self.assertEqual(profile["max_depth"], 2)
        self.assertEqual(profile["top_directories"]["src"], 2)
        self.assertEqual(profile["largest_files"][0]["path"], "src/main.py")
        self.assertEqual(profile["default_branch"], "main")

    def test_file_tree_invalid_repo(self):
        with self.assertRaises(ValidationError):
            code.code_repo_file_tree_profile("sem-barra", fetcher=make_fetch({}))

    def test_license_from_api(self):
        fetch = make_fetch({
            f"{GITHUB}/repos/fulano/projeto/license": (200, {"license": {"name": "MIT License", "spdx_id": "MIT"}}, {}),
        })
        detected = code.code_repo_license_detect("fulano/projeto", fetcher=fetch)
        self.assertEqual(detected["spdx_id"], "MIT")
        self.assertEqual(detected["source"], "api")

    def test_license_from_file(self):
        text = "MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy"
        fetch = make_fetch({
            f"{GITHUB}/repos/fulano/projeto/license": (404, {"message": "Not Found"}, {}),
            f"{GITHUB}/repos/fulano/projeto/contents/LICENSE": (200, {"content": b64(text), "type": "file"}, {}),
        })
        detected = code.code_repo_license_detect("fulano/projeto", fetcher=fetch)
        self.assertEqual(detected["spdx_id"], "MIT")
        self.assertEqual(detected["source"], "file:LICENSE")

    def test_license_not_found(self):
        detected = code.code_repo_license_detect("fulano/projeto", fetcher=make_fetch({}))
        self.assertFalse(detected["detected"])
        self.assertIsNone(detected["license"])

    def test_default_branch(self):
        fetch = make_fetch({f"{GITHUB}/repos/fulano/projeto": (200, REPO_META, {})})
        self.assertEqual(code.code_repo_default_branch_detect("fulano/projeto", fetcher=fetch)["default_branch"], "main")

    def test_workflow_list(self):
        fetch = make_fetch({
            f"{GITHUB}/repos/fulano/projeto/contents/.github/workflows": (
                200, [{"name": "ci.yml", "type": "file"}, {"name": "release.yml", "type": "file"}], {}),
        })
        workflows = code.code_repo_workflow_file_list("fulano/projeto", fetcher=fetch)
        self.assertTrue(workflows["found"])
        self.assertEqual(workflows["workflows"], ["ci.yml", "release.yml"])

    def test_workflow_list_missing(self):
        workflows = code.code_repo_workflow_file_list("fulano/projeto", fetcher=make_fetch({}))
        self.assertFalse(workflows["found"])
        self.assertEqual(workflows["workflows"], [])


class TestRepoReadmeNetwork(unittest.TestCase):
    def _readme_fetch(self):
        return make_fetch({
            f"{GITHUB}/repos/fulano/projeto/readme": (200, {"content": b64(README_TEXT), "type": "file"}, {}),
        })

    def test_link_extract_via_repo(self):
        links = code.code_repo_readme_link_extract(repo="fulano/projeto", fetcher=self._readme_fetch())
        self.assertGreaterEqual(links["total"], 4)

    def test_contact_extract_via_repo(self):
        contacts = code.code_repo_readme_contact_extract(repo="fulano/projeto", fetcher=self._readme_fetch())
        self.assertIn("fulano@exemplo.test", contacts["emails"])

    def test_language_detect_via_repo(self):
        fetch = make_fetch({
            f"{GITHUB}/repos/fulano/projeto/readme": (200, {"content": b64(README_PT), "type": "file"}, {}),
        })
        self.assertEqual(code.code_repo_readme_language_detect(repo="fulano/projeto", fetcher=fetch)["language"], "pt")

    def test_readme_missing(self):
        from garbage_intel.net import NetworkError

        with self.assertRaises(NetworkError):
            code.code_repo_readme_link_extract(repo="fulano/projeto", fetcher=make_fetch({}))


class TestFirstCommitAndLists(unittest.TestCase):
    def test_first_commit_date(self):
        first = {"sha": "aaa1111", "commit": {"committer": {"date": "2020-01-02T00:00:00Z", "name": "Fulano"}}, "author": {"login": "fulano"}}
        last_page = {"sha": "zzz9999", "commit": {"committer": {"date": "2026-01-01T00:00:00Z"}}}
        fetch = make_fetch({
            f"{GITHUB}/repos/fulano/projeto/commits?per_page=1": (
                200, [last_page], {"link": f'<{GITHUB}/repos/fulano/projeto/commits?per_page=1&page=3>; rel="last"'}),
            f"{GITHUB}/repos/fulano/projeto/commits?per_page=1&page=3": (200, [first], {}),
        })
        result_ = code.code_repo_first_commit_date("fulano/projeto", fetcher=fetch)
        self.assertEqual(result_["first_commit_date"], "2020-01-02T00:00:00Z")
        self.assertEqual(result_["sha"], "aaa1111")
        self.assertEqual(result_["author"], "fulano")

    def test_fork_network(self):
        fetch = make_fetch({
            f"{GITHUB}/repos/fulano/projeto/forks?per_page=100": (
                200, [{"full_name": "outro/projeto", "owner": {"login": "outro"}, "created_at": "2021-01-01T00:00:00Z", "stargazers_count": 3}], {}),
        })
        network = code.code_repo_fork_network_public("fulano/projeto", fetcher=fetch)
        self.assertEqual(network["total"], 1)
        self.assertEqual(network["forks"][0]["owner"], "outro")

    def test_stargazers(self):
        fetch = make_fetch({
            f"{GITHUB}/repos/fulano/projeto/stargazers?per_page=100": (
                200, [{"login": "ana"}, {"login": "bruno"}], {}),
        })
        stars = code.code_repo_stargazer_list_public("fulano/projeto", fetcher=fetch)
        self.assertEqual(stars["stargazers"], ["ana", "bruno"])

    def test_issue_label_profile(self):
        fetch = make_fetch({
            f"{GITHUB}/repos/fulano/projeto/issues?state=all&per_page=100": (
                200, [
                    {"number": 1, "labels": [{"name": "bug"}, {"name": "urgente"}]},
                    {"number": 2, "labels": [{"name": "bug"}]},
                    {"number": 3, "labels": []},
                ], {}),
        })
        profile = code.code_repo_issue_label_profile("fulano/projeto", fetcher=fetch)
        self.assertEqual(profile["labels"], {"bug": 2, "urgente": 1})
        self.assertEqual(profile["unlabeled"], 1)

    def test_issue_response_time(self):
        fetch = make_fetch({
            f"{GITHUB}/repos/fulano/projeto/issues?state=all&per_page=100": (
                200, [
                    {"number": 1, "created_at": "2026-01-01T00:00:00Z", "comments": 1},
                    {"number": 2, "created_at": "2026-01-02T00:00:00Z", "comments": 0},
                ], {}),
            f"{GITHUB}/repos/fulano/projeto/issues/1/comments?per_page=1": (
                200, [{"created_at": "2026-01-01T02:00:00Z"}], {}),
        })
        timing = code.code_repo_issue_response_time("fulano/projeto", fetcher=fetch)
        self.assertEqual(timing["answered"], 1)
        self.assertEqual(timing["median_hours"], 2.0)
        self.assertEqual(timing["unanswered"], 1)

    def test_pr_merge_pattern(self):
        fetch = make_fetch({
            f"{GITHUB}/repos/fulano/projeto/pulls?state=closed&per_page=100": (
                200, [
                    {"created_at": "2026-01-01T00:00:00Z", "merged_at": "2026-01-02T00:00:00Z", "user": {"login": "ana"}},
                    {"created_at": "2026-01-03T00:00:00Z", "merged_at": None, "user": {"login": "bruno"}},
                ], {}),
        })
        pattern = code.code_repo_pr_merge_pattern("fulano/projeto", fetcher=fetch)
        self.assertEqual(pattern["merged"], 1)
        self.assertEqual(pattern["merge_rate"], 0.5)
        self.assertEqual(pattern["median_merge_hours"], 24.0)

    def test_release_timeline(self):
        fetch = make_fetch({
            f"{GITHUB}/repos/fulano/projeto/releases?per_page=100": (
                200, [
                    {"tag_name": "v1.0.0", "name": "Primeira", "published_at": "2025-01-01T00:00:00Z", "prerelease": False, "draft": False},
                    {"tag_name": "v2.0.0-beta", "name": "Beta", "published_at": "2026-01-01T00:00:00Z", "prerelease": True, "draft": False},
                ], {}),
        })
        timeline = code.code_repo_release_timeline("fulano/projeto", fetcher=fetch)
        self.assertEqual(timeline["total"], 2)
        self.assertEqual(timeline["releases"][0]["tag_name"], "v2.0.0-beta")

    def test_tag_and_branch_lists(self):
        fetch = make_fetch({
            f"{GITHUB}/repos/fulano/projeto/tags?per_page=100": (
                200, [{"name": "v1.0.0", "commit": {"sha": "abc1234"}}], {}),
            f"{GITHUB}/repos/fulano/projeto/branches?per_page=100": (
                200, [{"name": "main", "protected": True, "commit": {"sha": "abc1234"}}], {}),
        })
        tags = code.code_repo_tag_list_public("fulano/projeto", fetcher=fetch)
        self.assertEqual(tags["tags"][0]["name"], "v1.0.0")
        branches = code.code_repo_branch_list_public("fulano/projeto", fetcher=fetch)
        self.assertTrue(branches["branches"][0]["protected"])

    def test_security_policy_detect(self):
        fetch = make_fetch({
            f"{GITHUB}/repos/fulano/projeto/contents/SECURITY.md": (200, {"type": "file"}, {}),
            f"{GITHUB}/repos/fulano/projeto/security-advisories?per_page=100": (
                200, [{"ghsa_id": "GHSA-xxxx", "summary": "Falha", "severity": "high", "published_at": "2025-06-01T00:00:00Z"}], {}),
        })
        policy = code.code_repo_security_policy_detect("fulano/projeto", fetcher=fetch)
        self.assertTrue(policy["has_security_policy"])
        self.assertEqual(policy["policy_path"], "SECURITY.md")
        self.assertEqual(policy["total_advisories"], 1)

    def test_commit_patch_extract(self):
        patch = "diff --git a/a.py b/a.py\n+print(1)\n"
        fetch = make_fetch({
            f"{GITHUB}/repos/fulano/projeto/commits/abc1234": (200, patch, {}),
        })
        extracted = code.code_github_commit_patch_extract("fulano/projeto", "abc1234", fetcher=fetch)
        self.assertIn("print(1)", extracted["patch"])
        with self.assertRaises(ValidationError):
            code.code_github_commit_patch_extract("fulano/projeto", "zzz", fetcher=fetch)


class TestOrgAndUser(unittest.TestCase):
    def test_org_members_and_repos(self):
        fetch = make_fetch({
            f"{GITHUB}/orgs/minhaorg/members?per_page=100": (200, [{"login": "ana"}], {}),
            f"{GITHUB}/orgs/minhaorg/repos?per_page=100&type=public": (
                200, [{"name": "repo1", "full_name": "minhaorg/repo1", "language": "Python", "stargazers_count": 5, "description": "d"}], {}),
        })
        members = code.code_github_org_member_list_public("minhaorg", fetcher=fetch)
        self.assertEqual(members["members"], ["ana"])
        repos = code.code_github_org_repos_public("minhaorg", fetcher=fetch)
        self.assertEqual(repos["repos"][0]["language"], "Python")

    def test_user_starred_and_following(self):
        fetch = make_fetch({
            f"{GITHUB}/users/fulano/starred?per_page=100": (
                200, [{"full_name": "a/b", "language": "Rust", "stargazers_count": 9}], {}),
            f"{GITHUB}/users/fulano/following?per_page=100": (200, [{"login": "ana"}], {}),
        })
        starred = code.code_github_user_starred_public("fulano", fetcher=fetch)
        self.assertEqual(starred["starred"][0]["full_name"], "a/b")
        following = code.code_github_user_following_public("fulano", fetcher=fetch)
        self.assertEqual(following["following"], ["ana"])

    def test_invalid_username(self):
        with self.assertRaises(ValidationError):
            code.code_github_org_member_list_public("org com espaço", fetcher=make_fetch({}))


class TestGistGitlabAndOthers(unittest.TestCase):
    def test_gist_forks_and_languages(self):
        fetch = make_fetch({
            f"{GITHUB}/gists/abc123/forks?per_page=100": (
                200, [{"owner": {"login": "ana"}, "created_at": "2025-01-01T00:00:00Z", "html_url": "https://gist.github.com/x"}], {}),
            f"{GITHUB}/gists/abc123": (
                200, {"files": {"a.py": {"language": "Python", "size": 10}, "b.js": {"language": "JavaScript", "size": 20}}}, {}),
        })
        forks = code.code_gist_fork_list_public("abc123", fetcher=fetch)
        self.assertEqual(forks["forks"][0]["owner"], "ana")
        profile = code.code_gist_file_language_profile("abc123", fetcher=fetch)
        self.assertEqual(profile["languages"], {"Python": 1, "JavaScript": 1})
        with self.assertRaises(ValidationError):
            code.code_gist_fork_list_public("id-invalido!", fetcher=fetch)

    def test_gitlab_snippets(self):
        fetch = make_fetch({
            "https://gitlab.com/api/v4/users?username=fulano": (200, [{"id": 42, "username": "fulano"}], {}),
            "https://gitlab.com/api/v4/users/42/snippets?per_page=100": (
                200, [{"title": "Exemplo", "file_name": "a.py", "visibility": "public", "created_at": "2025-01-01T00:00:00Z", "web_url": "https://gitlab.com/snippets/1"}], {}),
        })
        snippets = code.code_gitlab_snippet_public("fulano", fetcher=fetch)
        self.assertEqual(snippets["user_id"], 42)
        self.assertEqual(snippets["snippets"][0]["title"], "Exemplo")

    def test_bitbucket_repo(self):
        fetch = make_fetch({
            "https://api.bitbucket.org/2.0/repositories/equipe/repo": (
                200, {"name": "repo", "full_name": "equipe/repo", "description": "d", "language": "python", "size": 123, "created_on": "2020-01-01T00:00:00+00:00", "updated_on": "2026-01-01T00:00:00+00:00", "is_private": False, "links": {"html": {"href": "https://bitbucket.org/equipe/repo"}}}, {}),
        })
        repo = code.code_bitbucket_repo_public("equipe/repo", fetcher=fetch)
        self.assertEqual(repo["language"], "python")
        self.assertFalse(repo["is_private"])

    def test_sourcehut_repo(self):
        fetch = make_fetch({
            "https://git.sr.ht/api/user/fulano/repos": (
                200, {"results": [{"name": "projeto", "description": "d", "visibility": "public", "created": "2020-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z"}]}, {}),
        })
        repo = code.code_sourcehut_repo_public("fulano/projeto", fetcher=fetch)
        self.assertEqual(repo["visibility"], "public")

    def test_sourcehut_repo_not_found(self):
        from garbage_intel.net import NetworkError

        fetch = make_fetch({"https://git.sr.ht/api/user/fulano/repos": (200, {"results": []}, {})})
        with self.assertRaises(NetworkError):
            code.code_sourcehut_repo_public("fulano/inexistente", fetcher=fetch)

    def test_codeberg_repo(self):
        fetch = make_fetch({
            "https://codeberg.org/api/v1/repos/fulano/projeto": (
                200, {"name": "projeto", "full_name": "fulano/projeto", "description": "d", "language": "Python", "stars_count": 7, "forks_count": 1, "created_at": "2020-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z", "default_branch": "main", "private": False}, {}),
        })
        repo = code.code_codeberg_repo_public("fulano/projeto", fetcher=fetch)
        self.assertEqual(repo["stars"], 7)


PYPI_REQUESTS = {
    "info": {"name": "requests", "version": "2.32.0", "license": "Apache 2.0", "home_page": "https://requests.readthedocs.io", "summary": "HTTP", "author": "Kenneth Reitz", "maintainer": None},
    "releases": {
        "2.28.0": [{"upload_time_iso_8601": "2022-06-29T00:00:00Z"}],
        "2.32.0": [{"upload_time_iso_8601": "2024-05-20T00:00:00Z"}],
    },
}

NPM_LODASH = {
    "name": "lodash",
    "dist-tags": {"latest": "4.17.21"},
    "time": {"4.17.20": "2020-01-01T00:00:00Z", "4.17.21": "2021-02-20T00:00:00Z"},
    "versions": {
        "4.17.20": {"license": "MIT", "homepage": "https://lodash.com", "description": "Utilidades"},
        "4.17.21": {"license": "MIT", "homepage": "https://lodash.com", "description": "Utilidades"},
    },
    "maintainers": [{"name": "jdalton"}],
}

CRATES_SERDE = {
    "crate": {"name": "serde", "max_version": "1.0.200", "license": "MIT OR Apache-2.0", "homepage": "https://serde.rs", "description": "Serialização"},
    "versions": [{"num": "1.0.100", "created_at": "2023-01-01T00:00:00Z"}, {"num": "1.0.200", "created_at": "2024-01-01T00:00:00Z"}],
}


class TestRegistries(unittest.TestCase):
    def _fetch(self):
        return make_fetch({
            "https://pypi.org/pypi/requests/json": (200, PYPI_REQUESTS, {}),
            "https://pypi.org/pypi/inexistente-xyz/json": (404, {"message": "Not Found"}, {}),
            "https://registry.npmjs.org/lodash": (200, NPM_LODASH, {}),
            "https://crates.io/api/v1/crates/serde": (200, CRATES_SERDE, {}),
            "https://crates.io/api/v1/crates/serde/owners": (200, {"users": [{"login": "dtolnay", "name": "David Tolnay"}]}, {}),
        })

    def test_dependency_outdated(self):
        fetch = self._fetch()
        signals = code.code_repo_dependency_outdated_signals(
            [{"name": "requests", "ecosystem": "pypi", "version": "2.28.0"},
             {"name": "requests", "ecosystem": "pypi", "version": "2.32.0"},
             {"name": "inexistente-xyz", "ecosystem": "pypi", "version": "1.0"}],
            fetcher=fetch,
        )
        self.assertEqual(signals["outdated_count"], 1)
        self.assertEqual(signals["outdated"][0]["latest_version"], "2.32.0")
        self.assertEqual(signals["up_to_date"], ["requests"])
        self.assertEqual(signals["unknown"], ["inexistente-xyz"])

    def test_dependency_license_profile(self):
        fetch = self._fetch()
        profile = code.code_repo_dependency_license_profile(
            [{"name": "requests", "ecosystem": "pypi"}, {"name": "lodash", "ecosystem": "npm"}],
            fetcher=fetch,
        )
        self.assertEqual(profile["licenses"], {"Apache 2.0": 1, "MIT": 1})
        self.assertEqual(profile["copyleft"], [])

    def test_package_registry_info(self):
        fetch = self._fetch()
        info = code.code_repo_package_registry_info("requests", "pypi", fetcher=fetch)
        self.assertEqual(info["latest_version"], "2.32.0")
        self.assertEqual(info["versions_count"], 2)
        info_npm = code.code_repo_package_registry_info("lodash", "npm", fetcher=fetch)
        self.assertEqual(info_npm["latest_version"], "4.17.21")
        info_crates = code.code_repo_package_registry_info("serde", "crates", fetcher=fetch)
        self.assertEqual(info_crates["latest_version"], "1.0.200")

    def test_package_registry_info_not_found(self):
        from garbage_intel.net import NetworkError

        with self.assertRaises(NetworkError):
            code.code_repo_package_registry_info("inexistente-xyz", "pypi", fetcher=self._fetch())
        with self.assertRaises(ValidationError):
            code.code_repo_package_registry_info("x", "rubygems", fetcher=self._fetch())

    def test_version_timeline(self):
        timeline = code.code_package_version_timeline("requests", "pypi", fetcher=self._fetch())
        self.assertEqual(timeline["total"], 2)
        self.assertEqual(timeline["versions"][0]["version"], "2.28.0")
        self.assertEqual(timeline["versions"][1]["released_at"], "2024-05-20T00:00:00Z")

    def test_maintainer_list(self):
        fetch = self._fetch()
        pypi = code.code_package_maintainer_list("requests", "pypi", fetcher=fetch)
        self.assertIn("Kenneth Reitz", pypi["maintainers"])
        npm = code.code_package_maintainer_list("lodash", "npm", fetcher=fetch)
        self.assertIn("jdalton", npm["maintainers"])
        crates = code.code_package_maintainer_list("serde", "crates", fetcher=fetch)
        self.assertIn("dtolnay", crates["maintainers"])


# ---------------------------------------------------------------------------
# Vazamentos (offline)


class TestBreachCatalogAndClasses(unittest.TestCase):
    def test_catalog(self):
        catalog = breaches.breach_source_catalog_public()
        self.assertGreaterEqual(catalog["total"], 5)
        names = [item["name"] for item in catalog["sources"]]
        self.assertIn("Have I Been Pwned", names)
        for item in catalog["sources"]:
            self.assertTrue(item["url"].startswith("https://"))

    def test_data_class_profile(self):
        profile = breaches.breach_data_class_profile(
            "Vazamento expôs e-mails, senhas e CPF de usuários, além de telefones."
        )
        self.assertIn("email", profile["classes"])
        self.assertIn("senha", profile["classes"])
        self.assertIn("cpf", profile["classes"])
        self.assertIn("telefone", profile["classes"])
        self.assertGreater(profile["total_mentions"], 0)

    def test_data_class_profile_empty(self):
        profile = breaches.breach_data_class_profile("texto sem nada relevante")
        self.assertEqual(profile["classes"], [])


class TestBreachCorpus(unittest.TestCase):
    def test_password_pattern_profile(self):
        profile = breaches.breach_password_pattern_profile(
            ["123456", "Senha123!", "qwerty2020", "abc", "X9$kL2mQw8!zP"]
        )
        self.assertEqual(profile["total"], 5)
        self.assertEqual(profile["patterns"]["digits_only"]["count"], 1)
        self.assertEqual(profile["patterns"]["year_suffix"]["count"], 1)
        self.assertEqual(profile["patterns"]["common_password"]["count"], 1)
        self.assertEqual(profile["min_length"], 3)

    def test_password_pattern_profile_empty(self):
        self.assertEqual(breaches.breach_password_pattern_profile([])["total"], 0)

    def test_password_reuse(self):
        reuse = breaches.breach_password_reuse_across_entries(CORPUS)
        self.assertEqual(reuse["total_reused"], 1)
        self.assertEqual(reuse["groups"][0]["count"], 2)
        self.assertEqual(reuse["affected_emails"], ["ana@exemplo.test", "bruno@exemplo.test"])
        # A senha nunca volta em texto claro.
        self.assertNotIn("Senha123!", json.dumps(reuse["groups"]))

    def test_email_domain_count(self):
        counts = breaches.breach_email_domain_exposure_count(CORPUS)
        self.assertEqual(counts["domains"]["exemplo.test"], 3)
        self.assertEqual(counts["top_domain"], "exemplo.test")

    def test_credential_age_profile(self):
        profile = breaches.breach_credential_age_profile(CORPUS, reference_date="2026-12-06")
        self.assertEqual(profile["total"], 4)
        self.assertEqual(profile["buckets"]["<1 ano"], 1)
        self.assertEqual(profile["buckets"][">5 anos"], 0)
        self.assertEqual(profile["oldest"], "2023-05-01")
        self.assertEqual(profile["newest"], "2026-02-01")

    def test_credential_age_invalid_reference(self):
        with self.assertRaises(ValidationError):
            breaches.breach_credential_age_profile(CORPUS, reference_date="não-é-data")

    def test_reliability_score(self):
        score = breaches.breach_leak_source_reliability_score({
            "name": "Fonte X", "has_primary_evidence": True, "cross_references": 3,
            "reputation": 18, "sample_size": 5000, "age_days": 10,
        })
        self.assertEqual(score["score"], 30 + 15 + 18 + 15 + 10)
        self.assertEqual(score["level"], "alta")

    def test_reliability_score_low(self):
        score = breaches.breach_leak_source_reliability_score({"name": "Fonte Y"})
        self.assertEqual(score["level"], "baixa")

    def test_reliability_score_requires_name(self):
        with self.assertRaises(ValidationError):
            breaches.breach_leak_source_reliability_score({})


PASTE = """ana@exemplo.test:Senha123!
bruno@exemplo.test:qwerty123
https://exemplo.test/login
carla@exemplo.test | Abc!9876
"""

HASH_LIST = "\n".join([
    "5d41402abc4b2a76b9719d911017c592",
    "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
])


class TestPaste(unittest.TestCase):
    def test_classify_credential_dump(self):
        classified = breaches.breach_paste_content_classify(PASTE)
        self.assertEqual(classified["category"], "credential_dump")
        self.assertGreaterEqual(classified["signals"]["credential_lines"], 3)

    def test_classify_hash_list(self):
        classified = breaches.breach_paste_content_classify(HASH_LIST + "\n" + "\n".join(["a" * 32] * 3))
        self.assertEqual(classified["category"], "hash_list")

    def test_classify_other(self):
        classified = breaches.breach_paste_content_classify("Olá, mundo. Isto é só um texto comum.")
        self.assertEqual(classified["category"], "other")

    def test_credential_extract(self):
        extracted = breaches.breach_paste_credential_extract(PASTE)
        self.assertEqual(extracted["total"], 3)
        first = extracted["entries"][0]
        self.assertEqual(first["login"], "ana@exemplo.test")
        self.assertTrue(first["is_email"])
        self.assertNotIn("Senha123!", first["password_masked"])
        self.assertEqual(len(first["password_sha256"]), 64)

    def test_url_extract(self):
        extracted = breaches.breach_paste_url_extract(PASTE)
        self.assertEqual(extracted["total"], 1)
        self.assertEqual(extracted["domains"], {"exemplo.test": 1})


class TestBreachSearchUrls(unittest.TestCase):
    def test_telegram_search_url(self):
        urls = breaches.breach_telegram_leak_channel_search_url("vazamento dados")
        self.assertIn("t.me", urls["duckduckgo"])
        self.assertIn("vazamento", urls["google"])

    def test_forum_search_url(self):
        urls = breaches.breach_forum_mention_search_url("empresa x", forum="forum.exemplo.test")
        self.assertIn("forum.exemplo.test", urls["duckduckgo"])

    def test_onion_search_url(self):
        urls = breaches.breach_onion_search_url("dados vazados")
        self.assertTrue(urls["ahmia"].startswith("https://ahmia.fi/search/?q="))

    def test_ransomware_victim_search_url(self):
        urls = breaches.breach_ransomware_victim_search_url("Empresa Exemplo")
        self.assertIn("ransomware", urls["bing"])

    def test_search_url_requires_query(self):
        with self.assertRaises(ValidationError):
            breaches.breach_onion_search_url("   ")


class TestRansomwareGroups(unittest.TestCase):
    def test_known_group(self):
        profile = breaches.breach_ransomware_group_profile_public("LockBit")
        self.assertTrue(profile["known"])
        self.assertEqual(profile["first_seen"], "2019")
        self.assertIn("RaaS", profile["tactics"])

    def test_unknown_group(self):
        profile = breaches.breach_ransomware_group_profile_public("Grupo Inventado XYZ")
        self.assertFalse(profile["known"])
        self.assertIn("google", profile["search_urls"])


STEALER_LOG = """Passwords.txt
Cookies.txt
CreditCards.txt
UserInformation.txt
https://banco.exemplo.test/login
URL: https://mail.exemplo.test/
Login: ana@exemplo.test
Password: Segredo!1
URL: https://loja.exemplo.test/
Login: bruno@exemplo.test
Password: Outro!2
"""


class TestStealerLog(unittest.TestCase):
    def test_family_classify_redline(self):
        classified = breaches.breach_stealer_log_family_classify(STEALER_LOG)
        self.assertEqual(classified["family"], "RedLine")
        self.assertGreater(classified["confidence"], 0.5)

    def test_family_classify_unknown(self):
        classified = breaches.breach_stealer_log_family_classify("log sem marcadores conhecidos")
        self.assertEqual(classified["family"], "desconhecida")

    def test_url_profile(self):
        profile = breaches.breach_stealer_log_url_profile(STEALER_LOG)
        self.assertEqual(profile["total_urls"], 3)
        self.assertIn("mail.exemplo.test", profile["domains"])
        self.assertIn("banco.exemplo.test", profile["domains"])
        self.assertEqual(profile["onion_count"], 0)

    def test_credential_count(self):
        counted = breaches.breach_stealer_log_credential_count(STEALER_LOG)
        self.assertEqual(counted["credentials"], 2)
        self.assertEqual(counted["url_lines"], 3)
        self.assertEqual(counted["password_lines"], 2)


class TestComboAndHashes(unittest.TestCase):
    def test_combo_strength_profile(self):
        entries = CORPUS + [{"email": "d@x.test", "password": "123456"}]
        profile = breaches.breach_combo_password_strength_profile(entries)
        self.assertEqual(profile["total"], 5)
        self.assertGreater(profile["buckets"]["weak"], 0)
        self.assertEqual(profile["buckets"]["strong"], 1)
        self.assertEqual(profile["common_passwords"], 2)  # "123456" e "qwerty123"
        self.assertNotIn("Senha123!", json.dumps(profile))

    def test_hash_type_profile(self):
        profile = breaches.breach_hash_type_profile_corpus([
            "5d41402abc4b2a76b9719d911017c592",
            "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "$2b$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234",
            "não-é-hash",
        ])
        self.assertEqual(profile["types"]["md5_or_ntlm"], 1)
        self.assertEqual(profile["types"]["sha1"], 1)
        self.assertEqual(profile["types"]["sha256"], 1)
        self.assertEqual(profile["types"]["bcrypt"], 1)
        self.assertEqual(len(profile["unknown"]), 1)

    def test_cracked_match(self):
        import hashlib as _hashlib

        cracked = [_hashlib.sha1(b"Senha123!").hexdigest(), "outra-senha"]
        matched = breaches.breach_cracked_password_match_local("Senha123!", cracked)
        self.assertTrue(matched["found"])
        self.assertEqual(matched["matched_by"], "sha1")
        self.assertFalse(breaches.breach_cracked_password_match_local("inexistente", cracked)["found"])

    def test_cracked_match_requires_password(self):
        with self.assertRaises(ValidationError):
            breaches.breach_cracked_password_match_local("", [])


class TestTimelineImpactReport(unittest.TestCase):
    def test_notification_timeline(self):
        events = [
            {"date": "2024-03-01", "source": "HIBP", "description": "Divulgação"},
            {"date": "2024-01-15", "source": "Empresa", "description": "Descoberta"},
            {"date": "2024-06-10", "source": "Imprensa", "description": "Reportagem"},
        ]
        timeline = breaches.breach_notification_timeline_public(events)
        self.assertEqual(timeline["total"], 3)
        self.assertEqual(timeline["first"], "2024-01-15")
        self.assertEqual(timeline["last"], "2024-06-10")
        self.assertEqual(len(timeline["gaps"]), 2)
        self.assertGreater(timeline["span_days"], 100)

    def test_impact_score(self):
        impact = breaches.breach_impact_score_estimate(["email", "senha", "cpf"], records_affected=100000)
        self.assertEqual(impact["score"], 8 + 20 + 25 + 6)
        self.assertEqual(impact["level"], "médio")
        low = breaches.breach_impact_score_estimate(["email"])
        self.assertEqual(low["level"], "baixo")
        critical = breaches.breach_impact_score_estimate(["cpf", "cartao", "senha", "saude", "biometria"])
        self.assertEqual(critical["level"], "crítico")

    def test_impact_score_invalid_records(self):
        with self.assertRaises(ValidationError):
            breaches.breach_impact_score_estimate(["email"], records_affected=-1)

    def test_exposure_report(self):
        report = breaches.breach_exposure_report_build("ana@exemplo.test", [
            {"source": "Vazamento A", "data_classes": ["email", "senha"], "date": "2023-05-01", "severity": "alta"},
            {"source": "Vazamento B", "data_classes": ["email", "telefone"], "date": "2024-01-15", "severity": "média"},
        ])
        self.assertEqual(report["total_findings"], 2)
        self.assertEqual(report["max_severity"], "alta")
        self.assertEqual(report["data_classes"], ["email", "senha", "telefone"])
        self.assertEqual(report["first_seen"], "2023-05-01")

    def test_removal_urls(self):
        urls = breaches.breach_data_removal_request_urls()
        self.assertGreaterEqual(urls["total"], 5)
        filtered = breaches.breach_data_removal_request_urls(service="ANPD")
        self.assertEqual(filtered["total"], 1)
        self.assertIn("anpd", filtered["urls"][0]["url"])


if __name__ == "__main__":
    unittest.main()
