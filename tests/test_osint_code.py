"""Testes do grupo G12 — código e repositórios (osint_code).

Fixtures sintéticas em memória; nenhuma requisição de rede é feita: o
``FETCH`` do módulo é substituído por fakes que devolvem ``FetchResult``.
"""

import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_code
from garbage_intel.net import FetchResult, NetworkError


def _result(status, body, url="https://api.github.com/x"):
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode("utf-8")
    elif isinstance(body, str):
        body = body.encode("utf-8")
    return FetchResult(
        url=url,
        final_url=url,
        status=status,
        headers={},
        body=body,
        sha256="",
        address="127.0.0.1",
        elapsed_ms=1,
    )


class _FakeFetcher:
    """Fake de FETCH que responde por URL e registra as chamadas."""

    def __init__(self, mapping):
        self.mapping = mapping
        self.calls = []

    def __call__(self, url, **kwargs):
        self.calls.append((url, kwargs))
        status, body = self.mapping.get(url, (404, b""))
        return _result(status, body, url=url)


REPO_JSON = {
    "full_name": "octocat/Hello-World",
    "description": "Meu primeiro repositório",
    "html_url": "https://github.com/octocat/Hello-World",
    "homepage": "",
    "language": "Python",
    "license": {"spdx_id": "MIT"},
    "default_branch": "main",
    "created_at": "2011-01-26T19:06:43Z",
    "updated_at": "2024-01-01T00:00:00Z",
    "pushed_at": "2024-01-02T00:00:00Z",
    "size": 100,
    "stargazers_count": 42,
    "watchers_count": 42,
    "forks_count": 7,
    "open_issues_count": 1,
    "archived": False,
    "disabled": False,
    "private": False,
    "fork": False,
    "topics": ["exemplo", "teste"],
}

COMMITS_JSON = [
    {
        "sha": "abc123",
        "html_url": "https://github.com/octocat/Hello-World/commit/abc123",
        "commit": {
            "message": "primeiro commit",
            "author": {"name": "Ada", "email": "ada@example.com", "date": "2024-05-01T10:15:00Z"},
        },
        "author": {"login": "octocat"},
    },
    {
        "sha": "def456",
        "html_url": "https://github.com/octocat/Hello-World/commit/def456",
        "commit": {
            "message": "segundo commit",
            "author": {"name": "Ada", "email": "ada@example.com", "date": "2024-05-01T14:30:00Z"},
        },
        "author": {"login": "octocat"},
    },
    {
        "sha": "ghi789",
        "html_url": "https://github.com/octocat/Hello-World/commit/ghi789",
        "commit": {
            "message": "commit do Bob",
            "author": {"name": "Bob", "email": "bob@example.com", "date": "2024-05-02T22:00:00Z"},
        },
        "author": {"login": "bobdev"},
    },
]

GISTS_JSON = [
    {
        "id": "abc123",
        "description": "gist de exemplo",
        "html_url": "https://gist.github.com/octocat/abc123",
        "public": True,
        "created_at": "2024-01-01T00:00:00Z",
        "updated_at": "2024-01-02T00:00:00Z",
        "files": {"hello.py": {"language": "Python", "size": 10, "raw_url": "https://gist.githubusercontent.com/x/raw"}},
    }
]

CONTRIBUTORS_JSON = [
    {"login": "octocat", "id": 1, "contributions": 10, "html_url": "https://github.com/octocat", "type": "User"},
    {"login": "bobdev", "id": 2, "contributions": 3, "html_url": "https://github.com/bobdev", "type": "User"},
]

GITLAB_JSON = {
    "id": 123,
    "name": "Projeto Exemplo",
    "path_with_namespace": "grupo/projeto",
    "description": "Projeto de exemplo",
    "web_url": "https://gitlab.com/grupo/projeto",
    "visibility": "public",
    "default_branch": "main",
    "created_at": "2023-01-01T00:00:00Z",
    "last_activity_at": "2024-01-01T00:00:00Z",
    "star_count": 5,
    "forks_count": 2,
    "open_issues_count": 0,
    "archived": False,
    "fork": False,
    "namespace": {"full_path": "grupo"},
}


class GithubRepoPublicTests(unittest.TestCase):
    def test_repo_encontrado(self):
        fake = _FakeFetcher({"https://api.github.com/repos/octocat/Hello-World": (200, REPO_JSON)})
        out = osint_code.github_repo_public("octocat", "Hello-World", fetcher=fake)
        self.assertTrue(out["found"])
        self.assertEqual(out["full_name"], "octocat/Hello-World")
        self.assertEqual(out["language"], "Python")
        self.assertEqual(out["license"], "MIT")
        self.assertEqual(out["stargazers_count"], 42)
        self.assertEqual(out["topics"], ["exemplo", "teste"])
        self.assertEqual(fake.calls[0][1]["allowed_hosts"], ("api.github.com",))

    def test_repo_inexistente(self):
        fake = _FakeFetcher({})
        out = osint_code.github_repo_public("octocat", "inexistente", fetcher=fake)
        self.assertFalse(out["found"])
        self.assertEqual(out["repo"], "inexistente")

    def test_nomes_invalidos(self):
        for owner, repo in [("", "x"), ("octo cat", "x"), ("octocat", "../etc"), ("octocat", "")]:
            with self.subTest(owner=owner, repo=repo):
                with self.assertRaises(ValidationError):
                    osint_code.github_repo_public(owner, repo, fetcher=_FakeFetcher({}))

    def test_erro_http(self):
        fake = _FakeFetcher({"https://api.github.com/repos/octocat/Hello-World": (500, b"erro")})
        with self.assertRaises(NetworkError):
            osint_code.github_repo_public("octocat", "Hello-World", fetcher=fake)

    def test_rate_limit(self):
        fake = _FakeFetcher({"https://api.github.com/repos/octocat/Hello-World": (429, b"")})
        with self.assertRaises(NetworkError):
            osint_code.github_repo_public("octocat", "Hello-World", fetcher=fake)


class GithubRepoCommitsTests(unittest.TestCase):
    def test_commits(self):
        url = "https://api.github.com/repos/octocat/Hello-World/commits?per_page=30"
        fake = _FakeFetcher({url: (200, COMMITS_JSON)})
        out = osint_code.github_repo_commits("octocat", "Hello-World", fetcher=fake)
        self.assertEqual(len(out), 3)
        self.assertEqual(out[0]["sha"], "abc123")
        self.assertEqual(out[0]["author_name"], "Ada")
        self.assertEqual(out[0]["author_email"], "ada@example.com")
        self.assertEqual(out[0]["author_login"], "octocat")
        self.assertEqual(out[2]["author_name"], "Bob")

    def test_repo_inexistente_devolve_lista_vazia(self):
        out = osint_code.github_repo_commits("octocat", "nada", fetcher=_FakeFetcher({}))
        self.assertEqual(out, [])

    def test_per_page_invalido(self):
        with self.assertRaises(ValidationError):
            osint_code.github_repo_commits("octocat", "Hello-World", per_page=0, fetcher=_FakeFetcher({}))
        with self.assertRaises(ValidationError):
            osint_code.github_repo_commits("octocat", "Hello-World", per_page=101, fetcher=_FakeFetcher({}))


class GithubCodeSearchUrlTests(unittest.TestCase):
    def test_url_montada(self):
        url = osint_code.github_code_search_url("password = ")
        self.assertTrue(url.startswith("https://github.com/search?"))
        self.assertIn("type=code", url)
        self.assertIn("password", url)

    def test_query_vazia(self):
        with self.assertRaises(ValidationError):
            osint_code.github_code_search_url("   ")


class GitlabProjectPublicTests(unittest.TestCase):
    def test_projeto_encontrado(self):
        url = "https://gitlab.com/api/v4/projects/grupo%2Fprojeto"
        fake = _FakeFetcher({url: (200, GITLAB_JSON)})
        out = osint_code.gitlab_project_public("grupo/projeto", fetcher=fake)
        self.assertTrue(out["found"])
        self.assertEqual(out["name"], "Projeto Exemplo")
        self.assertEqual(out["visibility"], "public")
        self.assertEqual(out["namespace"], "grupo")
        self.assertEqual(fake.calls[0][1]["allowed_hosts"], ("gitlab.com",))

    def test_projeto_inexistente(self):
        out = osint_code.gitlab_project_public("grupo/nada", fetcher=_FakeFetcher({}))
        self.assertFalse(out["found"])

    def test_path_invalido(self):
        for path in ["", "grupo//projeto", "grupo/pro jeto", "/"]:
            with self.subTest(path=path):
                with self.assertRaises(ValidationError):
                    osint_code.gitlab_project_public(path, fetcher=_FakeFetcher({}))


class SecretPatternsScanTests(unittest.TestCase):
    def test_detecta_padroes(self):
        text = (
            "linha 1: AKIAIOSFODNN7EXAMPLE\n"
            "linha 2: ghp_abcdefghij1234567890\n"
            "linha 3: -----BEGIN RSA PRIVATE KEY-----\n"
            "linha 4: nada suspeito aqui\n"
        )
        out = osint_code.secret_patterns_scan(text)
        types = {item["type"] for item in out}
        self.assertIn("aws_access_key", types)
        self.assertIn("github_token", types)
        self.assertIn("private_key", types)
        aws = next(item for item in out if item["type"] == "aws_access_key")
        self.assertEqual(aws["line"], 1)
        self.assertEqual(aws["match"], "AKIAIOSFODNN7EXAMPLE")

    def test_sem_achados(self):
        self.assertEqual(osint_code.secret_patterns_scan("texto limpo sem segredos"), [])

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            osint_code.secret_patterns_scan(123)

    def test_jwt_e_google_key(self):
        text = "key=AIzaSyA12345678901234567890123456789012 token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature1234567890"
        out = osint_code.secret_patterns_scan(text)
        types = {item["type"] for item in out}
        self.assertIn("google_api_key", types)
        self.assertIn("jwt", types)


class DependencyFilesParseTests(unittest.TestCase):
    def test_requirements(self):
        files = {"requirements.txt": "requests==2.31.0\nflask>=2.0  # web\n# comentário\nnumpy\n"}
        out = osint_code.dependency_files_parse(files)
        by_name = {item["name"]: item for item in out}
        self.assertEqual(by_name["requests"]["version"], "2.31.0")
        self.assertEqual(by_name["flask"]["version"], "2.0")
        self.assertIsNone(by_name["numpy"]["version"])
        self.assertEqual(by_name["requests"]["ecosystem"], "pip")

    def test_package_json(self):
        files = {"package.json": json.dumps({"dependencies": {"react": "^18.2.0"}, "devDependencies": {"jest": "29.0.0"}})}
        out = osint_code.dependency_files_parse(files)
        by_name = {item["name"]: item for item in out}
        self.assertEqual(by_name["react"]["version"], "^18.2.0")
        self.assertEqual(by_name["jest"]["kind"], "dev")
        self.assertEqual(by_name["react"]["ecosystem"], "npm")

    def test_package_json_invalido(self):
        with self.assertRaises(ValidationError):
            osint_code.dependency_files_parse({"package.json": "{não json"})

    def test_go_mod(self):
        files = {
            "go.mod": (
                "module example.com/x\n\ngo 1.21\n\nrequire (\n"
                "\tgithub.com/spf13/cobra v1.8.0\n"
                "\tgolang.org/x/crypto v0.17.0 // indireto\n"
                ")\n\nrequire github.com/pkg/errors v0.9.1\n"
            )
        }
        out = osint_code.dependency_files_parse(files)
        by_name = {item["name"]: item for item in out}
        self.assertEqual(by_name["github.com/spf13/cobra"]["version"], "v1.8.0")
        self.assertEqual(by_name["golang.org/x/crypto"]["version"], "v0.17.0")
        self.assertEqual(by_name["github.com/pkg/errors"]["version"], "v0.9.1")

    def test_cargo_toml(self):
        files = {
            "Cargo.toml": (
                "[package]\nname = \"x\"\n\n[dependencies]\nserde = \"1.0\"\n"
                "tokio = { version = \"1.35\", features = [\"full\"] }\n\n[dev-dependencies]\n"
                "criterion = \"0.5\"\n"
            )
        }
        out = osint_code.dependency_files_parse(files)
        by_name = {item["name"]: item for item in out}
        self.assertEqual(by_name["serde"]["version"], "1.0")
        self.assertEqual(by_name["tokio"]["version"], "1.35")
        self.assertEqual(by_name["criterion"]["kind"], "dev")

    def test_arquivo_desconhecido_ignorado(self):
        out = osint_code.dependency_files_parse({"README.md": "requests==1.0"})
        self.assertEqual(out, [])

    def test_entrada_invalida(self):
        with self.assertRaises(ValidationError):
            osint_code.dependency_files_parse("não é dict")
        with self.assertRaises(ValidationError):
            osint_code.dependency_files_parse({"requirements.txt": b"bytes"})


class GitExposedCheckTests(unittest.TestCase):
    def test_exposto(self):
        url = "https://example.com/.git/HEAD"
        fake = _FakeFetcher({url: (200, "ref: refs/heads/main\n")})
        out = osint_code.git_exposed_check("https://example.com", fetcher=fake)
        self.assertTrue(out["exposed"])
        self.assertEqual(out["head"], "ref: refs/heads/main")
        self.assertEqual(out["status"], 200)
        self.assertEqual(fake.calls[0][1]["allowed_hosts"], ("example.com",))

    def test_nao_exposto_404(self):
        url = "https://example.com/.git/HEAD"
        fake = _FakeFetcher({url: (404, b"")})
        out = osint_code.git_exposed_check("https://example.com/", fetcher=fake)
        self.assertFalse(out["exposed"])
        self.assertIsNone(out["head"])

    def test_200_sem_ref_nao_exposto(self):
        url = "https://example.com/.git/HEAD"
        fake = _FakeFetcher({url: (200, "<html>not found</html>")})
        out = osint_code.git_exposed_check("https://example.com", fetcher=fake)
        self.assertFalse(out["exposed"])

    def test_url_invalida(self):
        for url in ["", "ftp://example.com", "example.com", "https://"]:
            with self.subTest(url=url):
                with self.assertRaises(ValidationError):
                    osint_code.git_exposed_check(url, fetcher=_FakeFetcher({}))


class GistUserPublicTests(unittest.TestCase):
    def test_gists(self):
        fake = _FakeFetcher({"https://api.github.com/users/octocat/gists": (200, GISTS_JSON)})
        out = osint_code.gist_user_public("octocat", fetcher=fake)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["id"], "abc123")
        self.assertEqual(out[0]["files"][0]["filename"], "hello.py")
        self.assertEqual(out[0]["files"][0]["language"], "Python")

    def test_usuario_inexistente(self):
        self.assertEqual(osint_code.gist_user_public("ninguem", fetcher=_FakeFetcher({})), [])

    def test_username_invalido(self):
        with self.assertRaises(ValidationError):
            osint_code.gist_user_public("usuário inválido!", fetcher=_FakeFetcher({}))


class RepoContributorsPublicTests(unittest.TestCase):
    def test_contribuidores(self):
        url = "https://api.github.com/repos/octocat/Hello-World/contributors"
        fake = _FakeFetcher({url: (200, CONTRIBUTORS_JSON)})
        out = osint_code.repo_contributors_public("octocat", "Hello-World", fetcher=fake)
        self.assertEqual(len(out), 2)
        self.assertEqual(out[0]["login"], "octocat")
        self.assertEqual(out[0]["contributions"], 10)
        self.assertEqual(out[1]["login"], "bobdev")

    def test_repo_inexistente(self):
        self.assertEqual(osint_code.repo_contributors_public("octocat", "nada", fetcher=_FakeFetcher({})), [])


class CommitAuthorAnalysisTests(unittest.TestCase):
    def test_analise(self):
        normalized = [
            {
                "author_name": item["commit"]["author"]["name"],
                "author_email": item["commit"]["author"]["email"],
                "date": item["commit"]["author"]["date"],
            }
            for item in COMMITS_JSON
        ]
        out = osint_code.commit_author_analysis(normalized)
        self.assertEqual(out["total_commits"], 3)
        self.assertEqual(len(out["authors"]), 2)
        self.assertEqual(out["authors"][0]["name"], "Ada")
        self.assertEqual(out["authors"][0]["commits"], 2)
        self.assertEqual(out["emails"], ["ada@example.com", "bob@example.com"])
        self.assertEqual(out["hour_histogram"], {"10": 1, "14": 1, "22": 1})
        self.assertEqual(out["peak_hour_utc"], 10)
        self.assertIsNotNone(out["timezone_hint"])

    def test_lista_vazia(self):
        out = osint_code.commit_author_analysis([])
        self.assertEqual(out["total_commits"], 0)
        self.assertEqual(out["authors"], [])
        self.assertIsNone(out["peak_hour_utc"])
        self.assertIsNone(out["timezone_hint"])

    def test_entrada_invalida(self):
        with self.assertRaises(ValidationError):
            osint_code.commit_author_analysis("não é lista")

    def test_datas_invalidas_ignoradas(self):
        out = osint_code.commit_author_analysis(
            [{"author_name": "Ada", "author_email": "", "date": "não é data"}]
        )
        self.assertEqual(out["hour_histogram"], {})
        self.assertEqual(out["total_commits"], 1)


if __name__ == "__main__":
    unittest.main()
