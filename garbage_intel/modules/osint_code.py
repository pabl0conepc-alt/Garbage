"""OSINT de código e repositórios públicos (grupo G12).

Funções passivas sobre repositórios e código públicos: metadados, commits,
contribuidores e gists do GitHub, projetos do GitLab, verificação de
``/.git/HEAD`` exposto, varredura de segredos em texto fornecido pelo
operador, parse de arquivos de dependências e análise de autores de commits.

Limitação LGPD: só são consultados repositórios, gists e código públicos.
Nenhuma credencial é usada e nada aqui acessa conteúdo privado, burla
autenticação ou expõe dados pessoais além do que o próprio autor já
publicou (nome, login e e-mail públicos de commits). Os resultados devem
ser usados apenas para investigação lícita, sem doxxing.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from datetime import datetime
from typing import Any, Callable
from urllib.parse import quote, urlencode, urlsplit

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

GITHUB_API = "https://api.github.com"
GITLAB_API = "https://gitlab.com/api/v4"
GITHUB_HOST = ("api.github.com",)
GITLAB_HOST = ("gitlab.com",)

_NAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,99}\Z")
_USERNAME_RE = re.compile(r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\Z")
_MAX_BODY_BYTES = 4 * 1024 * 1024

# Padrões de segredos comuns em texto fornecido pelo operador. As regexes
# miram formatos bem conhecidos; o match devolvido nunca sai da máquina do
# operador (a varredura é local, sem rede).
_SECRET_PATTERNS: tuple[tuple[str, str], ...] = (
    ("aws_access_key", r"AKIA[0-9A-Z]{16}"),
    ("aws_secret_key", r"(?i)aws_secret_access_key['\"\s:=]+([A-Za-z0-9/+=]{40})"),
    ("github_token", r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"),
    ("github_pat", r"github_pat_[A-Za-z0-9_]{20,}"),
    ("gitlab_token", r"glpat-[A-Za-z0-9_-]{20}"),
    ("google_api_key", r"AIza[0-9A-Za-z_-]{35}"),
    ("slack_token", r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    ("stripe_key", r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"),
    ("jwt", r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    ("private_key", r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
    ("password_assignment", r"(?i)(?:password|passwd|pwd|senha)['\"\s:=]+([^\s'\";]{8,64})"),
    ("generic_api_key", r"(?i)(?:api[_-]?key|apikey|access[_-]?token)['\"\s:=]+([A-Za-z0-9_\-]{20,64})"),
    ("heroku_api_key", r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"),
    ("discord_token", r"[A-Za-z0-9]{24}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27}"),
)


def _validate_name(value: str, label: str) -> str:
    """Valida um nome de owner/repositório/segmento de caminho."""
    if not isinstance(value, str) or not _NAME_RE.match(value):
        raise ValidationError(f"{label} inválido: {value!r}")
    if value in (".", "..") or value.startswith(("-", ".")) or value.endswith("."):
        raise ValidationError(f"{label} inválido: {value!r}")
    return value


def _validate_username(value: str) -> str:
    """Valida um username do GitHub/GitLab."""
    if not isinstance(value, str) or not _USERNAME_RE.match(value):
        raise ValidationError(f"username inválido: {value!r}")
    return value


def _fetch_json(
    url: str,
    hosts: tuple[str, ...],
    fetcher: Callable[..., FetchResult],
) -> Any | None:
    """Busca JSON via ``fetcher``; ``None`` quando a fonte responde 404."""
    result = fetcher(
        url,
        headers={"Accept": "application/vnd.github+json"},
        allowed_hosts=hosts,
        max_bytes=_MAX_BODY_BYTES,
        timeout=20.0,
    )
    if result.status == 404:
        return None
    if result.status == 429:
        raise NetworkError("a fonte limitou a taxa de requisições (HTTP 429)")
    if result.status >= 400:
        raise NetworkError(f"a fonte respondeu HTTP {result.status}")
    try:
        return json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NetworkError("a fonte devolveu JSON inválido") from exc


def _text(value: Any, limit: int = 300) -> str:
    return str(value)[:limit] if value not in (None, "") else ""


def _pick(data: dict[str, Any], fields: tuple[str, ...]) -> dict[str, Any]:
    return {field: data.get(field) for field in fields}


# ---------------------------------------------------------------------------
# GitHub


def github_repo_public(owner: str, repo: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Metadados públicos de um repositório do GitHub.

    Consulta ``api.github.com/repos/{owner}/{repo}`` sem chave. Repositório
    inexistente devolve ``{"found": False, ...}``.
    """
    owner = _validate_name(owner, "owner")
    repo = _validate_name(repo, "repo")
    data = _fetch_json(f"{GITHUB_API}/repos/{owner}/{repo}", GITHUB_HOST, fetcher)
    if not isinstance(data, dict):
        return {"found": False, "owner": owner, "repo": repo, "html_url": f"https://github.com/{owner}/{repo}"}
    out = _pick(
        data,
        ("full_name", "description", "html_url", "homepage", "language", "license",
         "default_branch", "created_at", "updated_at", "pushed_at", "size",
         "stargazers_count", "watchers_count", "forks_count", "open_issues_count",
         "archived", "disabled", "private", "fork"),
    )
    out["found"] = True
    out["owner"] = owner
    out["repo"] = repo
    license_info = data.get("license")
    out["license"] = (license_info or {}).get("spdx_id") if isinstance(license_info, dict) else None
    out["topics"] = [str(topic) for topic in data.get("topics") or []][:50]
    return out


def github_repo_commits(
    owner: str,
    repo: str,
    per_page: int = 30,
    fetcher: Callable[..., FetchResult] = FETCH,
) -> list[dict[str, Any]]:
    """Commits públicos de um repositório do GitHub, com autores.

    Consulta ``api.github.com/repos/{owner}/{repo}/commits`` sem chave.
    Cada item traz sha, mensagem, autor (nome, e-mail e login públicos) e
    data do commit. Repositório inexistente devolve lista vazia.
    """
    owner = _validate_name(owner, "owner")
    repo = _validate_name(repo, "repo")
    if isinstance(per_page, bool) or not isinstance(per_page, int) or not 1 <= per_page <= 100:
        raise ValidationError("per_page deve ser um inteiro entre 1 e 100")
    query = urlencode({"per_page": per_page})
    data = _fetch_json(f"{GITHUB_API}/repos/{owner}/{repo}/commits?{query}", GITHUB_HOST, fetcher)
    commits: list[dict[str, Any]] = []
    if not isinstance(data, list):
        return commits
    for item in data:
        if not isinstance(item, dict):
            continue
        commit = item.get("commit") or {}
        author = commit.get("author") or {}
        commits.append(
            {
                "sha": _text(item.get("sha"), 40),
                "message": _text(commit.get("message"), 500),
                "author_name": _text(author.get("name"), 200),
                "author_email": _text(author.get("email"), 254),
                "author_login": _text((item.get("author") or {}).get("login"), 100),
                "date": _text(author.get("date"), 40),
                "url": _text(item.get("html_url"), 500),
            }
        )
    return commits


def github_code_search_url(query: str) -> str:
    """Monta a URL pública de busca de código do GitHub (sem rede).

    A busca de código via web não exige chave; a URL pode ser aberta no
    navegador ou usada como ponto de partida de investigação.
    """
    if not isinstance(query, str) or not query.strip():
        raise ValidationError("query de busca vazia")
    if len(query) > 256:
        raise ValidationError("query de busca excede 256 caracteres")
    params = urlencode({"q": query.strip(), "type": "code"})
    return f"https://github.com/search?{params}"


def gist_user_public(username: str, fetcher: Callable[..., FetchResult] = FETCH) -> list[dict[str, Any]]:
    """Gists públicos de um usuário do GitHub.

    Consulta ``api.github.com/users/{username}/gists`` sem chave. Cada item
    traz id, descrição, arquivos (nome, linguagem, tamanho) e data.
    Usuário inexistente devolve lista vazia.
    """
    username = _validate_username(username)
    data = _fetch_json(f"{GITHUB_API}/users/{username}/gists", GITHUB_HOST, fetcher)
    gists: list[dict[str, Any]] = []
    if not isinstance(data, list):
        return gists
    for item in data:
        if not isinstance(item, dict):
            continue
        files = item.get("files") or {}
        gists.append(
            {
                "id": _text(item.get("id"), 40),
                "description": _text(item.get("description"), 500),
                "html_url": _text(item.get("html_url"), 500),
                "public": bool(item.get("public")),
                "created_at": _text(item.get("created_at"), 40),
                "updated_at": _text(item.get("updated_at"), 40),
                "files": [
                    {
                        "filename": name,
                        "language": _text(info.get("language"), 60),
                        "size": info.get("size"),
                        "raw_url": _text(info.get("raw_url"), 500),
                    }
                    for name, info in files.items()
                    if isinstance(info, dict)
                ],
            }
        )
    return gists


def repo_contributors_public(
    owner: str,
    repo: str,
    fetcher: Callable[..., FetchResult] = FETCH,
) -> list[dict[str, Any]]:
    """Contribuidores públicos de um repositório do GitHub.

    Consulta ``api.github.com/repos/{owner}/{repo}/contributors`` sem
    chave. Repositório inexistente devolve lista vazia.
    """
    owner = _validate_name(owner, "owner")
    repo = _validate_name(repo, "repo")
    data = _fetch_json(f"{GITHUB_API}/repos/{owner}/{repo}/contributors", GITHUB_HOST, fetcher)
    contributors: list[dict[str, Any]] = []
    if not isinstance(data, list):
        return contributors
    for item in data:
        if not isinstance(item, dict):
            continue
        contributors.append(
            {
                "login": _text(item.get("login"), 100),
                "id": item.get("id"),
                "contributions": item.get("contributions"),
                "html_url": _text(item.get("html_url"), 500),
                "type": _text(item.get("type"), 20),
            }
        )
    return contributors


# ---------------------------------------------------------------------------
# GitLab


def gitlab_project_public(path: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Projeto público no GitLab.

    Consulta ``gitlab.com/api/v4/projects/{path codificado}`` sem chave.
    ``path`` é o caminho com namespace, ex.: ``"grupo/projeto"``. Projeto
    inexistente devolve ``{"found": False, ...}``.
    """
    if not isinstance(path, str) or not path.strip():
        raise ValidationError("path do projeto vazio")
    segments = path.strip().strip("/").split("/")
    if not segments or len(segments) > 20:
        raise ValidationError(f"path do projeto inválido: {path!r}")
    for seg in segments:
        _validate_name(seg, "segmento do path")
    encoded = quote("/".join(segments), safe="")
    data = _fetch_json(f"{GITLAB_API}/projects/{encoded}", GITLAB_HOST, fetcher)
    if not isinstance(data, dict):
        return {"found": False, "path": "/".join(segments), "web_url": f"https://gitlab.com/{'/'.join(segments)}"}
    out = _pick(
        data,
        ("id", "name", "path_with_namespace", "description", "web_url", "visibility",
         "default_branch", "created_at", "last_activity_at", "star_count",
         "forks_count", "open_issues_count", "archived", "fork"),
    )
    out["found"] = True
    out["path"] = "/".join(segments)
    namespace = data.get("namespace") or {}
    out["namespace"] = _text(namespace.get("full_path"), 200) if isinstance(namespace, dict) else ""
    return out


# ---------------------------------------------------------------------------
# Varredura local de segredos


def secret_patterns_scan(text: str) -> list[dict[str, Any]]:
    """Varre texto fornecido pelo operador em busca de segredos comuns.

    Puro e offline: o texto nunca sai da máquina. Cada achado traz o tipo
    do padrão, o trecho casado (truncado), a linha e a coluna. O operador
    já possui o texto; a função só aponta onde olhar.
    """
    if not isinstance(text, str):
        raise ValidationError("text deve ser uma string")
    findings: list[dict[str, Any]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for secret_type, pattern in _SECRET_PATTERNS:
            for match in re.finditer(pattern, line):
                matched = match.group(0)
                findings.append(
                    {
                        "type": secret_type,
                        "match": matched[:80],
                        "line": lineno,
                        "column": match.start() + 1,
                    }
                )
    return findings


# ---------------------------------------------------------------------------
# Arquivos de dependências


def _parse_requirements(text: str, filename: str) -> list[dict[str, Any]]:
    """Parse de requirements.txt (pip): nome e versão pinada, se houver."""
    deps: list[dict[str, Any]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "-", " ")):
            continue
        # Remove comentários de fim de linha e marcadores de ambiente.
        line = line.split("#", 1)[0].strip().split(";", 1)[0].strip()
        if not line:
            continue
        match = re.match(r"\A([A-Za-z0-9_.\-]+(?:\[[A-Za-z0-9_,\-]+\])?)\s*(.*)\Z", line)
        if not match:
            continue
        name = re.sub(r"\[.*\]", "", match.group(1))
        spec = match.group(2).strip()
        version = None
        version_match = re.search(r"(?:==|~=|>=|<=|>|<|!=)\s*([A-Za-z0-9_.\-+*]+)", spec)
        if version_match:
            version = version_match.group(1)
        deps.append({"name": name, "version": version, "file": filename, "ecosystem": "pip"})
    return deps


def _parse_package_json(text: str, filename: str) -> list[dict[str, Any]]:
    """Parse de package.json: dependencies e devDependencies."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"{filename}: JSON inválido: {exc}") from exc
    if not isinstance(data, dict):
        raise ValidationError(f"{filename}: esperado um objeto JSON")
    deps: list[dict[str, Any]] = []
    for section, kind in (("dependencies", "runtime"), ("devDependencies", "dev")):
        section_data = data.get(section) or {}
        if not isinstance(section_data, dict):
            continue
        for name, version in section_data.items():
            deps.append(
                {
                    "name": str(name),
                    "version": str(version) if version is not None else None,
                    "file": filename,
                    "ecosystem": "npm",
                    "kind": kind,
                }
            )
    return deps


def _parse_go_mod(text: str, filename: str) -> list[dict[str, Any]]:
    """Parse de go.mod: blocos require e requires de linha única."""
    deps: list[dict[str, Any]] = []
    in_require = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("//"):
            continue
        stripped = line
        if line.startswith("require ("):
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue
        if line.startswith("require ") and not line.endswith("("):
            stripped = line[len("require "):].strip()
        elif not in_require:
            continue
        parts = stripped.split()
        if len(parts) >= 2 and "/" in parts[0]:
            deps.append({"name": parts[0], "version": parts[1], "file": filename, "ecosystem": "go"})
    return deps


def _parse_cargo_toml(text: str, filename: str) -> list[dict[str, Any]]:
    """Parse simples de Cargo.toml: seção [dependencies] e [dev-dependencies]."""
    deps: list[dict[str, Any]] = []
    section = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        header = re.match(r"\A\[([^\]]+)\]\Z", line)
        if header:
            section = header.group(1).strip()
            continue
        if section not in ("dependencies", "dev-dependencies", "build-dependencies"):
            continue
        match = re.match(r"\A([A-Za-z0-9_-]+)\s*=\s*(.+)\Z", line)
        if not match:
            continue
        version = None
        value = match.group(2).strip()
        simple = re.match(r"\A[\"']([^\"']+)[\"']", value)
        if simple:
            version = simple.group(1)
        else:
            version_match = re.search(r"version\s*=\s*[\"']([^\"']+)[\"']", value)
            if version_match:
                version = version_match.group(1)
        deps.append(
            {
                "name": match.group(1),
                "version": version,
                "file": filename,
                "ecosystem": "cargo",
                "kind": "dev" if section == "dev-dependencies" else "runtime",
            }
        )
    return deps


_PARSERS: dict[str, Callable[[str, str], list[dict[str, Any]]]] = {
    "requirements.txt": _parse_requirements,
    "package.json": _parse_package_json,
    "go.mod": _parse_go_mod,
    "cargo.toml": _parse_cargo_toml,
}


def dependency_files_parse(files: dict[str, str]) -> list[dict[str, Any]]:
    """Extrai dependências de arquivos de manifesto fornecidos pelo operador.

    Aceita ``requirements.txt``, ``package.json``, ``go.mod`` e
    ``Cargo.toml`` (chave = nome do arquivo, valor = conteúdo). Arquivos
    desconhecidos são ignorados. Puro e offline.
    """
    if not isinstance(files, dict):
        raise ValidationError("files deve ser um dict {nome: conteúdo}")
    deps: list[dict[str, Any]] = []
    for filename, content in files.items():
        if not isinstance(content, str):
            raise ValidationError(f"conteúdo de {filename!r} deve ser string")
        parser = _PARSERS.get(filename.rsplit("/", 1)[-1].lower())
        if parser is None:
            continue
        deps.extend(parser(content, filename))
    return deps


# ---------------------------------------------------------------------------
# Diretório .git exposto


def git_exposed_check(url: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Verifica se ``/.git/HEAD`` está acessível publicamente numa URL.

    Faz um GET no ``HEAD`` do repositório Git exposto pelo servidor web do
    alvo. ``exposed`` só é verdadeiro quando a resposta é 200 e o corpo
    começa com ``ref:`` (conteúdo típico de um HEAD legítimo).
    """
    if not isinstance(url, str) or not url.strip():
        raise ValidationError("url vazia")
    parsed = urlsplit(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValidationError(f"url inválida: {url!r}")
    target = url.rstrip("/") + "/.git/HEAD"
    result = fetcher(
        target,
        allowed_hosts=(parsed.hostname,),
        allow_http=parsed.scheme == "http",
        max_bytes=64 * 1024,
        timeout=15.0,
    )
    body = result.body.decode("utf-8", errors="replace").strip()
    exposed = result.status == 200 and body.startswith("ref:")
    return {
        "exposed": exposed,
        "head": body[:200] if exposed else None,
        "status": result.status,
        "url": target,
        "final_url": result.final_url,
    }


# ---------------------------------------------------------------------------
# Análise de autores de commits


def commit_author_analysis(commits: list[dict[str, Any]]) -> dict[str, Any]:
    """Analisa autores, e-mails e padrões de horário de uma lista de commits.

    Entrada: lista no formato de :func:`github_repo_commits` (ou com as
    chaves ``author_name``/``author_email``/``date``). Puro e offline. O
    histograma de horas (UTC) dá um indício do fuso de trabalho dos
    autores — útil para correlação, sem identificar ninguém além do que
    já é público nos commits.
    """
    if not isinstance(commits, list):
        raise ValidationError("commits deve ser uma lista")
    authors: dict[str, dict[str, Any]] = {}
    emails: set[str] = set()
    hour_histogram: Counter[int] = Counter()
    for item in commits:
        if not isinstance(item, dict):
            continue
        name = str(item.get("author_name") or item.get("author") or "desconhecido")
        email = str(item.get("author_email") or "")
        entry = authors.setdefault(name, {"name": name, "emails": set(), "commits": 0})
        entry["commits"] += 1
        if email:
            entry["emails"].add(email)
            emails.add(email)
        date = str(item.get("date") or "")
        parsed = _parse_commit_date(date)
        if parsed is not None:
            hour_histogram[parsed.hour] += 1
    author_list = [
        {"name": entry["name"], "emails": sorted(entry["emails"]), "commits": entry["commits"]}
        for entry in sorted(authors.values(), key=lambda item: item["commits"], reverse=True)
    ]
    peak_hour = hour_histogram.most_common(1)[0][0] if hour_histogram else None
    return {
        "total_commits": len(commits),
        "authors": author_list,
        "emails": sorted(emails),
        "hour_histogram": {str(hour): count for hour, count in sorted(hour_histogram.items())},
        "peak_hour_utc": peak_hour,
        "timezone_hint": _timezone_hint(hour_histogram),
    }


def _parse_commit_date(value: str) -> datetime | None:
    """Parse de data ISO 8601 de commit (com Z ou offset)."""
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _timezone_hint(hour_histogram: Counter[int]) -> str | None:
    """Indício grosseiro de fuso a partir do horário de pico (UTC).

    Assume jornada típica 9h–18h no fuso local e estima o deslocamento
    em relação a UTC. É só um indício, nunca uma identificação.
    """
    if not hour_histogram:
        return None
    peak = hour_histogram.most_common(1)[0][0]
    offset = (peak - 13) % 24
    if offset > 12:
        offset -= 24
    if offset == 0:
        return "horário de pico próximo de UTC"
    sign = "+" if offset > 0 else "-"
    return f"pico às {peak:02d}h UTC sugere fuso próximo de UTC{sign}{abs(offset)}"
