"""WEBINT — inteligência da web: pacotes, infra, arquivos e censura.

Cobre cadeia de suprimentos (deps.dev, ecosyste.ms, OpenSSF Scorecard
e Malicious Packages, Sigstore Rekor, estatísticas de PyPI/npm e
metadados de RubyGems, Packagist, Maven Central, NuGet, Go proxy,
Hex.pm, crates.io, Docker Hub e Quay.io, com detecção de typosquatting),
arquivo de eventos do GitHub (GH Archive), saúde de DNS/TLS/headers
(Zonemaster, SSL Labs, MDN HTTP Observatory, W3C Nu), transparência de
certificados (Google CT), medição de rede e indisponibilidade (IODA,
RIPE Atlas), popularidade (Tranco), arquivos da web (Wayback Machine
e UK Government Web Archive) e censura (OONI, Censored Planet e
Voidly Atlas).

Limitação LGPD: este módulo só consulta artefatos públicos — pacotes,
imagens, repositórios, domínios, certificados e medições agregadas de
rede. Não trata dado pessoal além de metadado público incidental
(ex.: nome de mantenedor de pacote), sem correlação para identificar
ou perfilar pessoa. Nada de doxxing, nada de busca facial, nada de
varredura agressiva e nada de acesso não autorizado. Chaves de API são
lidas só de variáveis de ambiente e nunca fixadas no código. Duas
funções NÃO foram implementadas: ``webint_mlab_data`` e
``webint_http_archive_query`` — ambas exigem BigQuery com conta Google,
o que é conta obrigatória e está fora do escopo deste módulo.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import re
import sqlite3
import zipfile
from typing import Any, Callable
from urllib.parse import quote, urlencode, urlsplit

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError, NetworkPolicyError

FETCH: Callable[..., FetchResult] = net.fetch

# ---------------------------------------------------------------------------
# Constantes

_MAX_TEXT_BYTES = 2_000_000
_MAX_FEED_BYTES = 4_000_000
_MAX_BULK_BYTES = 32_000_000
_MAX_FEED_ENTRIES = 10_000

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$",
    re.IGNORECASE,
)
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_CC_RE = re.compile(r"^[A-Za-z]{2}$")

_DEPS_DEV_SYSTEMS = {"go", "npm", "pypi", "maven", "cargo", "nuget", "rubygems", "packagist", "hex"}
_PYPISTATS_PERIODS = {"overall", "last-day", "last-week", "last-month"}
_NPM_PERIODS = {"last-day", "last-week", "last-month"}
_IODA_SOURCES = {"bgp", "ping-slash24", "merit-nt", "ucsd-nt", "gtr"}
_IODA_ENTITY_TYPES = {"country", "region", "asn", "geoasn"}


# ---------------------------------------------------------------------------
# Validação de entrada local (levanta ValidationError)


def _require_text(value: Any, label: str) -> str:
    """Exige texto não vazio e devolve a versão sem espaços nas bordas."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{label} vazio ou inválido")
    return value.strip()


def _validate_domain(value: Any) -> str:
    """Valida um domínio e devolve em minúsculas."""
    text = _require_text(value, "domínio").lower()
    if not _DOMAIN_RE.match(text):
        raise ValidationError(f"domínio inválido: {value!r}")
    return text


def _validate_url(value: Any) -> str:
    """Valida uma URL http(s) e devolve o texto sem espaços nas bordas."""
    text = _require_text(value, "URL")
    parsed = urlsplit(text)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValidationError(f"URL inválida: {value!r}")
    return text


def _validate_limit(value: Any, label: str, maximum: int, default: int) -> int:
    """Valida um limite inteiro positivo dentro do máximo permitido."""
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValidationError(f"{label} precisa ser um inteiro positivo")
    if value > maximum:
        raise ValidationError(f"{label} excede o máximo de {maximum}")
    return value


# ---------------------------------------------------------------------------
# Respostas padronizadas e HTTP


def _fail(
    source: str,
    error: str,
    *,
    rate_limited: bool = False,
    retry_after: int | None = None,
    status: int | None = None,
) -> dict[str, Any]:
    """Monta o retorno de erro: ``ok`` False e o motivo, sem exceção."""
    payload: dict[str, Any] = {"source": source, "ok": False, "error": error}
    if rate_limited:
        payload["rate_limited"] = True
    if retry_after is not None:
        payload["retry_after"] = retry_after
    if status is not None:
        payload["http_status"] = status
    return payload


def _success(source: str, result: FetchResult | None, **data: Any) -> dict[str, Any]:
    """Monta o retorno de sucesso, incluindo o rate limit quando informado."""
    payload: dict[str, Any] = {"source": source, "ok": True}
    payload.update(data)
    if result is not None:
        remaining = result.headers.get("x-ratelimit-remaining")
        reset = result.headers.get("x-ratelimit-reset")
        if remaining is not None:
            payload["rate_limit_remaining"] = remaining
        if reset is not None:
            payload["rate_limit_reset"] = reset
    return payload


def _parse_retry_after(headers: dict[str, str]) -> int | None:
    """Lê ``Retry-After`` em segundos; datas HTTP devolvem ``None``."""
    raw = headers.get("retry-after")
    if raw is None:
        return None
    raw = raw.strip()
    if raw.isdigit():
        return int(raw)
    return None


def _resolve_fetcher(
    fetcher: Callable[..., FetchResult] | None,
) -> Callable[..., FetchResult]:
    """Usa o fetcher passado ou o FETCH do módulo (mockável nos testes)."""
    return fetcher if fetcher is not None else FETCH


def _call(
    source: str,
    url: str,
    *,
    hosts: tuple[str, ...],
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 20.0,
    max_bytes: int = _MAX_TEXT_BYTES,
    allow_http: bool = False,
    not_found_ok: bool = False,
    fetcher: Callable[..., FetchResult] | None = None,
) -> tuple[FetchResult | None, dict[str, Any] | None]:
    """Faz uma chamada HTTP e devolve ``(resultado, None)`` ou ``(None, erro)``.

    Erro remoto nunca levanta exceção: HTTP 429/401/403/404/5xx, JSON
    inválido e falha de rede viram dict com ``ok`` False.
    """
    fetch = _resolve_fetcher(fetcher)
    try:
        result = fetch(
            url,
            method=method,
            headers=headers,
            body=body,
            allowed_hosts=hosts,
            timeout=timeout,
            max_bytes=max_bytes,
            allow_http=allow_http,
        )
    except (NetworkError, NetworkPolicyError) as exc:
        return None, _fail(source, f"erro de rede ao consultar {source}: {exc}")
    if result.status == 429:
        retry_after = _parse_retry_after(result.headers)
        return None, _fail(
            source,
            "limite de requisições atingido (HTTP 429); aguarde antes de tentar de novo",
            rate_limited=True,
            retry_after=retry_after,
            status=429,
        )
    if result.status == 404:
        if not_found_ok:
            return None, None
        return None, _fail(source, "recurso não encontrado (HTTP 404)", status=404)
    if result.status == 401:
        return None, _fail(
            source, "não autorizado (HTTP 401); confira a chave de API", status=401
        )
    if result.status == 403:
        return None, _fail(
            source, "acesso negado (HTTP 403); confira a chave de API", status=403
        )
    if result.status >= 400:
        return None, _fail(
            source, f"a fonte respondeu HTTP {result.status}", status=result.status
        )
    return result, None


def _json_body(
    result: FetchResult, source: str
) -> tuple[Any, dict[str, Any] | None]:
    """Decodifica o corpo JSON ou devolve o erro padronizado."""
    try:
        return json.loads(result.body.decode("utf-8")), None
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, _fail(source, "a fonte devolveu JSON inválido")


def _text_body(result: FetchResult, source: str) -> tuple[str, dict[str, Any] | None]:
    """Decodifica o corpo como texto ou devolve o erro padronizado."""
    try:
        return result.body.decode("utf-8"), None
    except UnicodeDecodeError:
        return "", _fail(source, "a fonte devolveu texto inválido")


def _as_list(value: Any) -> list[Any]:
    """Normaliza lista, dict de valores ou escalar em lista."""
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        return list(value.values())
    if value is None:
        return []
    return [value]


def _levenshtein(left: str, right: str) -> int:
    """Distância de edição entre duas strings (para typosquatting)."""
    if left == right:
        return 0
    if not left:
        return len(right)
    if not right:
        return len(left)
    prev = list(range(len(right) + 1))
    for i, char_left in enumerate(left, start=1):
        current = [i]
        for j, char_right in enumerate(right, start=1):
            cost = 0 if char_left == char_right else 1
            current.append(min(prev[j] + 1, current[j - 1] + 1, prev[j - 1] + cost))
        prev = current
    return prev[-1]


def _sqlite_store(
    db_path: str, table: str, columns: list[str], rows: list[tuple[Any, ...]]
) -> int:
    """Grava linhas num SQLite local (cria a tabela se preciso)."""
    if not isinstance(db_path, str) or not db_path.strip():
        raise ValidationError("db_path precisa ser um caminho de arquivo")
    conn = sqlite3.connect(db_path.strip())
    try:
        cols = ", ".join(f"{name} TEXT" for name in columns)
        conn.execute(f"CREATE TABLE IF NOT EXISTS {table} ({cols})")
        conn.execute(f"DELETE FROM {table}")
        placeholders = ", ".join("?" for _ in columns)
        conn.executemany(
            f"INSERT INTO {table} VALUES ({placeholders})",
            [tuple(str(value) if value is not None else "" for value in row) for row in rows],
        )
        conn.commit()
        return len(rows)
    finally:
        conn.close()


def _github_tree(
    source: str,
    owner: str,
    repo: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None, str]:
    """Devolve a árvore recursiva de um repositório GitHub (API pública)."""
    meta, err = _call(
        source,
        f"https://api.github.com/repos/{owner}/{repo}",
        hosts=("api.github.com",),
        fetcher=fetcher,
    )
    if err is not None:
        return [], err, ""
    assert meta is not None
    data, err = _json_body(meta, source)
    if err is not None:
        return [], err, ""
    branch = ""
    if isinstance(data, dict):
        branch = str(data.get("default_branch") or "")
    if not branch:
        return [], _fail(source, "não foi possível descobrir a branch padrão"), ""
    tree, err = _call(
        source,
        f"https://api.github.com/repos/{owner}/{repo}/git/trees/"
        f"{quote(branch, safe='')}?recursive=1",
        hosts=("api.github.com",),
        max_bytes=_MAX_BULK_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return [], err, branch
    assert tree is not None
    payload, err = _json_body(tree, source)
    if err is not None:
        return [], err, branch
    if not isinstance(payload, dict):
        return [], _fail(source, "a fonte devolveu uma resposta inesperada"), branch
    entries = [e for e in _as_list(payload.get("tree")) if isinstance(e, dict)]
    return entries, None, branch

# ---------------------------------------------------------------------------
# Grupo E — Pacotes e cadeia de suprimentos


def webint_lookup_deps_dev(
    system: str, package: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Consulta dependências, versões e advisories de um pacote no deps.dev."""
    ecosystem = _require_text(system, "ecossistema").lower()
    if ecosystem not in _DEPS_DEV_SYSTEMS:
        raise ValidationError(
            "system precisa ser go, npm, pypi, maven, cargo, nuget, rubygems, packagist ou hex"
        )
    name = _require_text(package, "pacote")
    result, err = _call(
        "deps_dev",
        f"https://api.deps.dev/v3/systems/{ecosystem}/packages/{quote(name, safe='')}",
        hosts=("api.deps.dev",),
        not_found_ok=True,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if result is None:
        return _success("deps_dev", None, found=False, system=ecosystem, package=name)
    data, err = _json_body(result, "deps_dev")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("deps_dev", "a fonte devolveu uma resposta inesperada")
    versions = [str(v.get("version")) for v in _as_list(data.get("versions")) if isinstance(v, dict)]
    return _success(
        "deps_dev",
        result,
        found=True,
        system=ecosystem,
        package=name,
        versions=versions,
        default_version=(data.get("defaultVersion") or {}).get("version") if isinstance(data.get("defaultVersion"), dict) else None,
        advisories=len(_as_list(data.get("advisories"))),
    )


def webint_lookup_ecosystems(
    registry: str, package: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Consulta metadados de pacote no ecosyste.ms."""
    host_registry = _require_text(registry, "registro")
    name = _require_text(package, "pacote")
    result, err = _call(
        "ecosystems",
        f"https://packages.ecosyste.ms/api/v1/registries/{quote(host_registry, safe='')}/packages/{quote(name, safe='')}",
        hosts=("packages.ecosyste.ms",),
        not_found_ok=True,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if result is None:
        return _success("ecosystems", None, found=False, registry=host_registry, package=name)
    data, err = _json_body(result, "ecosystems")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("ecosystems", "a fonte devolveu uma resposta inesperada")
    return _success(
        "ecosystems",
        result,
        found=True,
        registry=host_registry,
        package=name,
        description=data.get("description"),
        homepage=data.get("homepage"),
        repository_url=data.get("repository_url"),
        latest_version=data.get("latest_release_number"),
        downloads=data.get("downloads"),
        dependent_repos_count=data.get("dependent_repos_count"),
        versions_count=len(_as_list(data.get("versions"))),
    )


def webint_check_scorecard(
    owner: str,
    repo: str,
    platform: str = "github.com",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Consulta o OpenSSF Scorecard de um repositório."""
    host = _require_text(platform, "plataforma").lower()
    if host not in ("github.com", "gitlab.com"):
        raise ValidationError("platform precisa ser github.com ou gitlab.com")
    user = _require_text(owner, "dono")
    name = _require_text(repo, "repositório")
    result, err = _call(
        "scorecard",
        f"https://api.securityscorecards.dev/projects/{host}/{quote(user, safe='')}/{quote(name, safe='')}",
        hosts=("api.securityscorecards.dev",),
        not_found_ok=True,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if result is None:
        return _success("scorecard", None, found=False, repo=f"{user}/{name}")
    data, err = _json_body(result, "scorecard")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("scorecard", "a fonte devolveu uma resposta inesperada")
    checks = [
        {"name": c.get("name"), "score": c.get("score"), "reason": c.get("reason")}
        for c in _as_list(data.get("checks")) if isinstance(c, dict)
    ]
    return _success(
        "scorecard",
        result,
        found=True,
        repo=f"{user}/{name}",
        score=data.get("score"),
        date=data.get("date"),
        checks=checks,
    )


def webint_sync_malicious_packages(
    db_path: str | None = None,
    max_packages: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Sincroniza o dataset OSV de pacotes maliciosos (OpenSSF)."""
    count = _validate_limit(max_packages, "max_packages", 500, 50)
    entries, err, branch = _github_tree(
        "malicious_packages", "ossf", "malicious-packages", fetcher
    )
    if err is not None:
        return err
    files = [
        e["path"] for e in entries
        if e.get("type") == "blob" and e.get("path", "").startswith("osv/")
        and e.get("path", "").endswith(".json")
    ]
    by_ecosystem: dict[str, int] = {}
    for path in files:
        parts = path.split("/")
        ecosystem = parts[1] if len(parts) > 1 else "desconhecido"
        by_ecosystem[ecosystem] = by_ecosystem.get(ecosystem, 0) + 1
    sample: list[dict[str, Any]] = []
    for path in files[:count]:
        url = f"https://raw.githubusercontent.com/ossf/malicious-packages/{quote(branch, safe='')}/{quote(path, safe='/')}"
        result, ferr = _call(
            "malicious_packages", url, hosts=("raw.githubusercontent.com",),
            not_found_ok=True, fetcher=fetcher,
        )
        if ferr is not None:
            return ferr
        if result is None:
            continue
        data, ferr = _json_body(result, "malicious_packages")
        if ferr is not None or not isinstance(data, dict):
            continue
        sample.append(
            {
                "id": data.get("id"),
                "summary": data.get("summary"),
                "ecosystem": (data.get("affected") or [{}])[0].get("package", {}).get("ecosystem") if isinstance(data.get("affected"), list) and data.get("affected") else "",
            }
        )
    if db_path:
        _sqlite_store(
            db_path, "malicious_packages", ["id", "summary", "ecosystem"],
            [(s["id"], s["summary"], s["ecosystem"]) for s in sample],
        )
        _sqlite_store(
            db_path, "malicious_packages_by_ecosystem", ["ecosystem", "count"],
            [(k, v) for k, v in by_ecosystem.items()],
        )
    return _success(
        "malicious_packages", None, total=len(files), by_ecosystem=by_ecosystem,
        sample=sample, count=len(sample), db_path=db_path,
    )


def webint_lookup_rekor(
    file_hash: str | None = None,
    log_index: int | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Consulta o transparency log Sigstore Rekor por artefato/hash."""
    if file_hash:
        digest = _require_text(file_hash, "hash").lower()
        if not _HEX_RE.match(digest) or len(digest) not in (64, 128):
            raise ValidationError("hash precisa ser hexadecimal SHA-256 (64) ou SHA-512 (128)")
        result, err = _call(
            "rekor",
            "https://rekor.sigstore.dev/api/v1/index/retrieve",
            hosts=("rekor.sigstore.dev",),
            method="POST",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"hash": f"sha256:{digest}" if len(digest) == 64 else f"sha512:{digest}"}).encode("utf-8"),
            not_found_ok=True,
            fetcher=fetcher,
        )
        if err is not None:
            return err
        if result is None:
            return _success("rekor", None, found=False, hash=digest)
        data, err = _json_body(result, "rekor")
        if err is not None:
            return err
        indexes = _as_list(data)
        return _success(
            "rekor", result, found=bool(indexes), hash=digest, log_indexes=indexes
        )
    if log_index is not None:
        if isinstance(log_index, bool) or not isinstance(log_index, int) or log_index < 0:
            raise ValidationError("log_index precisa ser um inteiro não negativo")
        result, err = _call(
            "rekor",
            f"https://rekor.sigstore.dev/api/v1/log/entries?logIndex={log_index}",
            hosts=("rekor.sigstore.dev",),
            not_found_ok=True,
            fetcher=fetcher,
        )
        if err is not None:
            return err
        if result is None:
            return _success("rekor", None, found=False, log_index=log_index)
        data, err = _json_body(result, "rekor")
        if err is not None:
            return err
        return _success("rekor", result, found=True, log_index=log_index, entries=data)
    raise ValidationError("informe file_hash ou log_index")


def webint_pypi_download_stats(
    package: str,
    period: str = "last-week",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Estatísticas de download PyPI (pypistats.org)."""
    name = _require_text(package, "pacote")
    window = _require_text(period, "período").lower()
    if window not in _PYPISTATS_PERIODS:
        raise ValidationError("period precisa ser overall, last-day, last-week ou last-month")
    result, err = _call(
        "pypistats",
        f"https://pypistats.org/api/packages/{quote(name, safe='')}/{window}",
        hosts=("pypistats.org",),
        not_found_ok=True,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if result is None:
        return _success("pypistats", None, found=False, package=name)
    data, err = _json_body(result, "pypistats")
    if err is not None:
        return err
    rows = data.get("data") if isinstance(data, dict) else None
    total = sum(int(r.get("downloads", 0)) for r in _as_list(rows) if isinstance(r, dict) and str(r.get("downloads", "")).isdigit())
    return _success(
        "pypistats", result, found=True, package=name, period=window,
        downloads_total=total, series=_as_list(rows),
    )


def webint_npm_search_scores(
    query: str, limit: int = 10, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Busca npm com scores (npms.io)."""
    term = _require_text(query, "consulta")
    count = _validate_limit(limit, "limit", 250, 10)
    result, err = _call(
        "npms",
        "https://api.npms.io/v2/search?" + urlencode({"q": term, "size": count}),
        hosts=("api.npms.io",),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "npms")
    if err is not None:
        return err
    packages: list[dict[str, Any]] = []
    for item in _as_list(data.get("results") if isinstance(data, dict) else None):
        if not isinstance(item, dict):
            continue
        pkg = item.get("package") or {}
        score = item.get("score") or {}
        packages.append(
            {
                "name": pkg.get("name"),
                "version": pkg.get("version"),
                "description": pkg.get("description"),
                "score_final": (score.get("final") if isinstance(score, dict) else None),
                "score_quality": (score.get("detail", {}).get("quality") if isinstance(score, dict) else None),
                "score_popularity": (score.get("detail", {}).get("popularity") if isinstance(score, dict) else None),
                "score_maintenance": (score.get("detail", {}).get("maintenance") if isinstance(score, dict) else None),
            }
        )
    return _success("npms", result, query=term, packages=packages, count=len(packages))


def webint_npm_download_stats(
    package: str,
    period: str = "last-week",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Estatísticas de download npm (api.npmjs.org)."""
    name = _require_text(package, "pacote")
    window = _require_text(period, "período").lower()
    if window not in _NPM_PERIODS:
        raise ValidationError("period precisa ser last-day, last-week ou last-month")
    result, err = _call(
        "npm_downloads",
        f"https://api.npmjs.org/downloads/point/{window}/{quote(name, safe='')}",
        hosts=("api.npmjs.org",),
        not_found_ok=True,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if result is None:
        return _success("npm_downloads", None, found=False, package=name)
    data, err = _json_body(result, "npm_downloads")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("npm_downloads", "a fonte devolveu uma resposta inesperada")
    return _success(
        "npm_downloads",
        result,
        found=True,
        package=name,
        period=window,
        downloads=data.get("downloads"),
        start=data.get("start"),
        end=data.get("end"),
    )


def webint_rubygems_lookup(
    gem: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Metadados de gem (RubyGems API)."""
    name = _require_text(gem, "gem")
    result, err = _call(
        "rubygems",
        f"https://rubygems.org/api/v1/gems/{quote(name, safe='')}.json",
        hosts=("rubygems.org",),
        not_found_ok=True,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if result is None:
        return _success("rubygems", None, found=False, gem=name)
    data, err = _json_body(result, "rubygems")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("rubygems", "a fonte devolveu uma resposta inesperada")
    return _success(
        "rubygems",
        result,
        found=True,
        gem=name,
        version=data.get("version"),
        downloads=data.get("downloads"),
        homepage=data.get("homepage_uri"),
        source_code=data.get("source_code_uri"),
        dependencies=data.get("dependencies") or {},
        authors=data.get("authors"),
    )


def webint_packagist_lookup(
    package: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Metadados de pacote PHP (Packagist API)."""
    name = _require_text(package, "pacote")
    if "/" not in name:
        raise ValidationError("o pacote PHP precisa ser 'fornecedor/pacote'")
    result, err = _call(
        "packagist",
        f"https://repo.packagist.org/p2/{quote(name, safe='/')}.json",
        hosts=("repo.packagist.org",),
        not_found_ok=True,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if result is None:
        return _success("packagist", None, found=False, package=name)
    data, err = _json_body(result, "packagist")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("packagist", "a fonte devolveu uma resposta inesperada")
    versions = (data.get("packages") or {}).get(name) or []
    entries = [
        {"version": v.get("version"), "time": v.get("time"), "dist": bool(v.get("dist"))}
        for v in _as_list(versions) if isinstance(v, dict)
    ]
    return _success(
        "packagist", result, found=True, package=name,
        versions=entries, count=len(entries),
    )


def webint_maven_central_search(
    query: str, limit: int = 10, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Busca de artefatos Java (Maven Central Search API)."""
    term = _require_text(query, "consulta")
    count = _validate_limit(limit, "limit", 200, 10)
    result, err = _call(
        "maven_central",
        "https://search.maven.org/solrsearch/select?" + urlencode(
            {"q": term, "rows": count, "wt": "json"}
        ),
        hosts=("search.maven.org",),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "maven_central")
    if err is not None:
        return err
    docs = (data.get("response") or {}).get("docs") if isinstance(data, dict) else None
    artifacts: list[dict[str, Any]] = []
    for doc in _as_list(docs):
        if not isinstance(doc, dict):
            continue
        artifacts.append(
            {
                "group_id": doc.get("g"),
                "artifact_id": doc.get("a"),
                "latest_version": doc.get("latestVersion"),
                "packaging": doc.get("p"),
                "timestamp": doc.get("timestamp"),
            }
        )
    return _success(
        "maven_central", result, query=term, artifacts=artifacts, count=len(artifacts)
    )


def webint_nuget_lookup(
    package: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Metadados de pacote .NET (NuGet API)."""
    name = _require_text(package, "pacote").lower()
    result, err = _call(
        "nuget",
        f"https://api.nuget.org/v3/registration5-semver1/{quote(name, safe='')}/index.json",
        hosts=("api.nuget.org",),
        not_found_ok=True,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if result is None:
        return _success("nuget", None, found=False, package=name)
    data, err = _json_body(result, "nuget")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("nuget", "a fonte devolveu uma resposta inesperada")
    versions: list[dict[str, Any]] = []
    for page in _as_list(data.get("items")):
        if not isinstance(page, dict):
            continue
        for item in _as_list(page.get("items")):
            if not isinstance(item, dict):
                continue
            entry = item.get("catalogEntry") or {}
            versions.append(
                {
                    "version": entry.get("version"),
                    "published": entry.get("published"),
                    "authors": entry.get("authors"),
                    "description": entry.get("description"),
                }
            )
    return _success(
        "nuget", result, found=True, package=name,
        versions=versions, count=len(versions),
    )


def webint_go_proxy_lookup(
    module: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Metadados de módulo Go (proxy.golang.org)."""
    name = _require_text(module, "módulo")
    result, err = _call(
        "go_proxy",
        f"https://proxy.golang.org/{quote(name, safe='/')}/@v/list",
        hosts=("proxy.golang.org",),
        not_found_ok=True,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if result is None:
        return _success("go_proxy", None, found=False, module=name)
    text, err = _text_body(result, "go_proxy")
    if err is not None:
        return err
    versions = [line.strip() for line in text.splitlines() if line.strip()]
    latest = None
    latest_result, lerr = _call(
        "go_proxy",
        f"https://proxy.golang.org/{quote(name, safe='/')}/@latest",
        hosts=("proxy.golang.org",),
        not_found_ok=True,
        fetcher=fetcher,
    )
    if lerr is not None:
        return lerr
    if latest_result is not None:
        latest_data, lerr = _json_body(latest_result, "go_proxy")
        if lerr is None and isinstance(latest_data, dict):
            latest = latest_data
    return _success(
        "go_proxy", result, found=True, module=name,
        versions=versions, count=len(versions), latest=latest,
    )


def webint_hex_lookup(
    package: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Metadados de pacote Elixir/Erlang (Hex.pm API)."""
    name = _require_text(package, "pacote")
    result, err = _call(
        "hex",
        f"https://hex.pm/api/packages/{quote(name, safe='')}",
        hosts=("hex.pm",),
        not_found_ok=True,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if result is None:
        return _success("hex", None, found=False, package=name)
    data, err = _json_body(result, "hex")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("hex", "a fonte devolveu uma resposta inesperada")
    releases = [
        {"version": r.get("version"), "inserted_at": r.get("inserted_at")}
        for r in _as_list(data.get("releases")) if isinstance(r, dict)
    ]
    return _success(
        "hex", result, found=True, package=name,
        description=data.get("meta", {}).get("description") if isinstance(data.get("meta"), dict) else None,
        downloads=data.get("downloads"),
        releases=releases, count=len(releases),
    )


def webint_crates_lookup(
    crate: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Versões e downloads de crate (crates.io API)."""
    name = _require_text(crate, "crate")
    result, err = _call(
        "crates",
        f"https://crates.io/api/v1/crates/{quote(name, safe='')}",
        hosts=("crates.io",),
        headers={"User-Agent": "garbeige-intel (contato local)"},
        not_found_ok=True,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if result is None:
        return _success("crates", None, found=False, crate=name)
    data, err = _json_body(result, "crates")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("crates", "a fonte devolveu uma resposta inesperada")
    crate_info = data.get("crate") or {}
    versions = [
        {"version": v.get("num"), "downloads": v.get("downloads"), "created_at": v.get("created_at")}
        for v in _as_list(data.get("versions")) if isinstance(v, dict)
    ]
    return _success(
        "crates", result, found=True, crate=name,
        description=crate_info.get("description"),
        downloads=crate_info.get("downloads"),
        homepage=crate_info.get("homepage"),
        repository=crate_info.get("repository"),
        versions=versions, count=len(versions),
    )


def webint_dockerhub_image_tags(
    image: str, limit: int = 10, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Lista imagens e tags públicas (Docker Hub API v2)."""
    name = _require_text(image, "imagem")
    if "/" not in name:
        name = f"library/{name}"
    count = _validate_limit(limit, "limit", 100, 10)
    result, err = _call(
        "dockerhub",
        f"https://hub.docker.com/v2/repositories/{quote(name, safe='/')}/tags?"
        + urlencode({"page_size": count}),
        hosts=("hub.docker.com",),
        not_found_ok=True,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if result is None:
        return _success("dockerhub", None, found=False, image=name)
    data, err = _json_body(result, "dockerhub")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("dockerhub", "a fonte devolveu uma resposta inesperada")
    tags: list[dict[str, Any]] = []
    for item in _as_list(data.get("results")):
        if not isinstance(item, dict):
            continue
        tags.append(
            {
                "name": item.get("name"),
                "last_updated": item.get("last_updated"),
                "digest": item.get("digest"),
                "images": len(_as_list(item.get("images"))),
            }
        )
    return _success(
        "dockerhub", result, found=True, image=name, tags=tags,
        count=len(tags), total=data.get("count"),
    )


def webint_quay_repo_lookup(
    repo: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Metadados de repositório público de imagem (Quay.io API v1)."""
    name = _require_text(repo, "repositório")
    if "/" not in name:
        raise ValidationError("o repositório precisa ser 'namespace/nome'")
    result, err = _call(
        "quay",
        f"https://quay.io/api/v1/repository/{quote(name, safe='/')}",
        hosts=("quay.io",),
        not_found_ok=True,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if result is None:
        return _success("quay", None, found=False, repo=name)
    data, err = _json_body(result, "quay")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("quay", "a fonte devolveu uma resposta inesperada")
    tags = data.get("tags") or {}
    tag_list = [
        {"name": tag, "last_modified": info.get("last_modified")}
        for tag, info in tags.items() if isinstance(info, dict)
    ]
    return _success(
        "quay", result, found=True, repo=name,
        is_public=data.get("is_public"),
        description=data.get("description"),
        tags=tag_list, count=len(tag_list),
    )

def _registry_search_candidates(
    ecosystem: str,
    package: str,
    fetcher: Callable[..., FetchResult] | None,
) -> tuple[list[str], dict[str, Any] | None]:
    """Busca nomes parecidos no registro do ecossistema (para typosquat)."""
    if ecosystem == "npm":
        result, err = _call(
            "npm_registry",
            "https://registry.npmjs.org/-/v1/search?" + urlencode({"text": package, "size": 20}),
            hosts=("registry.npmjs.org",),
            fetcher=fetcher,
        )
        if err is not None:
            return [], err
        assert result is not None
        data, err = _json_body(result, "npm_registry")
        if err is not None:
            return [], err
        names = [
            str(o.get("package", {}).get("name"))
            for o in _as_list(data.get("objects") if isinstance(data, dict) else None)
            if isinstance(o, dict) and o.get("package", {}).get("name")
        ]
        return names, None
    if ecosystem == "pypi":
        result, err = _call(
            "pypi_top",
            "https://hugovk.github.io/top-pypi-packages/top-pypi-packages-30-days.json",
            hosts=("hugovk.github.io",),
            max_bytes=_MAX_FEED_BYTES,
            fetcher=fetcher,
        )
        if err is not None:
            return [], err
        assert result is not None
        data, err = _json_body(result, "pypi_top")
        if err is not None:
            return [], err
        rows = data.get("rows") if isinstance(data, dict) else None
        names = [
            str(r.get("project"))
            for r in _as_list(rows)[:1000]
            if isinstance(r, dict) and r.get("project")
        ]
        return names, None
    if ecosystem == "crates":
        result, err = _call(
            "crates_search",
            "https://crates.io/api/v1/crates?" + urlencode({"q": package, "per_page": 20}),
            hosts=("crates.io",),
            headers={"User-Agent": "garbeige-intel (contato local)"},
            fetcher=fetcher,
        )
        if err is not None:
            return [], err
        assert result is not None
        data, err = _json_body(result, "crates_search")
        if err is not None:
            return [], err
        names = [
            str(c.get("name"))
            for c in _as_list(data.get("crates") if isinstance(data, dict) else None)
            if isinstance(c, dict) and c.get("name")
        ]
        return names, None
    if ecosystem == "rubygems":
        result, err = _call(
            "rubygems_search",
            "https://rubygems.org/api/v1/search.json?" + urlencode({"query": package}),
            hosts=("rubygems.org",),
            fetcher=fetcher,
        )
        if err is not None:
            return [], err
        assert result is not None
        data, err = _json_body(result, "rubygems_search")
        if err is not None:
            return [], err
        names = [
            str(g.get("name")) for g in _as_list(data)
            if isinstance(g, dict) and g.get("name")
        ]
        return names, None
    if ecosystem == "packagist":
        result, err = _call(
            "packagist_search",
            "https://packagist.org/search.json?" + urlencode({"q": package}),
            hosts=("packagist.org",),
            fetcher=fetcher,
        )
        if err is not None:
            return [], err
        assert result is not None
        data, err = _json_body(result, "packagist_search")
        if err is not None:
            return [], err
        names = [
            str(r.get("name"))
            for r in _as_list(data.get("results") if isinstance(data, dict) else None)
            if isinstance(r, dict) and r.get("name")
        ]
        return names, None
    if ecosystem == "maven":
        result, err = _call(
            "maven_search",
            "https://search.maven.org/solrsearch/select?" + urlencode(
                {"q": package, "rows": 20, "wt": "json"}
            ),
            hosts=("search.maven.org",),
            fetcher=fetcher,
        )
        if err is not None:
            return [], err
        assert result is not None
        data, err = _json_body(result, "maven_search")
        if err is not None:
            return [], err
        docs = (data.get("response") or {}).get("docs") if isinstance(data, dict) else None
        names = [
            f"{d.get('g')}:{d.get('a')}"
            for d in _as_list(docs) if isinstance(d, dict) and d.get("a")
        ]
        return names, None
    if ecosystem == "nuget":
        result, err = _call(
            "nuget_search",
            "https://azuresearch-usnc.nuget.org/query?" + urlencode({"q": package, "take": 20}),
            hosts=("azuresearch-usnc.nuget.org",),
            fetcher=fetcher,
        )
        if err is not None:
            return [], err
        assert result is not None
        data, err = _json_body(result, "nuget_search")
        if err is not None:
            return [], err
        names = [
            str(d.get("id"))
            for d in _as_list(data.get("data") if isinstance(data, dict) else None)
            if isinstance(d, dict) and d.get("id")
        ]
        return names, None
    if ecosystem == "hex":
        result, err = _call(
            "hex_search",
            "https://hex.pm/api/packages?" + urlencode({"search": package}),
            hosts=("hex.pm",),
            fetcher=fetcher,
        )
        if err is not None:
            return [], err
        assert result is not None
        data, err = _json_body(result, "hex_search")
        if err is not None:
            return [], err
        names = [
            str(p.get("name")) for p in _as_list(data)
            if isinstance(p, dict) and p.get("name")
        ]
        return names, None
    return [], _fail(
        "typosquat",
        f"ecossistema {ecosystem!r} não tem busca pública de nomes; informe popular",
    )


def webint_check_package_typosquat(
    ecosystem: str,
    package: str,
    popular: list[str] | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detecta typosquatting comparando o pacote com pacotes populares.

    Sem ``popular``, busca candidatos no próprio registro do ecossistema
    (ou na lista top-1000 do PyPI). Candidatos com distância de edição
    1–2 e nome diferente são sinalizados como suspeitos.
    """
    eco = _require_text(ecosystem, "ecossistema").lower()
    if eco not in ("pypi", "npm", "rubygems", "packagist", "maven", "nuget", "go", "hex", "crates"):
        raise ValidationError(
            "ecosystem precisa ser pypi, npm, rubygems, packagist, maven, nuget, go, hex ou crates"
        )
    name = _require_text(package, "pacote")
    if popular is not None:
        if not isinstance(popular, (list, tuple)) or not popular:
            raise ValidationError("popular precisa ser uma lista não vazia")
        candidates = [str(p) for p in popular]
    else:
        candidates, err = _registry_search_candidates(eco, name, fetcher)
        if err is not None:
            return err
    suspects: list[dict[str, Any]] = []
    lowered = name.lower()
    for candidate in candidates:
        if candidate.lower() == lowered:
            continue
        distance = _levenshtein(lowered, candidate.lower())
        if 1 <= distance <= 2:
            suspects.append(
                {"candidate": candidate, "distance": distance, "package": name}
            )
    suspects.sort(key=lambda item: (item["distance"], item["candidate"]))
    return _success(
        "typosquat",
        None,
        ecosystem=eco,
        package=name,
        suspicious=bool(suspects),
        suspects=suspects,
        candidates_checked=len(candidates),
    )


# ---------------------------------------------------------------------------
# GH Archive


def _iter_gz_json_lines(body: bytes) -> tuple[list[dict[str, Any]], bool]:
    """Descomprime um ``.json.gz`` e devolve (objetos JSON, parcial?)."""
    events: list[dict[str, Any]] = []
    partial = False
    try:
        handle = gzip.GzipFile(fileobj=io.BytesIO(body))
        for raw in handle:
            line = raw.strip()
            if not line:
                continue
            try:
                obj = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue
            if isinstance(obj, dict):
                events.append(obj)
    except (OSError, EOFError):
        partial = True
    return events, partial


def webint_sync_gh_archive_hour(
    date: str,
    hour: int,
    event_types: tuple[str, ...] | None = None,
    max_events: int = 1000,
    max_bytes: int = _MAX_BULK_BYTES,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Baixa o arquivo GH Archive de uma hora e filtra eventos de interesse."""
    day = _require_text(date, "data")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", day):
        raise ValidationError("date precisa ser AAAA-MM-DD")
    if isinstance(hour, bool) or not isinstance(hour, int) or not 0 <= hour <= 23:
        raise ValidationError("hour precisa ser um inteiro entre 0 e 23")
    count = _validate_limit(max_events, "max_events", 100000, 1000)
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not 1 <= max_bytes <= 96_000_000:
        raise ValidationError("max_bytes precisa ser um inteiro entre 1 e 96000000")
    wanted = None
    if event_types is not None:
        wanted = {_require_text(t, "tipo de evento") for t in event_types}
    result, err = _call(
        "gh_archive",
        f"https://data.gharchive.org/{day}-{hour}.json.gz",
        hosts=("data.gharchive.org",),
        max_bytes=max_bytes,
        timeout=60.0,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    events, partial = _iter_gz_json_lines(result.body)
    filtered: list[dict[str, Any]] = []
    by_type: dict[str, int] = {}
    for event in events:
        kind = str(event.get("type") or "")
        by_type[kind] = by_type.get(kind, 0) + 1
        if wanted is not None and kind not in wanted:
            continue
        if len(filtered) < count:
            filtered.append(
                {
                    "type": kind,
                    "repo": (event.get("repo") or {}).get("name"),
                    "actor": (event.get("actor") or {}).get("login"),
                    "created_at": event.get("created_at"),
                    "id": event.get("id"),
                }
            )
    return _success(
        "gh_archive",
        result,
        date=day,
        hour=hour,
        events_total=len(events),
        by_type=by_type,
        events=filtered,
        count=len(filtered),
        partial=partial,
    )


def webint_gh_archive_repo_events(
    archive_bytes: bytes,
    repo: str,
    event_types: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Extrai eventos de um repositório de um GH Archive já baixado.

    ``archive_bytes`` é o conteúdo ``.json.gz`` da hora. Não faz rede.
    """
    if not isinstance(archive_bytes, (bytes, bytearray)) or not archive_bytes:
        raise ValidationError("archive_bytes precisa ser bytes não vazios")
    target = _require_text(repo, "repositório")
    if "/" not in target:
        raise ValidationError("o repositório precisa ser 'dono/nome'")
    wanted = None
    if event_types is not None:
        wanted = {_require_text(t, "tipo de evento") for t in event_types}
    events, partial = _iter_gz_json_lines(bytes(archive_bytes))
    matches: list[dict[str, Any]] = []
    by_type: dict[str, int] = {}
    for event in events:
        repo_name = (event.get("repo") or {}).get("name")
        if repo_name != target:
            continue
        kind = str(event.get("type") or "")
        by_type[kind] = by_type.get(kind, 0) + 1
        if wanted is not None and kind not in wanted:
            continue
        matches.append(
            {
                "type": kind,
                "actor": (event.get("actor") or {}).get("login"),
                "created_at": event.get("created_at"),
                "id": event.get("id"),
                "payload": event.get("payload") or {},
            }
        )
    return _success(
        "gh_archive",
        None,
        repo=target,
        events=matches,
        count=len(matches),
        by_type=by_type,
        partial=partial,
    )


# ---------------------------------------------------------------------------
# Grupo F — DNS, infra, BGP, ASN, certificados e postura


def webint_check_zonemaster(
    domain: str,
    test_id: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Saúde de DNS, delegação e DNSSEC via Zonemaster (JSON-RPC, sem chave).

    Sem ``test_id``, inicia um teste e busca o resultado uma vez; se o
    teste ainda estiver rodando, devolve ``status=running`` com o
    ``test_id`` para consultar de novo. Com ``test_id``, busca só o
    resultado. A função não dorme.
    """
    host = "zonemaster.net"
    if test_id:
        tid = _require_text(test_id, "test_id")
    else:
        target = _validate_domain(domain)
        result, err = _call(
            "zonemaster",
            "https://zonemaster.net/api",
            hosts=(host,),
            method="POST",
            headers={"Content-Type": "application/json"},
            body=json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "start_domain_test",
                    "params": {"domain": target, "ipv4": True, "ipv6": True},
                }
            ).encode("utf-8"),
            fetcher=fetcher,
        )
        if err is not None:
            return err
        assert result is not None
        data, err = _json_body(result, "zonemaster")
        if err is not None:
            return err
        if not isinstance(data, dict) or data.get("error"):
            return _fail("zonemaster", f"a API devolveu erro: {data.get('error') if isinstance(data, dict) else data!r}")
        tid = str(data.get("result") or "")
        if not tid:
            return _fail("zonemaster", "a API não devolveu o id do teste")
    result, err = _call(
        "zonemaster",
        "https://zonemaster.net/api",
        hosts=(host,),
        method="POST",
        headers={"Content-Type": "application/json"},
        body=json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "get_test_results",
                "params": {"id": tid, "language": "en"},
            }
        ).encode("utf-8"),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "zonemaster")
    if err is not None:
        return err
    if not isinstance(data, dict) or data.get("error"):
        return _fail("zonemaster", f"a API devolveu erro: {data.get('error') if isinstance(data, dict) else data!r}")
    entries = data.get("result") or []
    if not isinstance(entries, list):
        entries = []
    if not entries:
        return _success(
            "zonemaster", result, status="running", test_id=tid,
            note="teste ainda em execução; chame de novo com test_id",
        )
    by_level: dict[str, int] = {}
    problems: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        level = str(entry.get("level") or "").upper()
        by_level[level] = by_level.get(level, 0) + 1
        if level in ("ERROR", "CRITICAL", "WARNING"):
            problems.append(
                {"level": level, "module": entry.get("module"), "message": entry.get("message")}
            )
    return _success(
        "zonemaster",
        result,
        status="finished",
        test_id=tid,
        by_level=by_level,
        problems=problems,
        results=entries,
    )


def webint_check_ssllabs(
    host: str,
    from_cache: bool = True,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Avaliação TLS via SSL Labs API v3 (assíncrono, ``publish=off``).

    Com ``from_cache=True`` (padrão), devolve o último resultado
    pronto; se não houver, devolve ``status`` (ex.: IN_PROGRESS) e
    oriente chamar de novo depois. A função não dorme.
    """
    target = _require_text(host, "host")
    url = "https://api.ssllabs.com/api/v3/analyze?" + urlencode(
        {
            "host": target,
            "publish": "off",
            "startNew": "off" if from_cache else "on",
            "fromCache": "on" if from_cache else "off",
            "all": "done",
        }
    )
    result, err = _call(
        "ssllabs", url, hosts=("api.ssllabs.com",), timeout=30.0, fetcher=fetcher
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "ssllabs")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("ssllabs", "a fonte devolveu uma resposta inesperada")
    status = str(data.get("status") or "")
    if status == "ERROR":
        return _fail("ssllabs", f"a análise falhou: {data.get('statusMessage') or ''}")
    if status != "READY":
        return _success(
            "ssllabs",
            result,
            status=status,
            host=target,
            note="análise ainda em andamento; chame de novo com from_cache=True",
        )
    endpoints: list[dict[str, Any]] = []
    for endpoint in _as_list(data.get("endpoints")):
        if not isinstance(endpoint, dict):
            continue
        endpoints.append(
            {
                "ip": endpoint.get("ipAddress"),
                "grade": endpoint.get("grade"),
                "server_name": endpoint.get("serverName"),
                "details": endpoint.get("details") or {},
            }
        )
    return _success(
        "ssllabs", result, status="READY", host=target, endpoints=endpoints
    )


def webint_check_observatory(
    host: str,
    scan_id: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Scan de headers de segurança via MDN HTTP Observatory v2.

    Sem ``scan_id``, inicia um scan e busca o resultado uma vez; se
    ainda estiver pendente, devolve ``status=pending`` com o
    ``scan_id``. A função não dorme. Limite: 1 scan novo/host/minuto.
    """
    target = _require_text(host, "host")
    if scan_id:
        sid = _require_text(scan_id, "scan_id")
    else:
        result, err = _call(
            "observatory",
            "https://observatory-api.mdn.mozilla.net/api/v2/scan?" + urlencode({"host": target}),
            hosts=("observatory-api.mdn.mozilla.net",),
            method="POST",
            fetcher=fetcher,
        )
        if err is not None:
            return err
        assert result is not None
        data, err = _json_body(result, "observatory")
        if err is not None:
            return err
        if not isinstance(data, dict):
            return _fail("observatory", "a fonte devolveu uma resposta inesperada")
        sid = str(data.get("scan_id") or data.get("scanId") or "")
        if not sid:
            return _fail("observatory", "a API não devolveu o id do scan")
    result, err = _call(
        "observatory",
        "https://observatory-api.mdn.mozilla.net/api/v2/getScanResults?" + urlencode({"scan": sid}),
        hosts=("observatory-api.mdn.mozilla.net",),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "observatory")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("observatory", "a fonte devolveu uma resposta inesperada")
    state = str(data.get("state") or data.get("status") or "").upper()
    if state and state not in ("FINISHED", "DONE"):
        return _success(
            "observatory", result, status="pending", scan_id=sid, host=target,
            note="scan ainda em execução; chame de novo com scan_id",
        )
    tests = data.get("tests") or {}
    failed = [
        {"name": name, "result": t.get("result"), "score_modifier": t.get("score_modifier")}
        for name, t in tests.items() if isinstance(t, dict) and t.get("pass") is False
    ]
    return _success(
        "observatory",
        result,
        status="finished",
        scan_id=sid,
        host=target,
        grade=data.get("grade"),
        score=data.get("score"),
        failed_tests=failed,
        tests=tests,
    )


def webint_check_w3c_validator(
    url: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Validação de HTML via W3C Nu (``?doc=&out=json``)."""
    target = _validate_url(url)
    result, err = _call(
        "w3c_nu",
        "https://validator.w3.org/nu/?" + urlencode({"doc": target, "out": "json"}),
        hosts=("validator.w3.org",),
        headers={"User-Agent": "garbeige-intel (contato local)"},
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "w3c_nu")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("w3c_nu", "a fonte devolveu uma resposta inesperada")
    messages = data.get("messages") or []
    errors = [m for m in _as_list(messages) if isinstance(m, dict) and m.get("type") == "error"]
    warnings = [m for m in _as_list(messages) if isinstance(m, dict) and m.get("type") in ("warning", "info")]
    return _success(
        "w3c_nu",
        result,
        url=target,
        errors=errors,
        warnings=warnings,
        error_count=len(errors),
        warning_count=len(warnings),
    )


def webint_check_google_ct_logs(
    log_url: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista os logs CT conhecidos (Google CT) e verifica um log.

    Sem ``log_url``, lista os logs conhecidos com operador e estado.
    Com ``log_url`` (base do log, ex.: ``https://ct.googleapis.com/logs/argon2026/``),
    consulta o ``ct/v1/get-sth`` dele para confirmar que está ativo.
    """
    result, err = _call(
        "google_ct",
        "https://www.gstatic.com/ct/log_list/v3/log_list.json",
        hosts=("www.gstatic.com",),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "google_ct")
    if err is not None:
        return err
    operators = data.get("operators") if isinstance(data, dict) else None
    logs: list[dict[str, Any]] = []
    for operator in _as_list(operators):
        if not isinstance(operator, dict):
            continue
        for log in _as_list(operator.get("logs")):
            if not isinstance(log, dict):
                continue
            logs.append(
                {
                    "description": log.get("description"),
                    "url": log.get("url"),
                    "state": (log.get("state") or {}).get("usable") if isinstance(log.get("state"), dict) else None,
                    "operator": operator.get("name"),
                }
            )
    if not log_url:
        return _success("google_ct", result, logs=logs, count=len(logs))
    base = _validate_url(log_url)
    if not base.endswith("/"):
        base += "/"
    sth, serr = _call(
        "google_ct",
        base + "ct/v1/get-sth",
        hosts=(urlsplit(base).hostname or "",),
        not_found_ok=True,
        fetcher=fetcher,
    )
    if serr is not None:
        return serr
    if sth is None:
        return _success("google_ct", result, logs=logs, log_url=base, reachable=False)
    sth_data, serr = _json_body(sth, "google_ct")
    if serr is not None:
        return serr
    return _success(
        "google_ct",
        result,
        logs=logs,
        log_url=base,
        reachable=True,
        tree_size=(sth_data.get("tree_size") if isinstance(sth_data, dict) else None),
        timestamp=(sth_data.get("timestamp") if isinstance(sth_data, dict) else None),
    )


def _ioda_window(
    from_ts: int | None, until_ts: int | None
) -> tuple[int, int]:
    """Valida a janela de tempo IODA (unix, até 31 dias)."""
    import time

    now = int(time.time())
    until = now if until_ts is None else until_ts
    start = now - 86400 if from_ts is None else from_ts
    if isinstance(start, bool) or not isinstance(start, int) or start < 0:
        raise ValidationError("from precisa ser um timestamp unix")
    if isinstance(until, bool) or not isinstance(until, int) or until < 0:
        raise ValidationError("until precisa ser um timestamp unix")
    if until <= start:
        raise ValidationError("until precisa ser maior que from")
    if until - start > 31 * 86400:
        raise ValidationError("a janela IODA é de no máximo 31 dias")
    return start, until


def webint_ioda_alerts(
    from_ts: int | None = None,
    until_ts: int | None = None,
    entity_type: str | None = None,
    entity_code: str | None = None,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Alertas e eventos de indisponibilidade via IODA API v2."""
    start, end = _ioda_window(from_ts, until_ts)
    count = _validate_limit(limit, "limit", 1000, 100)
    params: dict[str, str] = {"from": str(start), "until": str(end), "limit": str(count)}
    if entity_type:
        kind = _require_text(entity_type, "entityType").lower()
        if kind not in _IODA_ENTITY_TYPES:
            raise ValidationError("entityType precisa ser country, region, asn ou geoasn")
        params["entityType"] = kind
    if entity_code:
        params["entityCode"] = _require_text(entity_code, "entityCode")
    result, err = _call(
        "ioda",
        "https://api.ioda.inetintel.cc.gatech.edu/v2/alerts?" + urlencode(params),
        hosts=("api.ioda.inetintel.cc.gatech.edu",),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "ioda")
    if err is not None:
        return err
    alerts = data.get("data") if isinstance(data, dict) else None
    entries: list[dict[str, Any]] = []
    for item in _as_list(alerts):
        if not isinstance(item, dict):
            continue
        entries.append(
            {
                "entity": item.get("entity"),
                "level": item.get("level"),
                "from": item.get("from"),
                "until": item.get("until"),
                "datasource": item.get("datasource"),
                "condition": item.get("condition"),
            }
        )
    return _success(
        "ioda", result, alerts=entries, count=len(entries),
        window={"from": start, "until": end},
    )


def webint_ioda_signals(
    entity_type: str,
    entity_code: str,
    from_ts: int | None = None,
    until_ts: int | None = None,
    datasource: str = "bgp",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Sinais de medição via IODA (BGP, ping /24, telescópio)."""
    start, end = _ioda_window(from_ts, until_ts)
    kind = _require_text(entity_type, "entityType").lower()
    if kind not in _IODA_ENTITY_TYPES:
        raise ValidationError("entityType precisa ser country, region, asn ou geoasn")
    source = _require_text(datasource, "datasource").lower()
    if source not in _IODA_SOURCES:
        raise ValidationError("datasource precisa ser bgp, ping-slash24, merit-nt, ucsd-nt ou gtr")
    code = _require_text(entity_code, "entityCode")
    params = {
        "entityType": kind,
        "entityCode": code,
        "from": str(start),
        "until": str(end),
        "datasource": source,
    }
    result, err = _call(
        "ioda",
        "https://api.ioda.inetintel.cc.gatech.edu/v2/signals?" + urlencode(params),
        hosts=("api.ioda.inetintel.cc.gatech.edu",),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "ioda")
    if err is not None:
        return err
    series = data.get("data") if isinstance(data, dict) else None
    entries: list[dict[str, Any]] = []
    for item in _as_list(series):
        if not isinstance(item, dict):
            continue
        entries.append(
            {
                "datasource": item.get("datasource"),
                "entity": item.get("entity"),
                "values": item.get("values") or [],
                "unit": item.get("unit"),
            }
        )
    return _success(
        "ioda", result, signals=entries, count=len(entries),
        window={"from": start, "until": end},
    )


def webint_ripe_atlas_measurement(
    measurement_id: int,
    include_results: bool = True,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Consulta medições públicas do RIPE Atlas (sem chave para leitura)."""
    if isinstance(measurement_id, bool) or not isinstance(measurement_id, int) or measurement_id < 1:
        raise ValidationError("measurement_id precisa ser um inteiro positivo")
    count = _validate_limit(limit, "limit", 1000, 100)
    result, err = _call(
        "ripe_atlas",
        f"https://atlas.ripe.net/api/v2/measurements/{measurement_id}/",
        hosts=("atlas.ripe.net",),
        not_found_ok=True,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if result is None:
        return _success("ripe_atlas", None, found=False, measurement_id=measurement_id)
    data, err = _json_body(result, "ripe_atlas")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("ripe_atlas", "a fonte devolveu uma resposta inesperada")
    payload: dict[str, Any] = {
        "found": True,
        "measurement_id": measurement_id,
        "type": data.get("type"),
        "description": data.get("description"),
        "status": (data.get("status") or {}).get("name") if isinstance(data.get("status"), dict) else data.get("status"),
        "target": data.get("target"),
        "created": data.get("creation_time"),
        "probes": len(_as_list(data.get("probes"))),
    }
    if include_results:
        results, rerr = _call(
            "ripe_atlas",
            f"https://atlas.ripe.net/api/v2/measurements/{measurement_id}/results/?"
            + urlencode({"format": "json", "page_size": count}),
            hosts=("atlas.ripe.net",),
            not_found_ok=True,
            fetcher=fetcher,
        )
        if rerr is not None:
            return rerr
        if results is None:
            payload["results"] = []
        else:
            results_data, rerr = _json_body(results, "ripe_atlas")
            if rerr is not None:
                return rerr
            payload["results"] = _as_list(results_data)
        payload["results_count"] = len(payload["results"])
    return _success("ripe_atlas", result, **payload)


def webint_tranco_rank(
    domain: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Rank de um domínio no Tranco (histórico dos últimos 30 dias)."""
    target = _validate_domain(domain)
    result, err = _call(
        "tranco",
        f"https://tranco-list.eu/api/ranks/domain/{target}",
        hosts=("tranco-list.eu",),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "tranco")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("tranco", "a fonte devolveu uma resposta inesperada")
    ranks = [
        {"date": r.get("date"), "rank": r.get("rank")}
        for r in _as_list(data.get("ranks")) if isinstance(r, dict)
    ]
    return _success(
        "tranco",
        result,
        domain=target,
        listed=bool(ranks),
        latest_rank=ranks[0]["rank"] if ranks else None,
        latest_date=ranks[0]["date"] if ranks else None,
        ranks=ranks,
    )


def webint_tranco_top_list(
    date: str = "latest",
    limit: int = 1000,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Baixa a lista top-1M do Tranco do dia (via metadados + download)."""
    day = _require_text(date, "data")
    if day != "latest" and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", day):
        raise ValidationError("date precisa ser 'latest' ou AAAA-MM-DD")
    count = _validate_limit(limit, "limit", 1000000, 1000)
    meta, err = _call(
        "tranco",
        f"https://tranco-list.eu/api/lists/date/{day}",
        hosts=("tranco-list.eu",),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert meta is not None
    data, err = _json_body(meta, "tranco")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("tranco", "a fonte devolveu uma resposta inesperada")
    download = str(data.get("download") or "")
    if not download:
        return _fail("tranco", "a API não devolveu URL de download da lista")
    host = urlsplit(download).hostname or ""
    result, err = _call(
        "tranco",
        download,
        hosts=(host,),
        max_bytes=_MAX_BULK_BYTES,
        timeout=60.0,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    try:
        archive = zipfile.ZipFile(io.BytesIO(result.body))
        names = [n for n in archive.namelist() if n.endswith(".csv")]
        if not names:
            return _fail("tranco", "o ZIP baixado não contém CSV")
        text = archive.read(names[0]).decode("utf-8")
    except (zipfile.BadZipFile, UnicodeDecodeError, KeyError):
        text = result.body.decode("utf-8", errors="replace")
    entries: list[dict[str, Any]] = []
    for line in text.splitlines():
        parts = line.strip().split(",")
        if len(parts) < 2 or not parts[0].isdigit():
            continue
        entries.append({"rank": int(parts[0]), "domain": parts[1].strip()})
        if len(entries) >= count:
            break
    return _success(
        "tranco",
        result,
        list_id=data.get("list_id"),
        date=data.get("date"),
        entries=entries,
        count=len(entries),
    )

# ---------------------------------------------------------------------------
# Grupo G — Arquivos da web e censura/medição


def _parse_cdx_json(data: Any, limit: int) -> list[dict[str, Any]]:
    """Parseia o JSON da CDX API (primeira linha é o cabeçalho)."""
    rows = _as_list(data)
    if not rows:
        return []
    header = rows[0] if isinstance(rows[0], list) else None
    snapshots: list[dict[str, Any]] = []
    for row in rows[1:] if header else rows:
        if isinstance(row, dict):
            snapshots.append(
                {
                    "timestamp": row.get("timestamp"),
                    "original": row.get("original"),
                    "statuscode": row.get("statuscode"),
                    "mimetype": row.get("mimetype"),
                    "digest": row.get("digest"),
                }
            )
        elif isinstance(row, list) and header:
            item = dict(zip(header, row))
            snapshots.append(
                {
                    "timestamp": item.get("timestamp"),
                    "original": item.get("original"),
                    "statuscode": item.get("statuscode"),
                    "mimetype": item.get("mimetype"),
                    "digest": item.get("digest"),
                }
            )
        if len(snapshots) >= limit:
            break
    return snapshots


def webint_wayback_cdx_search(
    url: str,
    from_date: str | None = None,
    to_date: str | None = None,
    limit: int = 100,
    match_type: str = "exact",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca geral de snapshots na Wayback via CDX API (filtros por data/tipo)."""
    target = _require_text(url, "URL")
    count = _validate_limit(limit, "limit", 10000, 100)
    kind = _require_text(match_type, "matchType").lower()
    if kind not in ("exact", "prefix", "host", "domain"):
        raise ValidationError("matchType precisa ser exact, prefix, host ou domain")
    params: dict[str, str] = {
        "url": target,
        "output": "json",
        "fl": "timestamp,original,statuscode,mimetype,digest",
        "limit": str(count),
        "matchType": kind,
    }
    for label, value in (("from", from_date), ("to", to_date)):
        if value is not None:
            text = _require_text(value, label)
            if not re.fullmatch(r"\d{4}(\d{2}(\d{2})?)?", text):
                raise ValidationError(f"{label} precisa ser AAAAMMDD (ou AAAA/AAAAMM)")
            params[label] = text
    result, err = _call(
        "wayback",
        "https://web.archive.org/cdx/search/cdx?" + urlencode(params),
        hosts=("web.archive.org",),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "wayback")
    if err is not None:
        return err
    snapshots = _parse_cdx_json(data, count)
    return _success(
        "wayback", result, url=target, snapshots=snapshots, count=len(snapshots)
    )


def webint_wayback_available(
    url: str,
    timestamp: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Verifica o snapshot mais próximo de uma URL via Availability API."""
    target = _require_text(url, "URL")
    params: dict[str, str] = {"url": target}
    if timestamp is not None:
        text = _require_text(timestamp, "timestamp")
        if not re.fullmatch(r"\d{4}(\d{2}(\d{2})?)?", text):
            raise ValidationError("timestamp precisa ser AAAAMMDD (ou AAAA/AAAAMM)")
        params["timestamp"] = text
    result, err = _call(
        "wayback",
        "https://archive.org/wayback/available?" + urlencode(params),
        hosts=("archive.org",),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "wayback")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("wayback", "a fonte devolveu uma resposta inesperada")
    closest = (data.get("archived_snapshots") or {}).get("closest") if isinstance(data.get("archived_snapshots"), dict) else None
    return _success(
        "wayback",
        result,
        url=target,
        available=bool(closest),
        closest=closest,
    )


def webint_ukgwa_cdx_search(
    url: str,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca de snapshots no UK Government Web Archive via CDX API."""
    target = _require_text(url, "URL")
    count = _validate_limit(limit, "limit", 10000, 100)
    params: dict[str, str] = {
        "url": target,
        "output": "json",
        "fl": "timestamp,original,statuscode,mimetype",
        "limit": str(count),
    }
    result, err = _call(
        "ukgwa",
        "https://webarchive.nationalarchives.gov.uk/wayback/cdx?" + urlencode(params),
        hosts=("webarchive.nationalarchives.gov.uk",),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "ukgwa")
    if err is not None:
        return err
    snapshots = _parse_cdx_json(data, count)
    return _success(
        "ukgwa", result, url=target, snapshots=snapshots, count=len(snapshots)
    )


def webint_ooni_measurements(
    probe_cc: str | None = None,
    test_name: str | None = None,
    domain: str | None = None,
    limit: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Consulta medições de censura da OONI."""
    count = _validate_limit(limit, "limit", 1000, 20)
    params: dict[str, str] = {"limit": str(count)}
    if probe_cc:
        code = _require_text(probe_cc, "probe_cc").upper()
        if not _CC_RE.match(code):
            raise ValidationError("probe_cc precisa ser um código de país ISO de 2 letras")
        params["probe_cc"] = code
    if test_name:
        params["test_name"] = _require_text(test_name, "test_name")
    if domain:
        params["domain"] = _validate_domain(domain)
    result, err = _call(
        "ooni",
        "https://api.ooni.io/api/v1/measurements?" + urlencode(params),
        hosts=("api.ooni.io",),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "ooni")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("ooni", "a fonte devolveu uma resposta inesperada")
    measurements: list[dict[str, Any]] = []
    for item in _as_list(data.get("results")):
        if not isinstance(item, dict):
            continue
        measurements.append(
            {
                "measurement_uid": item.get("measurement_uid"),
                "probe_cc": item.get("probe_cc"),
                "test_name": item.get("test_name"),
                "input": item.get("input"),
                "measurement_start_time": item.get("measurement_start_time"),
                "anomaly": item.get("anomaly"),
                "confirmed": item.get("confirmed"),
                "failure": item.get("failure"),
                "scores": item.get("scores"),
            }
        )
    return _success(
        "ooni", result, measurements=measurements, count=len(measurements)
    )


def webint_censored_planet_query(
    country: str | None = None,
    domain: str | None = None,
    limit: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Consulta a API GraphQL pública do Censored Planet.

    O endpoint é ``https://data.censoredplanet.org/query``. A consulta
    pede medições por país e/ou domínio; a resposta é parseada de
    forma genérica (``data.measurements`` ou lista), porque o esquema
    GraphQL pode evoluir.
    """
    count = _validate_limit(limit, "limit", 100, 20)
    variables: dict[str, Any] = {"first": count}
    if country:
        code = _require_text(country, "país").upper()
        if not _CC_RE.match(code):
            raise ValidationError("country precisa ser um código ISO de 2 letras")
        variables["country"] = code
    if domain:
        variables["domain"] = _validate_domain(domain)
    query = """
        query Measurements($country: String, $domain: String, $first: Int) {
          measurements(country: $country, domain: $domain, first: $first) {
            edges {
              node {
                domain
                ip
                country
                testUrl
                startTime
                endTime
                blocked
                anomaly
              }
            }
          }
        }
    """
    result, err = _call(
        "censored_planet",
        "https://data.censoredplanet.org/query",
        hosts=("data.censoredplanet.org",),
        method="POST",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"query": query, "variables": variables}).encode("utf-8"),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "censored_planet")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("censored_planet", "a fonte devolveu uma resposta inesperada")
    if data.get("errors"):
        return _fail("censored_planet", f"a API devolveu erro GraphQL: {data['errors']!r}")
    payload = data.get("data") or {}
    measurements = payload.get("measurements") if isinstance(payload, dict) else None
    nodes: list[Any] = []
    if isinstance(measurements, dict):
        nodes = [e.get("node") for e in _as_list(measurements.get("edges")) if isinstance(e, dict)]
    elif isinstance(measurements, list):
        nodes = measurements
    return _success(
        "censored_planet",
        result,
        country=variables.get("country"),
        domain=variables.get("domain"),
        measurements=nodes,
        count=len(nodes),
    )


def webint_voidly_atlas_query(
    country: str | None = None,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Consulta o Voidly Atlas (OONI + IODA + Censored Planet agregados).

    Com ``country``, lista incidentes do país; sem ele, devolve as
    estatísticas globais. Endpoints públicos, sem chave.
    """
    count = _validate_limit(limit, "limit", 100, 10)
    if country:
        code = _require_text(country, "país").upper()
        if not _CC_RE.match(code):
            raise ValidationError("country precisa ser um código ISO de 2 letras")
        result, err = _call(
            "voidly",
            "https://api.voidly.ai/data/incidents?" + urlencode({"country": code, "limit": count}),
            hosts=("api.voidly.ai",),
            fetcher=fetcher,
        )
        if err is not None:
            return err
        assert result is not None
        data, err = _json_body(result, "voidly")
        if err is not None:
            return err
        incidents = data.get("incidents") if isinstance(data, dict) else None
        entries = _as_list(incidents if incidents is not None else data)
        return _success(
            "voidly", result, country=code, incidents=entries, count=len(entries)
        )
    result, err = _call(
        "voidly",
        "https://api.voidly.ai/data/incidents/stats",
        hosts=("api.voidly.ai",),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "voidly")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("voidly", "a fonte devolveu uma resposta inesperada")
    return _success(
        "voidly",
        result,
        total=data.get("total"),
        citable_censorship=data.get("citable_censorship"),
        citable_with_evidence=data.get("citable_with_evidence"),
        total_evidence=data.get("total_evidence"),
        evidence_by_source=data.get("evidence_by_source") or {},
    )


# ---------------------------------------------------------------------------
# Fontes

SOURCES: dict[str, dict] = {
    "deps_dev": {
        "name": "deps.dev",
        "url": "https://deps.dev",
        "needs_key": False,
        "free_tier": "API sem chave",
        "functions": ["webint_lookup_deps_dev"],
    },
    "ecosystems": {
        "name": "Ecosyste.ms",
        "url": "https://ecosyste.ms",
        "needs_key": False,
        "free_tier": "API sem chave",
        "functions": ["webint_lookup_ecosystems"],
    },
    "scorecard": {
        "name": "OpenSSF Scorecard",
        "url": "https://api.securityscorecards.dev",
        "needs_key": False,
        "free_tier": "API sem chave",
        "functions": ["webint_check_scorecard"],
    },
    "malicious_packages": {
        "name": "OpenSSF Malicious Packages",
        "url": "https://github.com/ossf/malicious-packages",
        "needs_key": False,
        "free_tier": "dataset OSV público",
        "functions": ["webint_sync_malicious_packages"],
    },
    "rekor": {
        "name": "Sigstore Rekor",
        "url": "https://rekor.sigstore.dev",
        "needs_key": False,
        "free_tier": "transparency log público sem chave",
        "functions": ["webint_lookup_rekor"],
    },
    "pypistats": {
        "name": "pypistats.org",
        "url": "https://pypistats.org",
        "needs_key": False,
        "free_tier": "API sem chave",
        "functions": ["webint_pypi_download_stats"],
    },
    "pypi_top": {
        "name": "PyPI JSON API",
        "url": "https://pypi.org",
        "needs_key": False,
        "free_tier": "listas públicas de downloads (hugovk)",
        "functions": ["webint_check_package_typosquat"],
    },
    "npms": {
        "name": "npms.io",
        "url": "https://npms.io",
        "needs_key": False,
        "free_tier": "API de busca sem chave",
        "functions": ["webint_npm_search_scores"],
    },
    "npm_downloads": {
        "name": "npm download stats",
        "url": "https://api.npmjs.org",
        "needs_key": False,
        "free_tier": "API sem chave",
        "functions": ["webint_npm_download_stats"],
    },
    "npm_registry": {
        "name": "npm registry",
        "url": "https://registry.npmjs.org",
        "needs_key": False,
        "free_tier": "API de busca sem chave",
        "functions": ["webint_check_package_typosquat"],
    },
    "rubygems": {
        "name": "RubyGems API",
        "url": "https://rubygems.org/api/v1",
        "needs_key": False,
        "free_tier": "API sem chave",
        "functions": ["webint_rubygems_lookup", "webint_check_package_typosquat"],
    },
    "packagist": {
        "name": "Packagist API",
        "url": "https://packagist.org",
        "needs_key": False,
        "free_tier": "API sem chave",
        "functions": ["webint_packagist_lookup", "webint_check_package_typosquat"],
    },
    "maven_central": {
        "name": "Maven Central Search",
        "url": "https://search.maven.org",
        "needs_key": False,
        "free_tier": "API de busca sem chave",
        "functions": ["webint_maven_central_search", "webint_check_package_typosquat"],
    },
    "nuget": {
        "name": "NuGet API",
        "url": "https://api.nuget.org",
        "needs_key": False,
        "free_tier": "API sem chave",
        "functions": ["webint_nuget_lookup", "webint_check_package_typosquat"],
    },
    "go_proxy": {
        "name": "Go module proxy",
        "url": "https://proxy.golang.org",
        "needs_key": False,
        "free_tier": "API sem chave",
        "functions": ["webint_go_proxy_lookup"],
    },
    "hex": {
        "name": "Hex.pm",
        "url": "https://hex.pm",
        "needs_key": False,
        "free_tier": "API sem chave",
        "functions": ["webint_hex_lookup", "webint_check_package_typosquat"],
    },
    "crates": {
        "name": "crates.io API",
        "url": "https://crates.io",
        "needs_key": False,
        "free_tier": "API sem chave",
        "functions": ["webint_crates_lookup", "webint_check_package_typosquat"],
    },
    "dockerhub": {
        "name": "Docker Hub API v2",
        "url": "https://hub.docker.com/v2",
        "needs_key": False,
        "free_tier": "API pública sem chave (imagens públicas)",
        "functions": ["webint_dockerhub_image_tags"],
    },
    "quay": {
        "name": "Quay.io API",
        "url": "https://quay.io/api/v1",
        "needs_key": False,
        "free_tier": "API pública sem chave (repositórios públicos)",
        "functions": ["webint_quay_repo_lookup"],
    },
    "gh_archive": {
        "name": "GH Archive",
        "url": "https://data.gharchive.org",
        "needs_key": False,
        "free_tier": "arquivos .json.gz por hora, sem chave",
        "functions": ["webint_sync_gh_archive_hour", "webint_gh_archive_repo_events"],
    },
    "zonemaster": {
        "name": "Zonemaster",
        "url": "https://zonemaster.net",
        "needs_key": False,
        "free_tier": "JSON-RPC sem chave",
        "functions": ["webint_check_zonemaster"],
    },
    "ssllabs": {
        "name": "SSL Labs API v3",
        "url": "https://api.ssllabs.com/api/v3",
        "needs_key": False,
        "free_tier": "API sem chave; publish=off",
        "functions": ["webint_check_ssllabs"],
    },
    "observatory": {
        "name": "MDN HTTP Observatory API v2",
        "url": "https://observatory-api.mdn.mozilla.net/api/v2",
        "needs_key": False,
        "free_tier": "API sem chave; 1 scan novo/host/minuto",
        "functions": ["webint_check_observatory"],
    },
    "w3c_nu": {
        "name": "W3C Nu HTML Checker",
        "url": "https://validator.w3.org/nu",
        "needs_key": False,
        "free_tier": "validador sem chave; User-Agent obrigatório",
        "functions": ["webint_check_w3c_validator"],
    },
    "google_ct": {
        "name": "Google CT — lista de logs conhecidos",
        "url": "https://ct.googleapis.com",
        "needs_key": False,
        "free_tier": "lista pública de logs sem chave",
        "functions": ["webint_check_google_ct_logs"],
    },
    "ioda": {
        "name": "IODA",
        "url": "https://ioda.caida.org",
        "needs_key": False,
        "free_tier": "API v2 pública sem chave",
        "functions": ["webint_ioda_alerts", "webint_ioda_signals"],
    },
    "ripe_atlas": {
        "name": "RIPE Atlas",
        "url": "https://atlas.ripe.net",
        "needs_key": True,
        "free_tier": "leitura de medições públicas sem chave; chave opcional só para medições próprias",
        "functions": ["webint_ripe_atlas_measurement"],
    },
    "tranco": {
        "name": "Tranco List",
        "url": "https://tranco-list.eu",
        "needs_key": False,
        "free_tier": "API sem chave; 1 req/segundo",
        "functions": ["webint_tranco_rank", "webint_tranco_top_list"],
    },
    "wayback": {
        "name": "Wayback Machine CDX API",
        "url": "https://web.archive.org/cdx/search/cdx",
        "needs_key": False,
        "free_tier": "CDX e Availability APIs sem chave",
        "functions": ["webint_wayback_cdx_search", "webint_wayback_available"],
    },
    "ukgwa": {
        "name": "UK Government Web Archive (UKGWA)",
        "url": "https://webarchive.nationalarchives.gov.uk",
        "needs_key": False,
        "free_tier": "CDX API sem chave",
        "functions": ["webint_ukgwa_cdx_search"],
    },
    "ooni": {
        "name": "OONI",
        "url": "https://ooni.org",
        "needs_key": False,
        "free_tier": "API sem chave",
        "functions": ["webint_ooni_measurements"],
    },
    "censored_planet": {
        "name": "Censored Planet",
        "url": "https://data.censoredplanet.org",
        "needs_key": False,
        "free_tier": "API GraphQL pública sem chave",
        "functions": ["webint_censored_planet_query"],
    },
    "voidly": {
        "name": "Voidly Atlas",
        "url": "https://voidly.ai",
        "needs_key": False,
        "free_tier": "endpoints públicos de dados sem chave",
        "functions": ["webint_voidly_atlas_query"],
    },
}

__all__ = [
    "FETCH",
    "SOURCES",
    "webint_check_google_ct_logs",
    "webint_check_observatory",
    "webint_check_package_typosquat",
    "webint_check_scorecard",
    "webint_check_ssllabs",
    "webint_check_w3c_validator",
    "webint_check_zonemaster",
    "webint_censored_planet_query",
    "webint_crates_lookup",
    "webint_dockerhub_image_tags",
    "webint_gh_archive_repo_events",
    "webint_go_proxy_lookup",
    "webint_hex_lookup",
    "webint_ioda_alerts",
    "webint_ioda_signals",
    "webint_lookup_deps_dev",
    "webint_lookup_ecosystems",
    "webint_lookup_rekor",
    "webint_maven_central_search",
    "webint_npm_download_stats",
    "webint_npm_search_scores",
    "webint_nuget_lookup",
    "webint_ooni_measurements",
    "webint_packagist_lookup",
    "webint_pypi_download_stats",
    "webint_quay_repo_lookup",
    "webint_ripe_atlas_measurement",
    "webint_rubygems_lookup",
    "webint_sync_gh_archive_hour",
    "webint_sync_malicious_packages",
    "webint_tranco_rank",
    "webint_tranco_top_list",
    "webint_ukgwa_cdx_search",
    "webint_voidly_atlas_query",
    "webint_wayback_available",
    "webint_wayback_cdx_search",
]
