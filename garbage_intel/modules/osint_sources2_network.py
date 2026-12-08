"""Conectores OSINT de infraestrutura de rede — BGP, ASN, IRR e geo
(área 19.13 da expansão OSINT).

Cobre BGP em tempo real (Cloudflare Radar), busca pública do Hurricane
Electric BGP Toolkit, objetos IRR via whois na porta 43 (RADb e Team
Cymru), snapshots da tabela BGP global (RouteViews), alocações por
registro regional (arquivos delegated dos RIRs), dumps públicos do
bgp.tools, ranking e relações de AS (CAIDA AS Rank), ranking de ASN por
abuso (BGP Ranking / CIRCL) e geolocalização de IP sem chave (ip.guide
e ipwho.is), além de CEP/código postal para lugar (Zippopotam.us).

Limitação LGPD: IPs, prefixos, ASNs e objetos IRR são dados de
infraestrutura pública — qualquer pessoa pode consultar os registros
de roteamento. Mesmo assim, um IP pode estar associado a uma pessoa:
nunca vincule um IP a uma pessoa identificada sem fonte pública que
faça essa ligação, não cruze com dados restritos e use apenas para
investigação lícita, com finalidade legítima. Geolocalização de IP é
aproximada (cidade/região, nunca endereço exato). Nenhuma função aqui
acessa contas, assinaturas ou serviços autenticados; chaves de API,
quando necessárias, vêm de variáveis de ambiente.

Regras de retorno: toda função pública devolve um ``dict`` com ``source``
e ``ok``. Erros remotos (HTTP 429/403/404, JSON inválido, timeout, whois
indisponível) não levantam exceção: devolvem
``{"source": ..., "ok": False, "error": ...}``, com ``rate_limited`` e
``retry_after`` quando o servidor sinaliza limite de taxa. Entrada local
inválida (IP malformado, ASN fora do intervalo, prefixo inválido, RIR
desconhecido) levanta ``ValidationError``.

Endpoints: os caminhos usados são os das APIs públicas documentadas de
cada fonte (conforme a seção 19.13 do relatório de fontes OSINT). A busca
na web para confirmar cada host/caminho não pôde ser concluída no
momento da escrita (timeout da ferramenta de busca e 404 numa página de
documentação), por isso os caminhos seguem o relatório e a documentação
pública conhecida de cada API; a incerteza está anotada na docstring de
cada função. Se um endpoint mudar, a função devolve ``ok: False`` com o
HTTP recebido em vez de levantar exceção.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import os
import re
import socket
from typing import Any, Callable
from urllib.parse import quote

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    # Cloudflare Radar
    "cloudflare_radar_asn_routes",
    "cloudflare_radar_prefix_routes",
    "cloudflare_radar_bgp_top_asns",
    "cloudflare_radar_outages",
    # Hurricane Electric BGP Toolkit (só web — monta a URL de busca)
    "he_ip_search",
    "he_asn_search",
    "he_prefix_search",
    # RADb (whois porta 43)
    "radb_lookup",
    "radb_aut_num",
    "radb_route",
    # RouteViews
    "routeviews_prefix_origin",
    "routeviews_asn_prefixes",
    # RIR delegated stats
    "rir_delegated_lookup",
    # Team Cymru (whois porta 43)
    "cymru_ip_to_asn",
    "cymru_ip_to_asn_bulk",
    # bgp.tools (dumps públicos)
    "bgptools_asn",
    "bgptools_prefix",
    # CAIDA AS Rank
    "caida_asrank_asn",
    "caida_asrank_top",
    # BGP Ranking (CIRCL)
    "bgp_ranking_asn",
    # ip.guide
    "ipguide_lookup",
    # ipwho.is
    "ipwhois_lookup",
    # Zippopotam.us
    "zippopotam_lookup",
]

SOURCES: dict[str, dict[str, Any]] = {
    "cloudflare_radar": {
        "name": "Cloudflare Radar API",
        "url": "https://radar.cloudflare.com",
        "needs_key": True,
        "free_tier": "token grátis (conta Cloudflare)",
        "functions": [
            "cloudflare_radar_asn_routes",
            "cloudflare_radar_prefix_routes",
            "cloudflare_radar_bgp_top_asns",
            "cloudflare_radar_outages",
        ],
    },
    "hurricane_electric": {
        "name": "Hurricane Electric BGP Toolkit",
        "url": "https://bgp.he.net",
        "needs_key": False,
        "free_tier": "grátis na web, sem API documentada (monta URL de busca)",
        "functions": ["he_ip_search", "he_asn_search", "he_prefix_search"],
    },
    "radb": {
        "name": "RADb",
        "url": "https://www.radb.net",
        "needs_key": False,
        "free_tier": "whois na porta 43 grátis (API REST paga — não usada)",
        "functions": ["radb_lookup", "radb_aut_num", "radb_route"],
    },
    "routeviews": {
        "name": "RouteViews",
        "url": "https://www.routeviews.org",
        "needs_key": False,
        "free_tier": "grátis, sem chave; guest 1 req/s",
        "functions": ["routeviews_prefix_origin", "routeviews_asn_prefixes"],
    },
    "rir_delegated": {
        "name": "RIR delegated stats",
        "url": "https://www.ripe.net",
        "needs_key": False,
        "free_tier": "arquivos diários, sem chave",
        "functions": ["rir_delegated_lookup"],
    },
    "team_cymru": {
        "name": "Team Cymru IP-to-ASN",
        "url": "https://www.team-cymru.com",
        "needs_key": False,
        "free_tier": "grátis, sem chave (whois porta 43)",
        "functions": ["cymru_ip_to_asn", "cymru_ip_to_asn_bulk"],
    },
    "bgp_tools": {
        "name": "bgp.tools",
        "url": "https://bgp.tools",
        "needs_key": False,
        "free_tier": "dumps table.jsonl e asns.csv sem auth (páginas com login)",
        "functions": ["bgptools_asn", "bgptools_prefix"],
    },
    "caida_asrank": {
        "name": "CAIDA AS Rank",
        "url": "https://asrank.caida.org",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": ["caida_asrank_asn", "caida_asrank_top"],
    },
    "bgp_ranking": {
        "name": "BGP Ranking (CIRCL)",
        "url": "https://bgp-ranking.circl.lu",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": ["bgp_ranking_asn"],
    },
    "ip_guide": {
        "name": "ip.guide",
        "url": "https://ip.guide",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": ["ipguide_lookup"],
    },
    "ipwhois": {
        "name": "ipwho.is",
        "url": "https://ipwho.is",
        "needs_key": False,
        "free_tier": "1.000 req/dia por IP, sem chave",
        "functions": ["ipwhois_lookup"],
    },
    "zippopotam": {
        "name": "Zippopotam.us",
        "url": "https://api.zippopotam.us",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": ["zippopotam_lookup"],
    },
}

NOT_LINKED: dict[str, str] = {}

# ---------------------------------------------------------------------------
# Constantes de rede / hosts
# ---------------------------------------------------------------------------

_CLOUDFLARE_API = "https://api.cloudflare.com/client/v4"
_CLOUDFLARE_HOST = ("api.cloudflare.com",)
_HE_BASE = "https://bgp.he.net"
_RADB_WHOIS_HOST = "whois.radb.net"
_ROUTEVIEWS_API = "https://api.routeviews.org"
_ROUTEVIEWS_HOST = ("api.routeviews.org",)
_CYMRU_WHOIS_HOST = "whois.cymru.com"
_BGPTOOLS_TABLE = "https://bgp.tools/table.jsonl"
_BGPTOOLS_ASNS = "https://bgp.tools/asns.csv"
_BGPTOOLS_HOST = ("bgp.tools",)
_CAIDA_API = "https://api.asrank.caida.org/v2/restful"
_CAIDA_HOST = ("api.asrank.caida.org",)
_BGP_RANKING_API = "https://bgp-ranking.circl.lu"
_BGP_RANKING_HOST = ("bgp-ranking.circl.lu",)
_IPGUIDE_API = "https://ip.guide"
_IPGUIDE_HOST = ("ip.guide",)
_IPWHOIS_API = "https://ipwho.is"
_IPWHOIS_HOST = ("ipwho.is",)
_ZIPPOPOTAM_API = "https://api.zippopotam.us"
_ZIPPOPOTAM_HOST = ("api.zippopotam.us",)

# RIR -> host e caminho do arquivo delegated (espelho FTP acessível por HTTPS).
_RIR_DELEGATED = {
    "ripe": ("ftp.ripe.net", "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest"),
    "arin": ("ftp.arin.net", "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest"),
    "apnic": ("ftp.apnic.net", "https://ftp.apnic.net/stats/apnic/delegated-apnic-latest"),
    "lacnic": ("ftp.lacnic.net", "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-latest"),
    "afrinic": ("ftp.afrinic.net", "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-latest"),
}

_ASN_RE = re.compile(r"\A(?:AS)?(\d{1,10})\Z", re.IGNORECASE)
_POSTAL_RE = re.compile(r"\A[0-9A-Za-z][0-9A-Za-z \-]{0,19}\Z")
_COUNTRY_RE = re.compile(r"\A[a-zA-Z]{2}\Z")
# Caracteres permitidos numa consulta whois do RADb (evita injeção de
# comandos do servidor whois, como "!s" ou quebras de linha).
_RADB_QUERY_RE = re.compile(r"\A[0-9A-Za-z.:/! \-\[\]]{1,128}\Z")

_WHOIS_TIMEOUT = 15.0
_WHOIS_MAX_BYTES = 1 * 1024 * 1024
_DUMP_MAX_BYTES = 32 * 1024 * 1024
_DUMP_MAX_LINES = 1_000_000

# ---------------------------------------------------------------------------
# Auxiliares de entrada e de HTTP
# ---------------------------------------------------------------------------

def _require_text(value: Any, name: str) -> str:
    """Exige texto não vazio; levanta ``ValidationError`` caso contrário."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} deve ser um texto não vazio")
    return value.strip()


def _require_limit(limit: Any, name: str = "limit", low: int = 1, high: int = 100) -> int:
    """Exige inteiro dentro do intervalo; levanta ``ValidationError``."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not low <= limit <= high:
        raise ValidationError(f"{name} deve ser um inteiro entre {low} e {high}")
    return limit


def _require_ip(value: Any, name: str = "ip") -> str:
    """Exige endereço IP válido (v4 ou v6); levanta ``ValidationError``."""
    text = _require_text(value, name)
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        raise ValidationError(f"{name} inválido: {text}") from None


def _require_prefix(value: Any, name: str = "prefix") -> str:
    """Exige prefixo CIDR válido; levanta ``ValidationError``."""
    text = _require_text(value, name)
    try:
        return str(ipaddress.ip_network(text, strict=False))
    except ValueError:
        raise ValidationError(f"{name} inválido: {text} (use CIDR, ex.: 8.8.8.0/24)") from None


def _require_asn(value: Any, name: str = "asn") -> int:
    """Exige ASN (int ou ``AS123``/``123``); levanta ``ValidationError``."""
    if isinstance(value, bool):
        raise ValidationError(f"{name} deve ser um número de AS (ex.: 15169 ou 'AS15169')")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        match = _ASN_RE.match(value.strip())
        if match is None:
            raise ValidationError(f"{name} inválido: {value} (ex.: 15169 ou 'AS15169')")
        number = int(match.group(1))
    else:
        raise ValidationError(f"{name} deve ser um número de AS (ex.: 15169 ou 'AS15169')")
    if not 0 <= number <= 4294967295:
        raise ValidationError(f"{name} fora do intervalo válido (0..4294967295): {number}")
    return number


def _api_key(env_name: str) -> str | None:
    """Lê chave de API do ambiente; ``None`` quando ausente."""
    key = os.environ.get(env_name)
    return key.strip() if key and key.strip() else None


def _header(headers: dict[str, str], name: str) -> str | None:
    """Busca cabeçalho sem diferenciar maiúsculas/minúsculas."""
    lowered = name.lower()
    for key, value in headers.items():
        if key.lower() == lowered:
            return value
    return None


def _rate_info(result: FetchResult) -> dict[str, Any]:
    """Extrai informações de rate limit dos cabeçalhos da resposta."""
    remaining = _header(result.headers, "x-ratelimit-remaining")
    reset = _header(result.headers, "x-ratelimit-reset")
    retry_after = _header(result.headers, "retry-after")
    return {
        "remaining": remaining,
        "reset": reset,
        "retry_after": retry_after,
    }


def _ok(source: str, rate: dict[str, Any] | None = None, **data: Any) -> dict[str, Any]:
    """Monta retorno de sucesso: ``source`` + ``ok`` + dados + rate limit."""
    out: dict[str, Any] = {"source": source, "ok": True}
    out.update(data)
    out["rate_limit"] = rate or {"remaining": None, "reset": None, "retry_after": None}
    return out


def _fail(source: str, error: str, rate: dict[str, Any] | None = None,
          status: int | None = None, rate_limited: bool = False,
          retry_after: str | None = None) -> dict[str, Any]:
    """Monta retorno de erro remoto: ``ok`` falso, sem levantar exceção."""
    out: dict[str, Any] = {"source": source, "ok": False, "error": error}
    if status is not None:
        out["status"] = status
    out["rate_limited"] = rate_limited
    out["retry_after"] = retry_after
    out["rate_limit"] = rate or {"remaining": None, "reset": None, "retry_after": retry_after}
    return out


def _fetch_json(
    source: str,
    url: str,
    hosts: tuple[str, ...],
    headers: dict[str, str] | None = None,
    max_bytes: int = 2 * 1024 * 1024,
) -> tuple[Any | None, dict[str, Any] | None]:
    """GET JSON via FETCH; erro remoto vira dict, nunca exceção.

    Retorna ``(dados, None)`` no sucesso ou ``(None, erro_dict)`` na falha.
    HTTP 404 devolve ``(None, None)`` com marcador: o chamador decide se
    404 significa "não encontrado" (``found: False``) ou erro.
    """
    request_headers = {"Accept": "application/json"}
    if headers:
        request_headers.update(headers)
    try:
        result = FETCH(
            url,
            method="GET",
            headers=request_headers,
            allowed_hosts=hosts,
            timeout=20.0,
            max_bytes=max_bytes,
        )
    except (NetworkError, ValueError) as exc:
        return None, _fail(source, f"falha de rede ao consultar {source}: {exc}")
    rate = _rate_info(result)
    retry_after = _header(result.headers, "retry-after")
    if result.status == 404:
        return None, {"_not_found": True, "rate_limit": rate}
    if result.status == 429:
        return None, _fail(
            source,
            f"{source} limitou a requisição (HTTP 429); tente novamente após o intervalo informado",
            rate=rate, status=429, rate_limited=True, retry_after=retry_after,
        )
    if result.status in (401, 403):
        return None, _fail(
            source, f"{source} recusou a requisição (HTTP {result.status}); verifique a chave de API",
            rate=rate, status=result.status,
        )
    if result.status >= 400:
        return None, _fail(
            source, f"{source} respondeu HTTP {result.status}",
            rate=rate, status=result.status,
        )
    try:
        return json.loads(result.body.decode("utf-8")), None
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, _fail(source, f"{source} retornou JSON inválido", rate=rate)


def _fetch_text(
    source: str,
    url: str,
    hosts: tuple[str, ...],
    max_bytes: int = 2 * 1024 * 1024,
) -> tuple[str | None, dict[str, Any] | None]:
    """GET de texto simples via FETCH; erro remoto vira dict, nunca exceção.

    Para endpoints que devolvem texto puro (não JSON), como os arquivos
    delegated dos RIRs e os dumps do bgp.tools. Retorna ``(texto, None)``
    ou ``(None, erro)``; HTTP 404 devolve o marcador ``_not_found`` como
    :func:`_fetch_json`.
    """
    try:
        result = FETCH(
            url,
            method="GET",
            headers={"Accept": "text/plain"},
            allowed_hosts=hosts,
            timeout=60.0,
            max_bytes=max_bytes,
        )
    except (NetworkError, ValueError) as exc:
        return None, _fail(source, f"falha de rede ao consultar {source}: {exc}")
    rate = _rate_info(result)
    retry_after = _header(result.headers, "retry-after")
    if result.status == 404:
        return None, {"_not_found": True, "rate_limit": rate}
    if result.status == 429:
        return None, _fail(
            source,
            f"{source} limitou a requisição (HTTP 429); tente novamente após o intervalo informado",
            rate=rate, status=429, rate_limited=True, retry_after=retry_after,
        )
    if result.status >= 400:
        return None, _fail(
            source, f"{source} respondeu HTTP {result.status}",
            rate=rate, status=result.status,
        )
    try:
        return result.body.decode("utf-8"), None
    except UnicodeDecodeError:
        return None, _fail(source, f"{source} retornou texto inválido", rate=rate)


def _missing_key(source: str, env_name: str) -> dict[str, Any]:
    """Retorno de erro quando a chave de API não está configurada."""
    return _fail(
        source,
        f"chave de API não configurada: defina a variável de ambiente {env_name}",
    )


def _as_int(value: Any) -> int | None:
    """Converte int/str numérico para int; ``None`` quando impossível."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0) if value.startswith(("0x", "0X")) else int(value)
        except ValueError:
            return None
    return None


# ---------------------------------------------------------------------------
# Whois na porta 43 (RADb e Team Cymru) — socket TCP em stdlib
# ---------------------------------------------------------------------------

def _whois_query(source: str, host: str, query: str,
                 timeout: float = _WHOIS_TIMEOUT) -> tuple[str | None, dict[str, Any] | None]:
    """Consulta whois TCP na porta 43; erro de rede vira dict, nunca exceção.

    Retorna ``(texto, None)`` no sucesso ou ``(None, erro_dict)`` na falha.
    O socket é fechado em todos os caminhos e a resposta é limitada a
    1 MiB.
    """
    try:
        sock = socket.create_connection((host, 43), timeout=timeout)
    except (OSError, socket.timeout) as exc:
        return None, _fail(source, f"falha ao conectar ao whois {host}: {exc}")
    try:
        sock.sendall(query.encode("ascii", "ignore") + b"\r\n")
        chunks: list[bytes] = []
        total = 0
        while True:
            data = sock.recv(65536)
            if not data:
                break
            total += len(data)
            if total > _WHOIS_MAX_BYTES:
                return None, _fail(
                    source, f"resposta whois de {host} excedeu o limite de {_WHOIS_MAX_BYTES} bytes"
                )
            chunks.append(data)
    except (OSError, socket.timeout) as exc:
        return None, _fail(source, f"falha ao ler resposta whois de {host}: {exc}")
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return b"".join(chunks).decode("utf-8", errors="replace"), None


def _parse_radb_objects(text: str) -> list[dict[str, Any]]:
    """Parseia objetos IRR do RADb: blocos ``chave: valor`` separados por linha em branco.

    Linhas de comentário (``%``) e linhas de erro (``%ERROR``) são
    descartadas; chaves repetidas viram lista.
    """
    objects: list[dict[str, Any]] = []
    current: dict[str, Any] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            if current:
                objects.append(current)
                current = {}
            continue
        if line.startswith("%"):
            continue
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if not key:
            continue
        if key in current:
            existing = current[key]
            if isinstance(existing, list):
                existing.append(value)
            else:
                current[key] = [existing, value]
        else:
            current[key] = value
    if current:
        objects.append(current)
    return objects


# ---------------------------------------------------------------------------
# Cloudflare Radar API (token grátis, conta Cloudflare)
# ---------------------------------------------------------------------------

def _cloudflare_headers() -> dict[str, str] | None:
    """Cabeçalho de autenticação do Radar; ``None`` quando sem token."""
    token = _api_key("CLOUDFLARE_API_TOKEN")
    if token is None:
        return None
    return {"Authorization": f"Bearer {token}"}


def _cloudflare_result(data: Any) -> tuple[Any | None, str | None]:
    """Extrai ``result`` do envelope do Radar (``success``/``result``/``errors``)."""
    if not isinstance(data, dict):
        return None, "resposta inesperada do Cloudflare Radar"
    if not data.get("success", True):
        errors = data.get("errors") or []
        detail = ""
        if errors and isinstance(errors[0], dict):
            detail = errors[0].get("message") or ""
        return None, f"Cloudflare Radar respondeu erro{': ' + detail if detail else ''}"
    return data.get("result"), None


def cloudflare_radar_asn_routes(asn: int | str) -> dict[str, Any]:
    """Rotas BGP anunciadas por um ASN (Cloudflare Radar, token grátis).

    Endpoint usado: ``GET /client/v4/radar/bgp/routes/ases/AS{asn}``
    (caminho conforme a documentação pública da API do Radar; não
    confirmado por busca no momento da escrita). Levanta
    ``ValidationError`` para ASN inválido.
    """
    number = _require_asn(asn)
    headers = _cloudflare_headers()
    if headers is None:
        return _missing_key("cloudflare_radar", "CLOUDFLARE_API_TOKEN")
    data, err = _fetch_json(
        "cloudflare_radar",
        f"{_CLOUDFLARE_API}/radar/bgp/routes/ases/AS{number}",
        _CLOUDFLARE_HOST, headers=headers,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("cloudflare_radar", asn=number, found=False, routes=[])
        return err
    result, problem = _cloudflare_result(data)
    if problem is not None:
        return _fail("cloudflare_radar", problem)
    routes = result if isinstance(result, list) else []
    return _ok("cloudflare_radar", asn=number, found=True, routes=routes)


def cloudflare_radar_prefix_routes(prefix: str) -> dict[str, Any]:
    """Rotas BGP de um prefixo (Cloudflare Radar, token grátis).

    Endpoint usado: ``GET /client/v4/radar/bgp/routes/prefix/{prefix}``
    (caminho conforme a documentação pública da API do Radar; não
    confirmado por busca no momento da escrita). Levanta
    ``ValidationError`` para prefixo inválido.
    """
    value = _require_prefix(prefix)
    headers = _cloudflare_headers()
    if headers is None:
        return _missing_key("cloudflare_radar", "CLOUDFLARE_API_TOKEN")
    data, err = _fetch_json(
        "cloudflare_radar",
        f"{_CLOUDFLARE_API}/radar/bgp/routes/prefix/{quote(value, safe='')}",
        _CLOUDFLARE_HOST, headers=headers,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("cloudflare_radar", prefix=value, found=False, routes=[])
        return err
    result, problem = _cloudflare_result(data)
    if problem is not None:
        return _fail("cloudflare_radar", problem)
    routes = result if isinstance(result, list) else []
    return _ok("cloudflare_radar", prefix=value, found=True, routes=routes)


def cloudflare_radar_bgp_top_asns(limit: int = 10) -> dict[str, Any]:
    """ASNs com mais rotas BGP no momento (Cloudflare Radar, token grátis).

    Endpoint usado: ``GET /client/v4/radar/bgp/top/ases``
    (caminho conforme a documentação pública da API do Radar; não
    confirmado por busca no momento da escrita). Levanta
    ``ValidationError`` para limite fora de 1..100.
    """
    limit = _require_limit(limit)
    headers = _cloudflare_headers()
    if headers is None:
        return _missing_key("cloudflare_radar", "CLOUDFLARE_API_TOKEN")
    data, err = _fetch_json(
        "cloudflare_radar",
        f"{_CLOUDFLARE_API}/radar/bgp/top/ases?limit={limit}",
        _CLOUDFLARE_HOST, headers=headers,
    )
    if err is not None:
        return err
    result, problem = _cloudflare_result(data)
    if problem is not None:
        return _fail("cloudflare_radar", problem)
    asns = result if isinstance(result, list) else []
    return _ok("cloudflare_radar", top_asns=asns)


def cloudflare_radar_outages(limit: int = 10) -> dict[str, Any]:
    """Outages de internet anotados pelo Radar (Cloudflare Radar, token grátis).

    Endpoint usado: ``GET /client/v4/radar/annotations/outages/locations``
    (caminho conforme a documentação pública da API do Radar; não
    confirmado por busca no momento da escrita). Levanta
    ``ValidationError`` para limite fora de 1..100.
    """
    limit = _require_limit(limit)
    headers = _cloudflare_headers()
    if headers is None:
        return _missing_key("cloudflare_radar", "CLOUDFLARE_API_TOKEN")
    data, err = _fetch_json(
        "cloudflare_radar",
        f"{_CLOUDFLARE_API}/radar/annotations/outages/locations?limit={limit}",
        _CLOUDFLARE_HOST, headers=headers,
    )
    if err is not None:
        return err
    result, problem = _cloudflare_result(data)
    if problem is not None:
        return _fail("cloudflare_radar", problem)
    outages = result if isinstance(result, list) else []
    return _ok("cloudflare_radar", outages=outages)


# ---------------------------------------------------------------------------
# Hurricane Electric BGP Toolkit — só web, sem API documentada
# ---------------------------------------------------------------------------

def he_ip_search(ip: str) -> dict[str, Any]:
    """Monta a URL de busca pública do BGP Toolkit para um IP (sem scraping).

    O Hurricane Electric não tem API documentada: a função devolve a URL
    ``https://bgp.he.net/ip/{ip}`` para abrir no navegador. Levanta
    ``ValidationError`` para IP inválido.
    """
    value = _require_ip(ip)
    url = f"{_HE_BASE}/ip/{value}"
    return _ok("hurricane_electric", ip=value, url=url,
               note="sem API documentada; abra a URL no navegador (sem scraping)")


def he_asn_search(asn: int | str) -> dict[str, Any]:
    """Monta a URL de busca pública do BGP Toolkit para um ASN (sem scraping).

    Devolve ``https://bgp.he.net/AS{asn}`` (prefixos anunciados, peers e
    upstreams na página). Levanta ``ValidationError`` para ASN inválido.
    """
    number = _require_asn(asn)
    url = f"{_HE_BASE}/AS{number}"
    return _ok("hurricane_electric", asn=number, url=url,
               note="sem API documentada; abra a URL no navegador (sem scraping)")


def he_prefix_search(prefix: str) -> dict[str, Any]:
    """Monta a URL de busca pública do BGP Toolkit para um prefixo (sem scraping).

    Devolve ``https://bgp.he.net/net/{prefix}``. Levanta ``ValidationError``
    para prefixo inválido.
    """
    value = _require_prefix(prefix)
    url = f"{_HE_BASE}/net/{quote(value, safe='')}"
    return _ok("hurricane_electric", prefix=value, url=url,
               note="sem API documentada; abra a URL no navegador (sem scraping)")


# ---------------------------------------------------------------------------
# RADb — whois na porta 43 (a API REST é paga e NÃO é usada)
# ---------------------------------------------------------------------------

def radb_lookup(query: str) -> dict[str, Any]:
    """Consulta genérica ao whois do RADb na porta 43 (grátis, sem chave).

    ``query`` pode ser um objeto IRR (``AS15169``, ``AS-GOOGLE``,
    ``8.8.8.0/24``) ou uma consulta IRRd (``!r8.8.8.0/24`` para rotas,
    ``!gAS15169`` para membros de um AS-SET). Só são aceitos caracteres
    seguros (letras, dígitos, ``.:/!-[]`` e espaço); o resto levanta
    ``ValidationError``. Retorna os objetos IRR parseados.
    """
    value = _require_text(query, "query")
    if not _RADB_QUERY_RE.match(value):
        raise ValidationError(
            "consulta RADb inválida: use um objeto IRR (AS15169, 8.8.8.0/24) "
            "ou consulta IRRd (!r8.8.8.0/24, !gAS15169)"
        )
    text, err = _whois_query("radb", _RADB_WHOIS_HOST, value)
    if err is not None:
        return err
    objects = _parse_radb_objects(text or "")
    return _ok("radb", query=value, found=bool(objects), objects=objects)


def radb_aut_num(asn: int | str) -> dict[str, Any]:
    """Objeto ``aut-num`` de um ASN no RADb (whois porta 43, grátis).

    Consulta ``AS{asn}`` e devolve o objeto parseado (``as-name``,
    ``descr``, ``import``/``export`` quando presentes). Levanta
    ``ValidationError`` para ASN inválido.
    """
    number = _require_asn(asn)
    text, err = _whois_query("radb", _RADB_WHOIS_HOST, f"AS{number}")
    if err is not None:
        return err
    objects = _parse_radb_objects(text or "")
    aut_nums = [obj for obj in objects if obj.get("aut-num")]
    return _ok("radb", asn=number, found=bool(aut_nums), objects=aut_nums)


def radb_route(prefix: str) -> dict[str, Any]:
    """Objetos ``route``/``route6`` de um prefixo no RADb (whois porta 43, grátis).

    Consulta IRRd ``!r{prefix}`` e devolve os objetos parseados (``route``,
    ``origin``, ``mnt-by`` quando presentes). Levanta ``ValidationError``
    para prefixo inválido.
    """
    value = _require_prefix(prefix)
    text, err = _whois_query("radb", _RADB_WHOIS_HOST, f"!r{value}")
    if err is not None:
        return err
    objects = _parse_radb_objects(text or "")
    routes = [obj for obj in objects if obj.get("route") or obj.get("route6")]
    return _ok("radb", prefix=value, found=bool(routes), objects=routes)


# ---------------------------------------------------------------------------
# RouteViews — API JSON, sem chave (guest 1 req/s)
# ---------------------------------------------------------------------------

def routeviews_prefix_origin(prefix: str) -> dict[str, Any]:
    """ASN de origem de um prefixo segundo os coletores RouteViews (grátis, sem chave).

    Endpoint usado: ``GET https://api.routeviews.org/v1/prefix/{prefix}``
    (caminho conforme a documentação pública da API do RouteViews; não
    confirmado por busca no momento da escrita). Levanta
    ``ValidationError`` para prefixo inválido.
    """
    value = _require_prefix(prefix)
    data, err = _fetch_json(
        "routeviews",
        f"{_ROUTEVIEWS_API}/v1/prefix/{quote(value, safe='')}",
        _ROUTEVIEWS_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("routeviews", prefix=value, found=False, origin_asns=[])
        return err
    if not isinstance(data, dict):
        return _fail("routeviews", "resposta inesperada do RouteViews")
    origins = data.get("origin_asns") or data.get("origins") or data.get("asns") or []
    if isinstance(origins, int):
        origins = [origins]
    return _ok("routeviews", prefix=value, found=bool(origins),
               origin_asns=origins, collectors=data.get("collectors"))


def routeviews_asn_prefixes(asn: int | str) -> dict[str, Any]:
    """Prefixos originados por um ASN segundo os coletores RouteViews (grátis, sem chave).

    Endpoint usado: ``GET https://api.routeviews.org/v1/asn/{asn}``
    (caminho conforme a documentação pública da API do RouteViews; não
    confirmado por busca no momento da escrita). Levanta
    ``ValidationError`` para ASN inválido.
    """
    number = _require_asn(asn)
    data, err = _fetch_json(
        "routeviews",
        f"{_ROUTEVIEWS_API}/v1/asn/{number}",
        _ROUTEVIEWS_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("routeviews", asn=number, found=False, prefixes=[])
        return err
    if not isinstance(data, dict):
        return _fail("routeviews", "resposta inesperada do RouteViews")
    prefixes = data.get("prefixes") or data.get("prefix") or []
    if isinstance(prefixes, str):
        prefixes = [prefixes]
    return _ok("routeviews", asn=number, found=bool(prefixes), prefixes=prefixes)


# ---------------------------------------------------------------------------
# RIR delegated stats — arquivos diários, sem chave
# ---------------------------------------------------------------------------

def _parse_delegated_line(line: str) -> dict[str, Any] | None:
    """Parseia uma linha do arquivo delegated (``registro|cc|tipo|início|valor|data|status``)."""
    parts = line.split("|")
    if len(parts) < 7 or parts[0].startswith("#"):
        return None
    registry, country, kind, start, value, date, status = parts[:7]
    if kind not in ("ipv4", "ipv6", "asn"):
        return None
    return {
        "registry": registry,
        "country": country,
        "type": kind,
        "start": start,
        "value": value,
        "date": date,
        "status": status,
    }


def _delegated_matches(record: dict[str, Any], value: str | None) -> bool:
    """True quando o registro cobre o ``value`` buscado (IP, prefixo ou ASN)."""
    if value is None:
        return True
    kind = record["type"]
    start = record["start"]
    count = _as_int(record["value"])
    if kind == "asn":
        wanted = _as_int(value.replace("AS", "").replace("as", ""))
        if wanted is None or count is None:
            return start == value
        first = _as_int(start)
        return first is not None and first <= wanted < first + count
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return False
    try:
        if kind == "ipv4" and count is not None:
            first = int(ipaddress.IPv4Address(start))
            last = first + count - 1
            return (int(network.network_address) >= first
                    and int(network.broadcast_address) <= last)
        if kind == "ipv6":
            allocation = ipaddress.ip_network(f"{start}/{record['value']}", strict=False)
            if network.version != allocation.version:
                return False
            return network.subnet_of(allocation) or network.supernet_of(allocation)
    except ValueError:
        return False
    return False


def rir_delegated_lookup(rir: str, value: str | None = None,
                         kind: str | None = None, limit: int = 10) -> dict[str, Any]:
    """Busca alocações no arquivo delegated de um RIR (grátis, sem chave).

    Baixa o arquivo diário do registro (``delegated-{rir}-latest``, via
    HTTPS no espelho FTP do RIR) e parseia as linhas
    ``registro|cc|tipo|início|valor|data|status``. ``rir`` é um de
    ``ripe``, ``arin``, ``apnic``, ``lacnic`` ou ``afrinic``; ``value``
    filtra por IP, prefixo ou ASN (ex.: ``8.8.8.8``, ``8.8.8.0/24``,
    ``AS15169``); ``kind`` filtra por ``ipv4``, ``ipv6`` ou ``asn``.
    Retorna até ``limit`` registros (1..100). Levanta ``ValidationError``
    para RIR, tipo ou limite inválido.
    """
    name = _require_text(rir, "rir").lower()
    if name not in _RIR_DELEGATED:
        raise ValidationError(
            f"RIR desconhecido: {name} "
            f"(opções: {', '.join(sorted(_RIR_DELEGATED))})"
        )
    if kind is not None:
        kind = _require_text(kind, "kind").lower()
        if kind not in ("ipv4", "ipv6", "asn"):
            raise ValidationError(f"tipo desconhecido: {kind} (opções: ipv4, ipv6, asn)")
    if value is not None:
        value = _require_text(value, "value")
    limit = _require_limit(limit)
    host, url = _RIR_DELEGATED[name]
    text, err = _fetch_text("rir_delegated", url, (host,), max_bytes=_DUMP_MAX_BYTES)
    if err is not None:
        if err.get("_not_found"):
            return _fail("rir_delegated", "arquivo delegated não encontrado no RIR (HTTP 404)",
                         rate=err.get("rate_limit"), status=404)
        return err
    records: list[dict[str, Any]] = []
    for line in (text or "").splitlines():
        if len(records) >= limit:
            break
        record = _parse_delegated_line(line)
        if record is None:
            continue
        if kind is not None and record["type"] != kind:
            continue
        if _delegated_matches(record, value):
            records.append(record)
    return _ok("rir_delegated", rir=name, value=value, kind=kind,
               found=bool(records), records=records)


# ---------------------------------------------------------------------------
# Team Cymru IP-to-ASN — whois na porta 43 (grátis, sem chave)
# ---------------------------------------------------------------------------

def _parse_cymru_response(text: str) -> list[dict[str, Any]]:
    """Parseia a resposta do whois da Cymru (``AS | IP | prefixo | CC | registro | data | nome``)."""
    results: list[dict[str, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [part.strip() for part in line.split("|")]
        if len(parts) < 7:
            continue
        asn = _as_int(parts[0])
        if asn is None and parts[0].upper() not in ("AS",):
            continue
        if parts[0].upper() == "AS":
            continue  # cabeçalho
        results.append({
            "asn": asn,
            "ip": parts[1],
            "prefix": parts[2],
            "country": parts[3],
            "registry": parts[4],
            "allocated": parts[5],
            "as_name": parts[6],
        })
    return results


def cymru_ip_to_asn(ip: str) -> dict[str, Any]:
    """IP → ASN via whois da Team Cymru na porta 43 (grátis, sem chave).

    Envia ``begin``, ``verbose``, o IP e ``end`` para
    ``whois.cymru.com`` e parseia a linha
    ``AS | IP | prefixo | CC | registro | data | nome``. Levanta
    ``ValidationError`` para IP inválido.
    """
    value = _require_ip(ip)
    query = f"begin\nverbose\n{value}\nend"
    text, err = _whois_query("team_cymru", _CYMRU_WHOIS_HOST, query)
    if err is not None:
        return err
    results = _parse_cymru_response(text or "")
    return _ok("team_cymru", ip=value, found=bool(results), results=results)


def cymru_ip_to_asn_bulk(ips: list[str]) -> dict[str, Any]:
    """IP → ASN em lote via whois da Team Cymru na porta 43 (grátis, sem chave).

    Envia até 100 IPs numa única consulta (``begin``/``verbose``/IPs/
    ``end``). Levanta ``ValidationError`` para lista vazia, mais de 100
    IPs ou qualquer IP inválido.
    """
    if not isinstance(ips, list) or not ips:
        raise ValidationError("ips deve ser uma lista não vazia de endereços IP")
    if len(ips) > 100:
        raise ValidationError("no máximo 100 IPs por consulta em lote")
    values = [_require_ip(item) for item in ips]
    query = "begin\nverbose\n" + "\n".join(values) + "\nend"
    text, err = _whois_query("team_cymru", _CYMRU_WHOIS_HOST, query)
    if err is not None:
        return err
    results = _parse_cymru_response(text or "")
    return _ok("team_cymru", ips=values, found=bool(results), results=results)


# ---------------------------------------------------------------------------
# bgp.tools — dumps públicos (as páginas e a API exigem login)
# ---------------------------------------------------------------------------

def bgptools_asn(asn: int | str) -> dict[str, Any]:
    """Dados de um ASN no dump público ``asns.csv`` do bgp.tools (grátis, sem auth).

    Baixa ``https://bgp.tools/asns.csv`` e procura a linha do ASN
    (colunas ``asn,nome,descrição`` conforme o formato público do dump;
    não confirmado por busca no momento da escrita). O arquivo é
    grande: a busca varre até 1 milhão de linhas. Levanta
    ``ValidationError`` para ASN inválido.
    """
    number = _require_asn(asn)
    text, err = _fetch_text("bgp_tools", _BGPTOOLS_ASNS, _BGPTOOLS_HOST,
                            max_bytes=_DUMP_MAX_BYTES)
    if err is not None:
        if err.get("_not_found"):
            return _fail("bgp_tools", "dump asns.csv não encontrado (HTTP 404)",
                         rate=err.get("rate_limit"), status=404)
        return err
    found: dict[str, Any] | None = None
    reader = csv.reader(io.StringIO(text or ""))
    for index, row in enumerate(reader):
        if index >= _DUMP_MAX_LINES:
            break
        if not row:
            continue
        row_asn = _as_int(row[0].strip().lstrip("ASas")) if row[0].strip() else None
        if row_asn == number:
            found = {
                "asn": number,
                "name": row[1].strip() if len(row) > 1 else None,
                "description": row[2].strip() if len(row) > 2 else None,
            }
            break
    if found is None:
        return _ok("bgp_tools", asn=number, found=False)
    return _ok("bgp_tools", found=True, **found)


def bgptools_prefix(prefix: str, limit: int = 10) -> dict[str, Any]:
    """Entradas de um prefixo no dump público ``table.jsonl`` do bgp.tools (grátis, sem auth).

    Baixa ``https://bgp.tools/table.jsonl`` e procura linhas JSON cujo
    prefixo (campo ``prefix``/``CIDR``) seja igual ao buscado ou o
    contenha. A busca varre até 1 milhão de linhas e para ao atingir
    ``limit`` resultados (1..100). Levanta ``ValidationError`` para
    prefixo ou limite inválido.
    """
    value = _require_prefix(prefix)
    limit = _require_limit(limit)
    text, err = _fetch_text("bgp_tools", _BGPTOOLS_TABLE, _BGPTOOLS_HOST,
                            max_bytes=_DUMP_MAX_BYTES)
    if err is not None:
        if err.get("_not_found"):
            return _fail("bgp_tools", "dump table.jsonl não encontrado (HTTP 404)",
                         rate=err.get("rate_limit"), status=404)
        return err
    wanted = ipaddress.ip_network(value)
    entries: list[dict[str, Any]] = []
    for index, line in enumerate((text or "").splitlines()):
        if index >= _DUMP_MAX_LINES or len(entries) >= limit:
            break
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(item, dict):
            continue
        raw_prefix = item.get("prefix") or item.get("CIDR") or item.get("cidr")
        if not isinstance(raw_prefix, str):
            continue
        try:
            candidate = ipaddress.ip_network(raw_prefix, strict=False)
        except ValueError:
            continue
        if candidate == wanted or candidate.subnet_of(wanted) or wanted.subnet_of(candidate):
            entries.append({
                "prefix": str(candidate),
                "asn": _as_int(item.get("asn") or item.get("ASN")),
                "as_name": item.get("as_name") or item.get("asName"),
                "description": item.get("description"),
            })
    return _ok("bgp_tools", prefix=value, found=bool(entries), entries=entries)


# ---------------------------------------------------------------------------
# CAIDA AS Rank — API RESTful, grátis, sem chave
# ---------------------------------------------------------------------------

def caida_asrank_asn(asn: int | str) -> dict[str, Any]:
    """Ranking e dados de um ASN no CAIDA AS Rank (grátis, sem chave).

    Endpoint usado: ``GET https://api.asrank.caida.org/v2/restful/asns/AS{asn}``
    (caminho conforme a documentação pública do AS Rank; não confirmado
    por busca no momento da escrita). Levanta ``ValidationError`` para
    ASN inválido.
    """
    number = _require_asn(asn)
    data, err = _fetch_json(
        "caida_asrank",
        f"{_CAIDA_API}/asns/AS{number}",
        _CAIDA_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("caida_asrank", asn=number, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("caida_asrank", "resposta inesperada do CAIDA AS Rank")
    payload = data.get("data") if isinstance(data.get("data"), dict) else data
    if not isinstance(payload, dict):
        return _fail("caida_asrank", "resposta inesperada do CAIDA AS Rank")
    return _ok(
        "caida_asrank", asn=number, found=True,
        rank=_as_int(payload.get("rank")),
        organization=payload.get("organization"),
        country=payload.get("country"),
        cone_prefixes=_as_int(payload.get("cone", {}).get("numberPrefixes")) if isinstance(payload.get("cone"), dict) else None,
        cone_asns=_as_int(payload.get("cone", {}).get("numberAsns")) if isinstance(payload.get("cone"), dict) else None,
        asn_degree=_as_int(payload.get("asnDegree", {}).get("total")) if isinstance(payload.get("asnDegree"), dict) else None,
    )


def caida_asrank_top(limit: int = 10) -> dict[str, Any]:
    """Top ASNs por ranking no CAIDA AS Rank (grátis, sem chave).

    Endpoint usado: ``GET https://api.asrank.caida.org/v2/restful/asns``
    com ``first``/``sort=rank`` (caminho conforme a documentação pública
    do AS Rank; não confirmado por busca no momento da escrita). Levanta
    ``ValidationError`` para limite fora de 1..100.
    """
    limit = _require_limit(limit)
    data, err = _fetch_json(
        "caida_asrank",
        f"{_CAIDA_API}/asns?first={limit}&sort=rank",
        _CAIDA_HOST,
    )
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("caida_asrank", "resposta inesperada do CAIDA AS Rank")
    payload = data.get("data")
    edges = payload.get("edges") if isinstance(payload, dict) else None
    asns: list[dict[str, Any]] = []
    if isinstance(edges, list):
        for edge in edges:
            node = edge.get("node") if isinstance(edge, dict) else None
            if not isinstance(node, dict):
                continue
            asns.append({
                "asn": _as_int(str(node.get("asn", "")).lstrip("ASas")) if node.get("asn") is not None else None,
                "rank": _as_int(node.get("rank")),
                "organization": node.get("organization"),
                "country": node.get("country"),
            })
    return _ok("caida_asrank", top_asns=asns)


# ---------------------------------------------------------------------------
# BGP Ranking (CIRCL) — ranking de ASN por origem de abuso/malware
# ---------------------------------------------------------------------------

def bgp_ranking_asn(asn: int | str) -> dict[str, Any]:
    """Ranking de um ASN por origem de abuso/malware (BGP Ranking / CIRCL, grátis, sem chave).

    Endpoint usado: ``GET https://bgp-ranking.circl.lu/json/asn/{asn}``
    (caminho conforme a documentação pública do BGP Ranking; não
    confirmado por busca no momento da escrita). Levanta
    ``ValidationError`` para ASN inválido.
    """
    number = _require_asn(asn)
    data, err = _fetch_json(
        "bgp_ranking",
        f"{_BGP_RANKING_API}/json/asn/{number}",
        _BGP_RANKING_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("bgp_ranking", asn=number, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("bgp_ranking", "resposta inesperada do BGP Ranking")
    return _ok(
        "bgp_ranking", asn=number, found=True,
        rank=_as_int(data.get("rank")),
        asn_description=data.get("asn_description"),
        position=data.get("position"),
        history=data.get("history"),
    )


# ---------------------------------------------------------------------------
# ip.guide — geo, ASN, org e coordenadas de um IP (grátis, sem chave)
# ---------------------------------------------------------------------------

def ipguide_lookup(ip: str) -> dict[str, Any]:
    """Geo, ASN, org e coordenadas de um IP (ip.guide, grátis, sem chave).

    Endpoint usado: ``GET https://ip.guide/{ip}`` (caminho conforme a
    documentação pública do ip.guide; não confirmado por busca no
    momento da escrita). Levanta ``ValidationError`` para IP inválido.
    """
    value = _require_ip(ip)
    data, err = _fetch_json("ip_guide", f"{_IPGUIDE_API}/{value}", _IPGUIDE_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("ip_guide", ip=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("ip_guide", "resposta inesperada do ip.guide")
    network = data.get("network") if isinstance(data.get("network"), dict) else {}
    autonomous = network.get("autonomous_system") if isinstance(network.get("autonomous_system"), dict) else {}
    location = data.get("location") if isinstance(data.get("location"), dict) else {}
    return _ok(
        "ip_guide", ip=value, found=True,
        asn=_as_int(autonomous.get("number")),
        as_name=autonomous.get("name"),
        organization=network.get("organization"),
        prefix=network.get("prefix"),
        country=location.get("country"),
        country_code=location.get("country_code"),
        city=location.get("city"),
        latitude=location.get("latitude"),
        longitude=location.get("longitude"),
        timezone=location.get("timezone"),
    )


# ---------------------------------------------------------------------------
# ipwho.is — geo, ASN, ISP e fuso de um IP (1.000 req/dia por IP, sem chave)
# ---------------------------------------------------------------------------

def ipwhois_lookup(ip: str) -> dict[str, Any]:
    """Geo, ASN, ISP e fuso de um IP (ipwho.is, 1.000 req/dia por IP, sem chave).

    Não confundir com ipwhois.io (outra fonte, já coberta na área 5).
    Endpoint usado: ``GET https://ipwho.is/{ip}`` (caminho conforme a
    documentação pública do ipwho.is; não confirmado por busca no
    momento da escrita). Levanta ``ValidationError`` para IP inválido.
    """
    value = _require_ip(ip)
    data, err = _fetch_json("ipwhois", f"{_IPWHOIS_API}/{value}", _IPWHOIS_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("ipwhois", ip=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("ipwhois", "resposta inesperada do ipwho.is")
    if data.get("success") is False:
        return _fail("ipwhois", f"ipwho.is respondeu: {data.get('message') or 'IP sem dados'}")
    connection = data.get("connection") if isinstance(data.get("connection"), dict) else {}
    timezone = data.get("timezone") if isinstance(data.get("timezone"), dict) else {}
    return _ok(
        "ipwhois", ip=value, found=True,
        ip_type=data.get("type"),
        continent=data.get("continent"),
        country=data.get("country"),
        country_code=data.get("country_code"),
        region=data.get("region"),
        city=data.get("city"),
        latitude=data.get("latitude"),
        longitude=data.get("longitude"),
        postal=data.get("postal"),
        timezone=timezone.get("id"),
        timezone_abbr=timezone.get("abbr"),
        asn=_as_int(connection.get("asn")),
        org=connection.get("org"),
        isp=connection.get("isp"),
        domain=connection.get("domain"),
    )


# ---------------------------------------------------------------------------
# Zippopotam.us — CEP/código postal → lugar (grátis, sem chave)
# ---------------------------------------------------------------------------

def zippopotam_lookup(country: str, postal: str) -> dict[str, Any]:
    """Lugar de um CEP/código postal no mundo todo (Zippopotam.us, grátis, sem chave).

    Endpoint usado: ``GET https://api.zippopotam.us/{país}/{cep}``
    (caminho conforme a documentação pública do Zippopotam.us; não
    confirmado por busca no momento da escrita). ``country`` é o código
    de 2 letras (``br``, ``us``, ``de``...). CEP inexistente retorna
    ``found: False``. Levanta ``ValidationError`` para país ou CEP inválido.
    """
    code = _require_text(country, "country").lower()
    if not _COUNTRY_RE.match(code):
        raise ValidationError(f"country deve ser o código de 2 letras (ex.: br): {country}")
    cep = _require_text(postal, "postal")
    if not _POSTAL_RE.match(cep):
        raise ValidationError(f"postal inválido: {cep}")
    data, err = _fetch_json(
        "zippopotam",
        f"{_ZIPPOPOTAM_API}/{code}/{quote(cep, safe='')}",
        _ZIPPOPOTAM_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("zippopotam", country=code, postal=cep, found=False, places=[])
        return err
    if not isinstance(data, dict):
        return _fail("zippopotam", "resposta inesperada do Zippopotam.us")
    places = []
    for item in data.get("places") or []:
        if not isinstance(item, dict):
            continue
        places.append({
            "place_name": item.get("place name"),
            "state": item.get("state"),
            "state_abbreviation": item.get("state abbreviation"),
            "latitude": item.get("latitude"),
            "longitude": item.get("longitude"),
        })
    return _ok("zippopotam", country=code, postal=cep, found=bool(places),
               post_code=data.get("post code"), country_name=data.get("country"),
               places=places)
