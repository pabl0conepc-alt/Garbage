"""CYBINT — inteligência cibernética a partir de fontes públicas e passivas.

Cobre reputação de indicadores (ThreatMiner, StopForumSpam, SURBL, URIBL,
Spamhaus DBL/ZEN, Team Cymru MHR, Talos, Filescan.io), feeds e blocklists
sincronizados localmente (Phishing.Database, FireHOL, IPsum, Blocklist.de,
CINS Army, Emerging Threats Open, MISP warninglists/galaxy), CVE e
vulnerabilidades (CVE.org, CVEFeed.io, Project Zero, Debian/Arch/Gentoo/
Alpine, MSRC, Mozilla MFSA, CISA, OWASP, endoflife.date, SSVC, VERIS e
bases de advisories por ecossistema), e taxonomias e regras de detecção
(MITRE ATT&CK, CAPEC, CWE, D3FEND, CAR, ATLAS, Sigma, YARA Forge,
signature-base, Nuclei, Elastic, Atomic Red Team, LOLBAS, GTFOBins,
LOLDrivers e metadados de módulos Metasploit).

Limitação LGPD: este módulo só consulta fontes públicas de indicadores
técnicos — IPs, domínios, URLs, hashes, CVEs, pacotes e regras de
detecção. Não trata dado pessoal além do estritamente necessário para
confirmar exposição (o StopForumSpam devolve só a reputação anti-spam
de um IP, e-mail ou username consultado, sem entregar conteúdo de
vazamento). Nada de doxxing, nada de busca facial, nada de dado de
breach usado para identificar pessoa, nada de varredura agressiva e
nada de acesso não autorizado. O download de amostra de malware é
proibido aqui: só metadados e relatórios públicos. A submissão ao
Filescan.io só acontece com ``allow_submit=True`` explícito do
operador e só para amostras ou URLs já públicas ou autorizadas.
Chaves de API são lidas só de variáveis de ambiente e nunca fixadas
no código. A função do Vulnesis (``cybint_fetch_vulnesis_vdb``) NÃO
foi implementada: a VDB API v2 passou a exigir credencial
(``Authorization: ApiKey``) em todas as rotas de consulta — a oferta
"sem chave, 50/dia" do manifesto refere-se à v1, descontinuada.
"""

from __future__ import annotations

import csv
import gzip
import io
import ipaddress
import json
import os
import re
import socket
import sqlite3
import tarfile
import zipfile
from typing import Any, Callable
from urllib.parse import quote, urlencode, urlsplit
from xml.etree import ElementTree as ET

try:
    import tomllib
except ImportError:  # Python 3.10
    tomllib = None  # type: ignore[assignment]

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError, NetworkPolicyError
from ..offline_guard import assert_network_allowed as _assert_network_allowed

FETCH: Callable[..., FetchResult] = net.fetch

# ---------------------------------------------------------------------------
# Constantes

_MAX_TEXT_BYTES = 2_000_000
_MAX_FEED_BYTES = 4_000_000
_MAX_BULK_BYTES = 32_000_000
_MAX_FEED_ENTRIES = 10_000
_MAX_CSV_ROWS = 5_000

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_URL_RE = re.compile(r"^https?://", re.IGNORECASE)

# Códigos de resposta DNS das blocklists (último octeto do 127.0.0.x).
_SURBL_CODES = {
    2: "phishing",
    4: "malware",
    8: "abuse",
    16: "cracked",
    32: "phishing",
    64: "malware",
    128: "abuse",
}
_URIBL_CODES = {
    2: "black",
    4: "grey",
    8: "red",
}
_SPAMHAUS_DBL_CODES = {
    2: "spam",
    3: "malware",
    4: "botnet_cc",
    5: "abused_legit",
    6: "phishing",
    102: "abused_legit_spam",
    103: "abused_legit_phishing",
    104: "abused_legit_malware",
    105: "abused_legit_botnet_cc",
    106: "abused_legit_other",
}
_SPAMHAUS_ZEN_CODES = {
    2: "SBL",
    3: "SBL_CSS",
    4: "XBL",
    10: "PBL",
    11: "PBL",
}

_THREATMINER_RT = {
    "whois": 1,
    "passivedns": 2,
    "uris": 3,
    "samples": 4,
    "ssl": 5,
    "subdomains": 6,
}


# ---------------------------------------------------------------------------
# Validação de entrada local (levanta ValidationError)


def _require_text(value: Any, label: str) -> str:
    """Exige texto não vazio e devolve a versão sem espaços nas bordas."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{label} vazio ou inválido")
    return value.strip()


def _validate_ip(value: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Valida um endereço IP (v4 ou v6)."""
    text = _require_text(value, "endereço IP")
    try:
        return ipaddress.ip_address(text)
    except ValueError as exc:
        raise ValidationError(f"endereço IP inválido: {value!r}") from exc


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


def _validate_hash(value: Any, lengths: tuple[int, ...] = (32, 40, 64)) -> str:
    """Valida um hash hexadecimal (MD5, SHA-1 ou SHA-256 por padrão)."""
    text = _require_text(value, "hash").lower()
    if len(text) not in lengths or not _HEX_RE.match(text):
        raise ValidationError(
            f"hash inválido: {value!r} (esperado hexadecimal MD5, SHA-1 ou SHA-256)"
        )
    return text


def _validate_email(value: Any) -> str:
    """Valida um e-mail e devolve em minúsculas."""
    text = _require_text(value, "e-mail").lower()
    if not _EMAIL_RE.match(text):
        raise ValidationError(f"e-mail inválido: {value!r}")
    return text


def _validate_cve(value: Any) -> str:
    """Valida um identificador CVE e devolve em maiúsculas."""
    text = _require_text(value, "CVE").upper()
    if not _CVE_RE.match(text):
        raise ValidationError(f"CVE inválido: {value!r} (esperado CVE-AAAA-NNNN)")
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


def _api_key(env_name: str, source: str) -> tuple[str | None, dict[str, Any] | None]:
    """Lê a chave de API da variável de ambiente (nunca fixa no código)."""
    key = os.environ.get(env_name)
    if not key:
        return None, _fail(
            source,
            f"chave de API ausente: defina a variável de ambiente {env_name}",
        )
    return key, None


def _as_list(value: Any) -> list[Any]:
    """Normaliza lista, dict de valores ou escalar em lista."""
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        return list(value.values())
    if value is None:
        return []
    return [value]


# ---------------------------------------------------------------------------
# DNS (blocklists por DNS) e utilitários locais


def _dns_resolve(
    name: str,
    zone: str,
    resolver: Callable[[str, int], Any] | None = None,
) -> list[str]:
    """Resolve ``name`` via DNS e devolve os IPs; vazio quando não listado.

    O ``resolver`` injetável (padrão ``socket.getaddrinfo``) permite
    testar sem rede ao vivo. Com o resolver real, o ``offline_guard``
    é consultado antes de qualquer saída de rede.
    """
    if resolver is None:
        _assert_network_allowed(f"dns:{zone}")
        resolver = socket.getaddrinfo
    try:
        infos = resolver(name, 0)
    except (socket.gaierror, OSError):
        return []
    addresses: list[str] = []
    for info in infos:
        sockaddr = info[4] if len(info) > 4 else None
        if sockaddr and sockaddr[0] not in addresses:
            addresses.append(str(sockaddr[0]))
    return addresses


def _dns_blocklist_check(
    source: str,
    zone: str,
    query_name: str,
    codes: dict[int, str],
    *,
    target: str,
    resolver: Callable[[str, int], Any] | None = None,
) -> dict[str, Any]:
    """Consulta genérica de blocklist por DNS (SURBL, URIBL, Spamhaus)."""
    addresses = _dns_resolve(query_name, zone, resolver)
    matches: list[dict[str, Any]] = []
    for address in addresses:
        try:
            last = int(address.rsplit(".", 1)[1])
        except (ValueError, IndexError):
            continue
        reason = codes.get(last)
        if reason is None:
            continue
        matches.append({"address": address, "code": last, "reason": reason})
    return _success(
        source,
        None,
        target=target,
        listed=bool(matches),
        matches=matches,
    )


def _parse_ip_feed(text: str, limit: int) -> list[str]:
    """Parseia um feed de texto com um IP ou CIDR por linha."""
    entries: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        token = line.split()[0].strip()
        try:
            ipaddress.ip_network(token, strict=False)
        except ValueError:
            continue
        entries.append(token)
        if len(entries) >= limit:
            break
    return entries


def _ip_in_entries(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    entries: Any,
) -> list[str]:
    """Casa um IP contra entradas (IP exato ou CIDR); devolve as que casaram."""
    matched: list[str] = []
    if isinstance(entries, dict):
        entries = entries.get("entries") or entries.get("ips") or []
    if not isinstance(entries, (list, tuple, set)):
        raise ValidationError("as entradas precisam ser uma lista de IPs/CIDRs")
    for item in entries:
        token = item.get("ip") if isinstance(item, dict) else item
        if not isinstance(token, str):
            continue
        token = token.strip()
        try:
            network = ipaddress.ip_network(token, strict=False)
        except ValueError:
            continue
        if address in network:
            matched.append(token)
    return matched


def _local_ip_check(
    source: str, ip: str, entries: Any
) -> dict[str, Any]:
    """Verifica um IP contra uma lista local já sincronizada (sem rede)."""
    address = _validate_ip(ip)
    matched = _ip_in_entries(address, entries)
    return _success(source, None, ip=str(address), listed=bool(matched), matches=matched)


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
    """Devolve a árvore recursiva de um repositório GitHub (API pública).

    Retorna ``(arquivos, erro, branch)``; ``arquivos`` é a lista de
    entradas ``{"path": ..., "type": ...}``.
    """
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
    truncated = bool(payload.get("truncated"))
    if truncated:
        entries.append({"path": "__TRUNCATED__", "type": "note"})
    return entries, None, branch


def _github_raw(
    source: str,
    owner: str,
    repo: str,
    branch: str,
    path: str,
    fetcher: Callable[..., FetchResult] | None = None,
    max_bytes: int = _MAX_TEXT_BYTES,
) -> tuple[bytes | None, dict[str, Any] | None]:
    """Baixa um arquivo bruto de um repositório GitHub."""
    result, err = _call(
        source,
        f"https://raw.githubusercontent.com/{owner}/{repo}/"
        f"{quote(branch, safe='')}/{quote(path, safe='/')}",
        hosts=("raw.githubusercontent.com",),
        max_bytes=max_bytes,
        not_found_ok=True,
        fetcher=fetcher,
    )
    if err is not None:
        return None, err
    if result is None:
        return None, None
    return result.body, None


def _yaml_scalar(text: str, key: str) -> str:
    """Extrai um escalar simples ``chave: valor`` (ou ``chave = "valor"``) de um YAML/TOML."""
    pattern = re.compile(rf"^{re.escape(key)}\s*[:=]\s*(.+?)\s*$", re.MULTILINE)
    match = pattern.search(text)
    if not match:
        return ""
    value = match.group(1).strip().strip("'\"").rstrip(",").strip()
    return value.strip("'\"")


def _yaml_block(text: str, key: str) -> dict[str, str]:
    """Extrai um bloco YAML ``chave:`` de um nível (``sub: valor``)."""
    pattern = re.compile(rf"^{re.escape(key)}:\s*\n((?:[ \t]+\S.*\n?)+)", re.MULTILINE)
    match = pattern.search(text)
    out: dict[str, str] = {}
    if not match:
        return out
    for line in match.group(1).splitlines():
        item = re.match(r"^\s+([^:#]+):\s*(.+?)\s*$", line)
        if item:
            out[item.group(1).strip()] = item.group(2).strip().strip("'\"")
    return out


def _parse_rss(text: str, limit: int) -> list[dict[str, Any]]:
    """Parseia RSS 2.0 ou Atom e devolve itens (título, link, data)."""
    items: list[dict[str, Any]] = []
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return items
    for entry in root.iter():
        tag = entry.tag.rsplit("}", 1)[-1]
        if tag not in ("item", "entry"):
            continue
        data: dict[str, Any] = {"title": "", "link": "", "date": "", "summary": ""}
        for child in entry:
            name = child.tag.rsplit("}", 1)[-1]
            if name in ("title", "pubDate", "published", "updated", "description", "summary"):
                data["title" if name == "title" else "date" if name in ("pubDate", "published", "updated") else "summary"] = (child.text or "").strip()
            elif name == "link":
                href = (child.get("href") or "").strip()
                data["link"] = href or (child.text or "").strip()
        items.append(data)
        if len(items) >= limit:
            break
    return items


def _parse_html_links(text: str, limit: int) -> list[dict[str, Any]]:
    """Extrai links com título de um HTML de resultados de busca."""
    results: list[dict[str, Any]] = []
    seen: set[str] = set()
    for match in re.finditer(
        r'<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>', text, re.IGNORECASE | re.DOTALL
    ):
        href = match.group(1).strip()
        title = re.sub(r"<[^>]+>", "", match.group(2)).strip()
        if not href or href.startswith(("#", "javascript:")) or href in seen:
            continue
        if not title:
            continue
        seen.add(href)
        results.append({"title": title, "url": href})
        if len(results) >= limit:
            break
    return results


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

# ---------------------------------------------------------------------------
# Grupo A — IOCs e reputação


def cybint_check_ioc_threatminer(
    indicator: str,
    kind: str = "domain",
    report_type: str = "whois",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Consulta domínio, host, amostra, certificado ou DNS passivo no ThreatMiner.

    ``kind`` é ``domain``, ``host`` ou ``sample``; ``report_type`` é
    ``whois``, ``passivedns``, ``uris``, ``samples``, ``ssl`` ou
    ``subdomains`` (nem todo tipo existe para todo ``kind``).
    """
    target = _require_text(indicator, "indicador")
    kind = _require_text(kind, "tipo").lower()
    if kind not in ("domain", "host", "sample"):
        raise ValidationError("kind precisa ser 'domain', 'host' ou 'sample'")
    report = _require_text(report_type, "tipo de relatório").lower()
    if report not in _THREATMINER_RT:
        raise ValidationError(
            "report_type precisa ser whois, passivedns, uris, samples, ssl ou subdomains"
        )
    rt = _THREATMINER_RT[report]
    url = (
        f"https://api.threatminer.org/v2/{kind}.php?"
        + urlencode({"q": target, "rt": rt})
    )
    result, err = _call(
        "threatminer", url, hosts=("api.threatminer.org",), fetcher=fetcher
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "threatminer")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("threatminer", "a fonte devolveu uma resposta inesperada")
    if str(data.get("status_code")) != "200":
        return _fail(
            "threatminer",
            f"a fonte respondeu status_code={data.get('status_code')!r}",
        )
    return _success(
        "threatminer",
        result,
        indicator=target,
        kind=kind,
        report_type=report,
        results=data.get("results") or [],
    )


def cybint_check_ip_stopforumspam(
    value: str,
    value_type: str = "ip",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Reputação de IP, e-mail ou username (spam) no StopForumSpam.

    ``value_type`` é ``ip``, ``email`` ou ``username``. Devolve se o
    valor aparece nas denúncias, a frequência e a última ocorrência.
    """
    kind = _require_text(value_type, "tipo de valor").lower()
    if kind not in ("ip", "email", "username"):
        raise ValidationError("value_type precisa ser 'ip', 'email' ou 'username'")
    if kind == "ip":
        target = str(_validate_ip(value))
    elif kind == "email":
        target = _validate_email(value)
    else:
        target = _require_text(value, "username")
    url = "https://api.stopforumspam.org/api?" + urlencode(
        {kind: target, "json": ""}
    )
    result, err = _call(
        "stopforumspam", url, hosts=("api.stopforumspam.org",), fetcher=fetcher
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "stopforumspam")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("stopforumspam", "a fonte devolveu uma resposta inesperada")
    if not data.get("success"):
        return _fail("stopforumspam", "a fonte respondeu success=0")
    entry = data.get(kind)
    if not isinstance(entry, dict):
        return _fail("stopforumspam", "a fonte devolveu uma resposta inesperada")
    return _success(
        "stopforumspam",
        result,
        value=target,
        value_type=kind,
        appears=bool(entry.get("appears")),
        frequency=entry.get("frequency"),
        last_seen=entry.get("lastseen"),
        confidence=entry.get("confidence"),
    )


def cybint_check_domain_surbl(
    domain: str,
    resolver: Callable[[str, int], Any] | None = None,
) -> dict[str, Any]:
    """Consulta DNS ``multi.surbl.org`` para um domínio (uso não comercial)."""
    target = _validate_domain(domain)
    return _dns_blocklist_check(
        "surbl",
        "multi.surbl.org",
        f"{target}.multi.surbl.org",
        _SURBL_CODES,
        target=target,
        resolver=resolver,
    )


def cybint_check_domain_uribl(
    domain: str,
    resolver: Callable[[str, int], Any] | None = None,
) -> dict[str, Any]:
    """Consulta DNS ``multi.uribl.com`` para um domínio (uso não comercial)."""
    target = _validate_domain(domain)
    return _dns_blocklist_check(
        "uribl",
        "multi.uribl.com",
        f"{target}.multi.uribl.com",
        _URIBL_CODES,
        target=target,
        resolver=resolver,
    )


def cybint_check_domain_spamhaus_dbl(
    domain: str,
    resolver: Callable[[str, int], Any] | None = None,
) -> dict[str, Any]:
    """Consulta DNS DBL da Spamhaus para um domínio."""
    target = _validate_domain(domain)
    return _dns_blocklist_check(
        "spamhaus_dbl",
        "dbl.spamhaus.org",
        f"{target}.dbl.spamhaus.org",
        _SPAMHAUS_DBL_CODES,
        target=target,
        resolver=resolver,
    )


def cybint_check_ip_spamhaus_zen(
    ip: str,
    resolver: Callable[[str, int], Any] | None = None,
) -> dict[str, Any]:
    """Consulta DNS ZEN da Spamhaus para um IP (SBL + XBL + PBL)."""
    address = _validate_ip(ip)
    if address.version != 4:
        raise ValidationError("o ZEN da Spamhaus só aceita IPv4")
    reversed_ip = ".".join(reversed(str(address).split(".")))
    return _dns_blocklist_check(
        "spamhaus_zen",
        "zen.spamhaus.org",
        f"{reversed_ip}.zen.spamhaus.org",
        _SPAMHAUS_ZEN_CODES,
        target=str(address),
        resolver=resolver,
    )


def cybint_check_hash_cymru_mhr(
    file_hash: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Lookup de hash no Team Cymru Malware Hash Registry (HTTPS).

    Aceita MD5, SHA-1 ou SHA-256. Devolve se o hash é conhecido como
    malware, a última detecção e a porcentagem de antivírus que o
    sinalizaram. Uso gratuito não comercial.
    """
    digest = _validate_hash(file_hash, (32, 40, 64))
    algo = {32: "md5", 40: "sha1", 64: "sha256"}[len(digest)]
    result, err = _call(
        "cymru_mhr",
        f"https://hash.cymru.com/v2/{algo}/{digest}",
        hosts=("hash.cymru.com",),
        not_found_ok=True,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if result is None:
        return _success("cymru_mhr", None, found=False, hash=digest)
    data, err = _json_body(result, "cymru_mhr")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("cymru_mhr", "a fonte devolveu uma resposta inesperada")
    found = bool(data.get("last_seen") or data.get("detection") is not None)
    return _success(
        "cymru_mhr",
        result,
        found=found,
        hash=digest,
        last_seen=data.get("last_seen") or data.get("lastSeen"),
        detection=data.get("detection"),
        detection_percent=data.get("detection_percent"),
    )


def cybint_check_url_talos_reputation(
    indicator: str,
    verdict: str | None = None,
) -> dict[str, Any]:
    """Monta a consulta do Talos Reputation Center (não há API pública).

    Devolve a URL de consulta para o operador abrir no navegador e,
    quando informado, registra o veredito consultado manualmente
    (``malicious``, ``suspicious``, ``clean`` ou ``unknown``).
    Nenhuma rede é feita: o Talos não oferece API e automatizar
    scraping contra o ToS dele está fora do escopo.
    """
    target = _require_text(indicator, "indicador")
    manual = None
    if verdict is not None:
        manual = _require_text(verdict, "veredito").lower()
        if manual not in ("malicious", "suspicious", "clean", "unknown"):
            raise ValidationError(
                "veredito precisa ser malicious, suspicious, clean ou unknown"
            )
    url = "https://talosintelligence.com/reputation_center/lookup?search=" + quote(
        target, safe=""
    )
    return _success(
        "talos",
        None,
        indicator=target,
        lookup_url=url,
        manual_verdict=manual,
        note="o Talos não tem API pública; abra a URL e registre o veredito",
    )


def cybint_check_indicator_filescan(
    indicator: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Reputação e busca de relatórios públicos por hash ou URL no Filescan.io.

    A chave é opcional (``FILESCAN_API_KEY``); sem ela, a API pública
    devolve só relatórios já públicos. Nunca envia amostra aqui.
    """
    target = _require_text(indicator, "indicador")
    key = os.environ.get("FILESCAN_API_KEY")
    headers: dict[str, str] = {}
    if key:
        headers["X-Api-Key"] = key
    result, err = _call(
        "filescan",
        f"https://www.filescan.io/api/scan/{quote(target, safe='')}/report",
        hosts=("www.filescan.io",),
        headers=headers or None,
        not_found_ok=True,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if result is None:
        return _success("filescan", None, found=False, indicator=target)
    data, err = _json_body(result, "filescan")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("filescan", "a fonte devolveu uma resposta inesperada")
    return _success(
        "filescan",
        result,
        found=True,
        indicator=target,
        verdict=data.get("verdict"),
        tags=data.get("tags") or [],
        flow_id=data.get("flowId") or data.get("flow_id"),
        report=data,
    )


def cybint_check_ip_firehol(ip: str, entries: Any) -> dict[str, Any]:
    """Verifica um IP contra as listas FireHOL sincronizadas localmente."""
    return _local_ip_check("firehol", ip, entries)


def cybint_check_ip_ipsum(ip: str, entries: Any) -> dict[str, Any]:
    """Verifica um IP contra as listas IPsum sincronizadas localmente."""
    return _local_ip_check("ipsum", ip, entries)


def cybint_check_ip_blocklistde(ip: str, entries: Any) -> dict[str, Any]:
    """Verifica um IP contra a lista Blocklist.de sincronizada localmente."""
    return _local_ip_check("blocklistde", ip, entries)


def cybint_check_ip_cins_army(ip: str, entries: Any) -> dict[str, Any]:
    """Verifica um IP contra a CINS Army list sincronizada localmente."""
    return _local_ip_check("cins_army", ip, entries)


def cybint_aggregate_ioc_verdict(
    indicator: str, verdicts: list[dict[str, Any]]
) -> dict[str, Any]:
    """Agrega vereditos de IOC num score único (0–100) com justificativa.

    Cada veredito é um dict com ``source`` e ``listed``/``found``
    (bool) e, opcionalmente, ``weight`` (1–5, padrão 1). O score é a
    fração ponderada de fontes que listaram o indicador. Não faz rede.
    """
    target = _require_text(indicator, "indicador")
    if not isinstance(verdicts, (list, tuple)):
        raise ValidationError("verdicts precisa ser uma lista")
    if not verdicts:
        raise ValidationError("a lista de vereditos está vazia")
    total_weight = 0
    listed_weight = 0
    sources_listed: list[str] = []
    sources_clean: list[str] = []
    for item in verdicts:
        if not isinstance(item, dict) or not item.get("source"):
            raise ValidationError("cada veredito precisa ter 'source'")
        weight = item.get("weight", 1)
        if isinstance(weight, bool) or not isinstance(weight, int) or not 1 <= weight <= 5:
            raise ValidationError("weight precisa ser um inteiro entre 1 e 5")
        listed = bool(item.get("listed", item.get("found", False)))
        total_weight += weight
        if listed:
            listed_weight += weight
            sources_listed.append(str(item["source"]))
        else:
            sources_clean.append(str(item["source"]))
    score = round(100 * listed_weight / total_weight) if total_weight else 0
    if score >= 70:
        level = "malicioso"
    elif score >= 40:
        level = "suspeito"
    elif score > 0:
        level = "indício fraco"
    else:
        level = "limpo"
    return _success(
        "cybint_aggregator",
        None,
        indicator=target,
        score=score,
        level=level,
        sources_listed=sources_listed,
        sources_clean=sources_clean,
        justification=(
            f"{len(sources_listed)} de {len(verdicts)} fontes listaram o indicador"
            f" ({listed_weight}/{total_weight} em peso)"
        ),
    )


def cybint_submit_filescan(
    url: str | None = None,
    file_bytes: bytes | None = None,
    filename: str | None = None,
    *,
    allow_submit: bool = False,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Submete uma URL ou amostra ao Filescan.io (só públicas ou autorizadas).

    Exige ``allow_submit=True`` explícito do operador e a chave
    ``FILESCAN_API_KEY``. Nunca envie arquivo com dado pessoal,
    credencial ou dado sensível de terceiro. Devolve o id do relatório.
    """
    if not allow_submit:
        raise ValidationError(
            "submissão desativada: passe allow_submit=True para enviar ao Filescan.io"
        )
    key, err = _api_key("FILESCAN_API_KEY", "filescan")
    if err is not None:
        return err
    assert key is not None
    boundary = "----garbeige-filescan-boundary"
    parts: list[bytes] = []
    if url is not None:
        target = _validate_url(url)
        parts.append(
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"url\"\r\n\r\n{target}\r\n".encode("utf-8")
        )
    elif file_bytes is not None:
        if not isinstance(file_bytes, (bytes, bytearray)) or not file_bytes:
            raise ValidationError("file_bytes precisa ser bytes não vazios")
        if len(file_bytes) > 10_000_000:
            raise ValidationError("a amostra excede 10 MB")
        name = _require_text(filename or "sample.bin", "filename")
        parts.append(
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n"
            "Content-Type: application/octet-stream\r\n\r\n".encode("utf-8")
            + bytes(file_bytes)
            + b"\r\n"
        )
    else:
        raise ValidationError("informe url ou file_bytes para submeter")
    parts.append(f"--{boundary}--\r\n".encode("utf-8"))
    body = b"".join(parts)
    result, err = _call(
        "filescan",
        "https://www.filescan.io/api/scan/submit",
        hosts=("www.filescan.io",),
        method="POST",
        headers={
            "X-Api-Key": key,
            "Content-Type": f"multipart/form-data; boundary={boundary}",
        },
        body=body,
        timeout=60.0,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "filescan")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("filescan", "a fonte devolveu uma resposta inesperada")
    return _success(
        "filescan",
        result,
        flow_id=data.get("flowId") or data.get("flow_id"),
        report_url=data.get("report_url"),
        submitted_url=url,
        submitted_filename=filename,
    )

# ---------------------------------------------------------------------------
# Grupo B — Feeds e blocklists: sincronização local


def cybint_sync_phishing_database(
    kinds: tuple[str, ...] = ("domains",),
    db_path: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Baixa o Phishing.Database (ACTIVE/INACTIVE) e indexa em SQLite.

    ``kinds`` escolhe entre ``domains`` e ``urls``; cada um baixa os
    arquivos ACTIVE e INACTIVE. Com ``db_path``, grava as entradas na
    tabela ``phishing_database``; sem ele, devolve só as contagens.
    """
    valid = {"domains", "urls"}
    chosen = tuple(k.lower() for k in kinds)
    if not chosen or any(k not in valid for k in chosen):
        raise ValidationError("kinds precisa conter 'domains' e/ou 'urls'")
    total = 0
    files: dict[str, int] = {}
    all_rows: list[tuple[str, str, str]] = []
    for kind in chosen:
        prefix = "phishing-domains" if kind == "domains" else "phishing-URLs"
        for state in ("ACTIVE", "INACTIVE"):
            filename = f"{prefix}-{state}.txt"
            result, err = _call(
                "phishing_database",
                f"https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/{filename}",
                hosts=("raw.githubusercontent.com",),
                max_bytes=_MAX_BULK_BYTES,
                timeout=60.0,
                fetcher=fetcher,
            )
            if err is not None:
                return err
            assert result is not None
            text, err = _text_body(result, "phishing_database")
            if err is not None:
                return err
            entries = [
                line.strip()
                for line in text.splitlines()
                if line.strip() and not line.startswith("#")
            ][: _MAX_CSV_ROWS * 10]
            files[filename] = len(entries)
            total += len(entries)
            all_rows.extend((entry, kind, state) for entry in entries)
    if db_path:
        _sqlite_store(
            db_path, "phishing_database", ["value", "kind", "state"], all_rows
        )
    return _success(
        "phishing_database", None, files=files, total=total, db_path=db_path
    )


def cybint_sync_firehol_lists(
    lists: tuple[str, ...] = ("firehol_level1",),
    db_path: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Baixa e atualiza as listas FireHOL selecionadas (``.netset``)."""
    if not lists:
        raise ValidationError("lists está vazia")
    per_list: dict[str, int] = {}
    for name in lists:
        clean = _require_text(name, "nome da lista")
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", clean):
            raise ValidationError(f"nome de lista inválido: {name!r}")
        result, err = _call(
            "firehol",
            f"https://iplists.firehol.org/files/{clean}.netset",
            hosts=("iplists.firehol.org",),
            max_bytes=_MAX_FEED_BYTES,
            fetcher=fetcher,
        )
        if err is not None:
            return err
        assert result is not None
        text, err = _text_body(result, "firehol")
        if err is not None:
            return err
        entries = _parse_ip_feed(text, _MAX_FEED_ENTRIES)
        per_list[clean] = len(entries)
        if db_path:
            _sqlite_store(
                db_path,
                "firehol_lists",
                ["list", "value"],
                [(clean, entry) for entry in entries],
            )
    return _success(
        "firehol", None, lists=per_list, total=sum(per_list.values()), db_path=db_path
    )


def cybint_sync_ipsum_lists(
    db_path: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Baixa e atualiza as listas IPsum (``ipsum.txt`` com contagem)."""
    result, err = _call(
        "ipsum",
        "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
        hosts=("raw.githubusercontent.com",),
        max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    text, err = _text_body(result, "ipsum")
    if err is not None:
        return err
    entries: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        try:
            ipaddress.ip_network(parts[0], strict=False)
        except (ValueError, IndexError):
            continue
        entries.append(
            {"ip": parts[0], "lists": int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 1}
        )
        if len(entries) >= _MAX_FEED_ENTRIES:
            break
    if db_path:
        _sqlite_store(
            db_path,
            "ipsum_lists",
            ["ip", "lists"],
            [(e["ip"], e["lists"]) for e in entries],
        )
    return _success("ipsum", None, entries=entries[:100], count=len(entries), db_path=db_path)


def cybint_sync_blocklistde(
    db_path: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Baixa e atualiza a lista Blocklist.de (``all.txt``)."""
    result, err = _call(
        "blocklistde",
        "https://lists.blocklist.de/lists/all.txt",
        hosts=("lists.blocklist.de",),
        max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    text, err = _text_body(result, "blocklistde")
    if err is not None:
        return err
    entries = _parse_ip_feed(text, _MAX_FEED_ENTRIES)
    if db_path:
        _sqlite_store(db_path, "blocklistde", ["ip"], [(e,) for e in entries])
    return _success("blocklistde", None, count=len(entries), entries=entries[:100], db_path=db_path)


def cybint_sync_cins_army(
    db_path: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Baixa e atualiza a CINS Army list (``ci-badguys.txt``)."""
    result, err = _call(
        "cins_army",
        "https://cinsscore.com/list/ci-badguys.txt",
        hosts=("cinsscore.com",),
        max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    text, err = _text_body(result, "cins_army")
    if err is not None:
        return err
    entries = _parse_ip_feed(text, _MAX_FEED_ENTRIES)
    if db_path:
        _sqlite_store(db_path, "cins_army", ["ip"], [(e,) for e in entries])
    return _success("cins_army", None, count=len(entries), entries=entries[:100], db_path=db_path)


def _parse_suricata_rules(text: str, limit: int) -> list[dict[str, Any]]:
    """Parseia regras Suricata (``alert ... (msg:"..."; sid:N; ...)``)."""
    rules: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or not line.startswith("alert"):
            continue
        sid = re.search(r"\bsid\s*:\s*(\d+)", line)
        msg = re.search(r'\bmsg\s*:\s*"([^"]*)"', line)
        classtype = re.search(r"\bclasstype\s*:\s*([^;]+)", line)
        rules.append(
            {
                "sid": int(sid.group(1)) if sid else None,
                "msg": msg.group(1) if msg else "",
                "classtype": classtype.group(1).strip() if classtype else "",
                "rule": line,
            }
        )
        if len(rules) >= limit:
            break
    return rules


def cybint_sync_etopen_rules(
    db_path: str | None = None,
    limit: int = 10000,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Baixa o ruleset Emerging Threats Open (Suricata) e indexa por SID/classe."""
    count = _validate_limit(limit, "limit", 50000, 10000)
    result, err = _call(
        "etopen",
        "https://rules.emergingthreats.net/open/suricata-6.0/emerging.rules.tar.gz",
        hosts=("rules.emergingthreats.net",),
        max_bytes=_MAX_BULK_BYTES,
        timeout=60.0,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    try:
        tar = tarfile.open(fileobj=io.BytesIO(result.body), mode="r:gz")
    except (tarfile.TarError, OSError):
        return _fail("etopen", "o ruleset baixado não é um tar.gz válido")
    rules: list[dict[str, Any]] = []
    with tar:
        for member in tar.getmembers():
            if not member.isfile() or not member.name.endswith(".rules"):
                continue
            handle = tar.extractfile(member)
            if handle is None:
                continue
            text = handle.read().decode("utf-8", errors="replace")
            rules.extend(_parse_suricata_rules(text, count - len(rules)))
            if len(rules) >= count:
                break
    if db_path:
        _sqlite_store(
            db_path,
            "etopen_rules",
            ["sid", "msg", "classtype"],
            [(r["sid"], r["msg"], r["classtype"]) for r in rules],
        )
    by_class: dict[str, int] = {}
    for rule in rules:
        by_class[rule["classtype"] or "sem-classe"] = by_class.get(rule["classtype"] or "sem-classe", 0) + 1
    return _success(
        "etopen", result, rules=rules[:100], count=len(rules), by_class=by_class, db_path=db_path
    )


def cybint_sync_misp_warninglists(
    db_path: str | None = None,
    max_lists: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Sincroniza os MISP warninglists (GitHub) para o banco local."""
    count = _validate_limit(max_lists, "max_lists", 200, 20)
    entries, err, branch = _github_tree("misp_warninglists", "MISP", "misp-warninglists", fetcher)
    if err is not None:
        return err
    lists = [
        e["path"] for e in entries
        if e.get("type") == "blob" and e.get("path", "").startswith("lists/")
        and e.get("path", "").endswith("/list.json")
    ]
    indexed: list[dict[str, Any]] = []
    total_values = 0
    for path in lists[:count]:
        body, ferr = _github_raw("misp_warninglists", "MISP", "misp-warninglists", branch, path, fetcher)
        if ferr is not None:
            return ferr
        if body is None:
            continue
        try:
            data = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        values = data.get("list") or []
        total_values += len(values) if isinstance(values, list) else 0
        indexed.append(
            {
                "name": str(data.get("name") or path),
                "type": str(data.get("type") or ""),
                "values": len(values) if isinstance(values, list) else 0,
            }
        )
    if db_path:
        _sqlite_store(
            db_path,
            "misp_warninglists",
            ["name", "type", "values"],
            [(i["name"], i["type"], i["values"]) for i in indexed],
        )
    return _success(
        "misp_warninglists",
        None,
        lists_total=len(lists),
        lists_indexed=len(indexed),
        values_total=total_values,
        lists=indexed,
        db_path=db_path,
    )


def cybint_sync_misp_galaxy(
    db_path: str | None = None,
    max_clusters: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Sincroniza os clusters MISP Galaxy (GitHub) para o banco local."""
    count = _validate_limit(max_clusters, "max_clusters", 500, 20)
    entries, err, branch = _github_tree("misp_galaxy", "MISP", "misp-galaxy", fetcher)
    if err is not None:
        return err
    clusters = [
        e["path"] for e in entries
        if e.get("type") == "blob" and e.get("path", "").startswith("clusters/")
        and e.get("path", "").endswith(".json")
    ]
    indexed: list[dict[str, Any]] = []
    total_values = 0
    for path in clusters[:count]:
        body, ferr = _github_raw("misp_galaxy", "MISP", "misp-galaxy", branch, path, fetcher)
        if ferr is not None:
            return ferr
        if body is None:
            continue
        try:
            data = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        values = data.get("values") or []
        total_values += len(values) if isinstance(values, list) else 0
        indexed.append(
            {
                "name": str(data.get("name") or path),
                "type": str(data.get("type") or ""),
                "values": len(values) if isinstance(values, list) else 0,
            }
        )
    if db_path:
        _sqlite_store(
            db_path,
            "misp_galaxy",
            ["name", "type", "values"],
            [(i["name"], i["type"], i["values"]) for i in indexed],
        )
    return _success(
        "misp_galaxy",
        None,
        clusters_total=len(clusters),
        clusters_indexed=len(indexed),
        values_total=total_values,
        clusters=indexed,
        db_path=db_path,
    )


def cybint_match_ioc_against_feeds(
    indicator: str, feeds: dict[str, Any]
) -> dict[str, Any]:
    """Casa um indicador contra todos os feeds locais sincronizados.

    ``feeds`` mapeia nome do feed → entradas (lista de IPs/CIDRs,
    domínios ou hashes, ou o dict devolvido pelas funções ``sync``).
    Não faz rede.
    """
    target = _require_text(indicator, "indicador")
    if not isinstance(feeds, dict) or not feeds:
        raise ValidationError("feeds precisa ser um dict não vazio")
    matches: dict[str, list[str]] = {}
    kind = "hash" if _HEX_RE.match(target) and len(target) in (32, 40, 64) else None
    address = None
    if kind is None:
        try:
            address = ipaddress.ip_address(target)
        except ValueError:
            address = None
    for name, entries in feeds.items():
        if isinstance(entries, dict):
            raw = entries.get("entries") or entries.get("ips") or []
        else:
            raw = entries
        if not isinstance(raw, (list, tuple, set)):
            continue
        hits: list[str] = []
        for item in raw:
            token = item.get("ip") or item.get("value") if isinstance(item, dict) else item
            if not isinstance(token, str):
                continue
            token = token.strip()
            if kind == "hash":
                if token.lower() == target.lower():
                    hits.append(token)
            elif address is not None:
                try:
                    if address in ipaddress.ip_network(token, strict=False):
                        hits.append(token)
                except ValueError:
                    continue
            else:
                lowered = target.lower()
                if token.lower() == lowered or lowered.endswith("." + token.lower()):
                    hits.append(token)
        if hits:
            matches[str(name)] = hits
    return _success(
        "cybint_feeds",
        None,
        indicator=target,
        matched=bool(matches),
        feeds=matches,
        verdict="listado" if matches else "não listado nos feeds locais",
    )

# ---------------------------------------------------------------------------
# Grupo C — CVE, vulnerabilidades, advisories e priorização


def cybint_fetch_cve_org_record(
    cve_id: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Busca o registro CVE em JSON 5.1 na API pública do CVE Program.

    Usa o espelho público ``cveawg.mitre.org`` (mesma base do
    ``services.cve.org``), sem chave. Devolve descrição, CWE,
    referências e CNA.
    """
    cve = _validate_cve(cve_id)
    result, err = _call(
        "cve_org",
        f"https://cveawg.mitre.org/api/cve/{cve}",
        hosts=("cveawg.mitre.org",),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "cve_org")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("cve_org", "a fonte devolveu uma resposta inesperada")
    record = data.get("cveMetadata") or {}
    containers = data.get("containers") or {}
    cna = containers.get("cna") if isinstance(containers, dict) else {}
    descriptions = []
    if isinstance(cna, dict):
        for item in _as_list(cna.get("descriptions")):
            if isinstance(item, dict) and item.get("value"):
                descriptions.append(str(item["value"]))
    return _success(
        "cve_org",
        result,
        cve_id=cve,
        state=record.get("state"),
        descriptions=descriptions,
        cwe_ids=[
            str(d.get("cweId"))
            for d in _as_list(cna.get("problemTypes")) if isinstance(d, dict) and d.get("cweId")
        ] if isinstance(cna, dict) else [],
        references=[
            str(r.get("url"))
            for r in _as_list(cna.get("references")) if isinstance(r, dict) and r.get("url")
        ] if isinstance(cna, dict) else [],
        assigner=record.get("assignerShortName"),
        date_published=record.get("datePublished"),
        record=data,
    )


def cybint_search_cve_org(
    keyword: str | None = None,
    cwe_id: str | None = None,
    product: str | None = None,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca CVE.org por palavra-chave, CWE ou produto (API pública)."""
    count = _validate_limit(limit, "limit", 100, 10)
    params: dict[str, str] = {"resultsPerPage": str(count)}
    if keyword:
        params["keywordSearch"] = _require_text(keyword, "palavra-chave")
    if cwe_id:
        params["cweId"] = _require_text(cwe_id, "CWE").upper()
    if product:
        params["product"] = _require_text(product, "produto")
    if len(params) == 1:
        raise ValidationError("informe keyword, cwe_id ou product para buscar")
    url = "https://cveawg.mitre.org/api/cve?" + urlencode(params)
    result, err = _call(
        "cve_org", url, hosts=("cveawg.mitre.org",), fetcher=fetcher
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "cve_org")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("cve_org", "a fonte devolveu uma resposta inesperada")
    records = data.get("cveRecords") or []
    summaries: list[dict[str, Any]] = []
    for record in _as_list(records):
        if not isinstance(record, dict):
            continue
        meta = record.get("cveMetadata") or {}
        cna = (record.get("containers") or {}).get("cna") or {}
        descriptions = [
            str(d.get("value"))
            for d in _as_list(cna.get("descriptions"))
            if isinstance(d, dict) and d.get("value")
        ]
        summaries.append(
            {
                "cve_id": meta.get("cveId"),
                "state": meta.get("state"),
                "description": descriptions[0] if descriptions else "",
                "date_published": meta.get("datePublished"),
            }
        )
    return _success(
        "cve_org",
        result,
        total=data.get("totalCount"),
        records=summaries,
        count=len(summaries),
    )


def cybint_search_cvefeed(
    cve_id: str | None = None,
    cveql: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lookup de CVE e consulta CVEQL no CVEFeed.io (endpoints públicos).

    Com ``cve_id``, busca o registro; com ``cveql``, executa a consulta
    CVEQL (POST público, tier grátis). Sem chave.
    """
    if cve_id:
        cve = _validate_cve(cve_id)
        result, err = _call(
            "cvefeed",
            f"https://cvefeed.io/api/vulnerability/{cve}/",
            hosts=("cvefeed.io",),
            not_found_ok=True,
            fetcher=fetcher,
        )
        if err is not None:
            return err
        if result is None:
            return _success("cvefeed", None, found=False, cve_id=cve)
        data, err = _json_body(result, "cvefeed")
        if err is not None:
            return err
        if not isinstance(data, dict):
            return _fail("cvefeed", "a fonte devolveu uma resposta inesperada")
        return _success(
            "cvefeed",
            result,
            found=True,
            cve_id=cve,
            severity=data.get("severity") or data.get("cvss"),
            description=data.get("description") or data.get("summary"),
            record=data,
        )
    if cveql:
        query = _require_text(cveql, "consulta CVEQL")
        result, err = _call(
            "cvefeed",
            "https://cvefeed.io/api/cveql/search/",
            hosts=("cvefeed.io",),
            method="POST",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"query": query}).encode("utf-8"),
            fetcher=fetcher,
        )
        if err is not None:
            return err
        assert result is not None
        data, err = _json_body(result, "cvefeed")
        if err is not None:
            return err
        results = data.get("results") if isinstance(data, dict) else None
        return _success(
            "cvefeed",
            result,
            cveql=query,
            count=data.get("count") if isinstance(data, dict) else None,
            results=_as_list(results),
        )
    raise ValidationError("informe cve_id ou cveql")


def cybint_fetch_project_zero_itw(
    limit: int = 100, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Baixa o dataset de 0-days in-the-wild do Project Zero (CSV)."""
    count = _validate_limit(limit, "limit", 1000, 100)
    result, err = _call(
        "project_zero_itw",
        "https://googleprojectzero.github.io/0days-in-the-wild/0day_in_the_wild.csv",
        hosts=("googleprojectzero.github.io",),
        max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    text, err = _text_body(result, "project_zero_itw")
    if err is not None:
        return err
    rows: list[dict[str, Any]] = []
    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        if not isinstance(row, dict) or not row.get("CVE"):
            continue
        rows.append(
            {
                "cve": (row.get("CVE") or "").strip(),
                "vendor": (row.get("Vendor") or "").strip(),
                "product": (row.get("Product") or "").strip(),
                "date_added": (row.get("Date added") or "").strip(),
                "description": (row.get("Description") or "").strip(),
                "discovered_by": (row.get("Discovered by") or "").strip(),
            }
        )
        if len(rows) >= count:
            break
    return _success("project_zero_itw", result, entries=rows, count=len(rows))


def cybint_fetch_debian_tracker(
    cve_id: str | None = None,
    package: str | None = None,
    max_bytes: int = _MAX_BULK_BYTES,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Consulta o Debian Security Tracker (JSON bulk) por CVE ou pacote.

    O tracker só publica o JSON completo (pacote → CVE → release);
    a função baixa o arquivo e filtra localmente.
    """
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not 1 <= max_bytes <= 96_000_000:
        raise ValidationError("max_bytes precisa ser um inteiro entre 1 e 96000000")
    cve = _validate_cve(cve_id) if cve_id else None
    pkg = _require_text(package, "pacote").lower() if package else None
    if not cve and not pkg:
        raise ValidationError("informe cve_id ou package")
    result, err = _call(
        "debian_tracker",
        "https://security-tracker.debian.org/tracker/data/json",
        hosts=("security-tracker.debian.org",),
        max_bytes=max_bytes,
        timeout=60.0,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "debian_tracker")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("debian_tracker", "a fonte devolveu uma resposta inesperada")
    matches: list[dict[str, Any]] = []
    for source_pkg, cves in data.items():
        if pkg and source_pkg.lower() != pkg:
            continue
        if not isinstance(cves, dict):
            continue
        for cve_key, releases in cves.items():
            if cve and cve_key.upper() != cve:
                continue
            if not isinstance(releases, dict):
                continue
            matches.append(
                {"package": source_pkg, "cve": cve_key, "releases": releases}
            )
    return _success(
        "debian_tracker",
        result,
        cve_id=cve,
        package=pkg,
        found=bool(matches),
        matches=matches,
        count=len(matches),
    )


def cybint_fetch_arch_tracker(
    cve_id: str | None = None,
    package: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Consulta o Arch Linux Security Tracker (``all.json``) por CVE ou pacote."""
    cve = _validate_cve(cve_id) if cve_id else None
    pkg = _require_text(package, "pacote") if package else None
    if not cve and not pkg:
        raise ValidationError("informe cve_id ou package")
    result, err = _call(
        "arch_tracker",
        "https://security.archlinux.org/all.json",
        hosts=("security.archlinux.org",),
        max_bytes=_MAX_BULK_BYTES,
        timeout=60.0,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "arch_tracker")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("arch_tracker", "a fonte devolveu uma resposta inesperada")
    matches: list[dict[str, Any]] = []
    for group in _as_list(data.get("groups")):
        if not isinstance(group, dict):
            continue
        issues = group.get("issues") or []
        for issue in _as_list(issues):
            if not isinstance(issue, dict):
                continue
            issue_cve = str(issue.get("cve") or "")
            issue_pkg = str(issue.get("pkgname") or "")
            if cve and issue_cve.upper() != cve:
                continue
            if pkg and issue_pkg.lower() != pkg.lower():
                continue
            matches.append(
                {
                    "group": group.get("name"),
                    "cve": issue_cve,
                    "package": issue_pkg,
                    "severity": issue.get("severity"),
                    "status": issue.get("status"),
                    "fixed": issue.get("fixed"),
                    "affected": issue.get("affected"),
                }
            )
    return _success(
        "arch_tracker",
        result,
        cve_id=cve,
        package=pkg,
        found=bool(matches),
        matches=matches,
        count=len(matches),
    )


def cybint_fetch_gentoo_glsa(
    max_items: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Baixa e parseia os dados GLSA do Gentoo (XML por advisory)."""
    count = _validate_limit(max_items, "max_items", 500, 50)
    result, err = _call(
        "gentoo_glsa",
        "https://gitweb.gentoo.org/data/glsa.git/plain/",
        hosts=("gitweb.gentoo.org",),
        max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    text, err = _text_body(result, "gentoo_glsa")
    if err is not None:
        return err
    files = sorted(set(re.findall(r"glsa-\d{6}-\d+\.xml", text)))
    advisories: list[dict[str, Any]] = []
    for filename in files[:count]:
        body, ferr = _call(
            "gentoo_glsa",
            f"https://gitweb.gentoo.org/data/glsa.git/plain/{filename}",
            hosts=("gitweb.gentoo.org",),
            fetcher=fetcher,
        )
        if ferr is not None:
            return ferr
        assert body is not None
        xml_text, ferr = _text_body(body, "gentoo_glsa")
        if ferr is not None:
            return ferr
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError:
            continue
        title = root.findtext("title") or ""
        cves = [el.text or "" for el in root.findall(".//cve")]
        packages = [el.text or "" for el in root.findall(".//package")]
        advisories.append(
            {
                "id": filename.replace(".xml", ""),
                "title": title.strip(),
                "cves": cves,
                "packages": packages,
            }
        )
    return _success(
        "gentoo_glsa", result, advisories=advisories, count=len(advisories), files_total=len(files)
    )


def cybint_fetch_alpine_secdb(
    release: str = "3.20",
    repo: str = "main",
    package: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Baixa e parseia o SecDB do Alpine (JSON por release/repositório)."""
    rel = _require_text(release, "release")
    if not re.fullmatch(r"\d+\.\d+", rel):
        raise ValidationError("release precisa ser como '3.20'")
    repository = _require_text(repo, "repositório").lower()
    if repository not in ("main", "community"):
        raise ValidationError("repo precisa ser 'main' ou 'community'")
    result, err = _call(
        "alpine_secdb",
        f"https://secdb.alpinelinux.org/v{rel}/{repository}.json",
        hosts=("secdb.alpinelinux.org",),
        max_bytes=_MAX_BULK_BYTES,
        timeout=60.0,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "alpine_secdb")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("alpine_secdb", "a fonte devolveu uma resposta inesperada")
    packages = data.get("packages") or []
    entries: list[dict[str, Any]] = []
    for entry in _as_list(packages):
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("pkg", {}).get("name", "") if isinstance(entry.get("pkg"), dict) else "")
        if package and name.lower() != package.lower():
            continue
        entries.append(
            {
                "package": name,
                "version": entry.get("pkg", {}).get("version") if isinstance(entry.get("pkg"), dict) else "",
                "secfixes": entry.get("secfixes") or {},
            }
        )
    return _success(
        "alpine_secdb",
        result,
        release=rel,
        repo=repository,
        package=package,
        entries=entries,
        count=len(entries),
    )


def cybint_fetch_msrc_cvrf(
    cvrf_id: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Baixa advisories Microsoft em CVRF v3.0 (lista ou um id)."""
    if cvrf_id:
        target = _require_text(cvrf_id, "id CVRF")
        url = f"https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{quote(target, safe='')}"
    else:
        url = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
    result, err = _call(
        "msrc_cvrf", url, hosts=("api.msrc.microsoft.com",), fetcher=fetcher
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "msrc_cvrf")
    if err is not None:
        return err
    if cvrf_id:
        if not isinstance(data, dict):
            return _fail("msrc_cvrf", "a fonte devolveu uma resposta inesperada")
        doc = data.get("cvrfdoc") or {}
        return _success(
            "msrc_cvrf",
            result,
            cvrf_id=target,
            title=doc.get("DocumentTitle"),
            tracking_id=doc.get("DocumentTracking", {}).get("ID") if isinstance(doc.get("DocumentTracking"), dict) else None,
            vulnerabilities=_as_list(doc.get("Vulnerability")),
            document=data,
        )
    updates = data.get("value") if isinstance(data, dict) else None
    return _success(
        "msrc_cvrf",
        result,
        updates=_as_list(updates),
        count=len(_as_list(updates)),
    )


def cybint_fetch_msrc_sug(
    cve: str | None = None,
    exploited: bool | None = None,
    product: str | None = None,
    limit: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Consulta a API SUG v2.0 da Microsoft (OData, campo ``exploited``)."""
    count = _validate_limit(limit, "limit", 1000, 50)
    filters: list[str] = []
    if cve:
        filters.append(f"cveNumber eq '{_validate_cve(cve)}'")
    if exploited is not None:
        filters.append(f"exploited eq {'true' if exploited else 'false'}")
    if product:
        term = _require_text(product, "produto").replace("'", "''")
        filters.append(f"contains(productName,'{term}')")
    params = {"$top": str(count)}
    if filters:
        params["$filter"] = " and ".join(filters)
    url = "https://api.msrc.microsoft.com/sug/v2.0?" + urlencode(params)
    result, err = _call(
        "msrc_sug", url, hosts=("api.msrc.microsoft.com",), fetcher=fetcher
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "msrc_sug")
    if err is not None:
        return err
    values = data.get("value") if isinstance(data, dict) else None
    entries: list[dict[str, Any]] = []
    for item in _as_list(values):
        if not isinstance(item, dict):
            continue
        entries.append(
            {
                "cve": item.get("cveNumber"),
                "title": item.get("cveTitle"),
                "exploited": item.get("exploited"),
                "product": item.get("productName"),
                "severity": item.get("severity"),
                "cvss": item.get("cvssScore"),
            }
        )
    return _success("msrc_sug", result, entries=entries, count=len(entries))


def cybint_fetch_mozilla_mfsa(
    limit: int = 50, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Baixa o feed JSON de advisories Mozilla (MFSA)."""
    count = _validate_limit(limit, "limit", 1000, 50)
    result, err = _call(
        "mozilla_mfsa",
        "https://www.mozilla.org/en-US/security/advisories/cve-feed.json",
        hosts=("www.mozilla.org", "mozilla.org"),
        max_bytes=_MAX_BULK_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "mozilla_mfsa")
    if err is not None:
        return err
    advisories = data.get("advisories") if isinstance(data, dict) else None
    entries: list[dict[str, Any]] = []
    for item in _as_list(advisories):
        if not isinstance(item, dict):
            continue
        entries.append(
            {
                "id": item.get("id"),
                "title": item.get("title"),
                "announced": item.get("announced"),
                "impact": item.get("impact"),
                "products": item.get("products") or [],
                "cves": item.get("cves") or [],
            }
        )
        if len(entries) >= count:
            break
    return _success("mozilla_mfsa", result, advisories=entries, count=len(entries))


def _fetch_cisa_rss(
    source: str,
    url: str,
    limit: int,
    fetcher: Callable[..., FetchResult] | None,
) -> dict[str, Any]:
    """Lê um feed RSS da CISA e devolve os advisories recentes."""
    result, err = _call(
        source, url, hosts=("www.cisa.gov", "cisa.gov"), fetcher=fetcher
    )
    if err is not None:
        return err
    assert result is not None
    text, err = _text_body(result, source)
    if err is not None:
        return err
    items = _parse_rss(text, limit)
    return _success(source, result, advisories=items, count=len(items))


def cybint_fetch_cisa_advisories_rss(
    limit: int = 20, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Lê o RSS de advisories da CISA (conteúdo em domínio público)."""
    count = _validate_limit(limit, "limit", 100, 20)
    return _fetch_cisa_rss(
        "cisa_advisories",
        "https://www.cisa.gov/cybersecurity-advisories/all.xml",
        count,
        fetcher,
    )


def cybint_fetch_cisa_ics_advisories_rss(
    limit: int = 20, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Lê o RSS de advisories ICS da CISA."""
    count = _validate_limit(limit, "limit", 100, 20)
    return _fetch_cisa_rss(
        "cisa_ics_advisories",
        "https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml",
        count,
        fetcher,
    )


def cybint_fetch_owasp_top10(
    db_path: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Sincroniza as listas OWASP Top 10 e API Top 10 (JSON públicos)."""
    sources = {
        "top10_2021": "https://owasp.org/www-project-top-ten/assets/data/Top_10_2021.json",
        "api_top10_2023": "https://owasp.org/www-project-api-security/assets/data/API_Security_Top_10_2023.json",
    }
    lists: dict[str, Any] = {}
    for key, url in sources.items():
        host = urlsplit(url).hostname or ""
        result, err = _call(
            "owasp_top10", url, hosts=(host,), not_found_ok=True, fetcher=fetcher
        )
        if err is not None:
            return err
        if result is None:
            lists[key] = {"available": False}
            continue
        data, err = _json_body(result, "owasp_top10")
        if err is not None:
            return err
        items = _as_list(data if isinstance(data, list) else (data.get("items") if isinstance(data, dict) else []))
        cleaned = [
            {"name": str(i.get("name") or i.get("title") or ""), "id": str(i.get("id") or "")}
            for i in items if isinstance(i, dict)
        ]
        lists[key] = {"available": True, "items": cleaned, "count": len(cleaned)}
        if db_path:
            _sqlite_store(
                db_path, f"owasp_{key}", ["id", "name"],
                [(c["id"], c["name"]) for c in cleaned],
            )
    return _success("owasp_top10", None, lists=lists, db_path=db_path)


def cybint_check_product_eol(
    product: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Consulta ciclo de vida/EOL de um produto no endoflife.date."""
    target = _require_text(product, "produto").lower()
    result, err = _call(
        "endoflife",
        f"https://endoflife.date/api/{quote(target, safe='')}.json",
        hosts=("endoflife.date",),
        not_found_ok=True,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if result is None:
        return _success("endoflife", None, found=False, product=target)
    data, err = _json_body(result, "endoflife")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("endoflife", "a fonte devolveu uma resposta inesperada")
    cycles = _as_list(data.get("result")) if isinstance(data.get("result"), list) else []
    latest = cycles[0] if cycles and isinstance(cycles[0], dict) else {}
    return _success(
        "endoflife",
        result,
        found=True,
        product=target,
        eol=latest.get("eol"),
        support=latest.get("support"),
        latest=latest.get("latest"),
        cycles=cycles,
    )


def cybint_score_cve_priority(
    cve_id: str,
    kev: bool = False,
    epss: float | None = None,
    ssvc: str | None = None,
    in_the_wild: bool = False,
    cvss: float | None = None,
) -> dict[str, Any]:
    """Priorização combinada: KEV + EPSS + SSVC + exploração in-the-wild.

    Função local (sem rede): recebe os fatores já apurados e calcula
    um score 0–100 com nível e justificativa.
    """
    cve = _validate_cve(cve_id)
    if not isinstance(kev, bool) or not isinstance(in_the_wild, bool):
        raise ValidationError("kev e in_the_wild precisam ser booleanos")
    if epss is not None and (not isinstance(epss, (int, float)) or isinstance(epss, bool) or not 0.0 <= epss <= 1.0):
        raise ValidationError("epss precisa ser um número entre 0 e 1")
    if cvss is not None and (not isinstance(cvss, (int, float)) or isinstance(cvss, bool) or not 0.0 <= cvss <= 10.0):
        raise ValidationError("cvss precisa ser um número entre 0 e 10")
    decision = None
    if ssvc is not None:
        decision = _require_text(ssvc, "decisão SSVC").lower()
        if decision not in ("track", "track*", "attend", "act"):
            raise ValidationError("ssvc precisa ser track, track*, attend ou act")
    score = 0
    factors: list[str] = []
    if kev:
        score += 40
        factors.append("no KEV (exploração conhecida)")
    if in_the_wild:
        score += 25
        factors.append("exploração in-the-wild confirmada")
    if epss is not None:
        score += round(20 * epss)
        factors.append(f"EPSS {epss}")
    if decision == "act":
        score += 15
        factors.append("SSVC: Act")
    elif decision == "attend":
        score += 10
        factors.append("SSVC: Attend")
    elif decision in ("track", "track*"):
        score += 2
        factors.append(f"SSVC: {decision}")
    if cvss is not None:
        score += round(cvss)
        factors.append(f"CVSS {cvss}")
    score = min(score, 100)
    if score >= 70:
        level = "crítica"
    elif score >= 40:
        level = "alta"
    elif score >= 20:
        level = "média"
    else:
        level = "baixa"
    return _success(
        "cve_priority",
        None,
        cve_id=cve,
        score=score,
        level=level,
        factors=factors,
        kev=kev,
        epss=epss,
        ssvc=decision,
        in_the_wild=in_the_wild,
        cvss=cvss,
    )

def cybint_fetch_ssvc_models(
    db_path: str | None = None,
    max_files: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Baixa os modelos de decisão SSVC (CERTCC) em JSON."""
    count = _validate_limit(max_files, "max_files", 100, 10)
    entries, err, branch = _github_tree("ssvc", "CERTCC", "SSVC", fetcher)
    if err is not None:
        return err
    files = [
        e["path"] for e in entries
        if e.get("type") == "blob" and e.get("path", "").endswith(".json")
        and (e.get("path", "").startswith("data/") or "/data/" in e.get("path", ""))
    ]
    models: list[dict[str, Any]] = []
    for path in files[:count]:
        body, ferr = _github_raw("ssvc", "CERTCC", "SSVC", branch, path, fetcher)
        if ferr is not None:
            return ferr
        if body is None:
            continue
        try:
            data = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        models.append({"path": path, "data": data})
    if db_path:
        _sqlite_store(
            db_path, "ssvc_models", ["path", "data"],
            [(m["path"], json.dumps(m["data"], ensure_ascii=False)) for m in models],
        )
    return _success(
        "ssvc", None, files_total=len(files), models=models, count=len(models), db_path=db_path
    )


def cybint_fetch_veris_vocab(
    db_path: str | None = None,
    max_files: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Baixa o vocabulário VERIS de incidentes (JSON)."""
    count = _validate_limit(max_files, "max_files", 100, 10)
    entries, err, branch = _github_tree("veris", "vz-risk", "VERIS", fetcher)
    if err is not None:
        return err
    files = [
        e["path"] for e in entries
        if e.get("type") == "blob" and e.get("path", "").endswith(".json")
        and e.get("path", "").startswith("veris/")
    ]
    vocab: list[dict[str, Any]] = []
    for path in files[:count]:
        body, ferr = _github_raw("veris", "vz-risk", "VERIS", branch, path, fetcher)
        if ferr is not None:
            return ferr
        if body is None:
            continue
        try:
            data = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        vocab.append({"path": path, "data": data})
    if db_path:
        _sqlite_store(
            db_path, "veris_vocab", ["path", "data"],
            [(v["path"], json.dumps(v["data"], ensure_ascii=False)) for v in vocab],
        )
    return _success(
        "veris", None, files_total=len(files), vocab=vocab, count=len(vocab), db_path=db_path
    )


def cybint_fetch_safety_db(
    package: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Baixa o Safety DB (vulns de pacotes Python) e filtra por pacote."""
    result, err = _call(
        "safety_db",
        "https://raw.githubusercontent.com/pyupio/safety-db/master/data/insecure_full.json",
        hosts=("raw.githubusercontent.com",),
        max_bytes=_MAX_BULK_BYTES,
        timeout=60.0,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "safety_db")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("safety_db", "a fonte devolveu uma resposta inesperada")
    pkg = _require_text(package, "pacote").lower() if package else None
    entries: list[dict[str, Any]] = []
    for name, advisories in data.items():
        if pkg and name.lower() != pkg:
            continue
        for item in _as_list(advisories):
            if not isinstance(item, dict):
                continue
            entries.append({"package": name, **item})
    return _success(
        "safety_db", result, package=pkg, entries=entries, count=len(entries)
    )


def _github_yaml_index(
    source: str,
    owner: str,
    repo: str,
    prefix: str,
    suffix: str,
    max_files: int,
    fetcher: Callable[..., FetchResult] | None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None, int]:
    """Indexa arquivos YAML de um repositório GitHub (árvore + amostra)."""
    entries, err, branch = _github_tree(source, owner, repo, fetcher)
    if err is not None:
        return [], err, 0
    files = [
        e["path"] for e in entries
        if e.get("type") == "blob" and e.get("path", "").startswith(prefix)
        and e.get("path", "").endswith(suffix)
    ]
    indexed: list[dict[str, Any]] = []
    for path in files[:max_files]:
        body, ferr = _github_raw(source, owner, repo, branch, path, fetcher)
        if ferr is not None:
            return [], ferr, len(files)
        if body is None:
            continue
        indexed.append({"path": path, "text": body.decode("utf-8", errors="replace")})
    return indexed, None, len(files)


def cybint_fetch_ruby_advisory_db(
    gem: str | None = None,
    max_files: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Baixa o Ruby Advisory DB e filtra por gem."""
    count = _validate_limit(max_files, "max_files", 200, 20)
    indexed, err, total = _github_yaml_index(
        "ruby_advisory_db", "rubysec", "ruby-advisory-db", "gems/", ".yml", count, fetcher
    )
    if err is not None:
        return err
    wanted = _require_text(gem, "gem").lower() if gem else None
    entries: list[dict[str, Any]] = []
    for item in indexed:
        path = item["path"]
        name = path.split("/")[1] if len(path.split("/")) > 1 else ""
        if wanted and name.lower() != wanted:
            continue
        entries.append(
            {
                "gem": name,
                "path": path,
                "cve": _yaml_scalar(item["text"], "cve"),
                "title": _yaml_scalar(item["text"], "title"),
                "date": _yaml_scalar(item["text"], "date"),
                "description": _yaml_scalar(item["text"], "description"),
            }
        )
    return _success(
        "ruby_advisory_db", None, gem=wanted, files_total=total,
        entries=entries, count=len(entries),
    )


def cybint_fetch_friends_of_php_advisories(
    package: str | None = None,
    max_files: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Baixa as security advisories FriendsOfPHP e filtra por pacote."""
    count = _validate_limit(max_files, "max_files", 200, 20)
    indexed, err, total = _github_yaml_index(
        "friendsofphp", "FriendsOfPHP", "security-advisories", "", ".yaml", count, fetcher
    )
    if err is not None:
        return err
    wanted = _require_text(package, "pacote").lower() if package else None
    entries: list[dict[str, Any]] = []
    for item in indexed:
        path = item["path"]
        parts = path.split("/")
        name = "/".join(parts[:2]) if len(parts) >= 2 else ""
        if wanted and name.lower() != wanted:
            continue
        entries.append(
            {
                "package": name,
                "path": path,
                "cve": _yaml_scalar(item["text"], "cve"),
                "title": _yaml_scalar(item["text"], "title"),
            }
        )
    return _success(
        "friendsofphp", None, package=wanted, files_total=total,
        entries=entries, count=len(entries),
    )


def cybint_fetch_rustsec_db(
    crate: str | None = None,
    max_files: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Baixa o RustSec Advisory DB e filtra por crate."""
    count = _validate_limit(max_files, "max_files", 200, 20)
    entries, err, branch = _github_tree("rustsec", "RustSec", "advisory-db", fetcher)
    if err is not None:
        return err
    files = [
        e["path"] for e in entries
        if e.get("type") == "blob" and e.get("path", "").startswith("crates/")
        and e.get("path", "").endswith(".md")
    ]
    wanted = _require_text(crate, "crate").lower() if crate else None
    advisories: list[dict[str, Any]] = []
    for path in files[:count]:
        parts = path.split("/")
        name = parts[1] if len(parts) > 1 else ""
        if wanted and name.lower() != wanted:
            continue
        body, ferr = _github_raw("rustsec", "RustSec", "advisory-db", branch, path, fetcher)
        if ferr is not None:
            return ferr
        if body is None:
            continue
        text = body.decode("utf-8", errors="replace")
        parts = text.split("```")
        front = parts[1] if len(parts) > 1 else text
        advisories.append(
            {
                "crate": name,
                "path": path,
                "id": _yaml_scalar(front, "id"),
                "package": _yaml_scalar(front, "package"),
                "title": _yaml_scalar(front, "title"),
                "date": _yaml_scalar(front, "date"),
            }
        )
    return _success(
        "rustsec", None, crate=wanted, files_total=len(files),
        advisories=advisories, count=len(advisories),
    )


def cybint_fetch_go_vulndb(
    module: str | None = None,
    max_items: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Consulta o Go Vulnerability Database (índice + detalhe por ID)."""
    count = _validate_limit(max_items, "max_items", 200, 20)
    result, err = _call(
        "go_vulndb",
        "https://vuln.go.dev/index.json",
        hosts=("vuln.go.dev",),
        max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "go_vulndb")
    if err is not None:
        return err
    wanted = _require_text(module, "módulo") if module else None
    entries: list[dict[str, Any]] = []
    for item in _as_list(data):
        if not isinstance(item, dict):
            continue
        vuln_id = str(item.get("id") or "")
        modules = [str(m) for m in _as_list(item.get("modules"))]
        if wanted and not any(wanted.lower() in m.lower() for m in modules):
            continue
        detail = dict(item)
        if vuln_id and len(entries) < count:
            detail_result, derr = _call(
                "go_vulndb",
                f"https://vuln.go.dev/ID/{quote(vuln_id, safe='')}.json",
                hosts=("vuln.go.dev",),
                not_found_ok=True,
                fetcher=fetcher,
            )
            if derr is not None:
                return derr
            if detail_result is not None:
                detail_body, derr = _json_body(detail_result, "go_vulndb")
                if derr is None and isinstance(detail_body, dict):
                    detail = detail_body
        entries.append({"id": vuln_id, "modules": modules, "detail": detail})
        if len(entries) >= count:
            break
    return _success(
        "go_vulndb", result, module=wanted, entries=entries, count=len(entries)
    )


def cybint_search_packetstorm(
    query: str, limit: int = 10, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Busca exploits/advisories no Packet Storm (HTML, sem API)."""
    term = _require_text(query, "consulta")
    count = _validate_limit(limit, "limit", 50, 10)
    result, err = _call(
        "packetstorm",
        "https://packetstormsecurity.com/search/?q=" + quote(term, safe=""),
        hosts=("packetstormsecurity.com",),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    text, err = _text_body(result, "packetstorm")
    if err is not None:
        return err
    links = _parse_html_links(text, count)
    results = [
        {"title": item["title"], "url": item["url"]}
        for item in links
        if "packetstormsecurity.com/files" in item["url"]
        or "packetstormsecurity.com/search" not in item["url"]
    ]
    return _success("packetstorm", result, query=term, results=results[:count], count=len(results[:count]))


def cybint_search_cxsecurity(
    query: str, limit: int = 10, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Busca exploits/advisories no CXSecurity (HTML, sem API)."""
    term = _require_text(query, "consulta")
    count = _validate_limit(limit, "limit", 50, 10)
    result, err = _call(
        "cxsecurity",
        "https://cxsecurity.com/search/?q=" + quote(term, safe=""),
        hosts=("cxsecurity.com",),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    text, err = _text_body(result, "cxsecurity")
    if err is not None:
        return err
    links = _parse_html_links(text, count)
    results = [
        {"title": item["title"], "url": item["url"]}
        for item in links
        if "cxsecurity.com" in item["url"]
    ]
    return _success("cxsecurity", result, query=term, results=results[:count], count=len(results[:count]))


# ---------------------------------------------------------------------------
# Grupo D — Detecção: datasets e taxonomias


def cybint_sync_attack_stix(
    db_path: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Baixa o dataset STIX 2.1 do MITRE ATT&CK e indexa localmente."""
    result, err = _call(
        "attack_stix",
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
        hosts=("raw.githubusercontent.com",),
        max_bytes=_MAX_BULK_BYTES,
        timeout=60.0,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "attack_stix")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("attack_stix", "a fonte devolveu uma resposta inesperada")
    by_type: dict[str, int] = {}
    techniques: list[dict[str, Any]] = []
    for obj in _as_list(data.get("objects")):
        if not isinstance(obj, dict):
            continue
        kind = str(obj.get("type") or "desconhecido")
        by_type[kind] = by_type.get(kind, 0) + 1
        if kind == "attack-pattern" and len(techniques) < 100:
            refs = [
                str(r.get("external_id"))
                for r in _as_list(obj.get("external_references"))
                if isinstance(r, dict) and r.get("external_id")
            ]
            techniques.append({"id": refs[0] if refs else "", "name": obj.get("name")})
    if db_path:
        _sqlite_store(
            db_path, "attack_stix", ["type", "count"],
            [(k, v) for k, v in by_type.items()],
        )
    return _success(
        "attack_stix", result, by_type=by_type,
        total=sum(by_type.values()), techniques=techniques, db_path=db_path,
    )


def cybint_sync_capec(
    db_path: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Baixa o CAPEC (XML) e indexa padrões de ataque."""
    result, err = _call(
        "capec",
        "https://capec.mitre.org/data/xml/capec_latest.xml",
        hosts=("capec.mitre.org",),
        max_bytes=_MAX_BULK_BYTES,
        timeout=60.0,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    try:
        root = ET.fromstring(result.body.decode("utf-8"))
    except (UnicodeDecodeError, ET.ParseError):
        return _fail("capec", "a fonte devolveu XML inválido")
    patterns: list[dict[str, Any]] = []
    ns = {"c": "http://capec.mitre.org/capec-3"}
    for pattern in root.iter():
        if pattern.tag.rsplit("}", 1)[-1] != "Attack_Pattern":
            continue
        cwe_refs = [
            str(el.get("CWE_ID"))
            for el in pattern.iter()
            if el.tag.rsplit("}", 1)[-1] == "Related_Weakness" and el.get("CWE_ID")
        ]
        patterns.append(
            {
                "id": pattern.get("ID"),
                "name": pattern.get("Name"),
                "cwe_ids": cwe_refs,
            }
        )
        if len(patterns) >= 100:
            break
    if db_path:
        _sqlite_store(
            db_path, "capec", ["id", "name", "cwe_ids"],
            [(p["id"], p["name"], ",".join(p["cwe_ids"])) for p in patterns],
        )
    return _success(
        "capec", result, patterns=patterns, count=len(patterns), db_path=db_path
    )


def cybint_sync_cwe(
    db_path: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Baixa o CWE (XML dentro de ZIP) e indexa fraquezas."""
    result, err = _call(
        "cwe",
        "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip",
        hosts=("cwe.mitre.org",),
        max_bytes=_MAX_BULK_BYTES,
        timeout=60.0,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    try:
        archive = zipfile.ZipFile(io.BytesIO(result.body))
        names = [n for n in archive.namelist() if n.endswith(".xml")]
        if not names:
            return _fail("cwe", "o ZIP baixado não contém XML")
        xml_bytes = archive.read(names[0])
        root = ET.fromstring(xml_bytes.decode("utf-8"))
    except (zipfile.BadZipFile, ET.ParseError, UnicodeDecodeError, KeyError):
        return _fail("cwe", "o arquivo CWE baixado está corrompido")
    weaknesses: list[dict[str, Any]] = []
    for weakness in root.iter():
        if weakness.tag.rsplit("}", 1)[-1] != "Weakness":
            continue
        weaknesses.append(
            {
                "id": weakness.get("ID"),
                "name": weakness.get("Name"),
                "abstraction": weakness.get("Abstraction"),
                "status": weakness.get("Status"),
            }
        )
        if len(weaknesses) >= 100:
            break
    if db_path:
        _sqlite_store(
            db_path, "cwe", ["id", "name", "abstraction", "status"],
            [(w["id"], w["name"], w["abstraction"], w["status"]) for w in weaknesses],
        )
    return _success(
        "cwe", result, weaknesses=weaknesses, count=len(weaknesses), db_path=db_path
    )


def cybint_sync_d3fend(
    db_path: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Baixa a ontologia D3FEND (JSON-LD) e indexa contramedidas."""
    result, err = _call(
        "d3fend",
        "https://d3fend.mitre.org/api/d3fend.json",
        hosts=("d3fend.mitre.org",),
        max_bytes=_MAX_BULK_BYTES,
        timeout=60.0,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "d3fend")
    if err is not None:
        return err
    graph = data.get("@graph") if isinstance(data, dict) else None
    countermeasures: list[dict[str, Any]] = []
    for node in _as_list(graph):
        if not isinstance(node, dict):
            continue
        types = _as_list(node.get("@type"))
        if "d3f:DefensiveTechnique" not in [str(t) for t in types]:
            continue
        countermeasures.append(
            {
                "id": node.get("@id"),
                "label": node.get("rdfs:label"),
                "definition": node.get("d3f:definition"),
            }
        )
        if len(countermeasures) >= 100:
            break
    if db_path:
        _sqlite_store(
            db_path, "d3fend", ["id", "label"],
            [(c["id"], c["label"]) for c in countermeasures],
        )
    return _success(
        "d3fend", result, countermeasures=countermeasures,
        count=len(countermeasures), db_path=db_path,
    )


def cybint_sync_car_analytics(
    db_path: str | None = None,
    max_files: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Baixa o MITRE CAR e indexa analíticas de detecção."""
    count = _validate_limit(max_files, "max_files", 200, 20)
    entries, err, branch = _github_tree("car", "mitre-attack", "car", fetcher)
    if err is not None:
        return err
    files = [
        e["path"] for e in entries
        if e.get("type") == "blob" and e.get("path", "").startswith("analytics/")
        and (e.get("path", "").endswith(".json") or e.get("path", "").endswith(".yaml"))
    ]
    analytics: list[dict[str, Any]] = []
    for path in files[:count]:
        body, ferr = _github_raw("car", "mitre-attack", "car", branch, path, fetcher)
        if ferr is not None:
            return ferr
        if body is None:
            continue
        text = body.decode("utf-8", errors="replace")
        if path.endswith(".json"):
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                continue
            if isinstance(data, dict):
                analytics.append(
                    {"path": path, "name": str(data.get("name") or ""), "id": str(data.get("id") or "")}
                )
        else:
            analytics.append(
                {"path": path, "name": _yaml_scalar(text, "name"), "id": _yaml_scalar(text, "id")}
            )
    if db_path:
        _sqlite_store(
            db_path, "car_analytics", ["id", "name", "path"],
            [(a["id"], a["name"], a["path"]) for a in analytics],
        )
    return _success(
        "car", None, files_total=len(files), analytics=analytics,
        count=len(analytics), db_path=db_path,
    )


def cybint_sync_atlas_stix(
    db_path: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Baixa os dados STIX do MITRE ATLAS (ameaças a ML)."""
    entries, err, branch = _github_tree("atlas", "mitre-atlas", "atlas-data", fetcher)
    if err is not None:
        return err
    files = [
        e["path"] for e in entries
        if e.get("type") == "blob" and e.get("path", "").startswith("dist/")
        and (e.get("path", "").endswith(".json") or e.get("path", "").endswith(".yaml"))
    ]
    techniques: list[dict[str, Any]] = []
    by_type: dict[str, int] = {}
    for path in files:
        body, ferr = _github_raw("atlas", "mitre-atlas", "atlas-data", branch, path, fetcher)
        if ferr is not None:
            return ferr
        if body is None:
            continue
        text = body.decode("utf-8", errors="replace")
        if path.endswith(".json"):
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                continue
            objects = data.get("objects") if isinstance(data, dict) else None
            for obj in _as_list(objects):
                if not isinstance(obj, dict):
                    continue
                kind = str(obj.get("type") or "desconhecido")
                by_type[kind] = by_type.get(kind, 0) + 1
                if kind == "attack-pattern" and len(techniques) < 100:
                    techniques.append({"name": obj.get("name")})
    if db_path:
        _sqlite_store(
            db_path, "atlas_stix", ["type", "count"],
            [(k, v) for k, v in by_type.items()],
        )
    return _success(
        "atlas", None, files=files, by_type=by_type,
        total=sum(by_type.values()), techniques=techniques, db_path=db_path,
    )


def _parse_sigma_rule(text: str, path: str) -> dict[str, Any]:
    """Extrai campos principais de uma regra Sigma (YAML simples)."""
    logsource = _yaml_block(text, "logsource")
    detection = _yaml_block(text, "detection")
    return {
        "path": path,
        "id": _yaml_scalar(text, "id"),
        "title": _yaml_scalar(text, "title"),
        "level": _yaml_scalar(text, "level"),
        "status": _yaml_scalar(text, "status"),
        "product": logsource.get("product", ""),
        "category": logsource.get("category", ""),
        "service": logsource.get("service", ""),
        "detection_keys": sorted(detection.keys()),
        "raw": text,
    }


def cybint_sync_sigma_rules(
    db_path: str | None = None,
    max_rules: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Sincroniza o repositório SigmaHQ/sigma e indexa regras por logsource/nível."""
    count = _validate_limit(max_rules, "max_rules", 500, 50)
    entries, err, branch = _github_tree("sigma", "SigmaHQ", "sigma", fetcher)
    if err is not None:
        return err
    files = [
        e["path"] for e in entries
        if e.get("type") == "blob" and e.get("path", "").startswith("rules/")
        and (e.get("path", "").endswith(".yml") or e.get("path", "").endswith(".yaml"))
    ]
    rules: list[dict[str, Any]] = []
    for path in files[:count]:
        body, ferr = _github_raw("sigma", "SigmaHQ", "sigma", branch, path, fetcher)
        if ferr is not None:
            return ferr
        if body is None:
            continue
        rules.append(_parse_sigma_rule(body.decode("utf-8", errors="replace"), path))
    if db_path:
        _sqlite_store(
            db_path, "sigma_rules", ["id", "title", "level", "product", "category"],
            [(r["id"], r["title"], r["level"], r["product"], r["category"]) for r in rules],
        )
    by_level: dict[str, int] = {}
    for rule in rules:
        by_level[rule["level"] or "sem-nível"] = by_level.get(rule["level"] or "sem-nível", 0) + 1
    return _success(
        "sigma", None, files_total=len(files), rules=rules,
        count=len(rules), by_level=by_level, db_path=db_path,
    )


def _parse_yara_rule_names(text: str) -> list[dict[str, Any]]:
    """Extrai nomes de regras YARA e o autor do bloco ``meta``."""
    rules: list[dict[str, Any]] = []
    for match in re.finditer(r"^\s*rule\s+([A-Za-z_][A-Za-z0-9_]*)", text, re.MULTILINE):
        chunk = text[match.start(): match.start() + 2000]
        author = re.search(r"\bauthor\s*=\s*\"([^\"]*)\"", chunk)
        description = re.search(r"\bdescription\s*=\s*\"([^\"]*)\"", chunk)
        rules.append(
            {
                "name": match.group(1),
                "author": author.group(1) if author else "",
                "description": description.group(1) if description else "",
            }
        )
    return rules


def cybint_sync_yara_forge(
    db_path: str | None = None,
    max_rules: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Sincroniza o YARA Forge e indexa regras."""
    count = _validate_limit(max_rules, "max_rules", 500, 50)
    entries, err, branch = _github_tree("yara_forge", "YARAHQ", "yara-forge", fetcher)
    if err is not None:
        return err
    files = [
        e["path"] for e in entries
        if e.get("type") == "blob"
        and (e.get("path", "").endswith(".yar") or e.get("path", "").endswith(".yara"))
    ]
    rules: list[dict[str, Any]] = []
    for path in files[:count]:
        body, ferr = _github_raw("yara_forge", "YARAHQ", "yara-forge", branch, path, fetcher)
        if ferr is not None:
            return ferr
        if body is None:
            continue
        text = body.decode("utf-8", errors="replace")
        for rule in _parse_yara_rule_names(text):
            rules.append({"path": path, **rule})
    if db_path:
        _sqlite_store(
            db_path, "yara_forge", ["name", "author", "path"],
            [(r["name"], r["author"], r["path"]) for r in rules],
        )
    return _success(
        "yara_forge", None, files_total=len(files), rules=rules,
        count=len(rules), db_path=db_path,
    )


def cybint_sync_signature_base(
    db_path: str | None = None,
    max_rules: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Sincroniza o signature-base (Florian Roth) e indexa regras/IOCs."""
    count = _validate_limit(max_rules, "max_rules", 500, 50)
    entries, err, branch = _github_tree("signature_base", "Neo23x0", "signature-base", fetcher)
    if err is not None:
        return err
    yara_files = [
        e["path"] for e in entries
        if e.get("type") == "blob"
        and (e.get("path", "").endswith(".yar") or e.get("path", "").endswith(".yara"))
    ]
    ioc_files = [
        e["path"] for e in entries
        if e.get("type") == "blob"
        and (e.get("path", "").endswith(".csv") or e.get("path", "").endswith(".txt"))
        and "ioc" in e.get("path", "").lower()
    ]
    rules: list[dict[str, Any]] = []
    for path in yara_files[:count]:
        body, ferr = _github_raw("signature_base", "Neo23x0", "signature-base", branch, path, fetcher)
        if ferr is not None:
            return ferr
        if body is None:
            continue
        text = body.decode("utf-8", errors="replace")
        for rule in _parse_yara_rule_names(text):
            rules.append({"path": path, **rule})
    iocs: list[str] = []
    for path in ioc_files[:10]:
        body, ferr = _github_raw("signature_base", "Neo23x0", "signature-base", branch, path, fetcher)
        if ferr is not None:
            return ferr
        if body is None:
            continue
        text = body.decode("utf-8", errors="replace")
        for line in text.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                iocs.append(line)
            if len(iocs) >= 1000:
                break
    if db_path:
        _sqlite_store(
            db_path, "signature_base_rules", ["name", "author", "path"],
            [(r["name"], r["author"], r["path"]) for r in rules],
        )
        _sqlite_store(db_path, "signature_base_iocs", ["value"], [(v,) for v in iocs])
    return _success(
        "signature_base", None, yara_files=len(yara_files), ioc_files=len(ioc_files),
        rules=rules, rules_count=len(rules), iocs=iocs[:100], iocs_count=len(iocs),
        db_path=db_path,
    )


def cybint_sync_nuclei_templates(
    db_path: str | None = None,
    max_templates: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Sincroniza os Nuclei Templates e indexa por severidade/tecnologia."""
    count = _validate_limit(max_templates, "max_templates", 500, 50)
    entries, err, branch = _github_tree("nuclei_templates", "projectdiscovery", "nuclei-templates", fetcher)
    if err is not None:
        return err
    files = [
        e["path"] for e in entries
        if e.get("type") == "blob"
        and (e.get("path", "").endswith(".yaml") or e.get("path", "").endswith(".yml"))
    ]
    templates: list[dict[str, Any]] = []
    for path in files[:count]:
        body, ferr = _github_raw("nuclei_templates", "projectdiscovery", "nuclei-templates", branch, path, fetcher)
        if ferr is not None:
            return ferr
        if body is None:
            continue
        text = body.decode("utf-8", errors="replace")
        info = _yaml_block(text, "info")
        templates.append(
            {
                "path": path,
                "id": _yaml_scalar(text, "id"),
                "name": info.get("name", ""),
                "severity": info.get("severity", ""),
                "tags": info.get("tags", ""),
            }
        )
    if db_path:
        _sqlite_store(
            db_path, "nuclei_templates", ["id", "name", "severity", "path"],
            [(t["id"], t["name"], t["severity"], t["path"]) for t in templates],
        )
    by_severity: dict[str, int] = {}
    for template in templates:
        by_severity[template["severity"] or "sem-severidade"] = by_severity.get(template["severity"] or "sem-severidade", 0) + 1
    return _success(
        "nuclei_templates", None, files_total=len(files), templates=templates,
        count=len(templates), by_severity=by_severity, db_path=db_path,
    )


def cybint_sync_elastic_detection_rules(
    db_path: str | None = None,
    max_rules: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Sincroniza as Elastic Detection Rules e indexa por tática."""
    count = _validate_limit(max_rules, "max_rules", 500, 50)
    entries, err, branch = _github_tree("elastic_rules", "elastic", "detection-rules", fetcher)
    if err is not None:
        return err
    files = [
        e["path"] for e in entries
        if e.get("type") == "blob" and e.get("path", "").startswith("rules/")
        and e.get("path", "").endswith(".toml")
    ]
    rules: list[dict[str, Any]] = []
    for path in files[:count]:
        body, ferr = _github_raw("elastic_rules", "elastic", "detection-rules", branch, path, fetcher)
        if ferr is not None:
            return ferr
        if body is None:
            continue
        text = body.decode("utf-8", errors="replace")
        name = ""
        rule_id = ""
        tactics: list[str] = []
        if tomllib is not None:
            try:
                data = tomllib.loads(text)
                rule = data.get("rule", data) if isinstance(data, dict) else {}
                if isinstance(rule, dict):
                    name = str(rule.get("name") or "")
                    rule_id = str(rule.get("rule_id") or "")
                    threat = rule.get("threat") or []
                    for entry in _as_list(threat):
                        if isinstance(entry, dict):
                            tactics.append(str(entry.get("tactic", {}).get("name", "")))
            except (tomllib.TOMLDecodeError, ValueError):
                pass
        if not name:
            name = _yaml_scalar(text, "name")
        rules.append({"path": path, "name": name, "rule_id": rule_id, "tactics": tactics})
    if db_path:
        _sqlite_store(
            db_path, "elastic_rules", ["rule_id", "name", "tactics"],
            [(r["rule_id"], r["name"], ",".join(r["tactics"])) for r in rules],
        )
    return _success(
        "elastic_rules", None, files_total=len(files), rules=rules,
        count=len(rules), db_path=db_path,
    )


def cybint_sync_atomic_red_team(
    db_path: str | None = None,
    max_tests: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Sincroniza o Atomic Red Team e indexa testes por técnica ATT&CK.

    Só metadados (nome, técnica, descrição): nenhum comando é
    executado nem devolvido aqui.
    """
    count = _validate_limit(max_tests, "max_tests", 500, 50)
    entries, err, branch = _github_tree("atomic_red_team", "redcanaryco", "atomic-red-team", fetcher)
    if err is not None:
        return err
    files = [
        e["path"] for e in entries
        if e.get("type") == "blob" and e.get("path", "").startswith("atomics/")
        and e.get("path", "").endswith(".yaml")
    ]
    tests: list[dict[str, Any]] = []
    for path in files[:count]:
        body, ferr = _github_raw("atomic_red_team", "redcanaryco", "atomic-red-team", branch, path, fetcher)
        if ferr is not None:
            return ferr
        if body is None:
            continue
        text = body.decode("utf-8", errors="replace")
        tests.append(
            {
                "path": path,
                "technique": _yaml_scalar(text, "attack_technique"),
                "display_name": _yaml_scalar(text, "display_name"),
            }
        )
    if db_path:
        _sqlite_store(
            db_path, "atomic_red_team", ["technique", "display_name", "path"],
            [(t["technique"], t["display_name"], t["path"]) for t in tests],
        )
    return _success(
        "atomic_red_team", None, files_total=len(files), tests=tests,
        count=len(tests), db_path=db_path,
    )


def _github_lookup_by_name(
    source: str,
    owner: str,
    repo: str,
    prefix: str,
    suffix: str,
    name: str,
    fetcher: Callable[..., FetchResult] | None,
) -> dict[str, Any]:
    """Busca um arquivo por nome num repositório GitHub e devolve o conteúdo."""
    target = _require_text(name, "nome").lower()
    entries, err, branch = _github_tree(source, owner, repo, fetcher)
    if err is not None:
        return err
    files = [
        e["path"] for e in entries
        if e.get("type") == "blob" and e.get("path", "").startswith(prefix)
        and e.get("path", "").endswith(suffix)
    ]
    matches = [
        path for path in files
        if target in path.rsplit("/", 1)[-1].lower().replace(suffix, "")
    ]
    if not matches:
        return _success(source, None, found=False, name=target, matches=[])
    contents: list[dict[str, Any]] = []
    for path in matches[:5]:
        body, ferr = _github_raw(source, owner, repo, branch, path, fetcher)
        if ferr is not None:
            return ferr
        if body is None:
            continue
        contents.append({"path": path, "text": body.decode("utf-8", errors="replace")})
    return _success(source, None, found=True, name=target, matches=matches, contents=contents)


def cybint_lookup_lolbas(
    name: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Busca um binário no LOLBAS (via GitHub API)."""
    result = _github_lookup_by_name(
        "lolbas", "LOLBAS-Project", "LOLBAS", "", ".yml", name, fetcher
    )
    if not result.get("ok"):
        return result
    entries = []
    for item in result.get("contents") or []:
        entries.append(
            {
                "path": item["path"],
                "name": _yaml_scalar(item["text"], "Name"),
                "description": _yaml_scalar(item["text"], "Description"),
            }
        )
    result["entries"] = entries
    return result


def cybint_lookup_gtfobins(
    name: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Busca um binário no GTFOBins (via GitHub API)."""
    result = _github_lookup_by_name(
        "gtfobins", "GTFOBins", "GTFOBins", "_gtfobins/", ".md", name, fetcher
    )
    if not result.get("ok"):
        return result
    functions: list[str] = []
    for item in result.get("contents") or []:
        for match in re.finditer(r"^###\s+(.+?)\s*$", item["text"], re.MULTILINE):
            functions.append(match.group(1).strip())
    result["functions"] = sorted(set(functions))
    return result


def cybint_lookup_loldrivers(
    name: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Busca um driver no LOLDrivers (via GitHub API)."""
    result = _github_lookup_by_name(
        "loldrivers", "loldrivers", "loldrivers", "", ".yaml", name, fetcher
    )
    if not result.get("ok"):
        return result
    entries = []
    for item in result.get("contents") or []:
        entries.append(
            {
                "path": item["path"],
                "known_vulnerable": _yaml_scalar(item["text"], "KnownVulnerable"),
                "description": _yaml_scalar(item["text"], "Description"),
            }
        )
    result["entries"] = entries
    return result


def cybint_search_metasploit_modules(
    query: str, limit: int = 20, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Busca metadados de módulos Metasploit (GitHub) — só metadados, sem execução."""
    term = _require_text(query, "consulta").lower()
    count = _validate_limit(limit, "limit", 100, 20)
    entries, err, branch = _github_tree(
        "metasploit", "rapid7", "metasploit-framework", fetcher
    )
    if err is not None:
        return err
    files = [
        e["path"] for e in entries
        if e.get("type") == "blob" and e.get("path", "").startswith("modules/")
        and e.get("path", "").endswith(".rb")
        and term in e.get("path", "").lower()
    ]
    modules: list[dict[str, Any]] = []
    for path in files[:count]:
        body, ferr = _github_raw(
            "metasploit", "rapid7", "metasploit-framework", branch, path, fetcher
        )
        if ferr is not None:
            return ferr
        if body is None:
            continue
        text = body.decode("utf-8", errors="replace")
        description = re.search(r"'Description'\s*=>\s*%q\{(.*?)\}", text, re.DOTALL)
        cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", text, re.IGNORECASE)))
        modules.append(
            {
                "path": path,
                "description": description.group(1).strip()[:500] if description else "",
                "cves": cves,
            }
        )
    return _success(
        "metasploit", None, query=term, modules=modules, count=len(modules)
    )


def cybint_sigma_rule_match_log(
    log_lines: list[Any], rules: list[dict[str, Any]]
) -> dict[str, Any]:
    """Casa linhas de log contra regras Sigma sincronizadas (só campos).

    Cada linha é um dict (ou JSON) e cada regra usa o formato devolvido
    por ``cybint_sync_sigma_rules`` com um ``selection`` opcional
    (dict campo → valor ou lista de valores). Não executa código.
    """
    if not isinstance(log_lines, (list, tuple)):
        raise ValidationError("log_lines precisa ser uma lista")
    if not isinstance(rules, (list, tuple)):
        raise ValidationError("rules precisa ser uma lista")
    matches: list[dict[str, Any]] = []
    for index, raw_line in enumerate(log_lines):
        line = raw_line
        if isinstance(raw_line, str):
            try:
                line = json.loads(raw_line)
            except json.JSONDecodeError:
                line = {"_raw": raw_line}
        if not isinstance(line, dict):
            continue
        normalized = {str(k).lower(): v for k, v in line.items()}
        for rule in rules:
            if not isinstance(rule, dict):
                continue
            selection = rule.get("selection") or {}
            if not isinstance(selection, dict):
                continue
            matched_fields: list[str] = []
            ok = True
            for field, expected in selection.items():
                actual = normalized.get(str(field).lower())
                if actual is None:
                    ok = False
                    break
                wanted = expected if isinstance(expected, list) else [expected]
                if not any(str(actual).lower() == str(w).lower() for w in wanted):
                    ok = False
                    break
                matched_fields.append(str(field))
            if ok and matched_fields:
                matches.append(
                    {
                        "line_index": index,
                        "rule_id": rule.get("id"),
                        "rule_title": rule.get("title"),
                        "fields": matched_fields,
                    }
                )
    return _success(
        "sigma_match", None, matches=matches, count=len(matches),
        lines=len(log_lines), rules=len(rules),
    )

# ---------------------------------------------------------------------------
# Fontes

SOURCES: dict[str, dict] = {
    "threatminer": {
        "name": "ThreatMiner",
        "url": "https://threatminer.org",
        "needs_key": False,
        "free_tier": "API v2 sem chave",
        "functions": ["cybint_check_ioc_threatminer"],
    },
    "stopforumspam": {
        "name": "StopForumSpam",
        "url": "https://stopforumspam.com",
        "needs_key": False,
        "free_tier": "API sem chave",
        "functions": ["cybint_check_ip_stopforumspam"],
    },
    "surbl": {
        "name": "SURBL",
        "url": "https://surbl.org",
        "needs_key": False,
        "free_tier": "consulta DNS, uso não comercial",
        "functions": ["cybint_check_domain_surbl"],
    },
    "uribl": {
        "name": "URIBL",
        "url": "https://uribl.com",
        "needs_key": False,
        "free_tier": "consulta DNS, uso não comercial",
        "functions": ["cybint_check_domain_uribl"],
    },
    "spamhaus_dbl": {
        "name": "Spamhaus DBL / ZEN",
        "url": "https://spamhaus.org",
        "needs_key": False,
        "free_tier": "consulta DNS gratuita",
        "functions": [
            "cybint_check_domain_spamhaus_dbl",
            "cybint_check_ip_spamhaus_zen",
        ],
    },
    "cymru_mhr": {
        "name": "Team Cymru Malware Hash Registry (MHR)",
        "url": "https://hash.cymru.com",
        "needs_key": False,
        "free_tier": "lookup HTTPS gratuito, uso não comercial",
        "functions": ["cybint_check_hash_cymru_mhr"],
    },
    "talos": {
        "name": "Talos Intelligence Reputation Center",
        "url": "https://talosintelligence.com",
        "needs_key": False,
        "free_tier": "consulta web gratuita; sem API pública",
        "functions": ["cybint_check_url_talos_reputation"],
    },
    "filescan": {
        "name": "Filescan.io (OPSWAT)",
        "url": "https://filescan.io",
        "needs_key": True,
        "free_tier": "comunidade grátis; chave opcional (FILESCAN_API_KEY)",
        "functions": [
            "cybint_check_indicator_filescan",
            "cybint_submit_filescan",
        ],
    },
    "firehol": {
        "name": "FireHOL IP Lists",
        "url": "https://iplists.firehol.org",
        "needs_key": False,
        "free_tier": "listas públicas sem chave",
        "functions": ["cybint_check_ip_firehol", "cybint_sync_firehol_lists"],
    },
    "ipsum": {
        "name": "IPsum",
        "url": "https://github.com/stamparm/ipsum",
        "needs_key": False,
        "free_tier": "lista pública sem chave",
        "functions": ["cybint_check_ip_ipsum", "cybint_sync_ipsum_lists"],
    },
    "blocklistde": {
        "name": "Blocklist.de",
        "url": "https://blocklist.de",
        "needs_key": False,
        "free_tier": "lista pública sem chave",
        "functions": ["cybint_check_ip_blocklistde", "cybint_sync_blocklistde"],
    },
    "cins_army": {
        "name": "CINS Army list",
        "url": "https://cinsscore.com",
        "needs_key": False,
        "free_tier": "lista pública sem chave",
        "functions": ["cybint_check_ip_cins_army", "cybint_sync_cins_army"],
    },
    "phishing_database": {
        "name": "Phishing.Database",
        "url": "https://github.com/mitchellkrogza/Phishing.Database",
        "needs_key": False,
        "free_tier": "arquivos TXT públicos, licença MIT",
        "functions": ["cybint_sync_phishing_database"],
    },
    "etopen": {
        "name": "Emerging Threats Open",
        "url": "https://rules.emergingthreats.net",
        "needs_key": False,
        "free_tier": "ruleset Suricata aberto sem chave",
        "functions": ["cybint_sync_etopen_rules"],
    },
    "misp_warninglists": {
        "name": "MISP Warninglists",
        "url": "https://github.com/MISP/misp-warninglists",
        "needs_key": False,
        "free_tier": "repositório público sem chave",
        "functions": ["cybint_sync_misp_warninglists"],
    },
    "misp_galaxy": {
        "name": "MISP Galaxy",
        "url": "https://github.com/MISP/misp-galaxy",
        "needs_key": False,
        "free_tier": "repositório público sem chave",
        "functions": ["cybint_sync_misp_galaxy"],
    },
    "cve_org": {
        "name": "CVE Services API (CVE.org / MITRE)",
        "url": "https://www.cve.org",
        "needs_key": False,
        "free_tier": "API pública de leitura sem chave (cveawg.mitre.org)",
        "functions": ["cybint_fetch_cve_org_record", "cybint_search_cve_org"],
    },
    "cvefeed": {
        "name": "CVEFeed.io",
        "url": "https://cvefeed.io",
        "needs_key": False,
        "free_tier": "endpoints públicos de leitura no tier grátis",
        "functions": ["cybint_search_cvefeed"],
    },
    "project_zero_itw": {
        "name": "Project Zero — 0-days In-the-Wild",
        "url": "https://googleprojectzero.github.io/0days-in-the-wild",
        "needs_key": False,
        "free_tier": "dataset CSV público",
        "functions": ["cybint_fetch_project_zero_itw"],
    },
    "debian_tracker": {
        "name": "Debian Security Tracker",
        "url": "https://security-tracker.debian.org",
        "needs_key": False,
        "free_tier": "JSON bulk sem chave",
        "functions": ["cybint_fetch_debian_tracker"],
    },
    "arch_tracker": {
        "name": "Arch Linux Security Tracker",
        "url": "https://security.archlinux.org",
        "needs_key": False,
        "free_tier": "JSON bulk (all.json) sem chave",
        "functions": ["cybint_fetch_arch_tracker"],
    },
    "gentoo_glsa": {
        "name": "Gentoo GLSA",
        "url": "https://gitweb.gentoo.org",
        "needs_key": False,
        "free_tier": "dados GLSA em XML, sem chave",
        "functions": ["cybint_fetch_gentoo_glsa"],
    },
    "alpine_secdb": {
        "name": "Alpine SecDB",
        "url": "https://secdb.alpinelinux.org",
        "needs_key": False,
        "free_tier": "base de segurança em JSON, sem chave",
        "functions": ["cybint_fetch_alpine_secdb"],
    },
    "msrc_cvrf": {
        "name": "Microsoft MSRC",
        "url": "https://api.msrc.microsoft.com",
        "needs_key": False,
        "free_tier": "CVRF v3.0 e SUG v2.0 sem chave",
        "functions": ["cybint_fetch_msrc_cvrf", "cybint_fetch_msrc_sug"],
    },
    "mozilla_mfsa": {
        "name": "Mozilla MFSA",
        "url": "https://mozilla.org",
        "needs_key": False,
        "free_tier": "feed JSON de advisories sem chave",
        "functions": ["cybint_fetch_mozilla_mfsa"],
    },
    "cisa_advisories": {
        "name": "CISA Cybersecurity Advisories",
        "url": "https://cisa.gov",
        "needs_key": False,
        "free_tier": "feeds RSS sem chave; conteúdo em domínio público",
        "functions": ["cybint_fetch_cisa_advisories_rss"],
    },
    "cisa_ics_advisories": {
        "name": "CISA ICS Advisories",
        "url": "https://cisa.gov",
        "needs_key": False,
        "free_tier": "feed RSS sem chave; conteúdo em domínio público",
        "functions": ["cybint_fetch_cisa_ics_advisories_rss"],
    },
    "owasp_top10": {
        "name": "OWASP Top 10 / API Top 10",
        "url": "https://owasp.org",
        "needs_key": False,
        "free_tier": "listas estáticas públicas",
        "functions": ["cybint_fetch_owasp_top10"],
    },
    "endoflife": {
        "name": "End of Life (endoflife.date)",
        "url": "https://endoflife.date",
        "needs_key": False,
        "free_tier": "API grátis sem chave",
        "functions": ["cybint_check_product_eol"],
    },
    "packetstorm": {
        "name": "Packet Storm Security",
        "url": "https://packetstormsecurity.com",
        "needs_key": False,
        "free_tier": "busca HTML sem API oficial",
        "functions": ["cybint_search_packetstorm"],
    },
    "cxsecurity": {
        "name": "CXSecurity",
        "url": "https://cxsecurity.com",
        "needs_key": False,
        "free_tier": "busca HTML sem API oficial",
        "functions": ["cybint_search_cxsecurity"],
    },
    "ssvc": {
        "name": "SSVC",
        "url": "https://github.com/CERTCC/SSVC",
        "needs_key": False,
        "free_tier": "modelos de decisão em JSON, sem chave",
        "functions": ["cybint_fetch_ssvc_models", "cybint_score_cve_priority"],
    },
    "veris": {
        "name": "VERIS",
        "url": "https://github.com/vz-risk/VERIS",
        "needs_key": False,
        "free_tier": "vocabulário em JSON, sem chave",
        "functions": ["cybint_fetch_veris_vocab"],
    },
    "safety_db": {
        "name": "Safety DB",
        "url": "https://github.com/pyupio/safety-db",
        "needs_key": False,
        "free_tier": "base de vulns de pacotes Python, sem chave",
        "functions": ["cybint_fetch_safety_db"],
    },
    "ruby_advisory_db": {
        "name": "Ruby Advisory DB",
        "url": "https://github.com/rubysec/ruby-advisory-db",
        "needs_key": False,
        "free_tier": "base de vulns de gems Ruby, sem chave",
        "functions": ["cybint_fetch_ruby_advisory_db"],
    },
    "friendsofphp": {
        "name": "FriendsOfPHP Security Advisories",
        "url": "https://github.com/FriendsOfPHP/security-advisories",
        "needs_key": False,
        "free_tier": "base de vulns de pacotes PHP, sem chave",
        "functions": ["cybint_fetch_friends_of_php_advisories"],
    },
    "rustsec": {
        "name": "RustSec Advisory Database",
        "url": "https://github.com/RustSec/advisory-db",
        "needs_key": False,
        "free_tier": "base de vulns de crates Rust, sem chave",
        "functions": ["cybint_fetch_rustsec_db"],
    },
    "go_vulndb": {
        "name": "Go Vulnerability Database (govulncheck)",
        "url": "https://vuln.go.dev",
        "needs_key": False,
        "free_tier": "índice e registros JSON, sem chave",
        "functions": ["cybint_fetch_go_vulndb"],
    },
    "attack_stix": {
        "name": "MITRE ATT&CK (STIX)",
        "url": "https://attack.mitre.org",
        "needs_key": False,
        "free_tier": "dataset STIX 2.1 público",
        "functions": ["cybint_sync_attack_stix"],
    },
    "capec": {
        "name": "MITRE CAPEC",
        "url": "https://capec.mitre.org",
        "needs_key": False,
        "free_tier": "download XML sem chave",
        "functions": ["cybint_sync_capec"],
    },
    "cwe": {
        "name": "MITRE CWE REST API",
        "url": "https://cwe.mitre.org",
        "needs_key": False,
        "free_tier": "download XML/CSV sem chave",
        "functions": ["cybint_sync_cwe"],
    },
    "d3fend": {
        "name": "MITRE D3FEND",
        "url": "https://d3fend.mitre.org",
        "needs_key": False,
        "free_tier": "ontologia JSON-LD sem chave",
        "functions": ["cybint_sync_d3fend"],
    },
    "car": {
        "name": "MITRE CAR (Cyber Analytics Repository)",
        "url": "https://github.com/mitre-attack/car",
        "needs_key": False,
        "free_tier": "repositório público sem chave",
        "functions": ["cybint_sync_car_analytics"],
    },
    "atlas": {
        "name": "MITRE ATLAS",
        "url": "https://atlas.mitre.org",
        "needs_key": False,
        "free_tier": "dados STIX públicos, sem chave",
        "functions": ["cybint_sync_atlas_stix"],
    },
    "sigma": {
        "name": "SigmaHQ Sigma Rules",
        "url": "https://github.com/SigmaHQ/sigma",
        "needs_key": False,
        "free_tier": "repositório público sem chave",
        "functions": ["cybint_sync_sigma_rules", "cybint_sigma_rule_match_log"],
    },
    "yara_forge": {
        "name": "YARA Forge",
        "url": "https://github.com/YARAHQ/yara-forge",
        "needs_key": False,
        "free_tier": "repositório público sem chave",
        "functions": ["cybint_sync_yara_forge"],
    },
    "signature_base": {
        "name": "Florian Roth signature-base",
        "url": "https://github.com/Neo23x0/signature-base",
        "needs_key": False,
        "free_tier": "repositório público sem chave",
        "functions": ["cybint_sync_signature_base"],
    },
    "nuclei_templates": {
        "name": "Nuclei Templates",
        "url": "https://github.com/projectdiscovery/nuclei-templates",
        "needs_key": False,
        "free_tier": "repositório público sem chave",
        "functions": ["cybint_sync_nuclei_templates"],
    },
    "elastic_rules": {
        "name": "Elastic Detection Rules",
        "url": "https://github.com/elastic/detection-rules",
        "needs_key": False,
        "free_tier": "repositório público sem chave",
        "functions": ["cybint_sync_elastic_detection_rules"],
    },
    "atomic_red_team": {
        "name": "Atomic Red Team",
        "url": "https://github.com/redcanaryco/atomic-red-team",
        "needs_key": False,
        "free_tier": "repositório público sem chave; só metadados",
        "functions": ["cybint_sync_atomic_red_team"],
    },
    "lolbas": {
        "name": "LOLBAS",
        "url": "https://lolbas-project.github.io",
        "needs_key": False,
        "free_tier": "repositório público sem chave",
        "functions": ["cybint_lookup_lolbas"],
    },
    "gtfobins": {
        "name": "GTFOBins",
        "url": "https://gtfobins.github.io",
        "needs_key": False,
        "free_tier": "repositório público sem chave",
        "functions": ["cybint_lookup_gtfobins"],
    },
    "loldrivers": {
        "name": "LOLDrivers",
        "url": "https://loldrivers.io",
        "needs_key": False,
        "free_tier": "repositório público sem chave",
        "functions": ["cybint_lookup_loldrivers"],
    },
    "metasploit": {
        "name": "Metasploit modules (metadados)",
        "url": "https://github.com/rapid7/metasploit-framework",
        "needs_key": False,
        "free_tier": "repositório público sem chave; só metadados",
        "functions": ["cybint_search_metasploit_modules"],
    },
    "cybint_local": {
        "name": "Agregador local (sem fonte remota)",
        "url": "",
        "needs_key": False,
        "free_tier": "cálculo local sobre vereditos e feeds já sincronizados",
        "functions": [
            "cybint_aggregate_ioc_verdict",
            "cybint_match_ioc_against_feeds",
        ],
    },
}

__all__ = [
    "FETCH",
    "SOURCES",
    "cybint_aggregate_ioc_verdict",
    "cybint_check_domain_spamhaus_dbl",
    "cybint_check_domain_surbl",
    "cybint_check_domain_uribl",
    "cybint_check_hash_cymru_mhr",
    "cybint_check_indicator_filescan",
    "cybint_check_ioc_threatminer",
    "cybint_check_ip_blocklistde",
    "cybint_check_ip_cins_army",
    "cybint_check_ip_firehol",
    "cybint_check_ip_ipsum",
    "cybint_check_ip_spamhaus_zen",
    "cybint_check_ip_stopforumspam",
    "cybint_check_product_eol",
    "cybint_check_url_talos_reputation",
    "cybint_fetch_alpine_secdb",
    "cybint_fetch_arch_tracker",
    "cybint_fetch_cisa_advisories_rss",
    "cybint_fetch_cisa_ics_advisories_rss",
    "cybint_fetch_cve_org_record",
    "cybint_fetch_debian_tracker",
    "cybint_fetch_friends_of_php_advisories",
    "cybint_fetch_gentoo_glsa",
    "cybint_fetch_go_vulndb",
    "cybint_fetch_mozilla_mfsa",
    "cybint_fetch_msrc_cvrf",
    "cybint_fetch_msrc_sug",
    "cybint_fetch_owasp_top10",
    "cybint_fetch_project_zero_itw",
    "cybint_fetch_ruby_advisory_db",
    "cybint_fetch_rustsec_db",
    "cybint_fetch_safety_db",
    "cybint_fetch_ssvc_models",
    "cybint_fetch_veris_vocab",
    "cybint_lookup_gtfobins",
    "cybint_lookup_lolbas",
    "cybint_lookup_loldrivers",
    "cybint_match_ioc_against_feeds",
    "cybint_score_cve_priority",
    "cybint_search_cve_org",
    "cybint_search_cvefeed",
    "cybint_search_cxsecurity",
    "cybint_search_metasploit_modules",
    "cybint_search_packetstorm",
    "cybint_sigma_rule_match_log",
    "cybint_submit_filescan",
    "cybint_sync_atomic_red_team",
    "cybint_sync_atlas_stix",
    "cybint_sync_attack_stix",
    "cybint_sync_blocklistde",
    "cybint_sync_capec",
    "cybint_sync_car_analytics",
    "cybint_sync_cins_army",
    "cybint_sync_cwe",
    "cybint_sync_d3fend",
    "cybint_sync_elastic_detection_rules",
    "cybint_sync_etopen_rules",
    "cybint_sync_firehol_lists",
    "cybint_sync_ipsum_lists",
    "cybint_sync_misp_galaxy",
    "cybint_sync_misp_warninglists",
    "cybint_sync_nuclei_templates",
    "cybint_sync_phishing_database",
    "cybint_sync_sigma_rules",
    "cybint_sync_signature_base",
    "cybint_sync_yara_forge",
]
